#include "core/app_storage.h"
#include "core/auth_service.h"
#include "test_support.h"

#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QMap>
#include <QUuid>

#include <cstdlib>

using namespace TestSupport;

namespace {
constexpr qint64 now = 1700000000;
qint64 clockTime() { return now; }

struct Fixture
{
    AppStorage storage;
    AuthService admin{storage, clockTime};
    AuthService user{storage, clockTime};
    QString password = QUuid::createUuid().toString();

    Fixture()
    {
        admin.setupAdmin("Owner", password);
        admin.registerUser("-Test", password);
        check(admin.login("Owner", password));
        check(user.login("-Test", password));
    }
};

ReportQuery filter(ReportKind kind)
{
    ReportQuery result;
    result.kind = kind;
    return result;
}

QByteArray read(const QString &path)
{
    QFile file(path);
    check(file.open(QIODevice::ReadOnly));
    auto bytes = file.readAll();
    check(!bytes.contains("password_hash") && !bytes.contains("session_stamp"));
    check(!bytes.contains("pepper") && !bytes.contains("$argon2") && !bytes.contains("user_id"));
    return bytes;
}

QJsonArray json(const QString &path)
{
    const auto document = QJsonDocument::fromJson(read(path));
    check(document.isArray());
    return document.array();
}

void scope(const QTemporaryDir &dir)
{
    Fixture f;
    const auto path = dir.filePath("history.json");
    expectError<AuthError>([&] { f.user.overview(); });
    for (auto kind : {ReportKind::Audit, ReportKind::Users}) {
        expectError<AuthError>([&] { f.user.report(filter(kind)); });
        expectError<AuthError>([&] { f.user.exportReport(filter(kind), ReportFormat::Json, path); });
        check(!QFile::exists(path));
    }
    f.user.exportReport(filter(ReportKind::History), ReportFormat::Json, path);
    const auto rows = json(path);
    check(rows.size() == 1);
    check(rows.first().toObject().size() == 3);
    check(rows.first().toObject().value("Результат").toString() == "Успешно");
    const auto original = read(path);
    f.admin.setDisabled("-Test", true);
    expectError<SessionExpired>([&] {
        f.user.exportReport(filter(ReportKind::History), ReportFormat::Json, path);
    });
    check(read(path) == original);
}

void exportFormats(const QTemporaryDir &dir)
{
    Fixture f;
    const auto csv = dir.filePath("users.csv");
    const auto path = dir.filePath("users.json");
    auto users = filter(ReportKind::Users);
    f.admin.exportReport(users, ReportFormat::Csv, csv);
    check((QFile::permissions(csv) & (QFileDevice::ReadGroup | QFileDevice::WriteGroup
                                     | QFileDevice::ReadOther | QFileDevice::WriteOther)) == 0);
    check(read(csv).contains("\"'-Test\""));
    f.admin.exportReport(users, ReportFormat::Json, path);
    const auto rows = json(path);
    check(rows.size() == 2);
    for (const auto &value : rows) {
        const auto record = value.toObject();
        check(record.size() == 5);
        for (const auto &key : Reports::columns(ReportKind::Users)) {
            check(record.contains(key));
        }
    }
    check(!read(path).contains(f.password.toUtf8()));
    check(!read(csv).contains(f.password.toUtf8()));
    check(!read(path).contains(scalar("SELECT session_stamp FROM users LIMIT 1").toByteArray()));
    check(!read(csv).contains(scalar("SELECT password_hash FROM users LIMIT 1").toByteArray()));
    check(scalar("SELECT count(*) FROM audit_log WHERE event_type='report_export' "
                 "AND actor_name='Owner'").toInt() == 2);
    users.search = "NOT_FOUND";
    f.admin.exportReport(users, ReportFormat::Json, path);
    check(json(path).isEmpty());
    expectError<AuthError>([&] {
        f.admin.exportReport(users, ReportFormat::Csv, dir.filePath("absent/subdir/file.csv"));
    });
    expectError<AuthError>([&] { f.admin.exportReport(users, ReportFormat::Csv, path); });
    QSqlQuery query(connection());
    check(query.exec("CREATE TRIGGER stop_export BEFORE INSERT ON audit_log "
                     "BEGIN SELECT RAISE(ABORT,'test'); END"));
    expectError([&] { f.admin.exportReport(filter(ReportKind::Users), ReportFormat::Json, path); });
    check(json(path).isEmpty());
}

void escaping(const QTemporaryDir &dir)
{
    Fixture f;
    QSqlQuery query(connection());
    const QStringList fields{"=1+1", " +1", "-2", "@строка", "\tданные", "\rзначение",
                             "\nформула", "＝1", "Тест, \"кавычки\"\r\nстрока"};
    for (const auto &value : fields) {
        check(query.prepare("INSERT INTO audit_log(event_type,description) VALUES ('access_denied',?)"));
        query.addBindValue(value);
        check(query.exec());
    }
    const auto csv = dir.filePath("data.csv");
    const auto path = dir.filePath("data.json");
    auto audit = filter(ReportKind::Audit);
    audit.eventType = "access_denied";
    audit.descending = false;
    f.admin.exportReport(audit, ReportFormat::Csv, csv);
    f.admin.exportReport(audit, ReportFormat::Json, path);
    const auto data = QString::fromUtf8(read(csv));
    const auto rows = json(path);
    check(rows.size() == fields.size());
    for (int i = 0; i < fields.size(); ++i) {
        check(rows[i].toObject().value("Описание").toString() == fields[i]);
        if (i < fields.size() - 1) {
            check(data.contains("\"'" + fields[i] + "\""));
        }
    }
    check(data.contains("\"Тест, \"\"кавычки\"\"\r\nстрока\""));
}

void pages(const QTemporaryDir &dir)
{
    Fixture f;
    QSqlQuery query(connection());
    for (int i = 0; i < 60; ++i) {
        check(query.prepare("INSERT INTO audit_log(event_type, description, created_at) "
                            "VALUES ('login_failed','Проверка',?)"));
        query.addBindValue(now + i);
        check(query.exec());
    }
    auto audit = filter(ReportKind::Audit);
    audit.from = now + 1;
    audit.until = now + 54;
    audit.eventType = "login_failed";
    audit.search = "ПРОВЕРКА";
    const auto first = f.admin.report(audit);
    check(first.rows.size() == 25 && first.hasNext);
    check(first.rows.first().first() == Reports::dateTime(now + 53));
    audit.descending = false;
    const auto last = f.admin.report(audit, 2);
    check(last.rows.size() == 3 && !last.hasNext);
    check(last.rows.last().first() == Reports::dateTime(now + 53));
    const auto path = dir.filePath("filtered.json");
    f.admin.exportReport(audit, ReportFormat::Json, path);
    check(json(path).size() == 53);
    audit.search = "Успешный вход";
    check(f.admin.report(audit).rows.isEmpty());
    audit.sortColumn = 99;
    expectError<AuthError>([&] { f.admin.report(audit); });
    auto users = filter(ReportKind::Users);
    users.role = Role::User;
    users.state = AccountState::Disabled;
    check(f.admin.report(users).rows.isEmpty());
    f.admin.setDisabled("-Test", true);
    check(f.admin.report(users).rows.size() == 1);
}

void aggregation(const QTemporaryDir &)
{
    Fixture f;
    AuthService unknown(f.storage, clockTime);
    for (int i = 0; i < 5; ++i) {
        check(!unknown.login("-Test", f.password + "!"));
    }
    f.admin.setDisabled("-Test", true);
    for (int i = 0; i < 113; ++i) {
        check(!unknown.login("unknown", f.password));
    }
    const auto stats = f.admin.overview();
    check(stats.users == 2 && stats.disabled == 1 && stats.locked == 1);
    check(stats.successes == 2 && stats.failures == 118);
    check(scalar("SELECT count(*) FROM login_attempts WHERE reason='rate_limited'").toInt() == 2);
    check(scalar("SELECT count(*) FROM audit_log WHERE event_type='rate_limited'").toInt() == 2);
    check(scalar("SELECT count(*) FROM login_attempts WHERE reason<>'rate_limited'").toInt() == 20);
    AuthService later(f.storage, [] { return now + 60; });
    check(later.login("Owner", f.password));
    check(later.overview().locked == 0);
}
}

int main(int argc, char *argv[])
{
    QCoreApplication app(argc, argv);
    QTemporaryDir dir;
    const QMap<QString, void (*)(const QTemporaryDir &)> cases{
        {"scope", scope}, {"formats", exportFormats}, {"escaping", escaping},
        {"pages", pages}, {"aggregation", aggregation}
    };
    try {
        isolate(dir);
        const auto run = cases.value(app.arguments().value(1));
        check(run != nullptr);
        run(dir);
        check(QSqlDatabase::connectionNames().isEmpty());
        return EXIT_SUCCESS;
    } catch (const std::exception &error) {
        qCritical() << error.what();
        return EXIT_FAILURE;
    }
}
