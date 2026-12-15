#include "core/auth_service.h"
#include "core/app_storage.h"
#include "database/auth_transaction.h"

#include <QFileInfo>
#include <QJsonDocument>
#include <QJsonObject>
#include <QSaveFile>

QByteArray Reports::csvLine(const QStringList &row)
{
    QByteArray line;
    for (auto field : row) {
        if (!line.isEmpty()) {
            line += ',';
        }
        // Кавычки сохраняют границы поля. Апостроф переводит опасное начало в текст.
        const auto normalized = field.normalized(QString::NormalizationForm_KC);
        for (const auto ch : normalized) {
            if (QStringLiteral("=+-@\t\r\n").contains(ch)) {
                field.prepend(QChar(0x27));
                break;
            }
            if (!ch.isSpace() && ch.category() != QChar::Other_Format) {
                break;
            }
        }
        field.replace('"', QStringLiteral("\"\""));
        line += '"' + field.toUtf8() + '"';
    }
    return line + "\r\n";
}

namespace {
void writeBytes(QSaveFile &file, const QByteArray &data)
{
    if (file.write(data) != data.size()) {
        throw AuthError("Не удалось записать отчёт. Проверьте свободное место.");
    }
}
}

Overview AuthService::overview()
{
    AuthTransaction tx(storage_.database);
    authorize(tx, clock_(), true, "Просмотр обзора");
    const auto result = tx.overview();
    tx.commit();
    return result;
}

ReportPage AuthService::report(const ReportQuery &filter, int page)
{
    AuthTransaction tx(storage_.database);
    const auto actor = authorize(tx, clock_(), filter.kind != ReportKind::History, "Просмотр отчёта");
    if (page < 0) {
        throw AuthError("Неверный номер страницы.");
    }
    ReportPage result;
    tx.visitReport(filter, actor.id, qint64(page) * ReportPage::size, ReportPage::size + 1,
                   [&](const QStringList &row) {
        if (result.rows.size() < ReportPage::size) {
            result.rows.append(row);
        } else {
            result.hasNext = true;
        }
    });
    tx.commit();
    return result;
}

void AuthService::exportReport(const ReportQuery &filter, ReportFormat format, const QString &path)
{
    AuthTransaction tx(storage_.database);
    const auto now = clock_();
    const bool administrative = filter.kind != ReportKind::History;
    const auto actor = authorize(tx, now, administrative, "Экспорт отчёта");
    const auto headers = Reports::columns(filter.kind);
    const bool csv = format == ReportFormat::Csv;
    const QFileInfo target(path);
    if (!target.isAbsolute() || target.isSymLink() || (target.exists() && !target.isFile())
        || target.suffix().toLower() != (csv ? "csv" : "json") || path.contains(QChar::Null)) {
        throw AuthError("Выберите обычный файл с расширением выбранного формата.");
    }

    QSaveFile file(path);
    if (!file.open(QIODevice::WriteOnly)
        || !file.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner)) {
        throw AuthError("Не удалось открыть файл для записи. Проверьте путь и права доступа.");
    }
    writeBytes(file, csv ? Reports::csvLine(headers) : QByteArray("[\n"));
    bool first = true;
    tx.visitReport(filter, actor.id, 0, 0, [&](const QStringList &row) {
        if (csv) {
            writeBytes(file, Reports::csvLine(row));
            return;
        }
        QJsonObject object;
        for (int i = 0; i < headers.size(); ++i) {
            object.insert(headers[i], row[i]);
        }
        if (!first) {
            writeBytes(file, ",\n");
        }
        first = false;
        writeBytes(file, QJsonDocument(object).toJson(QJsonDocument::Compact));
    });
    if (!csv) {
        writeBytes(file, "\n]\n");
    }
    if (administrative) {
        const QString title = filter.kind == ReportKind::Users ? "Пользователи" : "Журнал безопасности";
        tx.audit(&actor, nullptr, "report_export",
                 "Подготовлен отчёт «" + title + "» (" + (csv ? "CSV" : "JSON") + ")", now);
    }
    // Если не удалось сохранить аудит, временный файл не публикуется.
    tx.commit();
    if (!file.commit()) {
        throw AuthError("Не удалось сохранить отчёт. Проверьте доступ к каталогу.");
    }
}
