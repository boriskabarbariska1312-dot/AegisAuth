#include <QCoreApplication>
#include <QDebug>
#include <QSqlDatabase>
#include <QSqlError>
#include <QSqlQuery>
#include <QVariant>
#include <sodium.h>

#include <cstdlib>

int main(int argc, char *argv[])
{
    QCoreApplication app(argc, argv);
    if (sodium_init() < 0) {
        qCritical() << "Ошибка инициализации Libsodium.";
        return EXIT_FAILURE;
    }

    auto database = QSqlDatabase::addDatabase(QStringLiteral("QSQLITE"));
    database.setDatabaseName(QStringLiteral(":memory:"));
    if (!database.open()) {
        qCritical() << "Не удалось открыть SQLite в памяти." << database.lastError().text();
        return EXIT_FAILURE;
    }

    const QString value = QStringLiteral("Тест 'Qt SQL'");
    QSqlQuery query(database);
    if (!query.prepare(QStringLiteral("SELECT :value"))) {
        qCritical() << "Не удалось подготовить запрос." << query.lastError().text();
        return EXIT_FAILURE;
    }
    query.bindValue(QStringLiteral(":value"), value);
    if (!query.exec() || !query.next() || query.value(0).toString() != value) {
        qCritical() << "Ошибка передачи параметра SQLite." << query.lastError().text();
        return EXIT_FAILURE;
    }
    return EXIT_SUCCESS;
}
