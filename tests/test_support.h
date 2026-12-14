#pragma once

#include <QCoreApplication>
#include <QDebug>
#include <QFile>
#include <QSqlDatabase>
#include <QSqlQuery>
#include <QStandardPaths>
#include <QTemporaryDir>
#include <QVariant>

#include <source_location>
#include <stdexcept>

namespace TestSupport {
inline void check(bool passed, std::source_location location = std::source_location::current())
{
    if (!passed) {
        qCritical() << "Проверка не прошла в функции" << location.function_name()
                    << "на строке" << location.line();
        throw std::logic_error("Нарушено условие теста.");
    }
}

template<typename Error = std::runtime_error, typename Operation>
void expectError(Operation operation,
                 std::source_location location = std::source_location::current())
{
    try {
        operation();
    } catch (const Error &) {
        return;
    }
    check(false, location);
}

inline QSqlDatabase connection()
{
    const auto names = QSqlDatabase::connectionNames();
    check(names.size() == 1);
    return QSqlDatabase::database(names.first(), false);
}

inline QVariant scalar(const QString &sql)
{
    QSqlQuery query(connection());
    check(query.exec(sql) && query.next());
    return query.value(0);
}

inline void isolate(const QTemporaryDir &sandbox)
{
    check(sandbox.isValid());
    check(qputenv("XDG_DATA_HOME", QFile::encodeName(sandbox.filePath("data"))));
    check(qputenv("XDG_CONFIG_HOME", QFile::encodeName(sandbox.filePath("config"))));
    QCoreApplication::setApplicationName("AegisAuth");
    check(QStandardPaths::writableLocation(QStandardPaths::AppLocalDataLocation)
          == sandbox.filePath("data/AegisAuth"));
    check(QStandardPaths::writableLocation(QStandardPaths::AppConfigLocation)
          == sandbox.filePath("config/AegisAuth"));
}
}
