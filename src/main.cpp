#include "ui/main_window.h"

#include <QApplication>
#include <QMessageBox>
#include <QSqlDatabase>
#include <sodium.h>

#include <cstdlib>

int main(int argc, char *argv[])
{
    QApplication app(argc, argv);
    QApplication::setApplicationName(QStringLiteral("AegisAuth"));

    if (sodium_init() < 0) {
        QMessageBox::critical(nullptr, app.applicationName(),
                              QStringLiteral("Не удалось инициализировать Libsodium."));
        return EXIT_FAILURE;
    }
    if (!QSqlDatabase::isDriverAvailable(QStringLiteral("QSQLITE"))) {
        QMessageBox::critical(nullptr, app.applicationName(),
                              QStringLiteral("Не найден драйвер SQLite для Qt 6."));
        return EXIT_FAILURE;
    }

    MainWindow window;
    window.show();
    return app.exec();
}
