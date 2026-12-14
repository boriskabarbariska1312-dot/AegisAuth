#include "core/app_storage.h"
#include "ui/main_window.h"

#include <QApplication>
#include <QLibraryInfo>
#include <QLocale>
#include <QMessageBox>
#include <QTranslator>

#include <cstdlib>
#include <stdexcept>
#include <sys/stat.h>

int main(int argc, char *argv[])
{
    ::umask(0077);
    QApplication app(argc, argv);
    QApplication::setApplicationName(QStringLiteral("AegisAuth"));
    QLocale::setDefault(QLocale(QLocale::Russian));
    QTranslator translations;
    if (translations.load("qtbase_ru", QLibraryInfo::path(QLibraryInfo::TranslationsPath))) {
        app.installTranslator(&translations);
    }

    try {
        StorageLock instanceLock;
        MainWindow window;
        window.show();
        return app.exec();
    } catch (const std::runtime_error &error) {
        QMessageBox::critical(nullptr, app.applicationName(), QString::fromUtf8(error.what()));
        return EXIT_FAILURE;
    }
}
