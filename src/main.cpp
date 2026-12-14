#include "core/app_storage.h"
#include "ui/main_window.h"

#include <QApplication>
#include <QMessageBox>

#include <cstdlib>
#include <stdexcept>
#include <sys/stat.h>

int main(int argc, char *argv[])
{
    ::umask(0077);
    QApplication app(argc, argv);
    QApplication::setApplicationName(QStringLiteral("AegisAuth"));

    try {
        AppStorage storage;
        MainWindow window;
        window.show();
        return app.exec();
    } catch (const std::runtime_error &error) {
        QMessageBox::critical(nullptr, app.applicationName(), QString::fromUtf8(error.what()));
        return EXIT_FAILURE;
    }
}
