#include "ui/main_window.h"

#include <QApplication>
#include <QDebug>
#include <QTimer>

#include <cstdlib>

int main(int argc, char *argv[])
{
    QApplication app(argc, argv);
    MainWindow window;
    window.show();

    QTimer::singleShot(0, &window, [&window] {
        if (!window.isVisible() || window.windowTitle() != QStringLiteral("AegisAuth")
            || window.styleSheet().isEmpty()) {
            qCritical() << "Не удалось показать окно AegisAuth со встроенным стилем.";
            QCoreApplication::exit(EXIT_FAILURE);
            return;
        }
        window.close();
    });
    return app.exec();
}
