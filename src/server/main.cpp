#include "core/app_storage.h"
#include "database/server_store.h"
#include "server/owner.h"
#include "server/http/https.h"

#include <QCommandLineParser>
#include <QCoreApplication>
#include <QStandardPaths>
#include <QTimer>

#include <csignal>
#include <sys/stat.h>

namespace {
volatile sig_atomic_t stopping = 0;
void stop(int) { stopping = 1; }
}

int main(int argc, char **argv)
{
    ::umask(0077);
    QCoreApplication app(argc, argv);
    app.setApplicationName("AegisAuthServer");
    QCommandLineParser parser;
    parser.addHelpOption();
    parser.addOptions({
        {"init-owner", "Создать владельца и завершить", "login"},
        {"address", "IPv4 на локальном интерфейсе", "ip", "127.0.0.1"},
        {"port", "Порт HTTPS", "port", "8443"},
        {"tls", "Каталог server.crt, server.key и ca.crt", "dir",
         QStandardPaths::writableLocation(QStandardPaths::AppConfigLocation) + "/tls"}
    });
    parser.process(app);
    try {
        const auto ip = parser.value("address");
        const auto port = parser.value("port").toUShort();
        if (!port || !parser.positionalArguments().isEmpty())
            throw std::runtime_error("Проверьте порт и параметры запуска.");
        StorageLock lock;
        if (parser.isSet("init-owner")) {
            ServerStore store;
            initializeOwner(store, parser.value("init-owner"));
            return 0;
        }
        Https server(ip, port, parser.value("tls"));
        std::signal(SIGINT, stop);
        std::signal(SIGTERM, stop);
        QTimer timer;
        QObject::connect(&timer, &QTimer::timeout, &app, [&] {
            if (stopping)
                app.quit();
        });
        timer.start(100);
        QTextStream(stdout) << "https://" << ip << ":" << port << "/" << Qt::endl;
        return app.exec();
    } catch (const std::exception &error) {
        QTextStream(stderr) << error.what() << Qt::endl;
        return 1;
    }
}
