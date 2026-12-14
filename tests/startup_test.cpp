#include "core/app_storage.h"
#include "test_support.h"

#include <QDeadlineTimer>
#include <QProcess>
#include <QThread>

#include <cstdlib>

using namespace TestSupport;

int main(int argc, char *argv[])
{
    QCoreApplication app(argc, argv);
    QTemporaryDir sandbox;
    try {
        isolate(sandbox);
        const auto lockPath = sandbox.filePath("data/AegisAuth/aegis.lock");
        const auto keyPath = sandbox.filePath("config/AegisAuth/pepper.key");
        QProcess first;
        auto environment = QProcessEnvironment::systemEnvironment();
        environment.insert("QT_QPA_PLATFORM", "offscreen");
        environment.insert("HOME", sandbox.path());
        environment.insert("XDG_CACHE_HOME", sandbox.filePath("cache"));
        first.setProcessEnvironment(environment);
        first.start(app.arguments().at(1), QStringList{});
        check(first.waitForStarted(3000));
        QDeadlineTimer deadline(5000);
        while (!QFile::exists(keyPath) && !deadline.hasExpired()) {
            QThread::msleep(10);
        }
        check(QFile::exists(keyPath));
        QLockFile lockInfo(lockPath);
        qint64 owner = 0;
        check(lockInfo.getLockInfo(&owner, nullptr, nullptr));
        check(owner == first.processId());
        expectError([] { StorageLock competing; });
        check(lockInfo.getLockInfo(&owner, nullptr, nullptr) && owner == first.processId());

        // После аварийного завершения владельца Qt должна распознать устаревший замок.
        first.kill();
        check(first.waitForFinished(3000));
        {
            StorageLock recovered;
            AppStorage storage;
            check(!storage.database.hasUsers());
        }
        check(!QFile::exists(lockPath));
        StorageLock next;
        return EXIT_SUCCESS;
    } catch (const std::exception &error) {
        qCritical() << error.what();
        return EXIT_FAILURE;
    }
}
