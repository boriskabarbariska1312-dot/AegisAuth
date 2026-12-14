#include "security/private_directory.h"

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QScopeGuard>

#include <cerrno>
#include <fcntl.h>
#include <stdexcept>
#include <sys/stat.h>
#include <unistd.h>

void ensurePrivateDirectory(const QString &path)
{
    const QFileInfo directory(path);
    if (!directory.isAbsolute() || directory.fileName().isEmpty()
        || directory.fileName() == "." || directory.fileName() == ".." || path.contains(QChar::Null)
        || !QDir().mkpath(directory.absolutePath())) {
        throw std::runtime_error("Не удалось подготовить путь к каталогу приложения.");
    }

    const auto name = QFile::encodeName(path);
    if (::mkdir(name.constData(), 0700) != 0 && errno != EEXIST) {
        throw std::runtime_error("Не удалось создать каталог приложения.");
    }

    const int fd = ::open(name.constData(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        throw std::runtime_error("Каталог приложения недоступен или является ссылкой.");
    }
    const auto closeDirectory = qScopeGuard([fd] { ::close(fd); });
    struct stat info {};
    if (::fstat(fd, &info) != 0 || info.st_uid != ::geteuid() || ::fchmod(fd, 0700) != 0) {
        throw std::runtime_error("Не удалось ограничить доступ к каталогу приложения.");
    }
}
