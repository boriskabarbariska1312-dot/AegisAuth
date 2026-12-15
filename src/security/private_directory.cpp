#include "security/private_directory.h"
#include "security/system_error.h"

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
        throwSystemFailure("mkdir каталога приложения");
    }

    const int fd = ::open(name.constData(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        throwSystemFailure("open каталога приложения без символических ссылок");
    }
    const auto closeDirectory = qScopeGuard([fd] { ::close(fd); });
    struct stat info {};
    if (::fstat(fd, &info) != 0)
        throwSystemFailure("fstat каталога приложения");
    if (info.st_uid != ::geteuid())
        throw std::runtime_error("Другой владелец каталога приложения.");
    if (::fchmod(fd, 0700) != 0)
        throwSystemFailure("fchmod каталога приложения");
}
