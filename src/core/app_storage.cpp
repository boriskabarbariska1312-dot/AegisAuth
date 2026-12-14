#include "core/app_storage.h"

#include <QStandardPaths>

AppStorage::AppStorage()
    : database(QStandardPaths::writableLocation(QStandardPaths::AppLocalDataLocation)),
      passwords(QStandardPaths::writableLocation(QStandardPaths::AppConfigLocation),
                database.hasUsers() ? PasswordHasher::PepperPolicy::RequireExisting
                                    : PasswordHasher::PepperPolicy::CreateIfMissing)
{
}
