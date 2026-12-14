#pragma once

#include "crypto/password_hasher.h"
#include "database/database.h"

#include <QLockFile>

// Один объект на процесс приложения, до открытия первого соединения.
class StorageLock final
{
public:
    StorageLock();

private:
    QLockFile lock_;
};

struct AppStorage final
{
    AppStorage();

    Database database;
    PasswordHasher passwords;
};
