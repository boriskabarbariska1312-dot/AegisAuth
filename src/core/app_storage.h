#pragma once

#include "crypto/password_hasher.h"
#include "database/database.h"

struct AppStorage final
{
    AppStorage();

    Database database;
    PasswordHasher passwords;
};
