#pragma once

#include <QString>

bool storageFileExists(const QString &path);
void prepareEmptyRecovery(const QString &database, const QString &pepper);
