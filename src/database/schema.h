#pragma once

class QSqlDatabase;

constexpr int currentSchemaVersion = 4;
void migrateSchema(QSqlDatabase &database, int targetVersion = currentSchemaVersion);
