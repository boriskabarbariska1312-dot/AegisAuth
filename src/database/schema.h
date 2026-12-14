#pragma once

class QSqlDatabase;

constexpr int currentSchemaVersion = 3;
void migrateSchema(QSqlDatabase &database, int targetVersion = currentSchemaVersion);
