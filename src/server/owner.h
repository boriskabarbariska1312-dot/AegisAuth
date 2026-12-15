#pragma once
#include <QString>

class ServerStore;
void initializeOwner(ServerStore &store, const QString &username);
void createInitialOwner(ServerStore &store, const QString &username, const QByteArray &password);
