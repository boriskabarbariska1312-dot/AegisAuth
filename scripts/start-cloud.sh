#!/bin/sh
set -eu
umask 077
export AEGIS_CONTAINER=1 AEGIS_PORT=8080 XDG_DATA_HOME=/data/state XDG_CONFIG_HOME=/data/config HOME=/tmp
uid=$(id -u)
if [ "${AEGIS_PROXY_DIAGNOSTICS:-0}" = 1 ]; then
    unset AEGIS_INIT_PASSWORD AEGIS_INIT_OWNER
elif [ "$uid" = 0 ]; then
    # Новый том может принадлежать root. Меняем только каталоги этого приложения.
    for dir in "$XDG_DATA_HOME" "$XDG_CONFIG_HOME"; do
        test ! -L "$dir" || exit 1
        if [ ! -d "$dir" ]; then
            install -d -m 0700 -o 10001 -g 10001 "$dir"
        fi
    done
fi
if [ "$uid" = 0 ]; then
    exec setpriv --reuid=10001 --regid=10001 --clear-groups --no-new-privs /app/AegisAuthCloud
fi
exec /app/AegisAuthCloud
