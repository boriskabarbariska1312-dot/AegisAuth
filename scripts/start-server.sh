#!/usr/bin/env bash
set -euo pipefail
umask 077
root=$(cd -- "$(dirname -- "$0")/.." && pwd)
server=${AEGIS_SERVER_BIN:-$root/build/AegisAuthServer}
ip=${1:-127.0.0.1}
port=${2:-8443}
tls=${XDG_CONFIG_HOME:-$HOME/.config}/AegisAuthServer/tls
if [[ $# -gt 2 || ! $ip =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ || ! $port =~ ^[1-9][0-9]{0,4}$ ]] || (( port > 65535 )); then
    echo 'Использование: scripts/start-server.sh [IPv4] [порт]' >&2
    exit 1
fi
[[ -x $server ]] || { echo 'Сначала соберите AegisAuthServer' >&2; exit 1; }
if [[ ! -f $tls/server.crt ]]; then
    echo "Сначала выполните scripts/certificates.sh $ip" >&2
    exit 1
fi
openssl verify -trusted "$tls/ca.crt" -purpose sslserver -verify_ip "$ip" "$tls/server.crt"
qr=$(mktemp "$tls/.qr.XXXXXXXX")
trap 'rm -f -- "$qr"' EXIT
qrencode -t PNG -s 8 -o "$qr" "https://$ip:$port/"
mv -f -- "$qr" "$tls/address.png"
echo "QR-код: $tls/address.png"
exec "$server" --address "$ip" --port "$port"
