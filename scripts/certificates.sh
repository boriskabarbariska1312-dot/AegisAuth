#!/usr/bin/env bash
set -euo pipefail
umask 077
ip=${1:-127.0.0.1}
[[ $ip =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || { echo 'Требуется IPv4' >&2; exit 1; }
base=${XDG_CONFIG_HOME:-$HOME/.config}/AegisAuthServer
ca=$base/authority
tls=$base/tls
for dir in "$base" "$ca" "$tls"; do
    [[ ! -L $dir ]] && mkdir -p "$dir" && [[ -O $dir ]] && chmod 700 "$dir" || exit 1
done
work=$(mktemp -d "$base/.issue.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
if [[ ! -e $ca/ca.key && ! -e $ca/ca.crt && ! -e $tls/ca.crt ]]; then
    openssl req -new -x509 -newkey rsa:3072 -noenc -sha256 -days 1825 \
        -subj '/CN=AegisAuth Local CA' -addext 'basicConstraints=critical,CA:TRUE,pathlen:0' \
        -addext 'keyUsage=critical,keyCertSign,cRLSign' \
        -keyout "$work/ca.key" -out "$work/ca.crt"
    mv "$work"/ca.{key,crt} "$ca/"
fi
for path in "$ca/ca.key" "$ca/ca.crt"; do
    [[ -f $path && ! -L $path && -O $path && $(stat -c '%a:%h' "$path") == 600:1 ]] ||
        { echo 'Восстановите исходные файлы центра сертификации с правами 0600' >&2; exit 1; }
done
openssl req -new -newkey rsa:2048 -noenc -subj "/CN=$ip" \
    -keyout "$work/server.key" -out "$work/server.csr"
printf '%s\n' "subjectAltName=IP:$ip" 'basicConstraints=critical,CA:FALSE' \
    'keyUsage=critical,digitalSignature,keyEncipherment' 'extendedKeyUsage=serverAuth' > "$work/extensions"
openssl x509 -req -in "$work/server.csr" -CA "$ca/ca.crt" -CAkey "$ca/ca.key" \
    -set_serial "0x$(openssl rand -hex 16)" -days 90 -sha256 -extfile "$work/extensions" -out "$work/server.crt"
openssl verify -trusted "$ca/ca.crt" -purpose sslserver -verify_ip "$ip" "$work/server.crt"
cp "$ca/ca.crt" "$work/ca.crt"
mv -f "$work"/{server.key,server.crt,ca.crt} "$tls/"
echo "На устройство передайте только $tls/ca.crt"
openssl x509 -in "$tls/ca.crt" -noout -fingerprint -sha256
