#!/bin/sh
# Make a synthetic local CA and one server certificate per host with the
# system openssl CLI. For local tests only; never commit the output.
#
#   tools/dev-tls.sh DIR HOST...
#
# Writes DIR/ca.pem, and DIR/HOST.pem (leaf then CA) with DIR/HOST.key for
# each HOST. A HOST that is an IPv4 address gets an IP subject alternative
# name; anything else gets a DNS name.
set -eu

if [ "$#" -lt 2 ]; then
    echo "usage: $0 DIR HOST..." >&2
    exit 2
fi
dir=$1
shift
umask 077
mkdir -p "$dir"

curve="-newkey ec -pkeyopt ec_paramgen_curve:P-256"
# shellcheck disable=SC2086
openssl req -x509 $curve -nodes -days 30 -subj "/CN=Newt Hub test CA" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign" \
    -keyout "$dir/ca.key" -out "$dir/ca.pem" 2>/dev/null

for host in "$@"; do
    case $host in
        *[!0-9.]*) name="DNS:$host" ;;
        *) name="IP:$host" ;;
    esac
    # shellcheck disable=SC2086
    openssl req $curve -nodes -subj "/CN=$host" \
        -addext "subjectAltName=$name" \
        -addext "basicConstraints=critical,CA:FALSE" \
        -addext "extendedKeyUsage=serverAuth" \
        -keyout "$dir/$host.key" -out "$dir/$host.csr" 2>/dev/null
    openssl x509 -req -in "$dir/$host.csr" -CA "$dir/ca.pem" -CAkey "$dir/ca.key" \
        -CAcreateserial -copy_extensions copyall -days 30 \
        -out "$dir/$host.leaf.pem" 2>/dev/null
    cat "$dir/$host.leaf.pem" "$dir/ca.pem" >"$dir/$host.pem"
    rm "$dir/$host.csr" "$dir/$host.leaf.pem"
done
