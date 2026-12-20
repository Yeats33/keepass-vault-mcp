#!/bin/bash
set -euo pipefail
umask 077
ulimit -c 0
cd -- "$(dirname -- "$0")"
case "${1-3}" in 1|2|3) round=${1-3} ;; *) exit 2 ;; esac
(( $# <= 1 )) || exit 2
deps=../.venv/lib/python3.13/site-packages
mounts=()
for library in Cryptodome _argon2_cffi_bindings _cffi_backend.cpython-313-x86_64-linux-gnu.so argon2 cffi construct importlib_metadata lazy_importer lxml pycparser pykeepass pykeepass-4.2.0.dist-info zipp; do
    test ! -L "$deps/$library"
    mounts+=(--ro-bind "$deps/$library" "/deps/$library")
done
for file in main.py crypto.py synthetic.py protocol.py reviewer.py server.py checks.py; do
    test -f "$file" && test ! -L "$file" || exit 2
    mounts+=(--ro-bind "$file" "/app/$file")
done
test -f ../vault.py && test ! -L ../vault.py || exit 2
exec /usr/bin/timeout -k 2 120 /usr/bin/bwrap --unshare-all --new-session --die-with-parent \
    --clearenv --setenv HOME /empty --setenv LC_ALL C.UTF-8 --cap-drop ALL \
    --ro-bind /usr/bin/python3.13 /usr/bin/python3.13 \
    --ro-bind /usr/lib/python3.13 /usr/lib/python3.13 \
    --ro-bind /usr/lib/python3/dist-packages/cryptography /deps/cryptography \
    --ro-bind /usr/lib/x86_64-linux-gnu /usr/lib/x86_64-linux-gnu \
    --symlink usr/lib /lib --ro-bind /usr/lib64 /usr/lib64 --symlink usr/lib64 /lib64 \
    --ro-bind ../vault.py /app/vault.source "${mounts[@]}" \
    --dev /dev --dir /empty --perms 0700 --tmpfs /scratch --chdir /scratch \
    /usr/bin/python3.13 -IBS /app/main.py test "$round" </dev/null
