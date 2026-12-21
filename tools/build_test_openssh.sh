#!/bin/sh
# Build only disposable client tools, without installing or changing system SSH.
set -eu
dest=${1:?provide a new absolute directory}
case "$dest" in /*) ;; *) exit 2 ;; esac
mkdir "$dest"
cd "$dest"
archive=openssh-10.6p2.tar.gz
curl --fail --silent --show-error --retry 3 -o "$archive" "https://cdn.openbsd.org/pub/OpenBSD/OpenSSH/portable/$archive"
# https://www.openssh.org/txt/release-10.6p2
test "$(openssl dgst -sha256 -binary "$archive" | openssl base64)" = 'muRIcgkM8vBrPPn/FH5/FvMJZxNAdj7S+ZJIOYrinVs='
tar -xzf "$archive" --strip-components=1
shift
./configure --prefix="$dest/local" "$@"
make -j 3 ssh ssh-keygen ssh-agent ssh-add
./ssh -Q key | grep -Fx ssh-mldsa44-ed25519
