#!/bin/bash
# Builds build/blserve: self-contained (OpenSSL linked statically, no Homebrew needed at run time).
set -euo pipefail; cd "$(dirname "$0")"
D=vendor/dislocker; SSL=${OPENSSL_PREFIX:-/opt/homebrew/opt/openssl@4}; mkdir -p build
SRC="dislocker common config xstd/xstdio xstd/xstdlib metadata/datums metadata/metadata metadata/vmk metadata/fvek metadata/extended_info metadata/guid metadata/print_metadata accesses/stretch_key accesses/accesses accesses/rp/recovery_password accesses/user_pass/user_pass accesses/bek/bekfile encryption/encommon encryption/decrypt encryption/encrypt encryption/diffuser encryption/crc32 encryption/aes-xts ntfs/clock ntfs/encoding inouts/inouts inouts/prepare inouts/sectors"
clang -O2 -w -fstack-protector -D_FORTIFY_SOURCE=2 -arch arm64 -mmacosx-version-min=26.0 \
 -DPROGNAME='"dislocker"' -DAUTHOR='"Romain Coltel"' -DVERSION='"0.7.4"' -D_FILE_OFFSET_BITS=64 -D__OS='"Darwin"' -D__DARWIN -D__ARCH='"arm64"' -D__ARCH_X86_64 \
 -I$D/include -I$D/include/dislocker/encryption/openssl -I"$SSL/include" \
 helper/blserve.c $(for f in $SRC; do echo $D/src/$f.c; done) "$SSL/lib/libcrypto.a" -liconv -lpthread -o build/blserve
