#!/usr/bin/env bash
# Build the experimental native MTLINT reuse library and its nocount variant.
set -euo pipefail
cd "$(dirname "$0")"
CC="${CC:-gcc}"
CFLAGS=(-O2 -shared -fPIC -Wall -Wextra -Werror -I../reference/toolkit/csrc)
"$CC" "${CFLAGS[@]}" -o libmtl_native_reuse.so mtl_native_reuse.c
"$CC" "${CFLAGS[@]}" -DMTL_DISABLE_COUNTERS -o libmtl_native_reuse_nocount.so \
    mtl_native_reuse.c
echo "built: $(ls -l libmtl_native_reuse.so libmtl_native_reuse_nocount.so)"
