#!/bin/bash
# Build the native cSHAKE library for the Ladder Longing A5 reference snapshot.
set -eu
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT/toolkit"
gcc -O2 -shared -fPIC -Wall -Wextra -Werror -o libmtlcshake.so csrc/mtlcshake.c
gcc -O2 -shared -fPIC -Wall -Wextra -Werror -DMTL_DISABLE_COUNTERS -o libmtlcshake_nocount.so csrc/mtlcshake.c
echo "built libmtlcshake.so and libmtlcshake_nocount.so with -Wall -Wextra -Werror"
python3 -m py_compile Mint Assay ZonedUp mldsa44.py mtl_strict.py mtl_operation.py prepared_rrset.py mldsa_inproc.py tools/nodeset_planner.py tools/mtl_incremental.py
echo "python modules compile cleanly"
