#!/bin/sh
# Cargo RUSTC_WRAPPER for the branch only. Run on a CPU supporting the selected backend.
set -eu
if [ "$#" -ge 3 ] && [ "$2" = "--crate-name" ] && [ "$3" = "keccak" ]; then
    case "$TDC_FORCE" in
        avx2) feature="+avx2,+bmi1,+bmi2,-avx512f,-avx512vl" ;;
        avx512) feature="+avx2,+avx512f,+avx512vl" ;;
        *) exit 2 ;;
    esac
    echo "Forcing keccak $TDC_FORCE $feature" >&2
    exec "$@" --cfg "keccak_backend=\"$TDC_FORCE\"" -C "target-feature=$feature"
fi
exec "$@"
