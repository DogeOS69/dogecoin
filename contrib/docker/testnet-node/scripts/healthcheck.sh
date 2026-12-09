#!/bin/bash
# Docker HEALTHCHECK: query the node over RPC with the same auth the
# entrypoint configured (RPC_USER/RPC_PASS if set, else the cookie file).
set -euo pipefail

DATA_DIR="${DOGECOIN_DATA:-/data}"
ARGS=("-datadir=$DATA_DIR")
case "${NETWORK:-test}" in
    main) ;;
    test) ARGS+=("-testnet") ;;
    regtest) ARGS+=("-regtest") ;;
    shadowfork) ARGS+=("-shadowfork") ;;
    *) exit 1 ;;
esac
CONF_FILE="${DOGECOIN_CONF:-/config/dogecoin.conf}"
if [ -f "$CONF_FILE" ]; then
    ARGS+=("-conf=$CONF_FILE")
fi
if [ -n "${RPC_USER:-}" ] && [ -n "${RPC_PASS:-}" ]; then
    ARGS+=("-rpcuser=$RPC_USER" "-rpcpassword=$RPC_PASS")
fi

exec dogecoin-cli "${ARGS[@]}" getblockchaininfo > /dev/null
