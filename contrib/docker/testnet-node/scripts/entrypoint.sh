#!/bin/bash
set -euo pipefail

# Entrypoint for the Dogecoin source/shadow node image.
#
# NETWORK selects the chain: main | test | regtest (default: test), or
# shadowfork to run a shadow fork instance on a copied source datadir
# (source chain from SHADOWFORK_CHAIN, default test; see doc/shadowfork.md).
# RPC authentication: if RPC_USER and RPC_PASS are both set they are used;
# otherwise dogecoind's cookie auth is used (<datadir>/<chain>/.cookie).
# There are no built-in credentials.

if [ -x "/usr/local/bin/dogecoind" ]; then
    DOGECOIND="/usr/local/bin/dogecoind"
elif [ -x "/opt/dogecoin/bin/dogecoind" ]; then
    DOGECOIND="/opt/dogecoin/bin/dogecoind"
elif command -v dogecoind &> /dev/null; then
    DOGECOIND="dogecoind"
else
    echo "ERROR: dogecoind binary not found" >&2
    echo "Expected at /usr/local/bin/dogecoind (multi-stage build)" >&2
    echo "Or mount to /opt/dogecoin/bin/dogecoind" >&2
    exit 1
fi

NETWORK="${NETWORK:-test}"
DATA_DIR="${DOGECOIN_DATA:-/data}"
CONF_FILE="${DOGECOIN_CONF:-/config/dogecoin.conf}"
# Docker networks are private ranges; RPC is still only published to the
# host's loopback interface by docker-compose.yml.
RPC_ALLOW_IPS="${RPC_ALLOW_IPS:-127.0.0.1 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16}"

CMD=("$DOGECOIND" "-datadir=$DATA_DIR" "-printtoconsole")

case "$NETWORK" in
    main) ;;
    test)
        mkdir -p "$DATA_DIR/testnet3"
        CMD+=("-testnet")
        ;;
    regtest)
        CMD+=("-regtest")
        ;;
    shadowfork)
        CMD+=("-shadowfork" "-shadowforkchain=${SHADOWFORK_CHAIN:-test}")
        ;;
    *)
        echo "ERROR: NETWORK must be one of: main, test, regtest, shadowfork (got '$NETWORK')" >&2
        exit 1
        ;;
esac

CMD+=("-rpcbind=0.0.0.0")
for ip in $RPC_ALLOW_IPS; do
    CMD+=("-rpcallowip=$ip")
done

if [ -n "${RPC_USER:-}" ] || [ -n "${RPC_PASS:-}" ]; then
    if [ -z "${RPC_USER:-}" ] || [ -z "${RPC_PASS:-}" ]; then
        echo "ERROR: set both RPC_USER and RPC_PASS, or neither (cookie auth)" >&2
        exit 1
    fi
    CMD+=("-rpcuser=$RPC_USER" "-rpcpassword=$RPC_PASS")
    AUTH_DESC="user/password (RPC_USER=$RPC_USER)"
else
    AUTH_DESC="cookie file in $DATA_DIR"
fi

if [ -f "$CONF_FILE" ]; then
    CMD+=("-conf=$CONF_FILE")
else
    echo "WARNING: Config file not found at $CONF_FILE" >&2
fi

# Extra arguments: `docker run image [dogecoind] [args...]`
if [ $# -gt 0 ] && [ "$1" = "dogecoind" ]; then
    shift
fi
CMD+=("$@")

echo "=== Dogecoin Node ($NETWORK) ==="
echo "Binary: $DOGECOIND"
echo "Data:   $DATA_DIR"
echo "Config: $CONF_FILE"
echo "RPC auth: $AUTH_DESC"
echo "==========================="
exec "${CMD[@]}"
