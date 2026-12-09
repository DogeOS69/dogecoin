# Dogecoin Source Node (Docker)

Containerized Dogecoin node built with `--enable-shadowfork`. It serves as the
source chain for shadow fork development and testing (by default a testnet
node), and the same binaries can run shadow fork instances. See
[doc/shadowfork.md](../../../doc/shadowfork.md).

## Quick Start

```bash
# From repo root
docker build -f contrib/docker/testnet-node/Dockerfile -t dogecoin-testnet:local .

# Run a testnet node; RPC is published on the host loopback only
docker run -d --name dogecoin-testnet \
  -p 127.0.0.1:44555:44555 -p 44556:44556 \
  -v testnet-data:/data \
  dogecoin-testnet:local

# Check sync progress (cookie auth inside the container)
docker exec dogecoin-testnet dogecoin-cli -testnet -datadir=/data getblockchaininfo
```

## Using Docker Compose

```bash
cd contrib/docker/testnet-node
docker compose up -d
docker compose logs -f
docker compose exec testnet-node dogecoin-cli -testnet -datadir=/data getblockchaininfo
docker compose down
```

## Configuration

### Environment variables

| Variable | Default | Description |
|----------|---------|-------------|
| `NETWORK` | `test` | Chain: `main`, `test`, `regtest`, or `shadowfork` (shadow fork instance on a copied source datadir). Any other value is an error. |
| `SHADOWFORK_CHAIN` | `test` | Source chain for `NETWORK=shadowfork`: `main`, `test` or `regtest`. |
| `DOGECOIN_DATA` | `/data` | Data directory |
| `DOGECOIN_CONF` | `/config/dogecoin.conf` | Config file path |
| `RPC_USER`, `RPC_PASS` | unset | Set both to use password auth; leave both unset for cookie auth (`<datadir>/<chain>/.cookie`). There are no built-in credentials. |
| `RPC_ALLOW_IPS` | loopback and private ranges | Space-separated `-rpcallowip` values |

The node binds RPC on all container interfaces so Docker can forward the port;
the compose file and examples publish it only on `127.0.0.1` of the host.
Don't publish RPC on a public interface.

### Ports

| Network | RPC | P2P |
|---------|-----|-----|
| main | 22555 | 22556 |
| test | 44555 | 44556 |
| regtest | 18332 | 18444 |
| shadowfork | 32555 | none (P2P is disabled) |

### Volumes

| Path | Purpose |
|------|---------|
| `/data` | Blockchain data (blocks, chainstate) |
| `/config` | Configuration files (mount read-only) |

`config/dogecoin.conf` holds chain-independent settings (txindex, no pruning,
REST). It is built into the image as `/config/dogecoin.conf`; mount your own
`/config` directory to replace it. The chain, RPC bind/allow and credentials
come from the environment.

## Syncing and snapshots

A full testnet sync takes several hours. To bootstrap from a tarball of
`blocks/` and `chainstate/`:

```bash
docker compose down
docker run --rm -v testnet-data:/data -v ~/snapshots:/snapshots alpine \
  tar -xzf /snapshots/testnet-snapshot.tar.gz -C /data/testnet3/
docker compose up -d
```

To create one from a synced, stopped node:

```bash
docker compose stop
docker run --rm -v testnet-data:/data -v ~/snapshots:/snapshots alpine \
  tar -czf /snapshots/testnet-snapshot-$(date +%Y%m%d).tar.gz \
  -C /data/testnet3 blocks chainstate
docker compose start
```

`scripts/create-snapshot.sh` does the same for a datadir on the host.

## RPC access from the host

```bash
# With RPC_USER/RPC_PASS set:
curl -u "$RPC_USER:$RPC_PASS" \
  --data-binary '{"jsonrpc":"1.0","method":"getblockchaininfo","params":[]}' \
  http://127.0.0.1:44555/
```

With cookie auth, read the cookie from the volume
(`/data/testnet3/.cookie`) and use its `__cookie__:<password>` pair.

## Healthcheck

The image's healthcheck runs `dogecoin-cli getblockchaininfo` with the same
auth as the node:

```bash
docker inspect --format='{{.State.Health.Status}}' dogecoin-testnet
```

## Shadow fork integration tests

```bash
TESTNET_RPC_URL=127.0.0.1:44555 \
TESTNET_RPC_USER="$RPC_USER" \
TESTNET_RPC_PASS="$RPC_PASS" \
qa/rpc-tests/shadowfork_integration.py --srcdir=src
```

## Files

```
contrib/docker/testnet-node/
├── Dockerfile              # Multi-stage build (--enable-shadowfork)
├── docker-compose.yml      # Testnet source node
├── README.md
├── config/
│   └── dogecoin.conf       # Chain-independent settings
└── scripts/
    ├── entrypoint.sh       # Container entrypoint
    ├── healthcheck.sh      # Docker HEALTHCHECK
    └── create-snapshot.sh  # Snapshot helper
```
