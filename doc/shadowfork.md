# Shadow fork mode

Shadow fork mode runs a private, isolated copy of a real Dogecoin chain for
development and testing. You start a node on a **copy** of a mainnet, testnet
or regtest datadir. It loads that chain and then continues it locally, with
rules relaxed so you can mine instantly and spend any existing output.

Typical uses:
- testing wallets, exchanges and indexers against real chain state;
- rehearsing transactions that spend real (copied) UTXOs;
- replaying new source-chain blocks onto a diverged local chain.

[dogecoin-shadow-orchestrator](https://github.com/DogeOS69/dogecoin-shadow-orchestrator)
manages fleets of shadow fork instances on top of this mode.

## Threat model: read this first

In shadow mode the node accepts a fixed **sentinel signature**
(`30 06 02 01 01 02 01 01 <hashtype>`, DER r=1 s=1, exactly 9 bytes) in place
of any ECDSA signature. **Every output whose script is satisfied by signatures
alone is spendable by anyone on the shadow chain.** Proof of work is also
trivial.

- Never run shadow mode on a node, datadir or wallet that holds real keys or
  funds. Use a copy of the datadir, never the original.
- Nothing on the shadow chain is valid on the real network. The node is
  isolated from the P2P network (below), and the shadow chain uses its own
  network magic (`fd fd fd fd`) and default ports (RPC 32555, P2P 32556).
- Treat shadow RPC like any other node RPC: bind it to localhost or a private
  network.

## Building

Shadow mode is compiled in only on request:

```
./configure --enable-shadowfork ...
```

A default build rejects `-shadowfork` and `-buildshadowforksnapshot` at
startup. It also doesn't compile the sentinel-signature checker. On non-shadow
chains a `--enable-shadowfork` binary behaves like upstream.

`dogecoind -version` prints `Shadow fork capabilities: shadowfork-flags-v2` on
binaries built with the flag. In shadow mode, `getnetworkinfo` also reports
`shadowfork_capabilities`. Tools that write shadow fork configs should check
for this marker before starting a binary on an instance datadir.

## Running

A shadow node keeps its chain in the `shadowfork/` subdirectory of its
datadir. Seed it with a copy of a **stopped** source node's `blocks/` and
`chainstate/` (never its wallet), then start in shadow mode:

```
# Source: a synced testnet node, stopped, datadir ~/.dogecoin
mkdir -p /srv/shadow1/shadowfork
cp -r ~/.dogecoin/testnet3/blocks ~/.dogecoin/testnet3/chainstate /srv/shadow1/shadowfork/

dogecoind -datadir=/srv/shadow1 -shadowfork -shadowforkchain=test [-shadowforkheight=<n>]
dogecoin-cli -datadir=/srv/shadow1 -shadowfork getblockchaininfo   # same tip as the source
```

Without the copy, the node starts a fresh chain from the source genesis.

| Option | Meaning |
|---|---|
| `-shadowfork` | Enable shadow mode. Strict boolean: `-shadowfork`, `=1`, `=0`, `-noshadowfork`. Any other value is an error. In particular the old `-shadowfork=<height>` form fails with a migration hint. |
| `-shadowforkchain=main\|test\|regtest` | Source chain whose data, genesis, address prefixes and current consensus rules are inherited (default `main`). |
| `-shadowforkheight=<n>` | Cut the loaded source chain back to height `n` at startup (`0` = genesis). Omit to fork at the loaded tip. Requires `-shadowfork`. |
| `-shadowforkmaturity=<n>` | Coinbase maturity on the shadow chain (default 1). |

Block files are read and written with the source chain's disk magic, so the
copied `blocks/` need no conversion.

### Consensus differences from the source chain

- Sentinel signatures satisfy `CHECKSIG`/`CHECKMULTISIG` (mempool and blocks).
- Minimum-difficulty proof of work; with `-shadowforkinstantmining` (default
  on) locally submitted blocks skip the PoW check.
- Legacy (non-AuxPoW) blocks are allowed at any height.
- Simplified (constant) block rewards; coinbase maturity from
  `-shadowforkmaturity`.
- BIP9 deployments (CSV, segwit) are reported as failed, matching Dogecoin
  mainnet and testnet, where they never activated. BIP68 relative locks are
  still enforced as mempool policy, as on the real networks.

Every other rule is the source chain's current one, including BIP30/34/65/66.
With instant mining on, submitted blocks also skip the AuxPoW checks, which
are part of the proof-of-work check.

### Network isolation

A shadow node never touches the P2P network. This is enforced inside the
connection manager, not just by config defaults:
- no listening socket;
- no outbound connections of any kind: `-connect`, `-addnode`, `-seednode`,
  feelers, or RPC `addnode`;
- no DNS seeding, UPnP or Tor hidden service.

RPC `addnode` returns an error. Explicitly enabling P2P features
(`-listen=1`, `-dnsseed=1`, `-upnp=1`, `-listenonion=1`, `-discover=1`) is a
startup error. So is passing `-bind`, `-whitebind`, `-externalip`,
`-seednode`, `-addnode` or `-connect=<peer>`. `-connect=0` is accepted.

New source-chain blocks are fed to a shadow node over RPC (`submitblock`).

### Startup performance options (dev/testing)

These are for large mainnet/testnet copies. See `dogecoind -help-debug`.
They include:
- block-index snapshots (`-buildshadowforksnapshot`, `-shadowforkusesnapshot`,
  `-shadowforksnapshotroot`, `-shadowforksnapshotwindow`);
- startup cut (`-shadowforkstartupcut`, `-shadowforktruststartupcut`);
- wallet shortcuts (`-shadowforkskipwalletrescan`,
  `-shadowforkmemoryonlywallet`);
- flush and logging toggles.

Several of these trade crash safety for startup speed. Some are being
reworked before they are recommended for general use. Check the release notes
of the build you run.

## Tests

With `--enable-shadowfork`, `qa/pull-tester/rpc-tests.py` runs `shadowfork.py`.
It also offers the extended `shadowfork_integration.py`, whose source-chain
subtests need `TESTNET_RPC_URL`. Default builds run `shadowfork_disabled.py`,
which checks that shadow mode is rejected.
