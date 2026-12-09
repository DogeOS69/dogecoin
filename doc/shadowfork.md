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

`dogecoind -version` prints `Shadow fork capabilities: shadowfork-flags-v2
shadowfork-cut-v1` on binaries built with the flag. In shadow mode,
`getnetworkinfo` also reports `shadowfork_capabilities`. The tokens are
space-separated:

- `shadowfork-flags-v2`: `-shadowfork` takes 0/1 and the height is
  `-shadowforkheight`.
- `shadowfork-cut-v1`: the startup cut is recorded in the block index and
  kept across restarts (see "Startup cut" below).

Tools that write shadow fork configs should require the tokens they rely on
before starting a binary on an instance datadir.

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
| `-shadowforkheight=<n>` | Cut the loaded source chain back to height `n` on first start (`0` = genesis). Omit to fork at the loaded tip. Requires `-shadowfork`. See [Startup cut](#startup-cut). |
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

### Startup cut

With `-shadowforkheight=<n>`, the first start disconnects the copied chain
back to height `n` and then **erases every inherited block-index entry above
`n`**, including side branches. The node then behaves as if it had never seen
those blocks. The cut is recorded in the block database:
- Later starts keep the cut and any blocks mined since. `-shadowforkheight`
  may be repeated with the same value or omitted. A different value is a
  startup error.
- The cut survives a crash at any point; the next start finishes it.
- Inherited source blocks above `n` can be fed back with `submitblock`. They
  are new to the node and are validated like any other block.
- With `-txindex`, transactions of erased blocks stay in the index.
  `getrawtransaction` still returns them with the erased `blockhash`, but
  without confirmations.

`-shadowforktruststartupcut` (default off) is a faster cut for prepared test
volumes. It moves the chainstate's best block to `n` without disconnecting
anything, so the UTXO set keeps the source chain's state above `n`. Such a
datadir must always be started with the flag again. Startup verification is
limited to `-checklevel=2`, because undo checks cannot pass on that UTXO set.

`-reindex`, `-reindex-chainstate` and `-prune` are refused in shadow mode.
Reindexing would replay the inherited source blocks. To start over, recreate
the instance from the source datadir.

### Other options (dev/testing)

See `dogecoind -help-debug`. They include:
- `-shadowforkskipwalletrescan` (default on): the wallet starts at the active
  tip without rescanning. `-rescan` overrides it.
- `-shadowforkmemoryonlywallet` (default off): keys, labels and transactions
  created in this session are not written to the wallet file. A wallet file
  that would need rewriting on load is refused, and so are the
  `-zapwallettxes`, `-salvagewallet` and `-upgradewallet` options and the
  `backupwallet` and `removeprunedfunds` RPCs.
- `-shadowforkdeferchainstateflush` (default on): skips routine chainstate
  flushes; a coins cache over its limit is still flushed. Blocks connected
  since the last flush can be lost in a crash.
- Logging toggles.

**Experimental:** block-index snapshots (`-buildshadowforksnapshot`,
`-shadowforkusesnapshot`, `-shadowforksnapshotroot`,
`-shadowforksnapshotwindow`) load the block index lazily for faster startup on
large copies. They are off by default and are never used for an instance with
a startup cut. The lazy index has known correctness issues (missing parent
links at chunk boundaries, unchecked lookups in some RPCs), so don't rely on
it.

## Tests

With `--enable-shadowfork`, `qa/pull-tester/rpc-tests.py` runs `shadowfork.py`
and `shadowfork_cut.py`.
It also offers the extended `shadowfork_integration.py`, whose source-chain
subtests need `TESTNET_RPC_URL`. Default builds run `shadowfork_disabled.py`,
which checks that shadow mode is rejected.
