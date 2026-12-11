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
manages fleets of shadow fork instances on top of this mode. For Docker
images and Compose deployment, see its
[deployment guide](https://github.com/DogeOS69/dogecoin-shadow-orchestrator/blob/main/DEPLOYMENT.md).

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
shadowfork-cut-v1 shadowfork-snapshot-v3 shadowfork-cut-tip-v1` on binaries built with the flag. In shadow mode,
`getnetworkinfo` also reports `shadowfork_capabilities`. The tokens are
space-separated:

- `shadowfork-flags-v2`: `-shadowfork` takes 0/1 and the height is
  `-shadowforkheight`.
- `shadowfork-cut-v1`: the startup cut is recorded in the block index and
  kept across restarts (see "Startup cut" below).
- `shadowfork-cut-tip-v1`: `-shadowforkheight=tip` cuts at the loaded active tip
  on first start and keeps the recorded numeric cut on later starts.
- `shadowfork-snapshot-v3`: `-buildshadowforksnapshot` writes, and
  `-shadowforkusesnapshot` reads, block-index snapshot format 3 (see
  "Block-index snapshots" below). Older snapshot files are ignored; rebuild
  them.

Tools that write shadow fork configs should require the tokens they rely on
before starting a binary on an instance datadir.

### Upstream provenance and test scope

This fork is based on Dogecoin Core master commit
`138f7a8517d3a9553ee99e0909ada2a620fc77d4` (1.14.99 prerelease), rather than the
1.14.9 release (`v1.14.9`, commit
`e0a1c157791544e818c901bd9341896965afbf9d`). A static comparison of those
upstream trees found no changed block-validity rules in validation, script,
consensus, chain parameters, PoW/AuxPoW, mempool/policy, chain/coins, miner,
versionbits or primitives. The relevant differences were a startup scan
optimization, filesystem wrappers, a mempool rejection message correction,
and unused-variable, comment and whitespace cleanup.

That comparison is not a cross-version execution equivalence proof or a review
of every dependency. Shadow results describe application behavior under the
relaxations below; acceptance by a shadow node does not establish acceptance
by an unmodified 1.14.9 node or the real network.

## Running

A shadow node keeps its chain in the `shadowfork/` subdirectory of its
datadir. Seed it with a copy of a **stopped** source node's `blocks/` and
`chainstate/` (never its wallet), then start in shadow mode:

```
# Source: a synced testnet node, stopped, datadir ~/.dogecoin
mkdir -p /srv/shadow1/shadowfork
cp -r ~/.dogecoin/testnet3/blocks ~/.dogecoin/testnet3/chainstate /srv/shadow1/shadowfork/

dogecoind -datadir=/srv/shadow1 -shadowfork -shadowforkchain=test -shadowforkheight=tip
dogecoin-cli -datadir=/srv/shadow1 -shadowfork getblockchaininfo   # same tip as the source
```

Without the copy, the node starts a fresh chain from the source genesis.

| Option | Meaning |
|---|---|
| `-shadowfork` | Enable shadow mode. Strict boolean: `-shadowfork`, `=1`, `=0`, `-noshadowfork`. Any other value is an error. In particular the old `-shadowfork=<height>` form fails with a migration hint. |
| `-shadowforkchain=main\|test\|regtest` | Source chain whose data, genesis, address prefixes and current consensus rules are inherited (default `main`). |
| `-shadowforkheight=<n\|tip>` | Cut the loaded source chain back to height `n` on first start (`0` = genesis). Use `tip` to cut at the loaded active-chain tip. Omit to fork there without a cut. Requires `-shadowfork`. See [Startup cut](#startup-cut). |
| `-shadowforkmaturity=<n>` | Coinbase maturity for all shadow-chain outputs, including inherited pre-cut coinbases (default 1). |

Block files are read and written with the source chain's disk magic, so the
copied `blocks/` need no conversion.

### Consensus differences from the source chain

- Sentinel signatures satisfy `CHECKSIG`/`CHECKMULTISIG` (mempool and blocks).
- Minimum-difficulty proof of work; with `-shadowforkinstantmining` (default
  on) locally submitted blocks skip the PoW check.
- Submitted `nBits` is not checked against the source retarget rule, even with
  instant mining off, so source blocks can be replayed under the flattened
  shadow parameters. Chain selection still credits work from the claimed
  target. With instant mining on, that credit requires no corresponding PoW:
  raw block submission gives full control over the isolated instance's chain.
- Legacy (non-AuxPoW) blocks are allowed at any height.
- Templates use simplified block rewards. Submitted blocks skip the
  subsidy-plus-fees coinbase reward ceiling (`bad-cb-amount`); transaction
  value/range checks still apply. This acceptance relaxation is broader than
  the template's reward calculation.
- Coinbase maturity comes from `-shadowforkmaturity` for every creation height,
  including copied coinbases from before the cut. The default is one block;
  source-chain maturity transitions are not preserved.
- BIP9 deployments (CSV, segwit) are reported as failed, matching Dogecoin
  mainnet and testnet, where they never activated. BIP68 relative locks are
  still enforced as mempool policy, as on the real networks.

The remaining validation uses the source chain's current parameters, including
BIP30/34/65/66.
With instant mining on, submitted blocks also skip the AuxPoW checks, which
are part of the proof-of-work check.

Treat raw block submission as trusted operator access, and do not use shadow
acceptance to test source-chain difficulty, subsidy limits or coinbase maturity.
The orchestrator's RPC proxy excludes `submitblock` by default; enabling it or
using direct node RPC bypasses that restriction.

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
those blocks.

`-shadowforkheight=tip` resolves `n` to the loaded active-chain tip on first
start, then uses exactly the same cut and numeric record. It erases inherited
side branches and headers above that tip, so invalidating newly mined blocks
returns to the cut tip instead of activating an inherited higher branch.
Omitting the flag performs no cut and creates no record. Both cut forms record
the numeric height in the block database:

- Later starts keep the cut and any blocks mined since. `-shadowforkheight`
  may be repeated with the same numeric value, set to `tip`, or omitted.
  `tip` keeps the record and never resolves again. A different numeric value is a
  startup error.
- The cut survives a crash at any point; the next start finishes it.
- Inherited source blocks above `n` can be fed back with `submitblock`. They
  are new to the node and are validated like any other block.
- With `-txindex`, transactions of erased blocks stay in the index.
  `getrawtransaction` still returns them with the erased `blockhash`, but
  without confirmations.

The first start finishes the cut in place: once the chainstate is at `n` and
flushed, it erases the inherited block-index records above `n` (by key, since
the loaded index mirrors `blocks/index`), marks the cut applied, then drops
the same entries from memory and rebuilds what a fresh load derives from the
rest (block candidates, unlinked blocks, best header, best invalid block,
caches). The block index is loaded once. If the loaded index can't be shown to
match a fresh load of the cut datadir (for example a damaged `blocks/index`,
or, with fast block candidates, a retained branch with at least the cut
block's work), the records are found by scanning `blocks/index` and the index
is reloaded instead, as before; debug.log says why.

`-shadowforktruststartupcut` (default off) requires the requested cut height to
equal the loaded chainstate tip. Use it only when a prepared volume's metadata
base matches the copied chainstate tip; `-shadowforkheight=tip` also satisfies
this requirement. The cut leaves the coins unchanged and erases inherited
block-index entries above that tip. A historical trusted cut is refused with
an instruction to use an ordinary cut (`-shadowforktruststartupcut=0`); there is
no automatic fallback to a potentially long rewind. An interrupted PENDING
trusted cut below its recorded source tip is also refused and must be recreated
using an ordinary cut.

A trusted datadir must always be restarted with the flag again. Older binaries
allowed trusted cuts below the copied tip, relabelling the chainstate's best
block while retaining source-tip coins. Already APPLIED records from those
binaries remain loadable; startup does not detect or repair their inconsistent
coins. **Recreate any instance that used such a historical trusted cut from a
consistent source copy.** Changing its restart flags cannot repair it. Startup
verification remains capped at `-checklevel=2` for trusted records for backward
compatibility with those older datadirs.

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

### Block-index snapshots

Loading the block index of a large copy (30 million entries on testnet) takes
over a minute. A block-index snapshot cuts that to a few seconds:

1. On the source node's datadir (stopped, unpruned), run
   `dogecoind -buildshadowforksnapshot` (add `-testnet` etc. as usual). It
   loads the chain, writes `<root>/<chain>/blockindex.dat` and exits. The file
   holds the active chain's block hashes, 32 bytes per block.
2. Start shadow fork instances with `-shadowforkusesnapshot=1` (off by
   default), with or without `-shadowforkheight`.

`<root>` is `-shadowforksnapshotroot`, else the first existing
`shadow-snapshots` directory in the datadir or its parent, else
`<datadir>/shadow-snapshots`.

The snapshot is only a hint about which hash sits at each height. The instance
still reads every record of its own `blocks/index` (on
`-shadowforkscanthreads` threads, default up to 8), checks each header's hash
and parent link, and takes every block-index field from there. Entries that
are not on the snapshot chain (side branches, blocks mined by the instance,
blocks the source added after the snapshot) load the usual way. So a stale,
newer or foreign snapshot gives the same block index as a load without one,
and a missing, damaged, old-format or very different snapshot falls back to
the normal load, with a "not using the block-index snapshot" line in
debug.log explaining why. Rebuild the snapshot when the source has moved on
a lot; until then startup is a little slower.

A startup cut loads the block index once, with the snapshot when it can (see
"Startup cut"). If it has to fall back to reloading the index, both loads use
the snapshot.

Memory: loading with the snapshot needs about as much memory as the normal
load (about 8 GB for testnet).

## Tests

With `--enable-shadowfork`, `qa/pull-tester/rpc-tests.py` runs `shadowfork.py`,
`shadowfork_cut.py` and `shadowfork_cut_memory.py` (each also with
`--usesnapshot`) and `shadowfork_snapshot.py`.
The opt-in extended `shadowfork_integration.py` checks sentinel spending for
P2PKH, P2SH-P2PKH, bare multisig and P2SH multisig, plus rejection of
missing-input and double-spend blocks. It needs no external source node or
helper binary. Run it with `qa/pull-tester/rpc-tests.py shadowfork_integration`.
Default builds run `shadowfork_disabled.py`, which checks that shadow mode is
rejected.
