// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_SHADOWFORK_SNAPSHOT_H
#define BITCOIN_SHADOWFORK_SNAPSHOT_H

#include "fs.h"
#include "serialize.h"
#include "uint256.h"

#include <cstdio>
#include <stdint.h>
#include <string>
#include <vector>

class CChainParams;

/**
 * Shadow fork block-index snapshot, format version 3.
 *
 * The active-chain block hashes of a source node, one per height. A shadow
 * fork node uses it only as an ordering hint while it scans its own
 * blocks/index: every block-index field is still read from the datadir, so a
 * stale, foreign or damaged snapshot can make startup slower but never loads
 * wrong data.
 *
 * Layout: magic "sfblkidx" | uint32 version | ShadowForkSnapshotMetadata
 *         | block_count x 32-byte block hash (height 0..tip) | magic "sfblkend"
 */

static const uint32_t SHADOWFORK_SNAPSHOT_VERSION = 3;

struct ShadowForkSnapshotMetadata
{
    std::string source_chain;
    uint256 genesis_hash;
    uint256 tip_hash;
    int32_t tip_height;
    uint64_t block_count;

    ShadowForkSnapshotMetadata() : tip_height(-1), block_count(0) {}

    ADD_SERIALIZE_METHODS;

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action)
    {
        READWRITE(source_chain);
        READWRITE(genesis_hash);
        READWRITE(tip_hash);
        READWRITE(tip_height);
        READWRITE(block_count);
    }
};

/** Snapshot root: -shadowforksnapshotroot, else the first existing shadow-snapshots
 *  directory in the datadir or its parent, else <datadir>/shadow-snapshots. */
fs::path GetShadowForkSnapshotRoot();
fs::path GetShadowForkSnapshotPath(const std::string& source_chain);
std::string GetShadowForkSnapshotSourceChain(const CChainParams& chainparams);

/** Seek to a 64-bit offset from the start of the file. */
bool ShadowForkSnapshotSeek(FILE* file, uint64_t offset);
/** fflush + fsync, reporting failure (FileCommit() ignores errors). */
bool ShadowForkSnapshotCommitFile(FILE* file);

class ShadowForkSnapshotWriter
{
public:
    ShadowForkSnapshotWriter();
    /** Removes the temporary file unless Commit() succeeded. */
    ~ShadowForkSnapshotWriter();

    /** Start writing to a unique temporary file next to path. */
    bool Open(const fs::path& path, const ShadowForkSnapshotMetadata& metadata, std::string* error);
    bool WriteHash(const uint256& hash, std::string* error);
    /** Flush, sync, close and rename the temporary file over path. */
    bool Commit(std::string* error);

    const fs::path& TempPath() const { return temp_path_; }

private:
    bool Fail(const std::string& message, std::string* error);
    void Discard();

    fs::path final_path_;
    fs::path temp_path_;
    FILE* file_;
    uint64_t expected_count_;
    uint64_t written_count_;
};

/** Read and validate a whole snapshot file. */
bool ReadShadowForkSnapshot(const fs::path& path, ShadowForkSnapshotMetadata& metadata,
                            std::vector<uint256>& hashes, std::string* error);

#endif // BITCOIN_SHADOWFORK_SNAPSHOT_H
