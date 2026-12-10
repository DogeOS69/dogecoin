// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "shadowfork_snapshot.h"

#include "chainparams.h"
#include "clientversion.h"
#include "random.h"
#include "streams.h"
#include "tinyformat.h"
#include "util.h"

#include <cstring>
#include <limits>

#ifdef WIN32
#include <io.h>
#include <windows.h>
#else
#include <fcntl.h>
#include <sys/types.h>
#include <unistd.h>
#endif

namespace {

const unsigned char SNAPSHOT_MAGIC[8] = {'s', 'f', 'b', 'l', 'k', 'i', 'd', 'x'};
const unsigned char SNAPSHOT_END_MAGIC[8] = {'s', 'f', 'b', 'l', 'k', 'e', 'n', 'd'};
// Upper bound for the serialized metadata (chain name + hashes + counters).
const uint64_t MAX_METADATA_SIZE = 4096;

#ifndef WIN32
static_assert(sizeof(off_t) >= 8, "shadow fork snapshots need 64-bit file offsets");
#endif

bool Tell(FILE* file, uint64_t& offset)
{
#ifdef WIN32
    const __int64 pos = _ftelli64(file);
#else
    const off_t pos = ftello(file);
#endif
    if (pos < 0)
        return false;
    offset = static_cast<uint64_t>(pos);
    return true;
}

bool FileSize(FILE* file, uint64_t& size)
{
#ifdef WIN32
    if (_fseeki64(file, 0, SEEK_END) != 0)
        return false;
#else
    if (fseeko(file, 0, SEEK_END) != 0)
        return false;
#endif
    return Tell(file, size);
}

bool DirectoryExists(const fs::path& path)
{
    boost::system::error_code ec;
    return fs::is_directory(path, ec) && !ec;
}

} // namespace

bool ShadowForkSnapshotSeek(FILE* file, uint64_t offset)
{
#ifdef WIN32
    return _fseeki64(file, static_cast<__int64>(offset), SEEK_SET) == 0;
#else
    return fseeko(file, static_cast<off_t>(offset), SEEK_SET) == 0;
#endif
}

bool ShadowForkSnapshotCommitFile(FILE* file)
{
    if (fflush(file) != 0)
        return false;
#ifdef WIN32
    HANDLE hFile = (HANDLE)_get_osfhandle(_fileno(file));
    return FlushFileBuffers(hFile) != 0;
#elif defined(__linux__) || defined(__NetBSD__)
    return fdatasync(fileno(file)) == 0;
#elif defined(__APPLE__) && defined(F_FULLFSYNC)
    return fcntl(fileno(file), F_FULLFSYNC, 0) != -1;
#else
    return fsync(fileno(file)) == 0;
#endif
}

fs::path GetShadowForkSnapshotRoot()
{
    const std::string configured_root = GetArg("-shadowforksnapshotroot", "");
    if (!configured_root.empty()) {
        return fs::path(configured_root);
    }
    // Instances keep their copy in <datadir>/shadow-snapshots; a testnet source
    // datadir keeps it next to testnet3, i.e. in GetDataDir(false) as well. The
    // parent is checked for layouts that share one copy between sibling datadirs.
    const fs::path data_root = GetDataDir(false);
    const fs::path candidates[] = {data_root / "shadow-snapshots", data_root.parent_path() / "shadow-snapshots"};
    for (const fs::path& candidate : candidates) {
        if (!candidate.empty() && DirectoryExists(candidate)) {
            return candidate;
        }
    }
    return data_root / "shadow-snapshots";
}

fs::path GetShadowForkSnapshotPath(const std::string& source_chain)
{
    return GetShadowForkSnapshotRoot() / source_chain / "blockindex.dat";
}

std::string GetShadowForkSnapshotSourceChain(const CChainParams& chainparams)
{
    if (chainparams.GetConsensus(0).fShadowForkMode) {
        return GetArg("-shadowforkchain", "main");
    }
    return chainparams.NetworkIDString();
}

ShadowForkSnapshotWriter::ShadowForkSnapshotWriter()
    : file_(NULL), expected_count_(0), written_count_(0)
{
}

ShadowForkSnapshotWriter::~ShadowForkSnapshotWriter()
{
    Discard();
}

void ShadowForkSnapshotWriter::Discard()
{
    if (file_ != NULL) {
        fclose(file_);
        file_ = NULL;
    }
    if (!temp_path_.empty()) {
        boost::system::error_code ec;
        fs::remove(temp_path_, ec);
        temp_path_.clear();
    }
}

bool ShadowForkSnapshotWriter::Fail(const std::string& message, std::string* error)
{
    Discard();
    if (error) {
        *error = message;
    }
    return false;
}

bool ShadowForkSnapshotWriter::Open(const fs::path& path, const ShadowForkSnapshotMetadata& metadata, std::string* error)
{
    Discard();
    final_path_ = path;
    expected_count_ = metadata.block_count;
    written_count_ = 0;

    boost::system::error_code ec;
    fs::create_directories(final_path_.parent_path(), ec);
    if (ec) {
        return Fail(strprintf("failed to create snapshot directory %s: %s",
                              final_path_.parent_path().string(), ec.message()), error);
    }

    // Unique name: concurrent builders and leftovers of a crashed build never collide.
    const fs::path temp = final_path_.parent_path() /
        strprintf("%s.tmp.%016x", final_path_.filename().string(), GetRand(std::numeric_limits<uint64_t>::max()));
    file_ = fsbridge::fopen(temp, "wb");
    if (file_ == NULL) {
        return Fail(strprintf("failed to create snapshot temp file %s", temp.string()), error);
    }
    temp_path_ = temp;

    CDataStream header(SER_DISK, CLIENT_VERSION);
    header << FLATDATA(SNAPSHOT_MAGIC) << SHADOWFORK_SNAPSHOT_VERSION << metadata;
    if (fwrite(header.data(), 1, header.size(), file_) != header.size()) {
        return Fail(strprintf("failed to write snapshot header to %s", temp_path_.string()), error);
    }
    return true;
}

bool ShadowForkSnapshotWriter::WriteHash(const uint256& hash, std::string* error)
{
    if (file_ == NULL) {
        return Fail("snapshot writer is not open", error);
    }
    if (written_count_ >= expected_count_) {
        return Fail("snapshot writer received more hashes than the metadata declares", error);
    }
    if (fwrite(hash.begin(), 1, hash.size(), file_) != hash.size()) {
        return Fail(strprintf("failed to write snapshot record to %s", temp_path_.string()), error);
    }
    ++written_count_;
    return true;
}

bool ShadowForkSnapshotWriter::Commit(std::string* error)
{
    if (file_ == NULL) {
        return Fail("snapshot writer is not open", error);
    }
    if (written_count_ != expected_count_) {
        return Fail(strprintf("snapshot writer wrote %u of %u hashes", (unsigned int)written_count_,
                              (unsigned int)expected_count_), error);
    }
    if (fwrite(SNAPSHOT_END_MAGIC, 1, sizeof(SNAPSHOT_END_MAGIC), file_) != sizeof(SNAPSHOT_END_MAGIC) ||
        ferror(file_) || !ShadowForkSnapshotCommitFile(file_)) {
        return Fail(strprintf("failed to write or sync snapshot temp file %s", temp_path_.string()), error);
    }
    FILE* file = file_;
    file_ = NULL;
    if (fclose(file) != 0) {
        return Fail(strprintf("failed to close snapshot temp file %s", temp_path_.string()), error);
    }
    if (GetBoolArg("-shadowforktestfailsnapshotcommit", false) || !RenameOver(temp_path_, final_path_)) {
        return Fail(strprintf("failed to rename %s over %s", temp_path_.string(), final_path_.string()), error);
    }
    temp_path_.clear();
    return true;
}

bool ReadShadowForkSnapshot(const fs::path& path, ShadowForkSnapshotMetadata& metadata,
                            std::vector<uint256>& hashes, std::string* error)
{
    const auto fail = [&](const std::string& message) {
        hashes.clear();
        if (error) {
            *error = message;
        }
        return false;
    };

    CAutoFile file(fsbridge::fopen(path, "rb"), SER_DISK, CLIENT_VERSION);
    if (file.IsNull()) {
        return fail(strprintf("snapshot file %s does not exist", path.string()));
    }

    uint64_t file_size = 0;
    if (!FileSize(file.Get(), file_size) || !ShadowForkSnapshotSeek(file.Get(), 0)) {
        return fail(strprintf("cannot determine the size of %s", path.string()));
    }

    uint64_t records_offset = 0;
    try {
        unsigned char magic[sizeof(SNAPSHOT_MAGIC)];
        uint32_t version = 0;
        file >> FLATDATA(magic) >> version;
        if (std::memcmp(magic, SNAPSHOT_MAGIC, sizeof(magic)) != 0) {
            return fail(strprintf("%s is not a shadow fork snapshot", path.string()));
        }
        if (version != SHADOWFORK_SNAPSHOT_VERSION) {
            return fail(strprintf("%s has snapshot format version %u, this binary needs version %u; rebuild it with -buildshadowforksnapshot",
                                  path.string(), version, SHADOWFORK_SNAPSHOT_VERSION));
        }
        file >> metadata;
    } catch (const std::exception& e) {
        return fail(strprintf("failed to read the snapshot header of %s: %s", path.string(), e.what()));
    }
    if (!Tell(file.Get(), records_offset) || records_offset > MAX_METADATA_SIZE) {
        return fail(strprintf("snapshot header of %s is malformed", path.string()));
    }
    if (metadata.tip_height < 0 || metadata.block_count != static_cast<uint64_t>(metadata.tip_height) + 1) {
        return fail(strprintf("snapshot %s declares %u hashes for tip height %d", path.string(),
                              (unsigned int)metadata.block_count, metadata.tip_height));
    }
    // Exact size: catches truncated and padded files before anything is allocated.
    const uint64_t records_size = metadata.block_count * 32;
    if (metadata.block_count > (file_size / 32) ||
        records_offset + records_size + sizeof(SNAPSHOT_END_MAGIC) != file_size) {
        return fail(strprintf("snapshot %s has the wrong size (%u bytes for %u hashes); it is truncated or damaged",
                              path.string(), (unsigned int)file_size, (unsigned int)metadata.block_count));
    }

    try {
        hashes.resize(metadata.block_count);
    } catch (const std::bad_alloc&) {
        return fail(strprintf("not enough memory to read snapshot %s", path.string()));
    }
    static_assert(sizeof(uint256) == 32, "uint256 must be 32 bytes");
    size_t done = 0;
    while (done < hashes.size()) {
        const size_t n = std::min<size_t>(hashes.size() - done, 1 << 18);
        if (fread(hashes[done].begin(), 32, n, file.Get()) != n) {
            return fail(strprintf("failed to read snapshot hashes from %s", path.string()));
        }
        done += n;
    }
    unsigned char end_magic[sizeof(SNAPSHOT_END_MAGIC)];
    if (fread(end_magic, 1, sizeof(end_magic), file.Get()) != sizeof(end_magic) ||
        std::memcmp(end_magic, SNAPSHOT_END_MAGIC, sizeof(end_magic)) != 0) {
        return fail(strprintf("snapshot %s has no end marker; it is damaged", path.string()));
    }
    if (hashes.front() != metadata.genesis_hash || hashes.back() != metadata.tip_hash) {
        return fail(strprintf("snapshot %s does not match its own metadata", path.string()));
    }
    return true;
}
