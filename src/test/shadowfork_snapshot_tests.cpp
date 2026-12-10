// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "chain.h"
#include "shadowfork_snapshot.h"
#include "txdb.h"
#include "util.h"
#include "validation.h"

#include "test/test_bitcoin.h"

#include <atomic>
#include <map>
#include <memory>
#include <mutex>
#include <set>

#include <boost/test/unit_test.hpp>

BOOST_FIXTURE_TEST_SUITE(shadowfork_snapshot_tests, TestingSetup)

namespace {

uint256 HashWithFirstByte(unsigned char first, unsigned int n)
{
    uint256 hash = GetRandHash();
    *hash.begin() = first;
    // Make the hashes distinct and their order within a first byte stable.
    hash.begin()[1] = (unsigned char)(n >> 8);
    hash.begin()[2] = (unsigned char)n;
    return hash;
}

ShadowForkSnapshotMetadata MakeMetadata(const std::vector<uint256>& hashes)
{
    ShadowForkSnapshotMetadata metadata;
    metadata.source_chain = "regtest";
    metadata.genesis_hash = hashes.front();
    metadata.tip_hash = hashes.back();
    metadata.tip_height = (int32_t)hashes.size() - 1;
    metadata.block_count = hashes.size();
    return metadata;
}

bool WriteSnapshot(const fs::path& path, const ShadowForkSnapshotMetadata& metadata, const std::vector<uint256>& hashes)
{
    ShadowForkSnapshotWriter writer;
    std::string error;
    if (!writer.Open(path, metadata, &error))
        return false;
    for (const uint256& hash : hashes) {
        if (!writer.WriteHash(hash, &error))
            return false;
    }
    return writer.Commit(&error);
}

std::vector<unsigned char> ReadFile(const fs::path& path)
{
    std::vector<unsigned char> data;
    FILE* file = fsbridge::fopen(path, "rb");
    if (file == NULL)
        return data;
    unsigned char buf[4096];
    size_t n;
    while ((n = fread(buf, 1, sizeof(buf), file)) > 0)
        data.insert(data.end(), buf, buf + n);
    fclose(file);
    return data;
}

void WriteFile(const fs::path& path, const std::vector<unsigned char>& data)
{
    FILE* file = fsbridge::fopen(path, "wb");
    BOOST_REQUIRE(file != NULL);
    BOOST_REQUIRE_EQUAL(fwrite(data.data(), 1, data.size(), file), data.size());
    fclose(file);
}

bool Read(const fs::path& path, std::vector<uint256>& hashes)
{
    ShadowForkSnapshotMetadata metadata;
    std::string error;
    hashes.clear();
    return ReadShadowForkSnapshot(path, metadata, hashes, &error);
}

/** Block index entries with the given hashes, chained in the order given. */
struct TestEntries {
    std::vector<uint256> hashes;
    std::vector<CBlockIndex> entries;

    void Add(const uint256& hash) { hashes.push_back(hash); }

    void Write(CBlockTreeDB& db)
    {
        entries.resize(hashes.size());
        std::vector<const CBlockIndex*> blockinfo;
        for (size_t i = 0; i < hashes.size(); ++i) {
            CBlockIndex& index = entries[i];
            index.phashBlock = &hashes[i];
            index.nHeight = (int)i;
            index.nTime = 1000 + i;
            index.nBits = 0x207fffff;
            index.pprev = i > 0 ? &entries[i - 1] : NULL;
            blockinfo.push_back(&index);
        }
        BOOST_REQUIRE(db.WriteBatchSync(std::vector<std::pair<int, const CBlockFileInfo*> >(), 0, blockinfo));
    }
};

/** A chain of entries keyed by their real header hashes. */
struct HeaderEntries {
    std::vector<uint256> hashes;
    std::vector<CBlockIndex> entries;

    explicit HeaderEntries(size_t n) : hashes(n), entries(n)
    {
        for (size_t i = 0; i < n; ++i) {
            CBlockIndex& index = entries[i];
            index.nHeight = (int)i;
            index.nTime = 1000 + i;
            index.nBits = 0x207fffff;
            index.nNonce = (uint32_t)i;
            index.pprev = i > 0 ? &entries[i - 1] : NULL;
            hashes[i] = CDiskBlockIndex(&index).GetBlockHash();
            index.phashBlock = &hashes[i];
        }
    }

    void Write(CBlockTreeDB& db)
    {
        std::vector<const CBlockIndex*> blockinfo;
        for (const CBlockIndex& index : entries)
            blockinfo.push_back(&index);
        BOOST_REQUIRE(db.WriteBatchSync(std::vector<std::pair<int, const CBlockFileInfo*> >(), 0, blockinfo));
    }
};

/** LoadBlockIndexGuts into a local map; returns its pfMirrorsDB result. */
bool LoadGutsMirrors(CBlockTreeDB& db, size_t* pnEntries = NULL)
{
    std::map<uint256, std::unique_ptr<CBlockIndex> > index;
    const auto insert = [&](const uint256& hash) -> CBlockIndex* {
        if (hash.IsNull())
            return NULL;
        std::unique_ptr<CBlockIndex>& entry = index[hash];
        if (!entry)
            entry.reset(new CBlockIndex());
        return entry.get();
    };
    bool fMirrorsDB = false;
    BOOST_CHECK(db.LoadBlockIndexGuts(insert, &fMirrorsDB));
    if (pnEntries)
        *pnEntries = index.size();
    return fMirrorsDB;
}

} // namespace

BOOST_AUTO_TEST_CASE(snapshot_round_trip_and_rejects)
{
    const fs::path path = GetDataDir() / "snaps" / "regtest" / "blockindex.dat";
    std::vector<uint256> hashes;
    for (int i = 0; i < 1000; ++i)
        hashes.push_back(GetRandHash());
    const ShadowForkSnapshotMetadata metadata = MakeMetadata(hashes);

    BOOST_REQUIRE(WriteSnapshot(path, metadata, hashes));
    std::vector<uint256> read;
    ShadowForkSnapshotMetadata readMetadata;
    std::string error;
    BOOST_REQUIRE(ReadShadowForkSnapshot(path, readMetadata, read, &error));
    BOOST_CHECK(read == hashes);
    BOOST_CHECK_EQUAL(readMetadata.source_chain, "regtest");
    BOOST_CHECK(readMetadata.genesis_hash == hashes.front());
    BOOST_CHECK(readMetadata.tip_hash == hashes.back());
    BOOST_CHECK_EQUAL(readMetadata.tip_height, 999);
    BOOST_CHECK_EQUAL(readMetadata.block_count, 1000U);

    // Only the snapshot is left in its directory.
    size_t nFiles = 0;
    for (fs::directory_iterator it(path.parent_path()); it != fs::directory_iterator(); ++it)
        ++nFiles;
    BOOST_CHECK_EQUAL(nFiles, 1U);

    const std::vector<unsigned char> good = ReadFile(path);
    const fs::path bad = GetDataDir() / "bad.dat";
    std::vector<unsigned char> data;

    // Wrong magic.
    data = good;
    data[0] ^= 1;
    WriteFile(bad, data);
    BOOST_CHECK(!Read(bad, read));
    // Older format version.
    data = good;
    data[8] = 2;
    WriteFile(bad, data);
    BOOST_CHECK(!ReadShadowForkSnapshot(bad, readMetadata, read, &error));
    BOOST_CHECK(error.find("-buildshadowforksnapshot") != std::string::npos);
    // Truncated, and one byte too long.
    data = good;
    data.pop_back();
    WriteFile(bad, data);
    BOOST_CHECK(!Read(bad, read));
    data = good;
    data.push_back(0);
    WriteFile(bad, data);
    BOOST_CHECK(!Read(bad, read));
    // Damaged end magic.
    data = good;
    data[data.size() - 1] ^= 1;
    WriteFile(bad, data);
    BOOST_CHECK(!Read(bad, read));
    // A last hash that isn't the tip, a first that isn't genesis.
    data = good;
    data[data.size() - 9] ^= 1;
    WriteFile(bad, data);
    BOOST_CHECK(!Read(bad, read));
    data = good;
    data[data.size() - 8 - 32 * 1000] ^= 1;
    WriteFile(bad, data);
    BOOST_CHECK(!Read(bad, read));
    // Missing file.
    BOOST_CHECK(!Read(GetDataDir() / "missing.dat", read));

    // Metadata that doesn't add up is refused by the writer or the reader.
    ShadowForkSnapshotMetadata wrongCount = metadata;
    wrongCount.block_count = 999;
    BOOST_CHECK(!WriteSnapshot(bad, wrongCount, hashes));
    BOOST_CHECK(!Read(bad, read) || read.size() != 999);
    {
        // Fewer hashes than declared: Commit fails and leaves nothing behind.
        const fs::path partial = GetDataDir() / "partial" / "blockindex.dat";
        fs::path temp;
        {
            ShadowForkSnapshotWriter writer;
            BOOST_REQUIRE(writer.Open(partial, metadata, &error));
            temp = writer.TempPath();
            BOOST_CHECK(fs::exists(temp));
            BOOST_CHECK(writer.WriteHash(hashes[0], &error));
            BOOST_CHECK(!writer.Commit(&error));
        }
        BOOST_CHECK(!fs::exists(temp));
        BOOST_CHECK(!fs::exists(partial));
    }
    {
        // More hashes than declared.
        ShadowForkSnapshotWriter writer;
        ShadowForkSnapshotMetadata one = MakeMetadata(std::vector<uint256>(1, hashes[0]));
        BOOST_REQUIRE(writer.Open(GetDataDir() / "one" / "blockindex.dat", one, &error));
        BOOST_CHECK(writer.WriteHash(hashes[0], &error));
        BOOST_CHECK(!writer.WriteHash(hashes[1], &error));
    }
}

BOOST_AUTO_TEST_CASE(snapshot_failed_commit_keeps_previous_file)
{
    const fs::path path = GetDataDir() / "keep" / "blockindex.dat";
    std::vector<uint256> first(3), second(5);
    for (uint256& hash : first)
        hash = GetRandHash();
    for (uint256& hash : second)
        hash = GetRandHash();
    BOOST_REQUIRE(WriteSnapshot(path, MakeMetadata(first), first));

    ForceSetArg("-shadowforktestfailsnapshotcommit", "1");
    fs::path temp;
    {
        ShadowForkSnapshotWriter writer;
        std::string error;
        BOOST_REQUIRE(writer.Open(path, MakeMetadata(second), &error));
        temp = writer.TempPath();
        BOOST_CHECK(temp != path);
        for (const uint256& hash : second)
            BOOST_CHECK(writer.WriteHash(hash, &error));
        BOOST_CHECK(!writer.Commit(&error));
    }
    ForceSetArg("-shadowforktestfailsnapshotcommit", "0");
    BOOST_CHECK(!fs::exists(temp));
    std::vector<uint256> read;
    BOOST_REQUIRE(Read(path, read));
    BOOST_CHECK(read == first);

    // Two writers at once use different temporary files.
    ShadowForkSnapshotWriter a, b;
    std::string error;
    BOOST_REQUIRE(a.Open(path, MakeMetadata(first), &error));
    BOOST_REQUIRE(b.Open(path, MakeMetadata(first), &error));
    BOOST_CHECK(a.TempPath() != b.TempPath());
}

BOOST_AUTO_TEST_CASE(snapshot_root)
{
    ForceSetArg("-shadowforksnapshotroot", (GetDataDir() / "elsewhere").string());
    BOOST_CHECK(GetShadowForkSnapshotPath("test") == GetDataDir() / "elsewhere" / "test" / "blockindex.dat");
    ForceSetArg("-shadowforksnapshotroot", "");
}

BOOST_AUTO_TEST_CASE(snapshot_seek_past_4gib)
{
    const fs::path path = GetDataDir() / "sparse.dat";
    FILE* file = fsbridge::fopen(path, "wb+");
    BOOST_REQUIRE(file != NULL);
    const uint64_t offset = (5ULL << 30) + 7;
    BOOST_REQUIRE(ShadowForkSnapshotSeek(file, offset));
    BOOST_REQUIRE_EQUAL(fwrite("x", 1, 1, file), 1U);
    BOOST_CHECK(ShadowForkSnapshotCommitFile(file));
    BOOST_REQUIRE(ShadowForkSnapshotSeek(file, offset));
    char c = 0;
    BOOST_REQUIRE_EQUAL(fread(&c, 1, 1, file), 1U);
    BOOST_CHECK_EQUAL(c, 'x');
    fclose(file);
    BOOST_CHECK_EQUAL(fs::file_size(path), offset + 1);
    fs::remove(path);
}

BOOST_AUTO_TEST_CASE(skip_height_matches_build_skip)
{
    std::vector<CBlockIndex> chain(5000);
    for (size_t i = 0; i < chain.size(); ++i) {
        chain[i].nHeight = (int)i;
        chain[i].pprev = i > 0 ? &chain[i - 1] : NULL;
        chain[i].BuildSkip();
        if (i > 0) {
            BOOST_CHECK_EQUAL(chain[i].pskip->nHeight, ShadowForkSkipHeight((int)i));
        }
    }
}

BOOST_AUTO_TEST_CASE(load_guts_reports_whether_the_map_mirrors_the_db)
{
    {
        // Clean: one entry per record, keyed like the record.
        CBlockTreeDB db(1 << 20, true);
        HeaderEntries entries(40);
        entries.Write(db);
        BOOST_REQUIRE(db.WriteFlag("txindex", true));
        size_t nEntries = 0;
        BOOST_CHECK(LoadGutsMirrors(db, &nEntries));
        BOOST_CHECK_EQUAL(nEntries, 40U);
    }
    {
        // A record stored under a key that isn't its header hash.
        CBlockTreeDB db(1 << 20, true);
        HeaderEntries entries(40);
        entries.Write(db);
        BOOST_REQUIRE(db.Write(std::make_pair('b', HashWithFirstByte(0x10, 1)), CDiskBlockIndex(&entries.entries[5])));
        BOOST_CHECK(!LoadGutsMirrors(db));
    }
    for (int nCase = 0; nCase < 2; ++nCase) {
        // A 'b' key with trailing bytes (parses, upstream loads it) or too
        // short (upstream stops the load there).
        CBlockTreeDB db(1 << 20, true);
        HeaderEntries entries(40);
        entries.Write(db);
        CDiskBlockIndex disk(&entries.entries[10]);
        if (nCase == 0) {
            BOOST_REQUIRE(db.Write(std::make_pair(std::make_pair('b', entries.hashes[10]), (unsigned char)1), disk));
        } else {
            BOOST_REQUIRE(db.Write(std::make_pair('b', (unsigned char)0x30), disk));
        }
        BOOST_CHECK(!LoadGutsMirrors(db));
    }
}

BOOST_AUTO_TEST_CASE(erase_block_index_entries_by_key)
{
    CBlockTreeDB db(1 << 20, true);
    HeaderEntries entries(100);
    entries.Write(db);
    std::vector<const uint256*> vErase;
    for (size_t i = 60; i < entries.hashes.size(); ++i)
        vErase.push_back(&entries.hashes[i]);
    int nBatches = 0;
    size_t nErased = 0;
    BOOST_CHECK(db.EraseBlockIndexEntries(vErase, 7, nErased, [&]() { ++nBatches; }));
    BOOST_CHECK_EQUAL(nErased, 40U);
    BOOST_CHECK_EQUAL(nBatches, 6);
    for (size_t i = 0; i < entries.hashes.size(); ++i) {
        CDiskBlockIndex disk;
        BOOST_CHECK_EQUAL(db.ReadBlockIndex(entries.hashes[i], disk), i < 60);
    }
    // Idempotent, and an empty list writes nothing.
    BOOST_CHECK(db.EraseBlockIndexEntries(vErase, 0, nErased, []() {}));
    BOOST_CHECK_EQUAL(nErased, 40U);
    nBatches = 0;
    BOOST_CHECK(db.EraseBlockIndexEntries(std::vector<const uint256*>(), 7, nErased, [&]() { ++nBatches; }));
    BOOST_CHECK_EQUAL(nErased, 0U);
    BOOST_CHECK_EQUAL(nBatches, 0);
    size_t nEntries = 0;
    BOOST_CHECK(LoadGutsMirrors(db, &nEntries));
    BOOST_CHECK_EQUAL(nEntries, 60U);
}

BOOST_AUTO_TEST_CASE(parallel_scan_visits_every_record_once)
{
    CBlockTreeDB db(1 << 20, true);
    TestEntries entries;
    std::set<unsigned char> firstBytes = {0x00, 0x01, 0x7f, 0x80, 0xfe, 0xff};
    // Range boundaries for 3 and 8 threads, and their neighbours.
    for (int n : {3, 8}) {
        for (int i = 1; i < n; ++i) {
            const int boundary = 256 * i / n;
            firstBytes.insert((unsigned char)(boundary - 1));
            firstBytes.insert((unsigned char)boundary);
            firstBytes.insert((unsigned char)(boundary + 1));
        }
    }
    unsigned int n = 0;
    for (unsigned char first : firstBytes) {
        for (int j = 0; j < 3; ++j)
            entries.Add(HashWithFirstByte(first, n++));
    }
    entries.Write(db);
    // Records under other keys must not be visited.
    BOOST_REQUIRE(db.WriteFlag("txindex", true));
    BOOST_REQUIRE(db.WriteReindexing(false));

    std::map<uint256, int> expected;
    for (size_t i = 0; i < entries.hashes.size(); ++i)
        expected[entries.hashes[i]] = (int)i;

    for (int nThreads : {1, 3, 8, 256}) {
        std::mutex mutex;
        std::map<uint256, int> visited;
        bool fDuplicate = false;
        const bool fOk = db.ForEachBlockIndexParallel(nThreads, [&](int nWorker, const uint256& hash, const CDiskBlockIndex& disk) {
            std::lock_guard<std::mutex> lock(mutex);
            // Worker nWorker owns first bytes [256*w/n, 256*(w+1)/n).
            const int first = *hash.begin();
            if (first < 256 * nWorker / nThreads || first >= 256 * (nWorker + 1) / nThreads)
                fDuplicate = true;
            if (!visited.insert(std::make_pair(hash, disk.nHeight)).second)
                fDuplicate = true;
            return true;
        });
        BOOST_CHECK(fOk);
        BOOST_CHECK(!fDuplicate);
        BOOST_CHECK(visited == expected);
    }

    // With concurrent work on the calling thread.
    std::atomic<int> nVisited(0);
    bool fConcurrentRan = false;
    BOOST_CHECK(db.ForEachBlockIndexParallel(4, [&](int, const uint256&, const CDiskBlockIndex&) {
        ++nVisited;
        return true;
    }, [&]() { fConcurrentRan = true; }));
    BOOST_CHECK(fConcurrentRan);
    BOOST_CHECK_EQUAL(nVisited.load(), (int)expected.size());

    // A visitor that stops the scan.
    for (int nThreads : {1, 8}) {
        std::atomic<int> nCalls(0);
        BOOST_CHECK(!db.ForEachBlockIndexParallel(nThreads, [&](int, const uint256&, const CDiskBlockIndex&) {
            ++nCalls;
            return false;
        }));
        BOOST_CHECK(nCalls.load() >= 1 && nCalls.load() <= nThreads);
    }

    // A throwing concurrent callable stops the scan without escaping it.
    BOOST_CHECK(!db.ForEachBlockIndexParallel(4, [](int, const uint256&, const CDiskBlockIndex&) { return true; },
        []() { throw std::bad_alloc(); }));

    // A malformed record under a block index key.
    BOOST_REQUIRE(db.Write(std::make_pair('b', HashWithFirstByte(0x42, 0xffff)), std::string("junk")));
    for (int nThreads : {1, 3, 8, 256})
        BOOST_CHECK(!db.ForEachBlockIndexParallel(nThreads, [](int, const uint256&, const CDiskBlockIndex&) { return true; }));
}

BOOST_AUTO_TEST_CASE(malformed_block_index_keys)
{
    // 'b' keys that are too long or too short fail the scan and the purge
    // instead of ending the range or being treated as a canonical key.
    for (int nCase = 0; nCase < 2; ++nCase) {
        CBlockTreeDB db(1 << 20, true);
        TestEntries entries;
        for (unsigned int i = 0; i < 50; ++i)
            entries.Add(HashWithFirstByte((unsigned char)(i * 5), i));
        entries.Write(db);
        CDiskBlockIndex disk(&entries.entries[10]);
        if (nCase == 0) {
            BOOST_REQUIRE(db.Write(std::make_pair(std::make_pair('b', HashWithFirstByte(0x30, 0xfff0)), (unsigned char)1), disk));
        } else {
            BOOST_REQUIRE(db.Write(std::make_pair('b', (unsigned char)0x30), disk));
        }
        for (int nThreads : {1, 3, 8})
            BOOST_CHECK(!db.ForEachBlockIndexParallel(nThreads, [](int, const uint256&, const CDiskBlockIndex&) { return true; }));
        size_t nErased = 0;
        BOOST_CHECK(!db.PurgeBlockIndexAboveHeight(5, 10, nErased, []() {}));
    }
}

BOOST_AUTO_TEST_CASE(purge_above_height)
{
    CBlockTreeDB db(1 << 20, true);
    TestEntries entries;
    for (unsigned int i = 0; i < 500; ++i)
        entries.Add(HashWithFirstByte((unsigned char)(i * 37), i));
    entries.Write(db);

    for (int nThreads : {1, 8}) {
        ForceSetArg("-shadowforkscanthreads", std::to_string(nThreads));
        std::atomic<int> nBatches(0);
        size_t nErased = 0;
        const int nHeight = nThreads == 1 ? 400 : 300;
        BOOST_CHECK(db.PurgeBlockIndexAboveHeight(nHeight, 7, nErased, [&]() { ++nBatches; }));
        BOOST_CHECK_EQUAL(nErased, nThreads == 1 ? 99U : 100U);
        BOOST_CHECK(nBatches.load() >= (int)(nErased / 7));
        for (size_t i = 0; i < entries.hashes.size(); ++i) {
            CDiskBlockIndex disk;
            BOOST_CHECK_EQUAL(db.ReadBlockIndex(entries.hashes[i], disk), (int)i <= nHeight);
        }
    }
    ForceSetArg("-shadowforkscanthreads", "0");
}

BOOST_AUTO_TEST_CASE(corrupt_table_fails_scan_and_purge)
{
    const fs::path dir = GetDataDir() / "blocks" / "index";
    const unsigned int nRecords = 5000;
    HeaderEntries entries(nRecords);
    {
        CBlockTreeDB db(1 << 20, false, true);
        entries.Write(db);
    }
    // Reopening turns the log into a table file.
    { CBlockTreeDB db(1 << 20); }

    fs::path table;
    for (fs::directory_iterator it(dir); it != fs::directory_iterator(); ++it) {
        if (it->path().extension() == ".ldb" && (table.empty() || fs::file_size(it->path()) > fs::file_size(table)))
            table = it->path();
    }
    BOOST_REQUIRE(!table.empty());
    std::vector<unsigned char> data = ReadFile(table);
    BOOST_REQUIRE(data.size() > 64 * 1024);
    // Damage one data block in the middle of the table.
    for (size_t i = data.size() / 3; i < data.size() / 3 + 16; ++i)
        data[i] ^= 0xff;
    WriteFile(table, data);

    CBlockTreeDB db(1 << 20);
    // The iterator skips the damaged block and keeps returning later records:
    // a scan that only checked Valid() would see a short, "successful" pass.
    std::vector<uint256> visited;
    BOOST_CHECK(!db.ForEachBlockIndexParallel(1, [&](int, const uint256& hash, const CDiskBlockIndex&) {
        visited.push_back(hash);
        return true;
    }));
    BOOST_CHECK(!visited.empty());
    BOOST_CHECK(visited.size() < nRecords);
    // The upstream loader skips the same block without failing; it must not
    // report that the map mirrors the database.
    BOOST_CHECK(!LoadGutsMirrors(db));
    BOOST_CHECK(visited.back() == *std::max_element(entries.hashes.begin(), entries.hashes.end()));

    for (int nThreads : {3, 8})
        BOOST_CHECK(!db.ForEachBlockIndexParallel(nThreads, [](int, const uint256&, const CDiskBlockIndex&) { return true; }));

    size_t nErased = 0;
    BOOST_CHECK(!db.PurgeBlockIndexAboveHeight(nRecords / 2, 100, nErased, []() {}));
}

BOOST_AUTO_TEST_SUITE_END()
