// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2016 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "txdb.h"

#include "chainparams.h"
#include "hash.h"
#include "pow.h"
#include "uint256.h"

#include <stdint.h>

#include <atomic>
#include <mutex>
#include <system_error>
#include <thread>

#include <boost/thread.hpp>

static const char DB_COINS = 'c';
static const char DB_BLOCK_FILES = 'f';
static const char DB_TXINDEX = 't';
static const char DB_BLOCK_INDEX = 'b';

static const char DB_BEST_BLOCK = 'B';
static const char DB_FLAG = 'F';
static const char DB_REINDEX_FLAG = 'R';
static const char DB_LAST_BLOCK = 'l';
static const char DB_SHADOWFORK_CUT = 'S';


CCoinsViewDB::CCoinsViewDB(size_t nCacheSize, bool fMemory, bool fWipe) : db(GetDataDir() / "chainstate", nCacheSize, fMemory, fWipe, true)
{
}

bool CCoinsViewDB::GetCoins(const uint256 &txid, CCoins &coins) const {
    return db.Read(std::make_pair(DB_COINS, txid), coins);
}

bool CCoinsViewDB::HaveCoins(const uint256 &txid) const {
    return db.Exists(std::make_pair(DB_COINS, txid));
}

uint256 CCoinsViewDB::GetBestBlock() const {
    uint256 hashBestChain;
    if (!db.Read(DB_BEST_BLOCK, hashBestChain))
        return uint256();
    return hashBestChain;
}

bool CCoinsViewDB::BatchWrite(CCoinsMap &mapCoins, const uint256 &hashBlock) {
    CDBBatch batch(db);
    size_t count = 0;
    size_t changed = 0;
    for (CCoinsMap::iterator it = mapCoins.begin(); it != mapCoins.end();) {
        if (it->second.flags & CCoinsCacheEntry::DIRTY) {
            if (it->second.coins.IsPruned())
                batch.Erase(std::make_pair(DB_COINS, it->first));
            else
                batch.Write(std::make_pair(DB_COINS, it->first), it->second.coins);
            changed++;
        }
        count++;
        CCoinsMap::iterator itOld = it++;
        mapCoins.erase(itOld);
    }
    if (!hashBlock.IsNull())
        batch.Write(DB_BEST_BLOCK, hashBlock);

    LogPrint("coindb", "Committing %u changed transactions (out of %u) to coin database...\n", (unsigned int)changed, (unsigned int)count);
    return db.WriteBatch(batch);
}

CBlockTreeDB::CBlockTreeDB(size_t nCacheSize, bool fMemory, bool fWipe) : CDBWrapper(GetDataDir() / "blocks" / "index", nCacheSize, fMemory, fWipe) {
}

bool CBlockTreeDB::ReadBlockFileInfo(int nFile, CBlockFileInfo &info) {
    return Read(std::make_pair(DB_BLOCK_FILES, nFile), info);
}

bool CBlockTreeDB::WriteReindexing(bool fReindexing) {
    if (fReindexing)
        return Write(DB_REINDEX_FLAG, '1');
    else
        return Erase(DB_REINDEX_FLAG);
}

bool CBlockTreeDB::ReadReindexing(bool &fReindexing) {
    fReindexing = Exists(DB_REINDEX_FLAG);
    return true;
}

bool CBlockTreeDB::ReadLastBlockFile(int &nFile) {
    return Read(DB_LAST_BLOCK, nFile);
}

CCoinsViewCursor *CCoinsViewDB::Cursor() const
{
    CCoinsViewDBCursor *i = new CCoinsViewDBCursor(const_cast<CDBWrapper*>(&db)->NewIterator(), GetBestBlock());
    /* It seems that there are no "const iterators" for LevelDB.  Since we
       only need read operations on it, use a const-cast to get around
       that restriction.  */
    i->pcursor->Seek(DB_COINS);
    // Cache key of first record
    if (i->pcursor->Valid()) {
        i->pcursor->GetKey(i->keyTmp);
    } else {
        i->keyTmp.first = 0; // Make sure Valid() and GetKey() return false
    }
    return i;
}

bool CCoinsViewDBCursor::GetKey(uint256 &key) const
{
    // Return cached key
    if (keyTmp.first == DB_COINS) {
        key = keyTmp.second;
        return true;
    }
    return false;
}

bool CCoinsViewDBCursor::GetValue(CCoins &coins) const
{
    return pcursor->GetValue(coins);
}

unsigned int CCoinsViewDBCursor::GetValueSize() const
{
    return pcursor->GetValueSize();
}

bool CCoinsViewDBCursor::Valid() const
{
    return keyTmp.first == DB_COINS;
}

void CCoinsViewDBCursor::Next()
{
    pcursor->Next();
    if (!pcursor->Valid() || !pcursor->GetKey(keyTmp))
        keyTmp.first = 0; // Invalidate cached key after last record so that Valid() and GetKey() return false
}

bool CBlockTreeDB::WriteBatchSync(const std::vector<std::pair<int, const CBlockFileInfo*> >& fileInfo, int nLastFile, const std::vector<const CBlockIndex*>& blockinfo) {
    CDBBatch batch(*this);
    for (std::vector<std::pair<int, const CBlockFileInfo*> >::const_iterator it=fileInfo.begin(); it != fileInfo.end(); it++) {
        batch.Write(std::make_pair(DB_BLOCK_FILES, it->first), *it->second);
    }
    batch.Write(DB_LAST_BLOCK, nLastFile);
    for (std::vector<const CBlockIndex*>::const_iterator it=blockinfo.begin(); it != blockinfo.end(); it++) {
        batch.Write(std::make_pair(DB_BLOCK_INDEX, (*it)->GetBlockHash()), CDiskBlockIndex(*it));
    }
    return WriteBatch(batch, true);
}

bool CBlockTreeDB::ReadTxIndex(const uint256 &txid, CDiskTxPos &pos) {
    return Read(std::make_pair(DB_TXINDEX, txid), pos);
}

bool CBlockTreeDB::ReadBlockIndex(const uint256 &hash, CDiskBlockIndex &diskindex) {
    return Read(std::make_pair(DB_BLOCK_INDEX, hash), diskindex);
}

bool CBlockTreeDB::WriteTxIndex(const std::vector<std::pair<uint256, CDiskTxPos> >&vect) {
    CDBBatch batch(*this);
    for (std::vector<std::pair<uint256,CDiskTxPos> >::const_iterator it=vect.begin(); it!=vect.end(); it++)
        batch.Write(std::make_pair(DB_TXINDEX, it->first), it->second);
    return WriteBatch(batch);
}

bool CBlockTreeDB::WriteFlag(const std::string &name, bool fValue, bool fSync) {
    return Write(std::make_pair(DB_FLAG, name), fValue ? '1' : '0', fSync);
}

bool CBlockTreeDB::ReadFlag(const std::string &name, bool &fValue) {
    char ch;
    if (!Read(std::make_pair(DB_FLAG, name), ch))
        return false;
    // WriteFlag stores single-byte ASCII booleans; any other value means the
    // marker is corrupted and callers should fail closed.
    if (ch == '1') {
        fValue = true;
        return true;
    }
    if (ch == '0') {
        fValue = false;
        return true;
    }
    return false;
}

bool CBlockTreeDB::ExistsFlag(const std::string &name) {
    return Exists(std::make_pair(DB_FLAG, name));
}

bool CBlockTreeDB::EraseFlag(const std::string &name, bool fSync) {
    return Erase(std::make_pair(DB_FLAG, name), fSync);
}

bool CBlockTreeDB::WriteFlagInt(const std::string &name, int nValue, bool fSync) {
    return Write(std::make_pair(DB_FLAG, name), nValue, fSync);
}

bool CBlockTreeDB::ReadFlagInt(const std::string &name, int &nValue) {
    if (!Read(std::make_pair(DB_FLAG, name), nValue))
        return false;
    return true;
}

bool CBlockTreeDB::HaveShadowForkCut() {
    return Exists(DB_SHADOWFORK_CUT);
}

bool CBlockTreeDB::ReadShadowForkCut(ShadowForkCutRecord& record) {
    return Read(DB_SHADOWFORK_CUT, record);
}

bool CBlockTreeDB::WriteShadowForkCut(const ShadowForkCutRecord& record) {
    return Write(DB_SHADOWFORK_CUT, record, true);
}

int ShadowForkScanThreads()
{
    int64_t n = GetArg("-shadowforkscanthreads", 0);
    if (n <= 0) {
        n = std::min<int64_t>(8, std::max<unsigned int>(1, std::thread::hardware_concurrency()));
    }
    return (int)std::min<int64_t>(n, 64);
}

bool CBlockTreeDB::ForEachBlockIndexParallel(int nThreads, const std::function<bool(int, const uint256&, const CDiskBlockIndex&)>& visitor,
                                             const std::function<void()>& concurrent)
{
    nThreads = std::max(1, std::min(nThreads, 256));
    std::atomic<bool> fAbort(false);
    std::atomic<bool> fReadError(false);
    // Keys are (DB_BLOCK_INDEX, hash); worker i owns the hashes whose first
    // serialized byte is in [256*i/n, 256*(i+1)/n).
    const auto worker = [&](int nWorker) {
        try {
            const int nBegin = 256 * nWorker / nThreads;
            const int nEnd = 256 * (nWorker + 1) / nThreads;
            uint256 start;
            *start.begin() = (unsigned char)nBegin;
            std::unique_ptr<CDBIterator> pcursor(NewIterator());
            for (pcursor->Seek(std::make_pair(DB_BLOCK_INDEX, start)); !fAbort.load(std::memory_order_relaxed); pcursor->Next()) {
                if (!pcursor->Valid())
                    break;
                // Keys are sorted bytewise, so the first key with another
                // prefix ends the 'b' range. A 'b' key that isn't exactly
                // 'b' + 32 bytes is malformed: fail rather than skip it.
                const leveldb::Slice rawKey = pcursor->GetKeySlice();
                if (rawKey.size() == 0 || rawKey[0] != DB_BLOCK_INDEX)
                    break;
                std::pair<char, uint256> key;
                if (rawKey.size() != 1 + 32 || !pcursor->GetKey(key)) {
                    LogPrintf("%s: malformed block index key of %u bytes\n", __func__, (unsigned int)rawKey.size());
                    fReadError = true;
                    fAbort = true;
                    break;
                }
                if (*key.second.begin() >= nEnd)
                    break;
                CDiskBlockIndex diskindex;
                if (!pcursor->GetValue(diskindex)) {
                    LogPrintf("%s: failed to read block index record %s\n", __func__, key.second.ToString());
                    fReadError = true;
                    fAbort = true;
                    break;
                }
                if (!visitor(nWorker, key.second, diskindex)) {
                    fAbort = true;
                    break;
                }
            }
            // LevelDB can skip a damaged block, record the error and keep
            // returning later entries, so check on every exit.
            if (!pcursor->StatusOk()) {
                LogPrintf("%s: block index iterator failed in worker %d\n", __func__, nWorker);
                fReadError = true;
                fAbort = true;
            }
        } catch (const std::exception& e) {
            LogPrintf("%s: worker %d failed: %s\n", __func__, nWorker, e.what());
            fReadError = true;
            fAbort = true;
        }
    };
    // Worker 0 runs on the calling thread unless the caller has its own work.
    const int nFirstThread = concurrent ? 0 : 1;
    std::vector<std::thread> threads;
    // Joins every started thread on any exit, so no joinable std::thread is
    // ever destroyed (which would call std::terminate).
    struct Joiner {
        std::vector<std::thread>& threads;
        std::atomic<bool>& fAbort;
        ~Joiner()
        {
            for (std::thread& t : threads) {
                if (t.joinable()) {
                    fAbort = true;
                    t.join();
                }
            }
        }
    } joiner{threads, fAbort};
    try {
        threads.reserve(nThreads);
        for (int i = nFirstThread; i < nThreads; ++i)
            threads.emplace_back(worker, i);
    } catch (const std::exception& e) {
        // Could not start more threads: stop the ones that did start.
        fAbort = true;
        fReadError = true;
        LogPrintf("%s: failed to start worker threads: %s\n", __func__, e.what());
    }
    if (!fAbort) {
        if (concurrent) {
            try {
                concurrent();
            } catch (const std::exception& e) {
                LogPrintf("%s: concurrent work failed: %s\n", __func__, e.what());
                fAbort = true;
                fReadError = true;
            }
        } else {
            worker(0);
        }
    }
    for (std::thread& t : threads)
        t.join();
    return !fAbort && !fReadError;
}

bool CBlockTreeDB::PurgeBlockIndexAboveHeight(int nHeight, size_t nBatchSize, size_t& nErased, std::function<void()> afterBatch)
{
    nErased = 0;
    if (nBatchSize == 0)
        nBatchSize = 1;
    const int nThreads = ShadowForkScanThreads();
    std::vector<std::vector<uint256> > vErase(nThreads);
    std::atomic<size_t> nErasedTotal(0);
    std::mutex afterBatchMutex;
    // Each worker erases its own records in synced batches as it goes, so
    // memory stays bounded by nThreads * nBatchSize hashes. Iterators read
    // from their own implicit snapshot, so the erases don't disturb the scan.
    const auto flush = [&](int nWorker) {
        std::vector<uint256>& batchHashes = vErase[nWorker];
        if (batchHashes.empty())
            return true;
        CDBBatch batch(*this);
        for (const uint256& hash : batchHashes)
            batch.Erase(std::make_pair(DB_BLOCK_INDEX, hash));
        if (!WriteBatch(batch, true))
            return false;
        nErasedTotal += batchHashes.size();
        batchHashes.clear();
        std::lock_guard<std::mutex> lock(afterBatchMutex);
        afterBatch();
        return true;
    };
    std::atomic<bool> fWriteError(false);
    const bool fScanned = ForEachBlockIndexParallel(nThreads, [&](int nWorker, const uint256& hash, const CDiskBlockIndex& diskindex) {
        if (diskindex.nHeight > nHeight) {
            vErase[nWorker].push_back(hash);
            if (vErase[nWorker].size() >= nBatchSize && !flush(nWorker)) {
                fWriteError = true;
                return false;
            }
        }
        return true;
    });
    if (!fScanned || fWriteError)
        return error("%s: failed to erase block index records", __func__);
    for (int i = 0; i < nThreads; ++i) {
        if (!flush(i))
            return error("%s: failed to erase block index records", __func__);
    }
    nErased = nErasedTotal;
    return true;
}

bool CBlockTreeDB::EraseBlockIndexEntries(const std::vector<const uint256*>& vHashes, size_t nBatchSize, size_t& nErased, std::function<void()> afterBatch)
{
    nErased = 0;
    if (nBatchSize == 0)
        nBatchSize = 1;
    for (size_t nStart = 0; nStart < vHashes.size(); nStart += nBatchSize) {
        const size_t nEnd = std::min(vHashes.size(), nStart + nBatchSize);
        CDBBatch batch(*this);
        for (size_t i = nStart; i < nEnd; ++i)
            batch.Erase(std::make_pair(DB_BLOCK_INDEX, *vHashes[i]));
        if (!WriteBatch(batch, true))
            return error("%s: failed to erase block index records", __func__);
        nErased += nEnd - nStart;
        afterBatch();
    }
    return true;
}

bool CBlockTreeDB::LoadBlockIndexGuts(std::function<CBlockIndex*(const uint256&)> insertBlockIndex, bool* pfMirrorsDB)
{
    std::unique_ptr<CDBIterator> pcursor(NewIterator());
    bool fMirrorsDB = true;

    pcursor->Seek(std::make_pair(DB_BLOCK_INDEX, uint256()));

    // Load mapBlockIndex
    while (pcursor->Valid()) {
        boost::this_thread::interruption_point();
        // Shadow fork: note anything that keeps mapBlockIndex from mirroring
        // the 'b' records (see pfMirrorsDB); the load itself is upstream's.
        const leveldb::Slice rawKey = pcursor->GetKeySlice();
        const bool fIndexKey = rawKey.size() > 0 && rawKey[0] == DB_BLOCK_INDEX;
        if (fIndexKey && rawKey.size() != 1 + 32)
            fMirrorsDB = false;
        std::pair<char, uint256> key;
        if (pcursor->GetKey(key) && key.first == DB_BLOCK_INDEX) {
            CDiskBlockIndex diskindex;
            if (pcursor->GetValue(diskindex)) {
                const uint256 hash = diskindex.GetBlockHash();
                if (hash != key.second)
                    fMirrorsDB = false;
                // Construct block index object
                CBlockIndex* pindexNew = insertBlockIndex(hash);
                pindexNew->pprev          = insertBlockIndex(diskindex.hashPrev);
                pindexNew->nHeight        = diskindex.nHeight;
                pindexNew->nFile          = diskindex.nFile;
                pindexNew->nDataPos       = diskindex.nDataPos;
                pindexNew->nUndoPos       = diskindex.nUndoPos;
                pindexNew->nVersion       = diskindex.nVersion;
                pindexNew->hashMerkleRoot = diskindex.hashMerkleRoot;
                pindexNew->nTime          = diskindex.nTime;
                pindexNew->nBits          = diskindex.nBits;
                pindexNew->nNonce         = diskindex.nNonce;
                pindexNew->nStatus        = diskindex.nStatus;
                pindexNew->nTx            = diskindex.nTx;

                /* Bitcoin checks the PoW here.  We don't do this because
                   the CDiskBlockIndex does not contain the auxpow.
                   This check isn't important, since the data on disk should
                   already be valid and can be trusted.  */

                pcursor->Next();
            } else {
                return error("LoadBlockIndex() : failed to read value");
            }
        } else {
            // A 'b' key that doesn't parse ends the upstream load early.
            if (fIndexKey)
                fMirrorsDB = false;
            break;
        }
    }
    if (!pcursor->StatusOk())
        fMirrorsDB = false;
    if (pfMirrorsDB)
        *pfMirrorsDB = fMirrorsDB;

    return true;
}
