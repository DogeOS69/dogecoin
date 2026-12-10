// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2016 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_TXDB_H
#define BITCOIN_TXDB_H

#include "coins.h"
#include "dbwrapper.h"
#include "chain.h"

#include <map>
#include <string>
#include <utility>
#include <vector>
#include <functional>

class CBlockIndex;
class CCoinsViewDBCursor;
class uint256;

//! Compensate for extra memory peak (x1.5-x1.9) at flush time.
static constexpr int DB_PEAK_USAGE_FACTOR = 2;
//! No need to periodic flush if at least this much space still available.
static constexpr int MAX_BLOCK_COINSDB_USAGE = 200 * DB_PEAK_USAGE_FACTOR;
//! Always periodic flush if less than this much space still available.
static constexpr int MIN_BLOCK_COINSDB_USAGE = 50 * DB_PEAK_USAGE_FACTOR;
//! -dbcache default (MiB)
static const int64_t nDefaultDbCache = 450;
//! max. -dbcache (MiB)
static const int64_t nMaxDbCache = sizeof(void*) > 4 ? 16384 : 1024;
//! min. -dbcache (MiB)
static const int64_t nMinDbCache = 4;
//! Max memory allocated to block tree DB specific cache, if no -txindex (MiB)
static const int64_t nMaxBlockDBCache = 2;
//! Max memory allocated to block tree DB specific cache, if -txindex (MiB)
// Unlike for the UTXO database, for the txindex scenario the leveldb cache make
// a meaningful difference: https://github.com/bitcoin/bitcoin/pull/8273#issuecomment-229601991
static const int64_t nMaxBlockDBAndTxIndexCache = 1024;
//! Max memory allocated to coin DB specific cache (MiB)
static const int64_t nMaxCoinsDBCache = 8;

struct CDiskTxPos : public CDiskBlockPos
{
    unsigned int nTxOffset; // after header

    ADD_SERIALIZE_METHODS;

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(*(CDiskBlockPos*)this);
        READWRITE(VARINT(nTxOffset));
    }

    CDiskTxPos(const CDiskBlockPos &blockIn, unsigned int nTxOffsetIn) : CDiskBlockPos(blockIn.nFile, blockIn.nPos), nTxOffset(nTxOffsetIn) {
    }

    CDiskTxPos() {
        SetNull();
    }

    void SetNull() {
        CDiskBlockPos::SetNull();
        nTxOffset = 0;
    }
};

/** CCoinsView backed by the coin database (chainstate/) */
class CCoinsViewDB : public CCoinsView
{
protected:
    CDBWrapper db;
public:
    CCoinsViewDB(size_t nCacheSize, bool fMemory = false, bool fWipe = false);

    bool GetCoins(const uint256 &txid, CCoins &coins) const;
    bool HaveCoins(const uint256 &txid) const;
    uint256 GetBestBlock() const;
    bool BatchWrite(CCoinsMap &mapCoins, const uint256 &hashBlock);
    CCoinsViewCursor *Cursor() const;
    //! Make all earlier (unsynced) writes durable.
    bool Sync() { return db.Sync(); }
};

/**
 * Persisted state of a shadow fork startup cut (see ApplyShadowForkStartupCut).
 * PENDING: the cut has started; APPLIED: chainstate is at the target and every
 * block-index entry above the cut height has been erased.
 */
struct ShadowForkCutRecord
{
    static const uint8_t PENDING = 1;
    static const uint8_t APPLIED = 2;
    static const uint8_t ORDINARY = 1;
    static const uint8_t TRUSTED = 2;

    uint8_t nVersion;
    uint8_t nState;
    uint8_t nMode;
    int32_t nHeight;
    uint256 hashTarget;
    uint256 hashSourceTip;

    ShadowForkCutRecord() : nVersion(1), nState(0), nMode(0), nHeight(-1) {}

    ADD_SERIALIZE_METHODS;

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(nVersion);
        READWRITE(nState);
        READWRITE(nMode);
        READWRITE(nHeight);
        READWRITE(hashTarget);
        READWRITE(hashSourceTip);
    }
};

/** Specialization of CCoinsViewCursor to iterate over a CCoinsViewDB */
class CCoinsViewDBCursor: public CCoinsViewCursor
{
public:
    ~CCoinsViewDBCursor() {}

    bool GetKey(uint256 &key) const;
    bool GetValue(CCoins &coins) const;
    unsigned int GetValueSize() const;

    bool Valid() const;
    void Next();

private:
    CCoinsViewDBCursor(CDBIterator* pcursorIn, const uint256 &hashBlockIn):
        CCoinsViewCursor(hashBlockIn), pcursor(pcursorIn) {}
    std::unique_ptr<CDBIterator> pcursor;
    std::pair<char, uint256> keyTmp;

    friend class CCoinsViewDB;
};

/** Access to the block database (blocks/index/) */
/** Worker threads for shadow fork block-index scans (-shadowforkscanthreads, default min(8, cores)). */
int ShadowForkScanThreads();

class CBlockTreeDB : public CDBWrapper
{
public:
    CBlockTreeDB(size_t nCacheSize, bool fMemory = false, bool fWipe = false);
private:
    CBlockTreeDB(const CBlockTreeDB&);
    void operator=(const CBlockTreeDB&);
public:
    bool WriteBatchSync(const std::vector<std::pair<int, const CBlockFileInfo*> >& fileInfo, int nLastFile, const std::vector<const CBlockIndex*>& blockinfo);
    bool ReadBlockFileInfo(int nFile, CBlockFileInfo &fileinfo);
    bool ReadLastBlockFile(int &nFile);
    bool WriteReindexing(bool fReindex);
    bool ReadReindexing(bool &fReindex);
    bool ReadTxIndex(const uint256 &txid, CDiskTxPos &pos);
    bool ReadBlockIndex(const uint256 &hash, CDiskBlockIndex &diskindex);
    bool WriteTxIndex(const std::vector<std::pair<uint256, CDiskTxPos> > &list);
    bool WriteFlag(const std::string &name, bool fValue, bool fSync = false);
    bool ReadFlag(const std::string &name, bool &fValue);
    bool ExistsFlag(const std::string &name);
    bool EraseFlag(const std::string &name, bool fSync = false);
    bool WriteFlagInt(const std::string &name, int nValue, bool fSync = false);
    bool ReadFlagInt(const std::string &name, int &nValue);
    /**
     * Upstream block-index load. If pfMirrorsDB is given it is set to true only
     * when the scan read every 'b' record, every key is exactly 'b' + 32 bytes,
     * every record's header hashes to its key and the iterator reported no
     * error: then mapBlockIndex holds exactly one entry per record, keyed like
     * the record (blank parents aside). Loading behaviour is unchanged.
     */
    bool LoadBlockIndexGuts(std::function<CBlockIndex*(const uint256&)> insertBlockIndex, bool* pfMirrorsDB = NULL);
    bool HaveShadowForkCut();
    bool ReadShadowForkCut(ShadowForkCutRecord& record);
    bool WriteShadowForkCut(const ShadowForkCutRecord& record);
    /**
     * Erase every block-index record with nHeight > nHeight, scanning the
     * database directly (not mapBlockIndex). Erases in synced batches of at
     * most nBatchSize; afterBatch runs after each batch. Idempotent.
     */
    bool PurgeBlockIndexAboveHeight(int nHeight, size_t nBatchSize, size_t& nErased, std::function<void()> afterBatch);
    /**
     * Erase the block-index records with the given keys, in synced batches of
     * at most nBatchSize; afterBatch runs after each batch. Idempotent.
     */
    bool EraseBlockIndexEntries(const std::vector<const uint256*>& vHashes, size_t nBatchSize, size_t& nErased, std::function<void()> afterBatch);
    /**
     * Visit every block-index record using up to nThreads iterators over
     * disjoint key ranges in parallel. visitor(worker, hash, diskindex) runs on
     * worker threads (worker in [0, nThreads)); returning false stops every
     * worker. If concurrent is set, it runs on the calling thread while the
     * workers scan. All workers have finished when this returns. Returns false
     * if a record or its key is malformed, the iterator reports an error, a
     * visitor returned false, or concurrent threw a std::exception.
     */
    bool ForEachBlockIndexParallel(int nThreads, const std::function<bool(int, const uint256&, const CDiskBlockIndex&)>& visitor,
                                   const std::function<void()>& concurrent = std::function<void()>());
};

#endif // BITCOIN_TXDB_H
