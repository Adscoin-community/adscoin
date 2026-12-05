// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_WALLET_WALLETDB_H
#define BITCOIN_WALLET_WALLETDB_H

#include <script/sign.h>
#include <wallet/db.h>
#include <wallet/walletutil.h>
#include <key.h>

#include <stdint.h>
#include <map>
#include <functional>
#include <set>
#include <string>
#include <vector>

struct CBlockLocator;
class CScript;
class uint160;
class uint256;
namespace Governance {
class Object;
} // namespace Governance

namespace wallet {
class CHDChain;
class CHDPubKey;
class CKeyPool;
class CMasterKey;
class CWallet;
class CWalletTx;
struct WalletContext;

/**
 * Overview of wallet database classes:
 *
 * - WalletBatch is an abstract modifier object for the wallet database, and encapsulates a database
 *   batch update as well as methods to act on the database. It should be agnostic to the database implementation.
 *
 * The following classes are implementation specific:
 * - BerkeleyEnvironment is an environment in which the database exists.
 * - BerkeleyDatabase represents a wallet database.
 * - BerkeleyBatch is a low-level database batch update.
 */

static const bool DEFAULT_FLUSHWALLET = true;

/** Error statuses for the wallet database.
 * Values are in order of severity. When multiple errors occur, the most severe (highest value) will be returned.
 */
enum class DBErrors : int
{
    LOAD_OK = 0,
    NEED_RESCAN = 1,
    NEED_REWRITE = 2,
    EXTERNAL_SIGNER_SUPPORT_REQUIRED = 3,
    NONCRITICAL_ERROR = 4,
    TOO_NEW = 5,
    UNKNOWN_DESCRIPTOR = 6,
    LOAD_FAIL = 7,
    UNEXPECTED_LEGACY_ENTRY = 8,
    CORRUPT = 9,
};

namespace DBKeys {
extern const std::string ACENTRY;
extern const std::string ACTIVEEXTERNALSPK;
extern const std::string ACTIVEINTERNALSPK;
extern const std::string BESTBLOCK;
extern const std::string BESTBLOCK_NOMERKLE;
extern const std::string CRYPTED_HDCHAIN;
extern const std::string CRYPTED_KEY;
extern const std::string COINJOIN_PENDING_OBS;
extern const std::string COINJOIN_SALT;
extern const std::string CSCRIPT;
extern const std::string DEFAULTKEY;
extern const std::string DESTDATA;
extern const std::string FLAGS;
extern const std::string G_OBJECT;
extern const std::string HDCHAIN;
extern const std::string HDPUBKEY;
extern const std::string KEY;
extern const std::string KEYMETA;
extern const std::string LOCKED_UTXO;
extern const std::string MASTER_KEY;
extern const std::string MINVERSION;
extern const std::string NAME;
extern const std::string OLD_KEY;
extern const std::string ORDERPOSNEXT;
extern const std::string PLATFORM_DATA;
extern const std::string POOL;
extern const std::string PURPOSE;
extern const std::string PRIVATESEND_SALT;
extern const std::string SETTINGS;
extern const std::string TX;
extern const std::string VERSION;
extern const std::string WALLETDESCRIPTOR;
extern const std::string WALLETDESCRIPTORCKEY;
extern const std::string WALLETDESCRIPTORKEY;
extern const std::string WATCHMETA;
extern const std::string WATCHS;

// Keys in this set pertain only to the legacy wallet (LegacyScriptPubKeyMan) and are removed during migration from legacy to descriptors.
extern const std::unordered_set<std::string> LEGACY_TYPES;
} // namespace DBKeys

class CKeyMetadata
{
public:
    static const int VERSION_BASIC=1;
    static const int VERSION_WITH_KEY_ORIGIN = 12;
    static const int CURRENT_VERSION=VERSION_WITH_KEY_ORIGIN;
    int nVersion;
    int64_t nCreateTime; // 0 means unknown
    KeyOriginInfo key_origin; // Key origin info with path and fingerprint
    bool has_key_origin = false; //!< Whether the key_origin is useful

    CKeyMetadata()
    {
        SetNull();
    }
    explicit CKeyMetadata(int64_t nCreateTime_)
    {
        SetNull();
        nCreateTime = nCreateTime_;
    }

    SERIALIZE_METHODS(CKeyMetadata, obj)
    {
        READWRITE(obj.nVersion, obj.nCreateTime);
        if (obj.nVersion >= VERSION_WITH_KEY_ORIGIN) {
            READWRITE(obj.key_origin, obj.has_key_origin);
        }
    }

    void SetNull()
    {
        nVersion = CKeyMetadata::CURRENT_VERSION;
        nCreateTime = 0;
        key_origin.clear();
        has_key_origin = false;
    }
};

struct DbTxnListener
{
    std::function<void()> on_commit, on_abort;
};

/** Access to the wallet database.
 * Opens the database and provides read and write access to it. Each read and write is its own transaction.
 * Multiple operation transactions can be started using TxnBegin() and committed using TxnCommit()
 * Otherwise the transaction will be committed when the object goes out of scope.
 * Optionally (on by default) it will flush to disk on close.
 * Every 1000 writes will automatically trigger a flush to disk.
 */
class WalletBatch
{
private:
    template <typename K, typename T>
    bool WriteIC(const K& key, const T& value, bool fOverwrite = true)
    {
        if (!m_batch->Write(key, value, fOverwrite)) {
            return false;
        }
        m_database.IncrementUpdateCounter();
        if (m_database.nUpdateCounter % 1000 == 0) {
            m_batch->Flush();
        }
        return true;
    }

    template <typename K>
    bool EraseIC(const K& key)
    {
        if (!m_batch->Erase(key)) {
            return false;
        }
        m_database.IncrementUpdateCounter();
        if (m_database.nUpdateCounter % 1000 == 0) {
            m_batch->Flush();
        }
        return true;
    }

public:
    explicit WalletBatch(WalletDatabase &database, bool _fFlushOnClose = true) :
        m_batch(database.MakeBatch(_fFlushOnClose)),
        m_database(database)
    {
    }
    WalletBatch(const WalletBatch&) = delete;
    WalletBatch& operator=(const WalletBatch&) = delete;

    bool WriteName(const std::string& strAddress, const std::string& strName);
    bool EraseName(const std::string& strAddress);

    bool WritePurpose(const std::string& strAddress, const std::string& purpose);
    bool ErasePurpose(const std::string& strAddress);

    bool WriteTx(const CWalletTx& wtx);
    bool EraseTx(uint256 hash);

    bool WriteKeyMetadata(const CKeyMetadata& meta, const CPubKey& pubkey, const bool overwrite);
    bool WriteKey(const CPubKey& vchPubKey, const CPrivKey& vchPrivKey, const CKeyMetadata &keyMeta);
    bool WriteCryptedKey(const CPubKey& vchPubKey, const std::vector<unsigned char>& vchCryptedSecret, const CKeyMetadata &keyMeta);
    bool WriteMasterKey(unsigned int nID, const CMasterKey& kMasterKey);

    bool WriteCScript(const uint160& hash, const CScript& redeemScript);

    bool WriteWatchOnly(const CScript &script, const CKeyMetadata &keymeta);
    bool EraseWatchOnly(const CScript &script);

    bool WriteBestBlock(const CBlockLocator& locator);
    bool ReadBestBlock(CBlockLocator& locator);

    bool WriteOrderPosNext(int64_t nOrderPosNext);

    bool ReadPool(int64_t nPool, CKeyPool& keypool);
    bool WritePool(int64_t nPool, const CKeyPool& keypool);
    bool ErasePool(int64_t nPool);

    bool WriteMinVersion(int nVersion);

    bool ReadCoinJoinSalt(uint256& salt, bool fLegacy = false);
    bool WriteCoinJoinSalt(const uint256& salt);

    /** Outpoints of successfully mixed inputs which are locked until the transaction
     *  spending them is observed, mapped to the time each was recorded. Stored as one
     *  record because the set is small and always rewritten as a whole. Has() tells a
     *  missing record apart from one Read() could not read or deserialize. */
    bool HasCoinJoinPendingObs();
    bool ReadCoinJoinPendingObs(std::map<COutPoint, int64_t>& pending_obs);
    bool WriteCoinJoinPendingObs(const std::map<COutPoint, int64_t>& pending_obs);

    /** Write a CGovernanceObject to the database */
    bool WriteGovernanceObject(const Governance::Object& obj);

    //! Generic per-wallet key/value records used by Dash Platform
    //! integration (flow state, identity metadata). Opaque to the wallet.
    // Durable write-once authorization journal. Never overwrite or prune
    // an assignment merely because the active chain tip changed.
    bool ReserveAdVerifierDecision(const uint256& slot, const uint256& commitment)
    {
        if (slot.IsNull() || commitment.IsNull() || HasActiveTxn()) return false;
        const auto key = std::make_pair(std::string{"adverifierdecisionv1"}, slot);
        uint256 previous;
        if (m_batch->Read(key, previous)) return previous == commitment;
        if (m_batch->Exists(key)) return false;
        if (!TxnBegin()) return false;
        if (!WriteIC(key, commitment, false)) {
            TxnAbort();
            return false;
        }
        return TxnCommit();
    }

    bool ReadAdDisputeEncryptionKey(const uint256& slot,
        std::pair<std::array<uint8_t, 32>, std::vector<unsigned char>>& record, bool& exists)
    {
        const auto key = std::make_pair(std::string{"addisputekeyv1"}, slot);
        exists = m_batch->Exists(key);
        return !exists || (m_batch->Read(key, record) && record.second.size() == 48);
    }

    bool WriteAdDisputeEncryptionKey(const uint256& slot,
        const std::pair<std::array<uint8_t, 32>, std::vector<unsigned char>>& record)
    {
        if (slot.IsNull() || record.second.size() != 48 || HasActiveTxn()) return false;
        const auto key = std::make_pair(std::string{"addisputekeyv1"}, slot);
        if (m_batch->Exists(key) || !TxnBegin()) return false;
        if (!WriteIC(key, record, false)) { TxnAbort(); return false; }
        return TxnCommit();
    }

    bool ReadAdVerifierDecision(const uint256& slot, uint256& decision)
    {
        const auto key = std::make_pair(std::string{"adverifierdecisionv1"}, slot);
        decision.SetNull();
        if (!m_batch->Exists(key)) return true;
        return m_batch->Read(key, decision) && !decision.IsNull();
    }

    // Commit the round transition and irreversible final decision together.
    template <typename State, typename Transition>
    bool FinalizeAdPoADRound(const uint256& slot, const uint256& commitment, Transition&& transition)
    {
        if (slot.IsNull() || commitment.IsNull() || HasActiveTxn()) return false;
        const auto key = std::make_pair(std::string{"adpoadroundv1"}, slot);
        const auto decision_key = std::make_pair(std::string{"adverifierdecisionv1"}, slot);
        State state;
        const bool exists = m_batch->Exists(key);
        if (exists && (!m_batch->Read(key, state) || !state.ValidShape())) return false;
        uint256 previous;
        if (!ReadAdVerifierDecision(slot, previous) ||
            (!previous.IsNull() && previous != commitment)) return false;
        if (!transition(state) || !state.ValidShape() || !TxnBegin()) return false;
        if (!WriteIC(key, state, exists) ||
            (previous.IsNull() && !WriteIC(decision_key, commitment, false))) {
            TxnAbort();
            return false;
        }
        return TxnCommit();
    }

    template <typename State>
    bool ReadAdPoADRound(const uint256& slot, State& state)
    {
        if (slot.IsNull()) return false;
        const auto key = std::make_pair(std::string{"adpoadroundv1"}, slot);
        state = State{};
        return !m_batch->Exists(key) || (m_batch->Read(key, state) && state.ValidShape());
    }

    // Round state is updated atomically under cs_wallet. A missing record
    // is distinguishable from an unreadable existing record.
    template <typename State, typename Transition>
    bool UpdateAdPoADRound(const uint256& slot, Transition&& transition)
    {
        if (slot.IsNull() || HasActiveTxn()) return false;
        const auto key = std::make_pair(std::string{"adpoadroundv1"}, slot);
        State state;
        const bool exists = m_batch->Exists(key);
        if (exists && (!m_batch->Read(key, state) || !state.ValidShape())) return false;
        if (!transition(state) || !state.ValidShape()) return false;
        if (!TxnBegin()) return false;
        if (!WriteIC(key, state, exists)) {
            TxnAbort();
            return false;
        }
        return TxnCommit();
    }

    // Call under cs_wallet. The lifetime reservation is keyed by genesis,
    // not the wallet filename, and moves with the wallet database.
    bool HasAdSettlementBudget(const uint256& genesis)
    {
        return m_batch->Exists(std::make_pair(std::string{"adsettlementbudgetv1"}, genesis));
    }

    bool ReadAdSettlementBudget(const uint256& genesis, int64_t& total)
    {
        return m_batch->Read(std::make_pair(std::string{"adsettlementbudgetv1"}, genesis), total);
    }

    bool WriteAdSettlementBudget(const uint256& genesis, int64_t total)
    {
        if (genesis.IsNull() || total < 0 || HasActiveTxn()) return false;
        int64_t previous{0};
        const bool exists = HasAdSettlementBudget(genesis);
        if (exists && (!ReadAdSettlementBudget(genesis, previous) || previous < 0 ||
            total < previous)) return false;
        if (!TxnBegin()) return false;
        if (!WriteIC(std::make_pair(std::string{"adsettlementbudgetv1"}, genesis), total, exists)) {
            TxnAbort();
            return false;
        }
        return TxnCommit();
    }

    // Independent lifetime budget for third-party verifier penalties.
    // Call under cs_wallet; never decrease the durable reservation total.
    bool HasAdPenaltyBudget(const uint256& genesis)
    {
        return m_batch->Exists(std::make_pair(std::string{"adpenaltybudgetv1"}, genesis));
    }

    bool ReadAdPenaltyBudget(const uint256& genesis, int64_t& total)
    {
        return m_batch->Read(std::make_pair(std::string{"adpenaltybudgetv1"}, genesis), total);
    }

    bool WriteAdPenaltyBudget(const uint256& genesis, int64_t total)
    {
        if (genesis.IsNull() || total < 0 || HasActiveTxn()) return false;
        int64_t previous{0};
        const bool exists = HasAdPenaltyBudget(genesis);
        if (exists && (!ReadAdPenaltyBudget(genesis, previous) || previous < 0 ||
            total < previous)) return false;
        if (!TxnBegin()) return false;
        if (!WriteIC(std::make_pair(std::string{"adpenaltybudgetv1"}, genesis), total, exists)) {
            TxnAbort();
            return false;
        }
        if (!TxnCommit()) return false;
        return true;
    }

    // Atomically record a reservation by exact signed transaction ID and
    // advance the independent lifetime budget. Replays of the same signed
    // transaction do not consume a second allowance. Call under cs_wallet.
    bool HasAdTransactionFeeReceipt(const uint256& genesis, const uint256& txid,
        bool penalty, int64_t fee)
    {
        int64_t saved{0};
        return fee > 0 && m_batch->Read(std::make_pair(std::string{penalty ?
            "adpenaltyfeev1" : "adsettlementfeev1"}, std::make_pair(genesis, txid)), saved) &&
            saved == fee;
    }

    struct AdBidExposureEntry {
        uint256 opportunity;
        uint256 award;
        int64_t price{0};
        uint32_t release_height{0};
        SERIALIZE_METHODS(AdBidExposureEntry, obj) {
            READWRITE(obj.opportunity, obj.award, obj.price, obj.release_height);
        }
    };
    // The original cumulative budget remains the default. Recycling is an
    // explicit, durable mode: legacy charges without a journal stay charged.
    bool ReconcileAdBidExposure(const uint256& genesis, const uint256& campaign,
        uint32_t height, const std::function<bool(const uint256&)>& awarded)
    {
        const auto scope = std::make_pair(genesis, campaign);
        const auto journal = std::make_pair(std::string{"adbidpendingv2"}, scope);
        const auto budget = std::make_pair(std::string{"adbidexposurev1"}, scope);
        if (!m_batch->Exists(journal)) return true;
        std::vector<AdBidExposureEntry> entries;
        int64_t total{0};
        if (HasActiveTxn() || !m_batch->Read(journal, entries) || entries.size() > 4096 ||
            !m_batch->Read(budget, total) || total < 0) return false;
        int64_t remaining = total;
        std::vector<AdBidExposureEntry> keep;
        std::set<uint256> seen;
        for (const auto& entry : entries) {
            if (entry.opportunity.IsNull() || entry.award.IsNull() ||
                !entry.release_height || entry.price <= 0 || entry.price > remaining ||
                !seen.insert(entry.opportunity).second) return false;
            remaining -= entry.price;
            if (height < entry.release_height) keep.push_back(entry);
            else if (!awarded(entry.award)) total -= entry.price;
        }
        if (keep.size() == entries.size()) return true;
        if (!TxnBegin()) return false;
        if (!WriteIC(journal, keep, true) || !WriteIC(budget, total, true)) {
            TxnAbort(); return false;
        }
        return TxnCommit();
    }

    // Persist the publisher's latest signed request before releasing it.
    // Caller holds cs_wallet and validates consensus expiry before replacing.
    bool ReadAdRequestJournal(const uint256& genesis, const uint256& opportunity,
        std::vector<uint8_t>& payload)
    {
        payload.clear();
        if (genesis.IsNull() || opportunity.IsNull()) return false;
        const auto key = std::make_pair(std::string{"adrequestjournalv1"},
            std::make_pair(genesis, opportunity));
        if (!m_batch->Exists(key)) return true;
        return m_batch->Read(key, payload) && !payload.empty() && payload.size() <= 2048;
    }
    // Enumerate only the selected chain's journal prefix. The cursor token
    // is the last raw serialized opportunity key, not a numeric offset.
    bool ListAdRequestJournal(const uint256& genesis, const uint256& after,
        size_t limit, std::vector<std::pair<uint256, std::vector<uint8_t>>>& records,
        bool& more)
    {
        records.clear();
        more = false;
        if (genesis.IsNull() || !limit || limit > 256) return false;
        DataStream prefix{};
        prefix << std::string{"adrequestjournalv1"} << genesis;
        auto cursor = m_batch->GetNewPrefixCursor(prefix);
        if (!cursor) return false;
        try {
            while (true) {
                DataStream key{}, value{};
                const auto status = cursor->Next(key, value);
                if (status == DatabaseCursor::Status::DONE) return true;
                if (status != DatabaseCursor::Status::MORE) return false;
                std::string type;
                uint256 chain, id;
                key >> type >> chain >> id;
                if (!key.empty() || type != "adrequestjournalv1" || chain != genesis || id.IsNull())
                    return false;
                if (!after.IsNull() && !std::lexicographical_compare(after.begin(), after.end(), id.begin(), id.end()))
                    continue;
                if (records.size() == limit) { more = true; return true; }
                const auto size = ReadCompactSize(value);
                if (!size || size > 2048 || size != value.size()) return false;
                std::vector<uint8_t> payload(static_cast<size_t>(size));
                value.read(Span<std::byte>{reinterpret_cast<std::byte*>(payload.data()), payload.size()});
                records.emplace_back(id, std::move(payload));
            }
        } catch (const std::exception&) { return false; }
    }
    // Durable, unsigned failover suggestions. These are not authorizations.
    bool ReadAdFailoverSuggestion(const uint256& genesis, const uint256& award,
        std::vector<uint8_t>& payload)
    {
        payload.clear();
        const auto key = std::make_pair(std::string{"adfailoversuggestionv1"}, std::make_pair(genesis, award));
        return !m_batch->Exists(key) || (m_batch->Read(key, payload) && payload.size() == 64);
    }
    bool WriteAdFailoverSuggestion(const uint256& genesis, const uint256& award,
        const std::vector<uint8_t>& payload)
    {
        if (genesis.IsNull() || award.IsNull() || payload.size() != 64 || HasActiveTxn()) return false;
        std::vector<uint8_t> previous;
        if (!ReadAdFailoverSuggestion(genesis, award, previous)) return false;
        if (previous == payload) return true;
        return WriteIC(std::make_pair(std::string{"adfailoversuggestionv1"}, std::make_pair(genesis, award)),
            payload, !previous.empty());
    }
    bool WriteAdRequestJournal(const uint256& genesis, const uint256& opportunity,
        const std::vector<uint8_t>& expected, const std::vector<uint8_t>& payload)
    {
        if (payload.empty() || payload.size() > 2048 || HasActiveTxn()) return false;
        std::vector<uint8_t> current;
        if (!ReadAdRequestJournal(genesis, opportunity, current) || current != expected) return false;
        if (current == payload) return true;
        const auto key = std::make_pair(std::string{"adrequestjournalv1"},
            std::make_pair(genesis, opportunity));
        if (!TxnBegin()) return false;
        if (!WriteIC(key, payload, !current.empty())) {
            TxnAbort(); return false;
        }
        return TxnCommit();
    }

    // Read the exact previous decision before recomputing a competitive
    // bid on retry. Corrupt records must not be interpreted as missing.
    bool ReadAdBidDecision(const uint256& genesis, const uint256& campaign,
        const uint256& opportunity, std::optional<std::pair<uint256, int64_t>>& decision)
    {
        decision.reset();
        const auto key = std::make_pair(std::string{"adbiddecisionv1"},
            std::make_pair(genesis, std::make_pair(campaign, opportunity)));
        if (!m_batch->Exists(key)) return true;
        std::pair<uint256, int64_t> saved;
        if (!m_batch->Read(key, saved) || saved.first.IsNull() || saved.second <= 0) return false;
        decision = saved;
        return true;
    }

    // Bid authorization remains immutable even after its exposure is released.
    bool ReserveAdBidExposure(const uint256& genesis, const uint256& campaign,
        const uint256& opportunity, const uint256& digest, int64_t price, int64_t limit,
        bool recycle = false, const uint256& award = uint256{}, uint32_t release_height = 0)
    {
        if (genesis.IsNull() || campaign.IsNull() || opportunity.IsNull() ||
            digest.IsNull() || price <= 0 || limit <= 0 || HasActiveTxn()) return false;
        const auto key = std::make_pair(std::string{"adbiddecisionv1"},
            std::make_pair(genesis, std::make_pair(campaign, opportunity)));
        const auto budget = std::make_pair(std::string{"adbidexposurev1"}, std::make_pair(genesis, campaign));
        int64_t total{0};
        const bool exists = m_batch->Exists(budget);
        if (exists && !m_batch->Read(budget, total)) return false;
        if (total < 0 || total > limit) return false;
        const auto journal = std::make_pair(std::string{"adbidpendingv2"}, std::make_pair(genesis, campaign));
        const bool tracked = m_batch->Exists(journal);
        if (tracked && !recycle) return false; // never reinterpret a recycled ledger as lifetime
        std::vector<AdBidExposureEntry> entries;
        if (tracked && (!m_batch->Read(journal, entries) || entries.size() > 4096)) return false;
        if (recycle && (award.IsNull() || !release_height)) return false;
        if (m_batch->Exists(key)) {
            std::pair<uint256, int64_t> saved;
            if (!exists || !m_batch->Read(key, saved) || saved.first != digest ||
                saved.second != price || price > total) return false;
            if (!recycle) return true;
            // A released or legacy decision must not be silently reactivated.
            for (const auto& entry : entries)
                if (entry.opportunity == opportunity)
                    return entry.price == price && entry.award == award;
            return false;
        }
        if (recycle) {
            if (entries.size() >= 4096) return false;
            entries.push_back({opportunity, award, price, release_height});
        }
        if (price > limit - total || !TxnBegin()) return false;
        if (!WriteIC(key, std::make_pair(digest, price), false) ||
            !WriteIC(budget, total + price, exists) ||
            (recycle && !WriteIC(journal, entries, tracked))) {
            TxnAbort();
            return false;
        }
        return TxnCommit();
    }

    // One local authorization per opportunity, role and signer. Persist
    // before releasing any signature, including across wallet restarts.
    bool RecordAdAwardDecision(const uint256& genesis, const uint256& opportunity,
        const uint160& signer, uint8_t role, const uint256& commitment)
    {
        if (genesis.IsNull() || opportunity.IsNull() || signer.IsNull() ||
            commitment.IsNull() || (role != 1 && role != 2) || HasActiveTxn()) return false;
        const auto key = std::make_pair(std::string{"adawarddecisionv1"},
            std::make_pair(genesis, std::make_pair(opportunity, std::make_pair(signer, role))));
        if (m_batch->Exists(key)) {
            uint256 saved;
            return m_batch->Read(key, saved) && saved == commitment;
        }
        if (!TxnBegin()) return false;
        if (!WriteIC(key, commitment, false)) { TxnAbort(); return false; }
        return TxnCommit();
    }

    // Persist the exact signed delegation before relay; retries must reuse
    // the same anchor and time window rather than sign competing replacements.
    bool ReadAdDelegationDecision(const uint256& genesis, const uint256& award,
        const uint160& signer, uint8_t role, std::vector<uint8_t>& payload)
    {
        payload.clear();
        const auto key = std::make_pair(std::string{"addelegationdecisionv1"},
            std::make_pair(genesis, std::make_pair(award, std::make_pair(signer, role))));
        return !m_batch->Exists(key) || (m_batch->Read(key, payload) && !payload.empty() && payload.size() <= 512);
    }
    bool RecordAdDelegationDecision(const uint256& genesis, const uint256& award,
        const uint160& signer, uint8_t role, const std::vector<uint8_t>& payload)
    {
        if (genesis.IsNull() || award.IsNull() || signer.IsNull() ||
            (role != 1 && role != 2) || payload.empty() || payload.size() > 512 || HasActiveTxn()) return false;
        std::vector<uint8_t> saved;
        if (!ReadAdDelegationDecision(genesis, award, signer, role, saved)) return false;
        if (!saved.empty()) return saved == payload;
        const auto key = std::make_pair(std::string{"addelegationdecisionv1"},
            std::make_pair(genesis, std::make_pair(award, std::make_pair(signer, role))));
        if (!TxnBegin()) return false;
        if (!WriteIC(key, payload, false)) { TxnAbort(); return false; }
        return TxnCommit();
    }

    // Award funding is independent of settlement and penalty budgets.
    // A saved transaction is immutable for the opportunity; no replacement
    // can silently reserve additional fees after a crash.
    // Campaign principal is not an award fee. Reserve the entire funded
    // registration and its fee atomically before admission.
    // Bind one exact rotation transaction to each node update sequence.
    // A failed admission never releases an already authorized fee.
    bool ReadAdKeyRotation(const uint256& genesis, const uint256& node, uint32_t sequence,
        std::pair<int64_t, CMutableTransaction>& saved, bool& exists)
    {
        const auto key = std::make_pair(std::string{"adkeyrotationv1"},
            std::make_pair(genesis, std::make_pair(node, sequence)));
        exists = m_batch->Exists(key);
        return !exists || m_batch->Read(key, saved);
    }
    bool ReserveAdKeyRotation(const uint256& genesis, const uint256& node, uint32_t sequence,
        const CTransaction& tx, int64_t fee, int64_t limit)
    {
        if (genesis.IsNull() || node.IsNull() || !sequence ||
            tx.nType != TRANSACTION_ADSCOIN_AD_NODE_UPDATE ||
            fee <= 0 || limit < fee || HasActiveTxn()) return false;
        const auto key = std::make_pair(std::string{"adkeyrotationv1"},
            std::make_pair(genesis, std::make_pair(node, sequence)));
        const auto budget = std::make_pair(std::string{"adkeyrotationfeesv1"}, genesis);
        int64_t total{0};
        const bool exists = m_batch->Exists(budget);
        if (exists && !m_batch->Read(budget, total)) return false;
        if (total < 0 || total > limit) return false;
        if (m_batch->Exists(key)) {
            std::pair<int64_t, CMutableTransaction> saved;
            return m_batch->Read(key, saved) && saved.first == fee &&
                CTransaction{saved.second}.GetHash() == tx.GetHash();
        }
        if (fee > limit - total || !TxnBegin()) return false;
        if (!WriteIC(key, std::make_pair(fee, CMutableTransaction{tx}), false) ||
            !WriteIC(budget, total + fee, exists)) {
            TxnAbort();
            return false;
        }
        return TxnCommit();
    }

    bool ReadAutomaticAdRefund(const uint256& genesis, const uint256& campaign,
        std::pair<int64_t, CMutableTransaction>& saved, bool& exists)
    {
        const auto key = std::make_pair(std::string{"adcampaignrefundv1"}, std::make_pair(genesis, campaign));
        exists = m_batch->Exists(key);
        return !exists || m_batch->Read(key, saved);
    }
    bool ReserveAutomaticAdRefund(const uint256& genesis, const uint256& campaign,
        const CTransaction& tx, int64_t fee, int64_t limit)
    {
        if (genesis.IsNull() || campaign.IsNull() || tx.nType != TRANSACTION_ADSCOIN_AD_REFUND ||
            fee <= 0 || limit < fee || HasActiveTxn()) return false;
        const auto key = std::make_pair(std::string{"adcampaignrefundv1"}, std::make_pair(genesis, campaign));
        const auto budget = std::make_pair(std::string{"adcampaignfeesv1"}, genesis);
        if (m_batch->Exists(key)) {
            std::pair<int64_t, CMutableTransaction> saved;
            return m_batch->Read(key, saved) && saved.first == fee &&
                CTransaction{saved.second}.GetHash() == tx.GetHash();
        }
        int64_t total{0};
        const bool exists = m_batch->Exists(budget);
        if (exists && !m_batch->Read(budget, total)) return false;
        if (total < 0 || total > limit - fee || !TxnBegin()) return false;
        if (!WriteIC(key, std::make_pair(fee, CMutableTransaction{tx}), false) ||
            !WriteIC(budget, total + fee, exists)) {
            TxnAbort();
            return false;
        }
        return TxnCommit();
    }

    bool ReadAutomaticAdCampaign(const uint256& genesis, const uint256& plan,
        std::pair<int64_t, CMutableTransaction>& saved, bool& exists)
    {
        const auto key = std::make_pair(std::string{"adcampaignfundedv1"}, std::make_pair(genesis, plan));
        exists = m_batch->Exists(key);
        return !exists || m_batch->Read(key, saved);
    }
    bool ReserveAutomaticAdCampaign(const uint256& genesis, const uint256& plan,
        const CTransaction& tx, int64_t principal, int64_t fee,
        int64_t principal_limit, int64_t fee_limit)
    {
        if (genesis.IsNull() || plan.IsNull() || tx.nType != TRANSACTION_ADSCOIN_AD_CAMPAIGN ||
            principal <= 0 || fee <= 0 || principal > principal_limit || fee > fee_limit ||
            HasActiveTxn()) return false;
        const auto key = std::make_pair(std::string{"adcampaignfundedv1"}, std::make_pair(genesis, plan));
        if (m_batch->Exists(key)) {
            std::pair<int64_t, CMutableTransaction> saved;
            return m_batch->Read(key, saved) && saved.first == fee &&
                CTransaction{saved.second}.GetHash() == tx.GetHash();
        }
        const auto principal_key = std::make_pair(std::string{"adcampaignprincipalv1"}, genesis);
        const auto fee_key = std::make_pair(std::string{"adcampaignfeesv1"}, genesis);
        int64_t total_principal{0}, total_fee{0};
        const bool has_principal = m_batch->Exists(principal_key), has_fee = m_batch->Exists(fee_key);
        if ((has_principal && !m_batch->Read(principal_key, total_principal)) ||
            (has_fee && !m_batch->Read(fee_key, total_fee))) return false;
        if (total_principal < 0 || total_fee < 0 ||
            total_principal > principal_limit - principal || total_fee > fee_limit - fee ||
            !TxnBegin()) return false;
        if (!WriteIC(key, std::make_pair(fee, CMutableTransaction{tx}), false) ||
            !WriteIC(principal_key, total_principal + principal, has_principal) ||
            !WriteIC(fee_key, total_fee + fee, has_fee)) {
            TxnAbort();
            return false;
        }
        return TxnCommit();
    }

    bool HasFundedAdAward(const uint256& genesis, const uint256& opportunity) {
        return m_batch->Exists(std::make_pair(std::string{"adawardsignedv1"}, std::make_pair(genesis, opportunity)));
    }
    bool ReadFundedAdAward(const uint256& genesis, const uint256& opportunity,
        std::pair<int64_t, CMutableTransaction>& saved) {
        return m_batch->Read(std::make_pair(std::string{"adawardsignedv1"}, std::make_pair(genesis, opportunity)), saved);
    }
    bool ReserveAdAwardFee(const uint256& genesis, const uint256& opportunity,
        const CTransaction& tx, int64_t fee, int64_t limit) {
        if (genesis.IsNull() || opportunity.IsNull() || fee <= 0 || limit <= 0 ||
            HasActiveTxn()) return false;
        const auto key = std::make_pair(std::string{"adawardsignedv1"}, std::make_pair(genesis, opportunity));
        const auto budget = std::make_pair(std::string{"adawardbudgetv1"}, genesis);
        if (m_batch->Exists(key)) {
            std::pair<int64_t, CMutableTransaction> saved;
            return m_batch->Read(key, saved) && saved.first == fee &&
                CTransaction{saved.second}.GetHash() == tx.GetHash();
        }
        int64_t total{0};
        const bool exists = m_batch->Exists(budget);
        if (exists && !m_batch->Read(budget, total)) return false;
        if (total < 0 || total > limit || fee > limit - total || !TxnBegin()) return false;
        if (!WriteIC(key, std::make_pair(fee, CMutableTransaction{tx}), false) ||
            !WriteIC(budget, total + fee, exists)) {
            TxnAbort();
            return false;
        }
        return TxnCommit();
    }

    bool HasFundedAdResolution(const uint256& genesis, const uint256& opportunity) {
        return m_batch->Exists(std::make_pair(std::string{"adresolutionsignedv1"}, std::make_pair(genesis, opportunity)));
    }
    bool ReadFundedAdResolution(const uint256& genesis, const uint256& opportunity,
        std::pair<int64_t, CMutableTransaction>& saved) {
        return m_batch->Read(std::make_pair(std::string{"adresolutionsignedv1"}, std::make_pair(genesis, opportunity)), saved);
    }
    bool ReserveAdResolutionFee(const uint256& genesis, const uint256& opportunity,
        const CTransaction& tx, int64_t fee, int64_t limit) {
        if (genesis.IsNull() || opportunity.IsNull() || fee <= 0 || limit <= 0 ||
            HasActiveTxn()) return false;
        const auto key = std::make_pair(std::string{"adresolutionsignedv1"}, std::make_pair(genesis, opportunity));
        const auto budget = std::make_pair(std::string{"adresolutionbudgetv1"}, genesis);
        if (m_batch->Exists(key)) {
            std::pair<int64_t, CMutableTransaction> saved;
            return m_batch->Read(key, saved) && saved.first == fee &&
                CTransaction{saved.second}.GetHash() == tx.GetHash();
        }
        int64_t total{0};
        const bool exists = m_batch->Exists(budget);
        if (exists && !m_batch->Read(budget, total)) return false;
        if (total < 0 || total > limit || fee > limit - total || !TxnBegin()) return false;
        if (!WriteIC(key, std::make_pair(fee, CMutableTransaction{tx}), false) ||
            !WriteIC(budget, total + fee, exists)) {
            TxnAbort();
            return false;
        }
        return TxnCommit();
    }

    // Delegations share the existing advertiser award fee budget.
    bool HasFundedAdDelegation(const uint256& genesis, const uint256& opportunity) {
        return m_batch->Exists(std::make_pair(std::string{"addelegationfundedv1"}, std::make_pair(genesis, opportunity)));
    }
    bool ReadFundedAdDelegation(const uint256& genesis, const uint256& opportunity,
        std::pair<int64_t, CMutableTransaction>& saved) {
        return m_batch->Read(std::make_pair(std::string{"addelegationfundedv1"}, std::make_pair(genesis, opportunity)), saved);
    }
    bool ReserveAdDelegationFee(const uint256& genesis, const uint256& opportunity,
        const CTransaction& tx, int64_t fee, int64_t limit) {
        if (genesis.IsNull() || opportunity.IsNull() || fee <= 0 || limit <= 0 || fee > limit ||
            tx.nType != TRANSACTION_ADSCOIN_AD_DELEGATION ||
            HasActiveTxn()) return false;
        const auto key = std::make_pair(std::string{"addelegationfundedv1"}, std::make_pair(genesis, opportunity));
        const auto budget = std::make_pair(std::string{"adawardbudgetv1"}, genesis);
        if (m_batch->Exists(key)) {
            std::pair<int64_t, CMutableTransaction> saved;
            return m_batch->Read(key, saved) && saved.first == fee &&
                CTransaction{saved.second}.GetHash() == tx.GetHash();
        }
        int64_t total{0};
        const bool exists = m_batch->Exists(budget);
        if (exists && !m_batch->Read(budget, total)) return false;
        if (total < 0 || total > limit || fee > limit - total || !TxnBegin()) return false;
        if (!WriteIC(key, std::make_pair(fee, CMutableTransaction{tx}), false) ||
            !WriteIC(budget, total + fee, exists)) {
            TxnAbort();
            return false;
        }
        return TxnCommit();
    }

    bool HasAdReservedTransaction(const uint256& genesis, const uint256& work, bool penalty)
    {
        return m_batch->Exists(std::make_pair(std::string{penalty ?
            "adpenaltysignedv1" : "adsettlementsignedv1"}, std::make_pair(genesis, work)));
    }

    // Remove only replay bytes. The lifetime budget and fee receipt must
    // survive compaction, including subsequent retries of the same txid.
    bool EraseAdReservedTransaction(const uint256& genesis, const uint256& work, bool penalty)
    {
        if (genesis.IsNull() || work.IsNull() || HasActiveTxn()) return false;
        const auto key = std::make_pair(std::string{penalty ?
            "adpenaltysignedv1" : "adsettlementsignedv1"}, std::make_pair(genesis, work));
        if (!m_batch->Exists(key)) return true;
        if (!TxnBegin()) return false;
        if (!EraseIC(key)) {
            TxnAbort();
            return false;
        }
        return TxnCommit();
    }

    bool ReadAdReservedTransaction(const uint256& genesis, const uint256& work,
        bool penalty, std::pair<int64_t, CMutableTransaction>& saved)
    {
        return m_batch->Read(std::make_pair(std::string{penalty ?
            "adpenaltysignedv1" : "adsettlementsignedv1"}, std::make_pair(genesis, work)), saved);
    }

    bool ReserveAdTransactionFee(const uint256& genesis, const uint256& work,
        const CTransaction& tx, bool penalty, int64_t fee, int64_t limit, int64_t& total)
    {
        const auto txid = tx.GetHash();
        if (genesis.IsNull() || work.IsNull() || txid.IsNull() || fee <= 0 || limit <= 0 ||
            total < 0 || HasActiveTxn()) return false;
        const auto budget_key = std::make_pair(std::string{penalty ?
            "adpenaltybudgetv1" : "adsettlementbudgetv1"}, genesis);
        const auto receipt_key = std::make_pair(std::string{penalty ?
            "adpenaltyfeev1" : "adsettlementfeev1"}, std::make_pair(genesis, txid));
        int64_t stored{0};
        if (!m_batch->Read(budget_key, stored) || stored < total || stored > limit)
            return false;
        const bool reserved = m_batch->Exists(receipt_key);
        if (reserved) {
            int64_t previous{0};
            if (!m_batch->Read(receipt_key, previous) || previous != fee ||
                previous > stored) return false;
        } else if (fee > limit - stored) return false;
        const auto signed_key = std::make_pair(std::string{penalty ?
            "adpenaltysignedv1" : "adsettlementsignedv1"}, std::make_pair(genesis, work));
        if (!TxnBegin()) return false;
        if ((!reserved && (!WriteIC(receipt_key, fee, false) ||
                !WriteIC(budget_key, stored + fee, true))) ||
            !WriteIC(signed_key, std::make_pair(fee, CMutableTransaction{tx}), true)) {
            TxnAbort();
            return false;
        }
        if (!TxnCommit()) return false;
        total = reserved ? stored : stored + fee;
        return true;
    }

    struct AdPenaltyHistoryRecord {
        uint256 node;
        uint256 evidence;
        uint256 txid;
        uint32_t confirmed_height{0};
        uint32_t failures{0};
        uint32_t delay{0};
        uint32_t last_height{0};
        SERIALIZE_METHODS(AdPenaltyHistoryRecord, obj) {
            READWRITE(obj.node, obj.evidence, obj.txid, obj.confirmed_height,
                obj.failures, obj.delay, obj.last_height);
        }
    };
    struct AdPenaltyHistory {
        uint8_t version{1};
        std::vector<AdPenaltyHistoryRecord> records;
        SERIALIZE_METHODS(AdPenaltyHistory, obj) {
            READWRITE(obj.version, LIMITED_VECTOR(obj.records, 4096));
        }
    };
    bool ReadAdPenaltyHistory(const uint256& genesis, AdPenaltyHistory& history)
    {
        const auto key = std::make_pair(std::string{"adpenaltyhistoryv1"}, genesis);
        if (!m_batch->Exists(key)) { history = {}; return true; }
        return m_batch->Read(key, history) && history.version == 1 && history.records.size() <= 4096;
    }
    bool WriteAdPenaltyHistory(const uint256& genesis, const AdPenaltyHistory& history)
    {
        if (genesis.IsNull() || history.version != 1 || history.records.size() > 4096 ||
            HasActiveTxn()) return false;
        if (!TxnBegin()) return false;
        if (!WriteIC(std::make_pair(std::string{"adpenaltyhistoryv1"}, genesis), history, true)) {
            TxnAbort();
            return false;
        }
        return TxnCommit();
    }

    bool WritePlatformData(const std::string& key, const std::vector<unsigned char>& value);
    bool ErasePlatformData(const std::string& key);

    bool WriteDescriptorKey(const uint256& desc_id, const CPubKey& pubkey, const CPrivKey& privkey, const SecureString& mnemonic, const SecureString& mnemonic_passphrase);
    bool WriteCryptedDescriptorKey(const uint256& desc_id, const CPubKey& pubkey, const std::vector<unsigned char>& secret, const std::vector<unsigned char>& crypted_mnemonic, const std::vector<unsigned char>& crypted_mnemonic_passphrase);
    bool WriteDescriptor(const uint256& desc_id, const WalletDescriptor& descriptor);
    bool WriteDescriptorDerivedCache(const CExtPubKey& xpub, const uint256& desc_id, uint32_t key_exp_index, uint32_t der_index);
    bool WriteDescriptorParentCache(const CExtPubKey& xpub, const uint256& desc_id, uint32_t key_exp_index);
    bool WriteDescriptorLastHardenedCache(const CExtPubKey& xpub, const uint256& desc_id, uint32_t key_exp_index);
    bool WriteDescriptorCacheItems(const uint256& desc_id, const DescriptorCache& cache);

    bool WriteLockedUTXO(const COutPoint& output);
    bool EraseLockedUTXO(const COutPoint& output);

    bool WriteAddressPreviouslySpent(const CTxDestination& dest, bool previously_spent);
    bool WriteAddressReceiveRequest(const CTxDestination& dest, const std::string& id, const std::string& receive_request);
    bool EraseAddressReceiveRequest(const CTxDestination& dest, const std::string& id);
    bool EraseAddressData(const CTxDestination& dest);

    bool WriteActiveScriptPubKeyMan(const uint256& id, bool internal);
    bool EraseActiveScriptPubKeyMan(bool internal);

    DBErrors LoadWallet(CWallet* pwallet);

    //! write the hdchain model (external chain child index counter)
    bool WriteHDChain(const CHDChain& chain);
    bool WriteHDPubKey(const CHDPubKey& hdPubKey, const CKeyMetadata& keyMeta);

    //! Delete records of the given types
    bool EraseRecords(const std::unordered_set<std::string>& types);

    bool WriteWalletFlags(const uint64_t flags);
    //! Begin a new transaction
    bool TxnBegin();
    //! Commit current transaction
    bool TxnCommit();
    //! Abort current transaction
    bool TxnAbort();
    bool HasActiveTxn() { return m_batch->HasActiveTxn(); }

    //! Registers db txn callback functions
    void RegisterTxnListener(const DbTxnListener& l);

private:
    std::unique_ptr<DatabaseBatch> m_batch;
    WalletDatabase& m_database;

    // External functions listening to the current db txn outcome.
    // Listeners are cleared at the end of the transaction.
    std::vector<DbTxnListener> m_txn_listeners;
};

/**
 * Executes the provided function 'func' within a database transaction context.
 *
 * This function ensures that all db modifications performed within 'func()' are
 * atomically committed to the db at the end of the process. And, in case of a
 * failure during execution, all performed changes are rolled back.
 *
 * @param database The db connection instance to perform the transaction on.
 * @param process_desc A description of the process being executed, used for logging purposes in the event of a failure.
 * @param func The function to be executed within the db txn context. It returns a boolean indicating whether to commit or roll back the txn.
 * @return true if the db txn executed successfully, false otherwise.
 */
bool RunWithinTxn(WalletDatabase& database, std::string_view process_desc, const std::function<bool(WalletBatch&)>& func);

//! Compacts BDB state so that wallet.dat is self-contained (if there are changes)
void MaybeCompactWalletDB(WalletContext& context);

bool LoadKey(CWallet* pwallet, DataStream& ssKey, DataStream& ssValue, std::string& strErr);
bool LoadCryptedKey(CWallet* pwallet, DataStream& ssKey, DataStream& ssValue, std::string& strErr);
bool LoadEncryptionKey(CWallet* pwallet, DataStream& ssKey, DataStream& ssValue, std::string& strErr);
bool LoadHDChain(CWallet* pwallet, DataStream& ssValue, std::string& strErr, bool crypted);
} // namespace wallet

#endif // BITCOIN_WALLET_WALLETDB_H
