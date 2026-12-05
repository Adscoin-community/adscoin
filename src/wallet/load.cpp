// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <common/args.h>
#include <wallet/load.h>
#include <wallet/rpc/util.h>
#include <rpc/util.h>
#include <node/context.h>
#include <node/transaction.h>
#include <net_processing.h>
#include <txmempool.h>
#include <adscoin/ad_settlement.h>
#include <adscoin/ad_campaign.h>
#include <adscoin/ad_refund.h>
#include <wallet/fees.h>
#include <policy/policy.h>
#include <adscoin/ad_terms.h>
#include <adscoin/ad_dispute.h>
#include <adscoin/ad_delegation_db.h>
#include <adscoin/ad_creative_store.h>
#include <adscoin/ad_poad_proposal.h>
#include <adscoin/ad_award_signing.h>
#include <adscoin/ad_peer_validation.h>
#include <protocol.h>
#include <util/time.h>
#include <adscoin/ad_exchange_heartbeat.h>
#include <adscoin/ad_delivery_heartbeat.h>
#include <adscoin/ad_delivery_signer.h>
#include <adscoin/ad_node_update.h>
#include <wallet/ad_transaction.h>
#include <key_io.h>
#include <validation.h>
#include <evo/evochainstate.h>
#include <chainparams.h>
#include <hash.h>
#include <streams.h>
#include <util/fs_helpers.h>
#include <random.h>
#include <util/moneystr.h>
#include <util/strencodings.h>
#include <algorithm>
#include <limits>
#include <map>
#include <set>
#include <functional>
#include <optional>

#include <coinjoin/client.h>
#include <coinjoin/options.h>
#include <net.h>
#include <interfaces/chain.h>
#include <interfaces/coinjoin.h>
#include <scheduler.h>
#include <util/check.h>
#include <util/fs.h>
#include <util/string.h>
#include <util/translation.h>
#include <wallet/context.h>
#include <wallet/spend.h>
#include <wallet/wallet.h>
#include <wallet/walletdb.h>

#include <univalue.h>

#include <system_error>

namespace wallet {
std::optional<uint256> TryAutomaticAdvertisingPenalty(const std::shared_ptr<CWallet>& wallet,
    node::NodeContext& node, const std::vector<uint8_t>& payload, CAmount max_fee,
    const std::function<bool(const CTransaction&, CAmount)>& reserve_fee);
bool TryAutomaticAdvertisingRecovery(CWallet& wallet, node::NodeContext& node,
    const uint256& id, const std::vector<uint8_t>& bytes,
    std::map<uint256, std::pair<uint32_t, std::chrono::steady_clock::time_point>>& deadlines);
bool TryAutomaticAdvertisingPrepare(CWallet& wallet, node::NodeContext& node,
    const uint256& id, const std::vector<uint8_t>& bytes);
bool TryAutomaticAdvertisingVote(CWallet& wallet, node::NodeContext& node,
    const uint256& id, const std::vector<uint8_t>& bytes);
std::optional<uint256> TryAutomaticAdvertisingSettlement(const std::shared_ptr<CWallet>& wallet,
    node::NodeContext& node, const std::vector<uint8_t>& payload, CAmount max_fee,
    const std::function<bool(const CTransaction&, CAmount)>& reserve_fee);

namespace {
// Both registration and bidding derive the same immutable campaign ID.
// Never derive an ID from a local clock or mutable wallet state.
struct AutomaticCampaignPlan {
    adscoin::AdCampaignRegistration registration;
    std::vector<uint8_t> terms;
};
static std::optional<AutomaticCampaignPlan> ParseAutomaticCampaignPlan(
    const std::string& raw, const uint256& genesis, const CKeyID& key)
{
    const auto first = raw.find(':');
    const auto second = first == std::string::npos ? first : raw.find(':', first + 1);
    if (second == std::string::npos || raw.find(':', second + 1) != std::string::npos ||
        first == 0 || first > 512 || first % 2 || !IsHex(raw.substr(0, first))) return std::nullopt;
    const auto principal = ParseMoney(raw.substr(first + 1, second - first - 1));
    const auto height_text = raw.substr(second + 1);
    if (!principal || !MoneyRange(*principal) || *principal <= 0 ||
        height_text.empty() || height_text.size() > 10 ||
        !std::all_of(height_text.begin(), height_text.end(), [](char c) { return c >= '0' && c <= '9'; }))
        return std::nullopt;
    const auto height = std::stoull(height_text);
    if (height == 0 || height > static_cast<uint64_t>(std::numeric_limits<int>::max())) return std::nullopt;
    AutomaticCampaignPlan plan;
    plan.terms = ParseHex(raw.substr(0, first));
    DataStream input{Span<const uint8_t>{plan.terms}};
    const auto terms = adscoin::DecodeAdPeerPayload<adscoin::AdCampaignTerms>(input, 256);
    if (!terms || !input.empty() || !terms->ValidShape()) return std::nullopt;
    auto& c = plan.registration.campaign;
    c.advertiser_key = key;
    c.terms_hash = terms->Commitment(genesis);
    c.verifier_policy_hash = adscoin::AdVerifierPolicyV1(genesis);
    c.budget = *principal;
    c.expiry_height = static_cast<uint32_t>(height);
    HashWriter nonce;
    nonce << std::string_view{"AdsCoin/Wallet/CampaignPlan/v1"} << genesis
          << c.advertiser_key << c.terms_hash << c.budget << c.expiry_height;
    c.nonce = nonce.GetHash();
    if (!c.ValidShape()) return std::nullopt;
    return plan;
}

// Expand a finite, explicitly authorized schedule. The initial ID is
// unchanged; successors are derived from the same immutable plan fields.
struct ScheduledCampaign {
    AutomaticCampaignPlan plan;
    std::optional<adscoin::AdCampaign> predecessor;
};
static std::optional<std::vector<ScheduledCampaign>> ExpandAutomaticCampaignPlans(
    const ArgsManager& args, const uint256& genesis, const CKeyID& key)
{
    uint64_t interval{0}, count{0};
    if (args.IsArgSet("-adcampaignrenew")) {
        const auto raw = args.GetArg("-adcampaignrenew", "");
        const auto split = raw.find(':');
        if (split == std::string::npos || raw.find(':', split + 1) != std::string::npos) return std::nullopt;
        const auto blocks = raw.substr(0, split), renewals = raw.substr(split + 1);
        const auto numeric = [](const std::string& value) {
            return !value.empty() && value.size() <= 10 &&
                std::all_of(value.begin(), value.end(), [](char c) { return c >= '0' && c <= '9'; });
        };
        if (!numeric(blocks) || !numeric(renewals)) return std::nullopt;
        interval = std::stoull(blocks);
        count = std::stoull(renewals);
        if (!interval || interval > static_cast<uint64_t>(std::numeric_limits<int>::max()) || !count || count > 63)
            return std::nullopt;
    }
    std::vector<ScheduledCampaign> result;
    std::set<uint256> seen;
    for (const auto& raw : args.GetArgs("-adcampaignplan")) {
        auto initial = ParseAutomaticCampaignPlan(raw, genesis, key);
        if (!initial) return std::nullopt;
        std::optional<adscoin::AdCampaign> predecessor;
        auto plan = *initial;
        for (uint64_t i = 0; i <= count; ++i) {
            auto& c = plan.registration.campaign;
            const uint64_t expiry = uint64_t{initial->registration.campaign.expiry_height} + i * interval;
            if (expiry > static_cast<uint64_t>(std::numeric_limits<int>::max())) return std::nullopt;
            c.expiry_height = static_cast<uint32_t>(expiry);
            HashWriter nonce;
            nonce << std::string_view{"AdsCoin/Wallet/CampaignPlan/v1"} << genesis
                  << c.advertiser_key << c.terms_hash << c.budget << c.expiry_height;
            c.nonce = nonce.GetHash();
            if (!c.ValidShape() || !seen.insert(c.Id(genesis)).second || result.size() >= 64)
                return std::nullopt;
            result.push_back({plan, predecessor});
            predecessor = c;
        }
    }
    return result;
}

// Only absence or a confirmed spent input permits constructing a different
// transaction. Temporary rejection, unreadable storage and policy changes
// must not trigger an additional funded attempt.
struct AdReplayResult {
    std::optional<uint256> txid;
    bool may_rebuild{false};
};

static AdReplayResult ReplayReservedAdTransaction(CWallet& wallet,
    node::NodeContext& node, const uint256& genesis, const uint256& work,
    bool penalty, const std::vector<uint8_t>& payload, CAmount max_fee)
{
    std::pair<int64_t, CMutableTransaction> saved;
    {
        LOCK(wallet.cs_wallet);
        WalletBatch batch(wallet.GetDatabase());
        if (!batch.HasAdReservedTransaction(genesis, work, penalty))
            return {std::nullopt, true};
        if (!batch.ReadAdReservedTransaction(genesis, work, penalty, saved))
            return {};
    }
    const auto& [fee, tx] = saved;
    if (fee <= 0 || fee > max_fee || tx.vExtraPayload != payload || tx.vin.size() != 2 ||
        tx.nType != (penalty ? TRANSACTION_ADSCOIN_AD_NODE_SLASH : TRANSACTION_ADSCOIN_AD_SETTLEMENT))
        return {};
    const auto signed_ref = MakeTransactionRef(tx);
    {
        LOCK(wallet.cs_wallet);
        WalletBatch batch(wallet.GetDatabase());
        if (!batch.HasAdTransactionFeeReceipt(genesis, signed_ref->GetHash(), penalty, fee))
            return {};
    }
    bilingual_str error;
    const auto result = node::BroadcastTransactionWithAdmission(node, signed_ref, error, fee, true, false,
        [&](CAmount actual_fee) {
            if (actual_fee != fee) return false;
            LOCK(wallet.cs_wallet);
            WalletBatch batch(wallet.GetDatabase());
            return batch.HasAdTransactionFeeReceipt(genesis, signed_ref->GetHash(), penalty, fee);
        });
    if (result == TransactionError::OK || result == TransactionError::ALREADY_IN_CHAIN)
        return {signed_ref->GetHash(), false};
    if (result == TransactionError::MISSING_INPUTS) {
        LOCK(cs_main);
        if (node.chainman->IsInitialBlockDownload()) return {};
        const auto& view = node.chainman->ActiveChainstate().CoinsTip();
        // Only replace when the ordinary fee input is no longer available
        // on the active chain, not merely spent by a mempool competitor.
        // The protected input must still exist; otherwise reconciliation
        // should determine whether this operation is already settled.
        if (!view.AccessCoin(tx.vin[0].prevout).IsSpent() &&
            view.AccessCoin(tx.vin[1].prevout).IsSpent())
            return {std::nullopt, true};
    }
    LogPrint(BCLog::NET, "Reserved advertising transaction replay deferred: %s\n", error.original);
    return {};
}

// Inspect the saved transaction itself, not only the last journal txid:
// a crash after reservation can leave a newer funded transaction in the DB.
static bool CompactReservedAdTransaction(CWallet& wallet, node::NodeContext& node,
    const uint256& genesis, const uint256& work, bool penalty)
{
    if (work.IsNull()) return true;
    LOCK(wallet.cs_wallet);
    WalletBatch batch(wallet.GetDatabase());
    if (!batch.HasAdReservedTransaction(genesis, work, penalty)) return true;
    std::pair<int64_t, CMutableTransaction> saved;
    if (!batch.ReadAdReservedTransaction(genesis, work, penalty, saved)) return false;
    if (node.mempool->get(CTransaction{saved.second}.GetHash())) return false;
    return batch.EraseAdReservedTransaction(genesis, work, penalty);
}

struct AdvertisingPenaltyWorker {
    using Clock = std::chrono::steady_clock;
    std::optional<std::pair<uint32_t, uint256>> cursor;
    std::map<uint256, Clock::time_point> deadlines;
    using History = WalletBatch::AdPenaltyHistory;
    using Record = WalletBatch::AdPenaltyHistoryRecord;
    bool loaded{false};

    static bool Save(CWallet& wallet, const uint256& genesis, const History& history)
    {
        LOCK(wallet.cs_wallet);
        WalletBatch batch(wallet.GetDatabase());
        return batch.WriteAdPenaltyHistory(genesis, history);
    }

    void Tick(WalletContext& context, const std::string& name, CAmount max_fee, CAmount budget)
    {
        auto* node = context.node_context;
        if (!node || !node->peerman || !node->chainman || !node->mempool) return;
        std::shared_ptr<CWallet> selected;
        for (const auto& wallet : GetWallets(context)) {
            if (wallet->GetName() == name) { selected = wallet; break; }
        }
        if (!selected || selected->IsLocked() || !selected->GetBroadcastTransactions() ||
            selected->IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS)) return;
        const auto genesis = Params().GetConsensus().hashGenesisBlock;
        int64_t total{0};
        History history;
        {
            LOCK(selected->cs_wallet);
            WalletBatch batch(selected->GetDatabase());
            if (batch.HasAdPenaltyBudget(genesis)) {
                if (!batch.ReadAdPenaltyBudget(genesis, total) || !MoneyRange(total)) return;
            } else if (!batch.WriteAdPenaltyBudget(genesis, 0)) return;
            if (!batch.ReadAdPenaltyHistory(genesis, history)) return;
        }
        const auto now = Clock::now();
        if (!loaded) {
            for (const auto& record : history.records)
                deadlines[record.node] = now + std::chrono::seconds{std::min(record.delay, 1920U)};
            loaded = true;
        }
        uint32_t height{0};
        bool dirty{false};
        {
            LOCK(cs_main);
            const auto* tip = node->chainman->ActiveChain().Tip();
            auto* evo = node->chainman->ActiveEvoIfLoaded();
            if (!tip || tip->nHeight < 0 || !evo || !evo->evodb) return;
            height = static_cast<uint32_t>(tip->nHeight);
            adscoin::AdChainState chain(*evo->evodb, genesis);
            if (!chain.IsAtTip(tip->GetBlockHash())) return;
            auto candidate = chain.Begin(*tip);
            for (auto& record : history.records) {
                const auto current = candidate->Nodes().Read(record.node);
                const auto confirmed = current && current->IsSlashed() ? current->slashed_height : 0;
                if (confirmed != record.confirmed_height ||
                    (confirmed && record.txid != current->slash_txid)) {
                    record.confirmed_height = confirmed;
                    if (confirmed) {
                        record.txid = current->slash_txid;
                        record.evidence = current->slash_evidence;
                    } else {
                        deadlines[record.node] = now;
                        record.delay = 0;
                    }
                    dirty = true;
                }
            }
        }
        // Retain recent records for reorg reconciliation and retry suppression.
        // A full journal must not permanently block new offences simply because
        // old attempts never confirmed. Keep any live mempool transaction and
        // never reclaim records while the chain is within the history horizon.
        {
            const auto& consensus = Params().GetConsensus();
            const auto depth = std::max<uint64_t>(consensus.adscoinAdHistoryDepth,
                consensus.adscoinAdChallengeBlocks);
            auto it = std::remove_if(history.records.begin(), history.records.end(), [&](const Record& record) {
                const auto reference_height = std::max(record.confirmed_height, record.last_height);
                if (depth == 0 || reference_height == 0 || height <= reference_height ||
                    uint64_t{height} - reference_height <= depth) return false;
                if (!record.txid.IsNull() && node->mempool->get(record.txid)) return false;
                if (!CompactReservedAdTransaction(*selected, *node, genesis, record.evidence, true))
                    return false;
                // Preserve old confirmed metadata until capacity pressure.
                if (record.confirmed_height && history.records.size() < 4096) return false;
                deadlines.erase(record.node);
                return true;
            });
            if (it != history.records.end()) { history.records.erase(it, history.records.end()); dirty = true; }
        }
        if (dirty && !Save(*selected, genesis, history)) return;
        if (total > budget) return;
        const auto evidence = node->peerman->ListAdvertisingEquivocationByDeadline(cursor, 32);
        if (!evidence) return;
        if (evidence->empty()) { cursor.reset(); return; }
        for (const auto& payload : *evidence) {
            adscoin::AdEquivocationProof proof;
            try {
                DataStream input{Span<const uint8_t>{payload}};
                input >> proof;
                if (!input.empty() || !proof.ValidShape()) continue;
            } catch (const std::exception&) { continue; }
            const auto id = proof.Id(genesis);
            cursor = std::make_pair(proof.slot.anchor_height, id);
            // Back off by accused node, not evidence pair: several proofs
            // can target the same locked bond.
            auto it = std::find_if(history.records.begin(), history.records.end(),
                [&](const Record& record) { return record.node == proof.slot.node_id; });
            if (it == history.records.end()) {
                if (history.records.size() >= 4096) continue;
                history.records.push_back(Record{proof.slot.node_id, id});
                it = std::prev(history.records.end());
            }
            auto& state = *it;
            if (state.confirmed_height || (!state.txid.IsNull() && node->mempool->get(state.txid)) ||
                now < deadlines[state.node]) continue;
            state.evidence = id;
            state.last_height = height;
            // Save intent before any funded attempt; failure must stop spending.
            state.delay = 60;
            if (!Save(*selected, genesis, history)) return;
            // Apply the durable intent's cooldown immediately, including
            // when a subsequent submission or history write fails.
            deadlines[state.node] = now + std::chrono::seconds{state.delay};
            const auto reserve = [&](const CTransaction& tx, CAmount fee) {
                if (fee <= 0 || fee > max_fee) return false;
                LOCK(selected->cs_wallet);
                WalletBatch batch(selected->GetDatabase());
                return batch.ReserveAdTransactionFee(genesis, id, tx, true, fee, budget, total);
            };
            const auto replay = ReplayReservedAdTransaction(*selected, *node, genesis, id, true, payload, max_fee);
            auto sent = replay.txid;
            if (!sent && replay.may_rebuild) sent = TryAutomaticAdvertisingPenalty(selected, *node, payload,
                max_fee, reserve);
            if (sent) {
                state.failures = 0;
                state.txid = *sent;
                state.delay = 600;
            } else {
                state.failures = std::min(state.failures + 1, 6U);
                state.delay = 30 * (1U << state.failures);
            }
            deadlines[state.node] = now + std::chrono::seconds{state.delay};
            if (!Save(*selected, genesis, history)) {
                // Keep the in-process cooldown even if the wallet journal
                // could not record the outcome. The fee reservation remains
                // charged conservatively, and the bond's mempool spend
                // prevents another transaction for the same collateral.
                LogPrintf("Automatic penalty history write failed\n");
            }
            return; // one funded attempt at most per scheduler tick
        }
    }
};

struct AdvertisingSettlementWorker {
    using Clock = std::chrono::steady_clock;
    std::optional<uint256> cursor;
    // Independent discovery cursor: a busy archived retry queue must not
    // pin discovery to the first 256 network certificates.
    std::optional<std::pair<uint64_t, uint256>> discovery_cursor;
    struct Retry {
        Clock::time_point next;
        unsigned failures{0};
        uint256 txid;
        uint256 claim;
        uint32_t confirmed_height{0};
        std::vector<uint8_t> payload;
    };
    std::map<uint256, Retry> retry;
    struct Record {
        uint256 commitment;
        uint256 txid;
        uint32_t failures{0};
        uint32_t delay{0};
        uint256 claim;
        uint32_t confirmed_height{0};
        std::vector<uint8_t> payload;
        SERIALIZE_METHODS(Record, obj) {
            READWRITE(obj.commitment, obj.txid, obj.failures, obj.delay, obj.claim, obj.confirmed_height,
                      LIMITED_VECTOR(obj.payload, adscoin::AdSettlement::MAX_WIRE_BYTES));
        }
    };
    struct LegacyRecordV1 {
        uint256 commitment;
        uint256 txid;
        uint32_t failures{0};
        uint32_t delay{0};
        SERIALIZE_METHODS(LegacyRecordV1, obj) {
            READWRITE(obj.commitment, obj.txid, obj.failures, obj.delay);
        }
    };
    struct LegacyRecordV2 {
        uint256 commitment;
        uint256 txid;
        uint32_t failures{0};
        uint32_t delay{0};
        uint256 claim;
        uint32_t confirmed_height{0};
        SERIALIZE_METHODS(LegacyRecordV2, obj) {
            READWRITE(obj.commitment, obj.txid, obj.failures, obj.delay,
                      obj.claim, obj.confirmed_height);
        }
    };
    static constexpr size_t MAX_HISTORY = 4096;
    struct Journal {
        uint8_t version{3};
        uint256 genesis;
        uint256 wallet;
        std::vector<Record> records;
        SERIALIZE_METHODS(Journal, obj) {
            READWRITE(obj.version, obj.genesis, obj.wallet, LIMITED_VECTOR(obj.records, MAX_HISTORY));
        }
    };
    bool loaded{false};
    bool journal_readable{true};
    bool dirty{false};
    bool budget_ready{false};
    CAmount reserved_total{0};

    static uint256 WalletId(const std::string& name)
    {
        HashWriter writer;
        writer << std::string_view{"AdsCoin/SettlementWorker/v1"} << name;
        return writer.GetHash();
    }

    struct Budget {
        uint8_t version{1};
        uint256 genesis;
        uint256 wallet;
        CAmount total{0};
        SERIALIZE_METHODS(Budget, obj) {
            READWRITE(obj.version, obj.genesis, obj.wallet, obj.total);
        }
    };

    static fs::path BudgetPath(WalletContext& context, const std::string& name)
    {
        return context.args->GetDataDirNet() /
            fs::u8path("adsettlement-budget-" + WalletId(name).GetHex() + ".dat");
    }

    bool LoadLegacyBudget(WalletContext& context, const std::string& name)
    {
        const auto path = BudgetPath(context, name);
        AutoFile file{fsbridge::fopen(path, "rb")};
        if (file.IsNull()) {
            std::error_code ec;
            if (fs::exists(path, ec) || ec) return false;
            // Do not recreate a missing ledger once initialized in this process.
            if (reserved_total != 0) return false;
            return true;
        }
        try {
            Budget budget;
            HashVerifier verifier{file};
            verifier >> budget;
            uint256 checksum;
            file >> checksum;
            if (checksum != verifier.GetHash() || std::fgetc(file.Get()) != EOF ||
                std::ferror(file.Get()) || budget.version != 1 ||
                budget.genesis != Params().GetConsensus().hashGenesisBlock ||
                budget.wallet != WalletId(name) || !MoneyRange(budget.total) ||
                budget.total < reserved_total) return false;
            reserved_total = budget.total;
            return true;
        } catch (const std::exception&) { return false; }
    }

    bool LoadBudget(WalletContext& context, CWallet& wallet, const std::string& name)
    {
        const auto genesis = Params().GetConsensus().hashGenesisBlock;
        // Read the legacy file before acquiring the wallet lock. If a legacy
        // ledger exists but is corrupt, do not initialize a fresh counter.
        const bool legacy_ok = LoadLegacyBudget(context, name);
        LOCK(wallet.cs_wallet);
        WalletBatch batch(wallet.GetDatabase());
        int64_t stored{0};
        if (batch.HasAdSettlementBudget(genesis)) {
            if (!batch.ReadAdSettlementBudget(genesis, stored) || !MoneyRange(stored)) return false;
            // The database survives a missing legacy file and a wallet rename.
            reserved_total = std::max<CAmount>(reserved_total, stored);
            if (reserved_total != stored && !batch.WriteAdSettlementBudget(genesis, reserved_total)) return false;
            return true;
        }
        if (!legacy_ok || !MoneyRange(reserved_total)) return false;
        return batch.WriteAdSettlementBudget(genesis, reserved_total);
    }

    bool ReserveBudget(CWallet& wallet, const uint256& commitment, const CTransaction& tx, CAmount limit, CAmount fee)
    {
        LOCK(wallet.cs_wallet);
        WalletBatch batch(wallet.GetDatabase());
        return batch.ReserveAdTransactionFee(Params().GetConsensus().hashGenesisBlock,
            commitment, tx, false, fee, limit, reserved_total);
    }

    static fs::path JournalPath(WalletContext& context, const std::string& name)
    {
        return context.args->GetDataDirNet() /
            fs::u8path("adsettlement-" + WalletId(name).GetHex() + ".dat");
    }

    void Load(WalletContext& context, const std::string& name)
    {
        auto path = JournalPath(context, name);
        std::error_code ec;
        if (!fs::exists(path, ec) && !ec)
            path = context.args->GetDataDirNet() / "adsettlement.dat";
        AutoFile file{fsbridge::fopen(path, "rb")};
        if (file.IsNull()) {
            std::error_code missing_error;
            journal_readable = !fs::exists(path, missing_error) && !missing_error;
            loaded = true;
            return;
        }
        try {
            Journal journal;
            HashVerifier verifier{file};
            verifier >> journal.version >> journal.genesis >> journal.wallet;
            if (journal.version == 1) {
                std::vector<LegacyRecordV1> old;
                verifier >> LIMITED_VECTOR(old, 256);
                for (const auto& item : old)
                    journal.records.push_back(Record{item.commitment, item.txid,
                        item.failures, item.delay, {}, 0, {}});
            } else if (journal.version == 2) {
                std::vector<LegacyRecordV2> old;
                verifier >> LIMITED_VECTOR(old, MAX_HISTORY);
                for (const auto& item : old)
                    journal.records.push_back(Record{item.commitment, item.txid,
                        item.failures, item.delay, item.claim, item.confirmed_height, {}});
            } else if (journal.version == 3) {
                verifier >> LIMITED_VECTOR(journal.records, MAX_HISTORY);
            } else {
                throw std::runtime_error{"Unsupported settlement journal version"};
            }
            uint256 checksum;
            file >> checksum;
            if (checksum != verifier.GetHash() || std::fgetc(file.Get()) != EOF ||
                std::ferror(file.Get()) ||
                journal.genesis != Params().GetConsensus().hashGenesisBlock ||
                journal.wallet != WalletId(name))
                throw std::runtime_error{"Invalid settlement journal"};
            dirty = journal.version != 3 || path != JournalPath(context, name);
            const auto now = Clock::now();
            for (const auto& entry : journal.records) {
                if (entry.commitment.IsNull() || entry.failures > 6 || entry.delay > 1920) continue;
                retry.emplace(entry.commitment, Retry{now + std::chrono::seconds{entry.delay},
                    entry.failures, entry.txid, entry.claim, entry.confirmed_height, entry.payload});
            }
        } catch (const std::exception& e) {
            LogPrintf("Ignoring automatic settlement journal: %s\n", e.what());
            retry.clear();
            journal_readable = false;
        }
        loaded = true;
    }

    bool Save(WalletContext& context, const std::string& name)
    {
        Journal journal;
        journal.genesis = Params().GetConsensus().hashGenesisBlock;
        journal.wallet = WalletId(name);
        const auto now = Clock::now();
        for (const auto& [commitment, state] : retry) {
            const auto delay = std::chrono::duration_cast<std::chrono::seconds>(state.next - now).count();
            journal.records.push_back(Record{commitment, state.txid, state.failures,
                static_cast<uint32_t>(std::clamp<int64_t>(delay, 0, 1920)), state.claim, state.confirmed_height, state.payload});
        }
        const auto dir = context.args->GetDataDirNet();
        const auto tmp = dir / fs::u8path(strprintf("adsettlement.%016x.tmp", GetRand<uint64_t>()));
        AutoFile file{fsbridge::fopen(tmp, "wb")};
        if (file.IsNull()) return false;
        bool written{false};
        try {
            HashedSourceWriter writer{file};
            writer << journal;
            file << writer.GetHash();
            written = FileCommit(file.Get());
        } catch (const std::exception& e) {
            LogPrintf("Settlement journal write failed: %s\n", e.what());
        }
        const bool closed = file.fclose() == 0;
        if (written && closed && RenameOver(tmp, JournalPath(context, name))) return true;
        remove(tmp);
        return false;
    }

    void Tick(WalletContext& context, const std::string& name, CAmount max_fee, CAmount budget)
    {
        auto* node = context.node_context;
        if (!node || !node->peerman || !node->chainman || !node->mempool) return;
        std::shared_ptr<CWallet> selected;
        for (const auto& wallet : GetWallets(context)) {
            if (wallet->GetName() == name) { selected = wallet; break; }
        }
        if (!selected || selected->IsLocked() || !selected->GetBroadcastTransactions()) return;
        if (!budget_ready) {
            budget_ready = LoadBudget(context, *selected, name);
            if (!budget_ready) {
                LogPrintf("Automatic settlement paused: budget ledger unavailable\n");
                return;
            }
        }
        if (!loaded) Load(context, name);
        if (!journal_readable) return;
        auto page = node->peerman->ListAdvertisingPoADPayloadsByDeadline(discovery_cursor, 256);
        if (!page) return;
        if (page->empty() && discovery_cursor) {
            discovery_cursor.reset();
            page = node->peerman->ListAdvertisingPoADPayloadsByDeadline(std::nullopt, 256);
            if (!page) return;
        }
        // Keep the existing ID-based scheduling and cursor semantics while
        // transferring complete certificates in one bounded snapshot.
        auto ids = std::make_optional<std::vector<uint256>>();
        std::map<uint256, std::vector<uint8_t>> fetched;
        std::map<uint256, std::pair<uint64_t, uint256>> discovered_keys;
        for (auto& [key, payload] : *page) {
            ids->push_back(key.second);
            discovered_keys.emplace(key.second, key);
            fetched.emplace(key.second, std::move(payload));
        }
        // Advance discovery only as candidates are inspected below, not
        // merely because the network returned a page.
        const auto now = Clock::now();
        uint32_t compact_before{0};
        // The claim index is authoritative even after later settlements of
        // the same campaign. A missing claim after reorg is not confirmation.
        {
            LOCK(cs_main);
            const auto* tip = node->chainman->ActiveChain().Tip();
            auto* evo = node->chainman->ActiveEvoIfLoaded();
            if (!tip || !evo || !evo->evodb) return;
            adscoin::AdClaimDb claims(*evo->evodb);
            if (!claims.IsAtTip(tip->GetBlockHash())) return;
            const auto depth = Params().GetConsensus().adscoinAdHistoryDepth;
            if (depth > 0 && tip->nHeight > 0 && static_cast<uint32_t>(tip->nHeight) > depth)
                compact_before = static_cast<uint32_t>(tip->nHeight) - depth;
            try {
                for (auto& [commitment, state] : retry) {
                    if (state.claim.IsNull()) continue;
                    const auto record = claims.Read(state.claim);
                    const uint32_t height = record && record->batch == commitment ? record->height : 0;
                    if (height != state.confirmed_height) {
                        state.confirmed_height = height;
                        if (!height) state.next = now;
                        dirty = true;
                    }
                    if (height && state.txid != record->settlement) {
                        state.txid = record->settlement;
                        dirty = true;
                    }
                }
            } catch (const EvoDbInconsistencyError& e) {
                LogPrintf("Settlement claim reconciliation unavailable: %s\n", e.what());
                return;
            }
        }
        for (auto it = retry.begin(); it != retry.end();) {
            if (it->second.claim.IsNull() && it->second.payload.empty() &&
                (it->second.txid.IsNull() || !node->mempool->get(it->second.txid)) &&
                it->second.next <= now &&
                std::find(ids->begin(), ids->end(), it->first) == ids->end()) {
                it = retry.erase(it);
                dirty = true;
            } else ++it;
        }
        // Keep the full certificate for the consensus advertising history
        // window. Deeply confirmed entries retain claim and transaction IDs.
        for (auto& [commitment, state] : retry) {
            if (state.confirmed_height && state.confirmed_height <= compact_before &&
                !state.payload.empty() &&
                CompactReservedAdTransaction(*selected, *node,
                    Params().GetConsensus().hashGenesisBlock, commitment, false)) {
                std::vector<uint8_t>{}.swap(state.payload);
                dirty = true;
            }
        }
        // A certificate anchored outside the consensus history window cannot
        // settle on the current chain. Retain it until the anchor is beyond
        // that window, and never discard a transaction still in the mempool.
        // The independent lifetime fee ledger is not reduced by compaction.
        if (compact_before != 0) {
            for (auto it = retry.begin(); it != retry.end();) {
                const auto& state = it->second;
                if (state.confirmed_height || state.payload.empty() ||
                    (!state.txid.IsNull() && node->mempool->get(state.txid))) {
                    ++it;
                    continue;
                }
                bool expired{false};
                try {
                    DataStream stream{Span<const uint8_t>{state.payload}};
                    adscoin::AdSettlement settlement;
                    stream >> settlement;
                    expired = stream.empty() && settlement.ValidShape() &&
                        settlement.batch.Commitment(Params().GetConsensus().hashGenesisBlock) == it->first &&
                        settlement.batch.anchor_height < compact_before;
                } catch (const std::exception&) {
                    // An unreadable record is not evidence of expiry.
                }
                if (expired && CompactReservedAdTransaction(*selected, *node,
                    Params().GetConsensus().hashGenesisBlock, it->first, false)) {
                    it = retry.erase(it);
                    dirty = true;
                } else {
                    ++it;
                }
            }
        }
        // Only evict deeply confirmed metadata under capacity pressure.
        // Unresolved certificates within the history window remain retained.
        if (retry.size() >= MAX_HISTORY) {
            std::vector<std::pair<uint32_t, uint256>> old;
            for (const auto& [commitment, state] : retry) {
                if (state.confirmed_height && state.confirmed_height <= compact_before)
                    old.emplace_back(state.confirmed_height, commitment);
            }
            std::sort(old.begin(), old.end());
            for (const auto& [height, commitment] : old) {
                if (retry.size() < MAX_HISTORY - 256) break;
                if (!CompactReservedAdTransaction(*selected, *node,
                    Params().GetConsensus().hashGenesisBlock, commitment, false)) continue;
                retry.erase(commitment);
                dirty = true;
            }
        }
        // Preserve page order separately from archived retries. Discovery
        // advances only through a contiguous inspected prefix of this page.
        const auto discovered = *ids;
        size_t discovery_progress{0};
        std::set<uint256> inspected;
        // Include archived, no-longer-confirmed certificates even if the
        // network signing pool discarded them while they were confirmed.
        for (const auto& [commitment, state] : retry) {
            if (!state.confirmed_height && !state.payload.empty()) ids->push_back(commitment);
        }
        std::sort(ids->begin(), ids->end());
        ids->erase(std::unique(ids->begin(), ids->end()), ids->end());
        if (dirty) {
            if (!Save(context, name)) return;
            dirty = false;
        }
        if (ids->empty()) { cursor.reset(); return; }
        // Fetch network certificates outside cs_main. Archived certificates
        // already carry their payload, so do not fetch them again.
        std::map<uint256, adscoin::AdSettlement> decoded;
        for (const auto& commitment : *ids) {
            const auto known = retry.find(commitment);
            if (known != retry.end() && (known->second.confirmed_height ||
                now < known->second.next ||
                (!known->second.txid.IsNull() && node->mempool->get(known->second.txid)))) continue;
            const std::vector<uint8_t>* bytes = nullptr;
            if (known != retry.end() && !known->second.payload.empty()) {
                bytes = &known->second.payload;
            } else {
                const auto payload = fetched.find(commitment);
                if (payload == fetched.end()) continue;
                bytes = &payload->second;
            }
            try {
                DataStream stream{Span<const uint8_t>{*bytes}};
                adscoin::AdSettlement settlement;
                stream >> settlement;
                if (stream.empty() && settlement.ValidShape() && !settlement.events.empty() &&
                    settlement.batch.Commitment(Params().GetConsensus().hashGenesisBlock) == commitment)
                    decoded.emplace(commitment, std::move(settlement));
            } catch (const std::exception&) { continue; }
        }
        // Earliest last admissible block first. Campaign expiry is exclusive,
        // reservation expiry inclusive, and the anchor is checked against the
        // parent of the candidate block. Use wide arithmetic for the horizon.
        std::map<uint256, uint64_t> deadlines;
        {
            LOCK(cs_main);
            const auto* tip = node->chainman->ActiveChain().Tip();
            auto* evo = node->chainman->ActiveEvoIfLoaded();
            const auto& params = Params().GetConsensus();
            if (!tip || !evo || !evo->evodb || node->chainman->IsInitialBlockDownload()) return;
            const auto policy = adscoin::BuildAdConsensusPolicy(params, *tip);
            adscoin::AdChainState chain(*evo->evodb, params.hashGenesisBlock);
            if (!policy || !chain.IsAtTip(tip->GetBlockHash())) return;
            auto candidate = chain.Begin(*tip);
            for (const auto& [commitment, settlement] : decoded) {
                const auto campaign = candidate->Market().ReadCampaign(settlement.batch.campaign_id);
                if (!campaign || !campaign->IsOpen() || campaign->campaign.expiry_height == 0) continue;
                uint64_t deadline = std::min<uint64_t>(campaign->campaign.expiry_height - 1,
                    uint64_t{settlement.batch.anchor_height} + policy->epochs.max_history_depth + 1);
                bool available{true};
                for (const auto& event : settlement.events) {
                    const auto reservation = candidate->Market().ReadReservation(event.auction_id);
                    if (!reservation) { available = false; break; }
                    deadline = std::min<uint64_t>(deadline, reservation->expires_height);
                }
                if (available && deadline >= candidate->Height())
                    deadlines.emplace(commitment, deadline);
            }
        }
        // Rotate equal-deadline candidates using the existing cursor. The
        // discovery cursor remains independent of this local execution order.
        auto start = cursor ? std::upper_bound(ids->begin(), ids->end(), *cursor) : ids->begin();
        std::rotate(ids->begin(), start, ids->end());
        std::stable_sort(ids->begin(), ids->end(), [&](const uint256& a, const uint256& b) {
            const auto x = deadlines.find(a), y = deadlines.find(b);
            if (x == deadlines.end()) return false;
            if (y == deadlines.end()) return true;
            return x->second < y->second;
        });
        auto it = ids->begin();
        // Bound funded work per scheduler tick. Serial admission makes each
        // accepted transaction visible to subsequent fee-input selection.
        static constexpr size_t MAX_SETTLEMENT_ATTEMPTS_PER_TICK{4};
        size_t attempts{0};
        std::set<uint256> attempted_campaigns;
        for (size_t scanned = 0; scanned < ids->size(); ++scanned) {
            if (attempts >= MAX_SETTLEMENT_ATTEMPTS_PER_TICK ||
                !budget_ready || reserved_total > budget || selected->IsLocked() ||
                !selected->GetBroadcastTransactions()) break;
            const auto commitment = *it;
            cursor = commitment;
            if (++it == ids->end()) it = ids->begin();
            if (discovered_keys.count(commitment)) {
                inspected.insert(commitment);
                while (discovery_progress < discovered.size() &&
                    inspected.count(discovered[discovery_progress])) {
                    discovery_cursor = discovered_keys.at(discovered[discovery_progress++]);
                }
            }
            if (!deadlines.count(commitment)) continue;
            // Keep the journal bounded without silently dropping submitted history.
            if (!retry.count(commitment) && retry.size() >= MAX_HISTORY) {
                LogPrint(BCLog::NET, "Automatic settlement history full; refusing new entries\n");
                continue;
            }
            auto& state = retry[commitment];
            if (state.confirmed_height) continue;
            if (!state.txid.IsNull() && node->mempool->get(state.txid)) continue;
            if (now < state.next) continue;
            if (state.payload.empty()) {
                const auto cached = fetched.find(commitment);
                if (cached == fetched.end()) continue;
                const auto* payload = &cached->second;
                try {
                    DataStream stream{Span<const uint8_t>{*payload}};
                    adscoin::AdSettlement settlement;
                    stream >> settlement;
                    if (!stream.empty() || !settlement.ValidShape() || settlement.events.empty() ||
                        settlement.batch.Commitment(Params().GetConsensus().hashGenesisBlock) != commitment) continue;
                    {
                        LOCK(cs_main);
                        const auto* tip = node->chainman->ActiveChain().Tip();
                        auto* evo = node->chainman->ActiveEvoIfLoaded();
                        if (!tip || !evo || !evo->evodb) continue;
                        adscoin::AdChainState chain(*evo->evodb, Params().GetConsensus().hashGenesisBlock);
                        if (!chain.IsAtTip(tip->GetBlockHash())) continue;
                        auto candidate = chain.Begin(*tip);
                        const auto campaign = candidate->Market().ReadCampaign(settlement.batch.campaign_id);
                        if (!campaign) continue;
                        LOCK(selected->cs_wallet);
                        if (!(selected->IsMine(CTxDestination{PKHash(CKeyID{campaign->campaign.advertiser_key})}) & ISMINE_SPENDABLE)) {
                            state.next = now + std::chrono::minutes{10};
                            continue;
                        }
                    }
                    state.claim = settlement.events.front().ClaimKey(Params().GetConsensus().hashGenesisBlock);
                    state.payload = *payload;
                    // Persist before broadcasting so a crash cannot lose the claim reference.
                    if (!Save(context, name)) {
                        state.claim.SetNull();
                        state.payload.clear();
                        dirty = true;
                        return;
                    }
                } catch (const std::exception&) { continue; }
            }
            // Different commitments may spend the same campaign escrow.
            // Decode archived and newly acquired certificates identically
            // before permitting one attempt per campaign in this tick.
            uint256 campaign_id;
            try {
                DataStream stream{Span<const uint8_t>{state.payload}};
                adscoin::AdSettlement settlement;
                stream >> settlement;
                const auto& params = Params().GetConsensus();
                if (!stream.empty() || !settlement.ValidShape() ||
                    settlement.batch.Commitment(params.hashGenesisBlock) != commitment)
                    continue;
                campaign_id = settlement.batch.campaign_id;
                if (attempted_campaigns.count(campaign_id)) continue;
                // Check cheap chain and escrow constraints before consuming
                // a funded attempt. Archived certificates can outlive their
                // campaign, sequence or reservation after a reorganisation.
                LOCK(cs_main);
                const auto* tip = node->chainman->ActiveChain().Tip();
                auto* evo = node->chainman->ActiveEvoIfLoaded();
                if (!tip || !evo || !evo->evodb || node->chainman->IsInitialBlockDownload()) return;
                const auto policy = adscoin::BuildAdConsensusPolicy(params, *tip);
                adscoin::AdChainState chain(*evo->evodb, params.hashGenesisBlock);
                if (!policy || !chain.IsAtTip(tip->GetBlockHash())) return;
                auto candidate = chain.Begin(*tip);
                const auto campaign = candidate->Market().ReadCampaign(campaign_id);
                if (!campaign || !campaign->IsOpen() ||
                    candidate->Height() >= campaign->campaign.expiry_height ||
                    uint64_t{campaign->settlement_sequence} + 1 != settlement.batch.sequence ||
                    !adscoin::ValidAdEpochAnchor(policy->epochs, *tip, settlement.batch.epoch,
                        settlement.batch.anchor_height, settlement.batch.anchor) ||
                    node->mempool->isSpent(campaign->escrow)) {
                    state.next = now + std::chrono::seconds{60};
                    continue;
                }
                bool available{true};
                for (const auto& event : settlement.events) {
                    const auto reservation = candidate->Market().ReadReservation(event.auction_id);
                    if (!reservation || candidate->Height() > reservation->expires_height) {
                        available = false;
                        break;
                    }
                }
                if (!available) {
                    state.next = now + std::chrono::seconds{60};
                    continue;
                }
                LOCK(selected->cs_wallet);
                if (!(selected->IsMine(CTxDestination{PKHash(CKeyID{campaign->campaign.advertiser_key})}) & ISMINE_SPENDABLE)) {
                    state.next = now + std::chrono::minutes{10};
                    continue;
                }
            } catch (const std::exception&) { continue; }
            if (!attempted_campaigns.insert(campaign_id).second) continue;
            ++attempts;
            const auto reserve = [&](const CTransaction& tx, CAmount fee) {
                if (!budget_ready || fee <= 0 || fee > max_fee) return false;
                if (!ReserveBudget(*selected, commitment, tx, budget, fee)) {
                    budget_ready = false;
                    return false;
                }
                return true;
            };
            const auto replay = ReplayReservedAdTransaction(*selected, *node,
                Params().GetConsensus().hashGenesisBlock, commitment, false, state.payload, max_fee);
            auto submitted = replay.txid;
            if (!submitted && replay.may_rebuild) submitted = TryAutomaticAdvertisingSettlement(selected, *node,
                state.payload, max_fee, reserve);
            if (submitted) {
                state.txid = *submitted;
                state.failures = 0;
                state.next = now + std::chrono::minutes{10};
            } else {
                state.failures = std::min(state.failures + 1, 6U);
                state.next = now + std::chrono::seconds{30 * (1U << state.failures)};
            }
            dirty = true;
            if (!Save(context, name)) {
                LogPrintf("Unable to persist automatic settlement journal; will retry\n");
                return; // Do not fund further work until the journal is durable.
            }
            dirty = false;
            // A failed durable budget operation must be reconciled next tick.
            if (!budget_ready) return;
        }
    }
};
} // namespace

RPCHelpMan getadvertisingpenaltystatus()
{
    return RPCHelpMan{"getadvertisingpenaltystatus",
        "Read the durable automatic penalty budget and last reconciled execution history without spending funds.",
        {
            {"after", RPCArg::Type::STR_HEX, RPCArg::Optional::OMITTED, "Exclusive verifier node ID cursor"},
            {"limit", RPCArg::Type::NUM, RPCArg::Default{32}, "Maximum records (1-256)"},
        },
        RPCResult{RPCResult::Type::OBJ, "", "", {
            {RPCResult::Type::BOOL, "configured", "Wallet configured for automatic penalties"},
            {RPCResult::Type::BOOL, "budget_initialized", "Budget ledger exists"},
            {RPCResult::Type::AMOUNT, "reserved", "Lifetime reserved miner fees"},
            {RPCResult::Type::AMOUNT, "budget", "Configured lifetime limit"},
            {RPCResult::Type::AMOUNT, "remaining", "Remaining reservation allowance"},
            {RPCResult::Type::NUM, "history_count", "Saved history records"},
            {RPCResult::Type::ARR, "history", "", {
                {RPCResult::Type::OBJ, "", "", {
                    {RPCResult::Type::STR_HEX, "node", "Verifier node ID"},
                    {RPCResult::Type::STR_HEX, "evidence", "Evidence ID"},
                    {RPCResult::Type::STR_HEX, "txid", "Last known penalty transaction"},
                    {RPCResult::Type::NUM, "confirmed_height", "Last reconciled confirmation height"},
                    {RPCResult::Type::NUM, "failures", "Retry failure count"},
                    {RPCResult::Type::NUM, "delay", "Last saved retry delay in seconds"},
                    {RPCResult::Type::NUM, "last_height", "Last attempt height"},
                    {RPCResult::Type::BOOL, "in_mempool", "Known transaction in mempool"},
                }},
            }},
        }},
        RPCExamples{HelpExampleCli("getadvertisingpenaltystatus", "")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            const auto wallet = GetWalletForJSONRPCRequest(request);
            if (!wallet) return UniValue::VNULL;
            auto& context = EnsureWalletContext(request.context);
            if (!context.args) throw JSONRPCError(RPC_MISC_ERROR, "Wallet arguments unavailable");
            std::optional<uint256> after;
            if (!request.params[0].isNull()) after = ParseHashV(request.params[0], "after");
            const int limit = request.params[1].isNull() ? 32 : request.params[1].getInt<int>();
            if (limit < 1 || limit > 256) throw JSONRPCError(RPC_INVALID_PARAMETER, "Limit must be between 1 and 256");
            const auto cap = ParseMoney(context.args->GetArg("-adpenaltymaxfee", ""));
            const auto configured_budget = ParseMoney(context.args->GetArg("-adpenaltybudget", ""));
            const bool configured = context.args->IsArgSet("-adpenaltywallet") &&
                context.args->GetArg("-adpenaltywallet", "") == wallet->GetName() &&
                cap && MoneyRange(*cap) && *cap > 0 &&
                configured_budget && MoneyRange(*configured_budget) && *configured_budget > 0;
            const auto genesis = Params().GetConsensus().hashGenesisBlock;
            int64_t total{0};
            bool initialized;
            WalletBatch::AdPenaltyHistory saved;
            {
                LOCK(wallet->cs_wallet);
                WalletBatch batch(wallet->GetDatabase());
                initialized = batch.HasAdPenaltyBudget(genesis);
                if (initialized && (!batch.ReadAdPenaltyBudget(genesis, total) || !MoneyRange(total)))
                    throw JSONRPCError(RPC_WALLET_ERROR, "Unreadable penalty budget");
                if (!batch.ReadAdPenaltyHistory(genesis, saved))
                    throw JSONRPCError(RPC_WALLET_ERROR, "Unreadable penalty history");
            }
            const CAmount budget = configured ? *configured_budget : 0;
            std::sort(saved.records.begin(), saved.records.end(),
                [](const auto& a, const auto& b) { return a.node < b.node; });
            UniValue result{UniValue::VOBJ};
            result.pushKV("configured", configured);
            result.pushKV("budget_initialized", initialized);
            result.pushKV("reserved", ValueFromAmount(total));
            result.pushKV("budget", ValueFromAmount(budget));
            result.pushKV("remaining", ValueFromAmount(initialized ? std::max<CAmount>(0, budget - total) : 0));
            result.pushKV("history_count", static_cast<int>(saved.records.size()));
            UniValue history{UniValue::VARR};
            int count{0};
            for (const auto& record : saved.records) {
                if (after && !(*after < record.node)) continue;
                if (count++ >= limit) break;
                UniValue row{UniValue::VOBJ};
                row.pushKV("node", record.node.GetHex());
                row.pushKV("evidence", record.evidence.GetHex());
                row.pushKV("txid", record.txid.GetHex());
                row.pushKV("confirmed_height", static_cast<int64_t>(record.confirmed_height));
                row.pushKV("failures", static_cast<int>(record.failures));
                row.pushKV("delay", static_cast<int>(record.delay));
                row.pushKV("last_height", static_cast<int64_t>(record.last_height));
                const auto* node = context.node_context;
                row.pushKV("in_mempool", node && node->mempool && !record.txid.IsNull() &&
                    bool(node->mempool->get(record.txid)));
                history.push_back(row);
            }
            result.pushKV("history", history);
            return result;
        },
    };
}

RPCHelpMan getadvertisingsettlementstatus()
{
    return RPCHelpMan{"getadvertisingsettlementstatus",
        "Read the wallet's durable automatic advertising settlement budget and saved history. "
        "Does not initialize a ledger or spend funds. History reflects the last successful journal write.",
        {
            {"after", RPCArg::Type::STR_HEX, RPCArg::Optional::OMITTED, "Exclusive commitment cursor"},
            {"limit", RPCArg::Type::NUM, RPCArg::Default{32}, "Maximum history records (1-256)"},
        },
        RPCResult{RPCResult::Type::OBJ, "", "", {
            {RPCResult::Type::BOOL, "configured", "This wallet is configured for automatic settlement"},
            {RPCResult::Type::BOOL, "budget_initialized", "Wallet database contains a budget ledger"},
            {RPCResult::Type::AMOUNT, "reserved", "Lifetime reserved miner fees"},
            {RPCResult::Type::AMOUNT, "budget", "Configured lifetime limit, zero when not configured"},
            {RPCResult::Type::AMOUNT, "remaining", "Remaining reservation allowance"},
            {RPCResult::Type::NUM, "history_count", "Saved history entries"},
            {RPCResult::Type::ARR, "history", "Paginated saved entries", {
                {RPCResult::Type::OBJ, "", "", {
                    {RPCResult::Type::STR_HEX, "commitment", "PoAD commitment"},
                    {RPCResult::Type::STR_HEX, "txid", "Last known settlement transaction, zero if unknown"},
                    {RPCResult::Type::NUM, "confirmed_height", "Last reconciled confirmation height, zero if unconfirmed"},
                    {RPCResult::Type::NUM, "failures", "Retry failure count"},
                    {RPCResult::Type::BOOL, "archived", "Certified payload retained"},
                    {RPCResult::Type::BOOL, "in_mempool", "Known transaction currently in mempool"},
                }},
            }},
        }},
        RPCExamples{HelpExampleCli("getadvertisingsettlementstatus", "")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            const auto wallet = GetWalletForJSONRPCRequest(request);
            if (!wallet) return UniValue::VNULL;
            auto& context = EnsureWalletContext(request.context);
            if (!context.args) throw JSONRPCError(RPC_MISC_ERROR, "Wallet arguments unavailable");
            std::optional<uint256> after;
            if (!request.params[0].isNull()) after = ParseHashV(request.params[0], "after");
            const int limit = request.params[1].isNull() ? 32 : request.params[1].getInt<int>();
            if (limit < 1 || limit > 256) throw JSONRPCError(RPC_INVALID_PARAMETER, "Limit must be between 1 and 256");
            const auto& name = wallet->GetName();
            const auto configured_budget = ParseMoney(context.args->GetArg("-adsettlementbudget", ""));
            const auto max_fee = ParseMoney(context.args->GetArg("-adsettlementmaxfee", ""));
            const bool configured = context.args->IsArgSet("-adsettlementwallet") &&
                context.args->GetArg("-adsettlementwallet", "") == name &&
                configured_budget && MoneyRange(*configured_budget) && *configured_budget > 0 &&
                max_fee && MoneyRange(*max_fee) && *max_fee > 0;
            int64_t total{0};
            bool initialized;
            {
                LOCK(wallet->cs_wallet);
                WalletBatch batch(wallet->GetDatabase());
                const auto genesis = Params().GetConsensus().hashGenesisBlock;
                initialized = batch.HasAdSettlementBudget(genesis);
                if (initialized && (!batch.ReadAdSettlementBudget(genesis, total) || !MoneyRange(total)))
                    throw JSONRPCError(RPC_WALLET_ERROR, "Unreadable settlement budget");
            }
            AdvertisingSettlementWorker snapshot;
            snapshot.Load(context, name);
            if (!snapshot.journal_readable)
                throw JSONRPCError(RPC_WALLET_ERROR, "Unreadable settlement history");
            const CAmount budget = configured ? *configured_budget : 0;
            UniValue result{UniValue::VOBJ};
            result.pushKV("configured", configured);
            result.pushKV("budget_initialized", initialized);
            result.pushKV("reserved", ValueFromAmount(total));
            result.pushKV("budget", ValueFromAmount(budget));
            result.pushKV("remaining", ValueFromAmount(initialized ? std::max<CAmount>(0, budget - total) : 0));
            result.pushKV("history_count", static_cast<int>(snapshot.retry.size()));
            UniValue history{UniValue::VARR};
            auto it = after ? snapshot.retry.upper_bound(*after) : snapshot.retry.begin();
            for (int i = 0; i < limit && it != snapshot.retry.end(); ++i, ++it) {
                const auto& [commitment, state] = *it;
                UniValue row{UniValue::VOBJ};
                row.pushKV("commitment", commitment.GetHex());
                row.pushKV("txid", state.txid.GetHex());
                row.pushKV("confirmed_height", static_cast<int64_t>(state.confirmed_height));
                row.pushKV("failures", static_cast<int>(state.failures));
                row.pushKV("archived", !state.payload.empty());
                const auto* node = context.node_context;
                row.pushKV("in_mempool", node && node->mempool && !state.txid.IsNull() &&
                    bool(node->mempool->get(state.txid)));
                history.push_back(row);
            }
            result.pushKV("history", history);
            return result;
        },
    };
}

bool VerifyWallets(WalletContext& context)
{
    interfaces::Chain& chain = *context.chain;
    ArgsManager& args = *Assert(context.args);

    if (args.IsArgSet("-walletdir")) {
        const fs::path wallet_dir{args.GetPathArg("-walletdir")};
        std::error_code error;
        // The canonical path cleans the path, preventing >1 Berkeley environment instances for the same directory
        // It also lets the fs::exists and fs::is_directory checks below pass on windows, since they return false
        // if a path has trailing slashes, and it strips trailing slashes.
        fs::path canonical_wallet_dir = fs::canonical(wallet_dir, error);
        if (error || !fs::exists(canonical_wallet_dir)) {
            chain.initError(strprintf(_("Specified -walletdir \"%s\" does not exist"), fs::PathToString(wallet_dir)));
            return false;
        } else if (!fs::is_directory(canonical_wallet_dir)) {
            chain.initError(strprintf(_("Specified -walletdir \"%s\" is not a directory"), fs::PathToString(wallet_dir)));
            return false;
        // The canonical path transforms relative paths into absolute ones, so we check the non-canonical version
        } else if (!wallet_dir.is_absolute()) {
            chain.initError(strprintf(_("Specified -walletdir \"%s\" is a relative path"), fs::PathToString(wallet_dir)));
            return false;
        }
        args.ForceSetArg("-walletdir", fs::PathToString(canonical_wallet_dir));
    }

    LogPrintf("Using wallet directory %s\n", fs::PathToString(GetWalletDir()));

    chain.initMessage(_("Verifying wallet(s)…").translated);

    // For backwards compatibility if an unnamed top level wallet exists in the
    // wallets directory, include it in the default list of wallets to load.
    if (!args.IsArgSet("wallet")) {
        DatabaseOptions options;
        DatabaseStatus status;
        ReadDatabaseArgs(args, options);
        bilingual_str error_string;
        options.require_existing = true;
        options.verify = false;
        if (MakeWalletDatabase("", options, status, error_string)) {
            common::SettingsValue wallets(common::SettingsValue::VARR);
            wallets.push_back(""); // Default wallet name is ""
            // Pass write=false because no need to write file and probably
            // better not to. If unnamed wallet needs to be added next startup
            // and the setting is empty, this code will just run again.
            chain.overwriteRwSetting("wallet", wallets, /*write=*/false);
        }
    }

    // Keep track of each wallet absolute path to detect duplicates.
    std::set<fs::path> wallet_paths;

    for (const auto& wallet : chain.getSettingsList("wallet")) {
        const auto& wallet_file = wallet.get_str();
        const fs::path path = fsbridge::AbsPathJoin(GetWalletDir(), fs::PathFromString(wallet_file));

        if (!wallet_paths.insert(path).second) {
            chain.initWarning(strprintf(_("Ignoring duplicate -wallet %s."), wallet_file));
            continue;
        }

        DatabaseOptions options;
        DatabaseStatus status;
        ReadDatabaseArgs(args, options);
        options.require_existing = true;
        options.verify = true;
        bilingual_str error_string;
        if (!MakeWalletDatabase(wallet_file, options, status, error_string)) {
            if (status == DatabaseStatus::FAILED_NOT_FOUND) {
                chain.initWarning(Untranslated(strprintf("Skipping -wallet path that doesn't exist. %s", error_string.original)));
            } else {
                chain.initError(error_string);
                return false;
            }
        }
    }

    return true;
}

bool LoadWallets(WalletContext& context)
{
    interfaces::Chain& chain = *context.chain;
    try {
        std::set<fs::path> wallet_paths;
        for (const auto& wallet : chain.getSettingsList("wallet")) {
            const auto& name = wallet.get_str();
            if (!wallet_paths.insert(fs::PathFromString(name)).second) {
                continue;
            }
            DatabaseOptions options;
            DatabaseStatus status;
            ReadDatabaseArgs(*context.args, options);
            options.require_existing = true;
            options.verify = false; // No need to verify, assuming verified earlier in VerifyWallets()
            bilingual_str error_string;
            std::vector<bilingual_str> warnings;
            std::unique_ptr<WalletDatabase> database = MakeWalletDatabase(name, options, status, error_string);
            if (!database && status == DatabaseStatus::FAILED_NOT_FOUND) {
                continue;
            }
            chain.initMessage(_("Loading wallet…").translated);
            const std::shared_ptr<CWallet> pwallet = database ? CWallet::Create(context, name, std::move(database), options.create_flags, error_string, warnings) : nullptr;
            if (!warnings.empty()) chain.initWarning(Join(warnings, Untranslated("\n")));
            if (!pwallet) {
                chain.initError(error_string);
                return false;
            }

            AddWallet(context, pwallet);
            NotifyWalletLoaded(context, pwallet);
        }
        return true;
    } catch (const std::runtime_error& e) {
        chain.initError(Untranslated(e.what()));
        return false;
    }
}

void StartWallets(WalletContext& context)
{
    for (const std::shared_ptr<CWallet>& pwallet : GetWallets(context)) {
        pwallet->postInitProcess();
    }

    // Schedule periodic wallet flushes and tx rebroadcasts
    if (context.args->GetBoolArg("-flushwallet", DEFAULT_FLUSHWALLET)) {
        context.scheduler->scheduleEvery([&context] { MaybeCompactWalletDB(context); }, 500ms);
    }
    context.scheduler->scheduleEvery([&context] { MaybeResendWalletTxs(context); }, 1min);
    // Replay only previously authorized live requests. Never synthesize a
    // placement event or extend a publisher's authorization in this worker.
    struct PublisherReplayState {
        uint256 cursor;
        std::map<uint256, std::chrono::steady_clock::time_point> next;
    };
    auto publisher_replay = std::make_shared<std::map<std::string, PublisherReplayState>>();
    context.scheduler->scheduleEvery([&context, publisher_replay] {
        auto* node = context.node_context;
        if (!node || !node->peerman || !node->chainman ||
            node->chainman->IsInitialBlockDownload()) return;
        const auto& params = Params().GetConsensus();
        const auto genesis = params.hashGenesisBlock;
        const auto clock = std::chrono::steady_clock::now();
        const auto wallets = GetWallets(context);
        std::set<std::string> loaded;
        for (const auto& wallet : wallets) loaded.insert(wallet->GetName());
        for (auto it = publisher_replay->begin(); it != publisher_replay->end();) {
            if (!loaded.count(it->first)) it = publisher_replay->erase(it);
            else ++it;
        }
        for (const auto& wallet : wallets) {
            if (!wallet->GetBroadcastTransactions()) continue;
            auto& state = (*publisher_replay)[wallet->GetName()];
            for (auto it = state.next.begin(); it != state.next.end();) {
                if (it->second <= clock) it = state.next.erase(it);
                else ++it;
            }
            try {
                std::vector<std::pair<uint256, std::vector<uint8_t>>> records;
                bool more{false};
                {
                    LOCK(wallet->cs_wallet);
                    WalletBatch journal(wallet->GetDatabase());
                    if (!journal.ListAdRequestJournal(genesis, state.cursor, 16, records, more)) {
                        state.cursor.SetNull();
                        continue;
                    }
                }
                std::vector<std::pair<uint256, std::vector<uint8_t>>> eligible;
                {
                    LOCK(cs_main);
                    const auto* tip = node->chainman->ActiveChain().Tip();
                    auto* evo = node->chainman->ActiveEvoIfLoaded();
                    const auto wall = GetTime<std::chrono::milliseconds>().count();
                    if (!tip || !evo || !evo->evodb || wall <= 0 ||
                        !adscoin::AdvertisingScheduledAt(tip->nHeight, params)) continue;
                    const auto policy = adscoin::BuildAdConsensusPolicy(params, *tip);
                    if (!policy) continue;
                    const adscoin::AdPeerValidation validator(*evo->evodb, genesis, *tip, *policy,
                        static_cast<uint64_t>(wall));
                    if (!validator.Ready()) continue;
                    for (const auto& [id, bytes] : records) {
                        if (state.next.count(id)) continue;
                        DataStream input{Span<const uint8_t>{bytes}};
                        const auto message = adscoin::DecodeAdPeerRequest(input);
                        if (!message || message->opportunity.Id(genesis) != id ||
                            !validator.Verify(*message)) continue;
                        eligible.emplace_back(id, bytes);
                        if (eligible.size() >= 4) break;
                    }
                }
                size_t submitted{0};
                for (const auto& [id, bytes] : eligible) {
                    if (state.next.size() >= 4096) break;
                    DataStream wire{Span<const uint8_t>{bytes}};
                    const auto error = node->peerman->SubmitAdvertising(NetMsgType::ADREQUEST, wire);
                    state.next[id] = clock + (error ? std::chrono::seconds{15} : std::chrono::seconds{60});
                    ++submitted;
                }
                // If the work cap was reached, resume after the last attempted
                // eligible record rather than skipping the rest of this page.
                if (submitted && eligible.size() == 4)
                    state.cursor = eligible[submitted - 1].first;
                else if (more && !records.empty()) state.cursor = records.back().first;
                else state.cursor.SetNull();
            } catch (const std::exception& e) {
                LogPrint(BCLog::NET, "Publisher request replay deferred: %s\n", e.what());
            }
        }
    }, 2s);
    // Monitor locally journaled publisher requests. Locked wallets retain
    // unsigned suggestions; unlocked publisher wallets can authorize and relay
    // a replacement without granting spending authority.
    struct FailoverObservation {
        uint256 anchor, original, replacement;
        std::chrono::steady_clock::time_point first, last;
    };
    struct FailoverScan {
        uint256 cursor;
        std::map<uint256, FailoverObservation> observations;
    };
    auto failover_scans = std::make_shared<std::map<std::string, FailoverScan>>();
    context.scheduler->scheduleEvery([&context, failover_scans] {
        auto* node = context.node_context;
        if (!node || !node->peerman || !node->chainman || node->chainman->IsInitialBlockDownload()) {
            failover_scans->clear(); return;
        }
        const auto live = node->peerman->LiveAdvertisingDeliveryKeys();
        if (!live || live->empty()) { failover_scans->clear(); return; }
        const auto load = node->peerman->AdvertisingAssignmentLoad().second;
        const auto genesis = Params().GetConsensus().hashGenesisBlock;
        const auto clock = std::chrono::steady_clock::now();
        const auto wallets = GetWallets(context);
        std::set<std::string> loaded;
        for (const auto& wallet : wallets) loaded.insert(wallet->GetName());
        for (auto it = failover_scans->begin(); it != failover_scans->end();) {
            if (!loaded.count(it->first)) it = failover_scans->erase(it); else ++it;
        }
        for (const auto& wallet : wallets) {
            auto& scan = (*failover_scans)[wallet->GetName()];
            for (auto it = scan.observations.begin(); it != scan.observations.end();) {
                if (clock - it->second.last > std::chrono::minutes{3}) it = scan.observations.erase(it);
                else ++it;
            }
            try {
                std::vector<std::pair<uint256, std::vector<uint8_t>>> records;
                bool more{false};
                {
                    LOCK(wallet->cs_wallet);
                    WalletBatch journal(wallet->GetDatabase());
                    if (!journal.ListAdRequestJournal(genesis, scan.cursor, 32, records, more)) {
                        scan = {}; continue;
                    }
                }
                std::vector<adscoin::AdDeliveryDelegation> outgoing;
                {
                LOCK(cs_main);
                const auto* tip = node->chainman->ActiveChain().Tip();
                auto* evo = node->chainman->ActiveEvoIfLoaded();
                const auto wall = GetTime<std::chrono::milliseconds>().count();
                if (!tip || !evo || !evo->evodb || wall <= 0 ||
                    !adscoin::AdvertisingScheduledAt(tip->nHeight, Params().GetConsensus())) { scan = {}; continue; }
                const auto block = tip->GetBlockHash();
                adscoin::AdAwardDb awards(*evo->evodb, genesis);
                adscoin::AdReservationDb reservations(*evo->evodb, genesis);
                adscoin::AdDisputeDb disputes(*evo->evodb, genesis);
                adscoin::AdDelegationDb delegations(*evo->evodb, genesis);
                adscoin::AdNodeDb nodes(*evo->evodb, genesis);
                adscoin::AdCampaignDb campaigns(*evo->evodb, genesis);
                if (!awards.IsAtTip(block) || !reservations.IsAtTip(block) || !disputes.IsAtTip(block) ||
                    !delegations.IsAtTip(block) || !nodes.IsAtTip(block) || !campaigns.IsAtTip(block)) {
                    scan = {}; continue;
                }
                for (const auto& [opportunity, raw] : records) {
                    DataStream input{Span<const uint8_t>{raw}};
                    const auto request = adscoin::DecodeAdPeerRequest(input);
                    const auto record = awards.ReadOpportunity(opportunity);
                    if (!request || !record || request->opportunity.Id(genesis) != opportunity ||
                        request->opportunity.publisher_key != record->award.publisher_key) continue;
                    const auto& award = record->award;
                    const auto id = award.Id(genesis);
                    const auto reservation = reservations.ReadRecord(block, id);
                    const auto dispute = disputes.ReadRecord(block, id);
                    const auto campaign = campaigns.Read(award.campaign_id);
                    if (!reservation || !campaign || !campaign->IsOpen() || reservation->released ||
                        reservation->award_commitment != award.Commitment(genesis) || reservation->Outstanding() <= 0 ||
                        static_cast<uint64_t>(tip->nHeight) + 1 > reservation->expires_height ||
                        static_cast<uint64_t>(tip->nHeight) + 1 >= campaign->campaign.expiry_height ||
                        delegations.Read(id) || (dispute && dispute->verdict != static_cast<uint8_t>(adscoin::AdDisputeVerdict::UPHOLD_AWARD)) ||
                        static_cast<uint64_t>(wall) < award.earliest_ms || static_cast<uint64_t>(wall) >= award.latest_ms ||
                        (live->count(award.delivery_id) && live->at(award.delivery_id) == award.delivery_key)) {
                        scan.observations.erase(id); continue;
                    }
                    std::optional<std::tuple<uint32_t, uint256, uint256>> best;
                    for (const auto& [candidate, key] : *live) {
                        if (candidate == award.delivery_id || candidate == award.exchange_id) continue;
                        const auto state = nodes.Read(candidate);
                        if (!state || !state->ValidShape() || !state->IsActive() ||
                            state->registration.Id(genesis) != candidate ||
                            state->registration.role != static_cast<uint8_t>(adscoin::AdNodeRole::DELIVERY) ||
                            state->current_service_hash != adscoin::AdDeliveryKeyCommitment(key)) continue;
                        HashWriter rank;
                        rank << std::string_view{"AdsCoin/Delivery/ReplacementRank/v1"} << genesis << id << candidate;
                        const auto found = load.find(candidate);
                        const auto score = std::make_tuple(found == load.end() ? 0U : found->second, rank.GetHash(), candidate);
                        if (!best || score < *best) best = score;
                    }
                    if (!best) { scan.observations.erase(id); continue; }
                    const auto candidate = std::get<2>(*best);
                    const auto* anchor = tip->GetAncestor(static_cast<int>(record->recorded_height));
                    if (!anchor) { scan.observations.erase(id); continue; }
                    if (!scan.observations.count(id) && scan.observations.size() >= 4096) continue;
                    auto& observation = scan.observations[id];
                    if (observation.anchor != anchor->GetBlockHash() || observation.original != award.delivery_id ||
                        observation.replacement != candidate || clock - observation.last > std::chrono::seconds{45}) {
                        observation = {anchor->GetBlockHash(), award.delivery_id, candidate, clock, clock};
                        continue;
                    }
                    observation.last = clock;
                    if (clock - observation.first < std::chrono::seconds{30}) continue;
                    DataStream wire{};
                    wire << candidate << live->at(candidate);
                    const std::vector<uint8_t> payload(UCharCast(wire.data()), UCharCast(wire.data()) + wire.size());
                    LOCK(wallet->cs_wallet);
                    WalletBatch journal(wallet->GetDatabase());
                    if (!journal.WriteAdFailoverSuggestion(genesis, id, payload)) continue;
                    const CKeyID signer{award.publisher_key};
                    std::vector<uint8_t> saved;
                    if (!journal.ReadAdDelegationDecision(genesis, id, signer, 2, saved)) continue;
                    adscoin::AdDeliveryDelegation certificate;
                    if (!saved.empty()) {
                        if (saved.size() != adscoin::AdDeliveryDelegation::WIRE_SIZE) continue;
                        DataStream previous{Span<const uint8_t>{saved}};
                        previous >> certificate;
                        if (!previous.empty()) continue;
                    } else {
                        if (wallet->IsLocked() || wallet->IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS)) continue;
                        const auto state = nodes.Read(candidate);
                        if (!state) continue;
                        certificate.award = id;
                        certificate.award_commitment = award.Commitment(genesis);
                        certificate.replacement = candidate;
                        certificate.anchor = block;
                        certificate.anchor_height = static_cast<uint32_t>(tip->nHeight);
                        certificate.operator_sequence = state->update_sequence;
                        certificate.starts_ms = static_cast<uint64_t>(wall);
                        certificate.ends_ms = award.latest_ms;
                        certificate.replacement_key = live->at(candidate);
                        if (!certificate.Matches(genesis, award, *state, record->recorded_height)) continue;
                        if (!SignAdWalletAuthorization(*wallet, certificate.Commitment(genesis), signer,
                            certificate.publisher_signature) ||
                            !adscoin::VerifyAdAwardSignature(certificate.Commitment(genesis), signer,
                                certificate.publisher_signature)) continue;
                        DataStream signed_wire{};
                        signed_wire << certificate;
                        saved.assign(UCharCast(signed_wire.data()), UCharCast(signed_wire.data()) + signed_wire.size());
                        if (!journal.RecordAdDelegationDecision(genesis, id, signer, 2, saved)) continue;
                    }
                    const auto state = nodes.Read(certificate.replacement);
                    const auto policy = adscoin::BuildAdConsensusPolicy(Params().GetConsensus(), *tip);
                    if (!state || !policy || certificate.anchor_height > static_cast<uint32_t>(tip->nHeight) ||
                        static_cast<uint32_t>(tip->nHeight) - certificate.anchor_height > policy->epochs.max_history_depth ||
                        certificate.ends_ms <= static_cast<uint64_t>(wall) ||
                        !live->count(certificate.replacement) ||
                        live->at(certificate.replacement) != certificate.replacement_key ||
                        !certificate.Matches(genesis, award, *state, record->recorded_height) ||
                        !adscoin::VerifyAdAwardSignature(certificate.Commitment(genesis), signer,
                            certificate.publisher_signature)) continue;
                    const auto* signed_anchor = tip->GetAncestor(static_cast<int>(certificate.anchor_height));
                    if (!signed_anchor || signed_anchor->GetBlockHash() != certificate.anchor) continue;
                    outgoing.push_back(std::move(certificate));
                }
                }
                // SubmitAdvertising takes the peer-message and chain locks.
                // Never call it while holding either chain or wallet locks.
                for (const auto& certificate : outgoing) {
                    DataStream output{};
                    output << certificate;
                    (void)node->peerman->SubmitAdvertising(NetMsgType::ADDELEGATE, output);
                }
                scan.cursor = more && !records.empty() ? records.back().first : uint256{};
            } catch (const std::exception& e) {
                scan = {};
                LogPrint(BCLog::NET, "Delivery failover monitor deferred: %s\n", e.what());
            }
        }
    }, 10s);
    if (context.args->IsArgSet("-adawardwallet") &&
        context.args->GetArg("-adawardrole", "") == "advertiser" &&
        (context.args->IsArgSet("-adbidprofile") || context.args->IsArgSet("-adbidcampaign") ||
         context.args->IsArgSet("-adcampaignplan"))) {
        const auto name = context.args->GetArg("-adawardwallet", "");
        const auto dest = DecodeDestination(context.args->GetArg("-adawardkey", ""));
        const auto* pk = std::get_if<PKHash>(&dest);
        struct BidProfile {
            uint256 campaign;
            std::vector<uint8_t> terms;
            CAmount price;
            CAmount budget;
        };
        std::vector<BidProfile> profiles;
        std::set<uint256> unique;
        bool valid = pk != nullptr;
        const auto add = [&](const std::string& campaign_hex, const std::string& terms_hex,
                             const std::string& price_text, const std::string& budget_text) {
            const auto price = ParseMoney(price_text);
            const auto budget = ParseMoney(budget_text);
            if (campaign_hex.size() != 64 || !IsHex(campaign_hex) ||
                terms_hex.empty() || terms_hex.size() > 512 || terms_hex.size() % 2 ||
                !IsHex(terms_hex) || !price || !budget || !MoneyRange(*price) ||
                !MoneyRange(*budget) || *price <= 0 || *budget <= 0) return false;
            const auto campaign = uint256S(campaign_hex);
            auto terms = ParseHex(terms_hex);
            DataStream input{Span<const uint8_t>{terms}};
            if (campaign.IsNull() || !adscoin::DecodeAdPeerPayload<adscoin::AdCampaignTerms>(input, 256) ||
                !unique.insert(campaign).second || profiles.size() >= 64) return false;
            profiles.push_back({campaign, std::move(terms), *price, *budget});
            return true;
        };
        if (context.args->IsArgSet("-adbidcampaign"))
            valid = add(context.args->GetArg("-adbidcampaign", ""),
                context.args->GetArg("-adbidterms", ""), context.args->GetArg("-adbidmaxprice", ""),
                context.args->GetArg("-adbidbudget", "")) && valid;
        for (const auto& profile : context.args->GetArgs("-adbidprofile")) {
            const auto first = profile.find(':');
            const auto second = first == std::string::npos ? first : profile.find(':', first + 1);
            const auto third = second == std::string::npos ? second : profile.find(':', second + 1);
            if (third == std::string::npos || profile.find(':', third + 1) != std::string::npos) {
                valid = false;
                break;
            }
            if (!add(profile.substr(0, first), profile.substr(first + 1, second - first - 1),
                profile.substr(second + 1, third - second - 1), profile.substr(third + 1))) {
                valid = false;
                break;
            }
        }
        // Plan IDs are stable before funding. The existing peer validator
        // will refuse bids until registration is confirmed on the active chain.
        // Explicit per-campaign bid profiles take precedence over plan defaults.
        if (valid && context.args->IsArgSet("-adcampaignplan") &&
            context.args->IsArgSet("-adbidmaxprice") && context.args->IsArgSet("-adbidbudget")) {
            const auto genesis = Params().GetConsensus().hashGenesisBlock;
            const auto schedule = ExpandAutomaticCampaignPlans(*context.args, genesis, ToKeyID(*pk));
            if (!schedule) valid = false;
            if (schedule) for (const auto& entry : *schedule) {
                const auto& plan = entry.plan;
                const auto& c = plan.registration.campaign;
                const auto id = c.Id(genesis);
                if (unique.count(id)) continue;
                // The bid exposure ledger is per campaign. Never authorize
                // more exposure than the explicitly funded plan principal.
                const auto cap = ParseMoney(context.args->GetArg("-adbidbudget", ""));
                if (!cap || !MoneyRange(*cap) || *cap <= 0 || *cap > c.budget ||
                    !add(id.GetHex(), HexStr(plan.terms),
                        context.args->GetArg("-adbidmaxprice", ""),
                        context.args->GetArg("-adbidbudget", ""))) {
                    valid = false; break;
                }
            }
        }
        if (valid && !profiles.empty()) {
            const CKeyID key = ToKeyID(*pk);
            auto next_profile = std::make_shared<size_t>(0);
            const bool recycle = context.args->GetBoolArg("-adbidrecycle", false);
            context.scheduler->scheduleEvery([&context, name, key, profiles = std::move(profiles), next_profile, recycle] {
                auto* node = context.node_context;
                if (!node || !node->peerman || !node->chainman) return;
                for (const auto& wallet : GetWallets(context)) {
                    if (wallet->GetName() != name || wallet->IsLocked() ||
                        wallet->IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS)) continue;
                    // Bound total work per tick, independently of profile count.
                    // Round-robin selection prevents one busy campaign from
                    // monopolizing the scheduler or the outbound queue.
                    const size_t count = std::min<size_t>(profiles.size(), 4);
                    for (size_t slot = 0; slot < count; ++slot) {
                    const auto& [campaign, terms, price, budget] = profiles[*next_profile];
                    *next_profile = (*next_profile + 1) % profiles.size();
                    if (recycle) {
                        try {
                            LOCK(cs_main);
                            const auto* tip = node->chainman->ActiveChain().Tip();
                            auto* evo = node->chainman->ActiveEvoIfLoaded();
                            const auto& params = Params().GetConsensus();
                            if (!tip || tip->nHeight < 0 || !evo || !evo->evodb ||
                                node->chainman->IsInitialBlockDownload()) return;
                            adscoin::AdAwardDb awards(*evo->evodb, params.hashGenesisBlock);
                            if (!awards.IsAtTip(tip->GetBlockHash())) continue;
                            LOCK(wallet->cs_wallet);
                            WalletBatch batch(wallet->GetDatabase());
                            if (!batch.ReconcileAdBidExposure(params.hashGenesisBlock, campaign,
                                static_cast<uint32_t>(tip->nHeight),
                                [&](const uint256& id) { return awards.Read(id).has_value(); })) continue;
                        } catch (const std::exception&) { continue; }
                    }
                    const auto work = node->peerman->ListAdvertisingBidWork(campaign, key, terms, price, 16 / count);
                    if (!work) continue;
                    for (const auto& bytes : *work) {
                        try {
                            DataStream input{Span<const uint8_t>{bytes}};
                            auto message = adscoin::DecodeAdPeerBid(input);
                            if (!message || message->bid.campaign_id != campaign ||
                                message->bid.price > price) continue;
                            {
                                LOCK(cs_main);
                                const auto* tip = node->chainman->ActiveChain().Tip();
                                auto* evo = node->chainman->ActiveEvoIfLoaded();
                                const auto& params = Params().GetConsensus();
                                const auto now = GetTime<std::chrono::milliseconds>().count();
                                if (!tip || !evo || !evo->evodb || now <= 0 ||
                                    node->chainman->IsInitialBlockDownload()) return;
                                const auto policy = adscoin::BuildAdConsensusPolicy(params, *tip);
                                if (!policy) return;
                                const adscoin::AdPeerValidation validator(*evo->evodb, params.hashGenesisBlock,
                                    *tip, *policy, static_cast<uint64_t>(now));
                                if (!validator.Ready()) continue;
                                LOCK(wallet->cs_wallet);
                                if (wallet->IsLocked()) return;
                                WalletBatch batch(wallet->GetDatabase());
                                const auto& r = message->request.opportunity;
                                const auto opportunity = r.Id(params.hashGenesisBlock);
                                std::optional<std::pair<uint256, int64_t>> previous;
                                if (!batch.ReadAdBidDecision(params.hashGenesisBlock, campaign, opportunity, previous))
                                    continue;
                                if (previous) {
                                    if (previous->second > price || !MoneyRange(previous->second)) continue;
                                    message->bid.price = previous->second;
                                    if (message->bid.Commitment(params.hashGenesisBlock) != previous->first) continue;
                                }
                                if (!validator.CanSign(*message, key)) continue;
                                const auto digest = message->bid.Commitment(params.hashGenesisBlock);
                                if (!SignAdWalletAuthorization(*wallet, digest, key, message->bid.signature)) continue;
                                // Registration is only valid in the request epoch. Wait a
                                // further history-depth blocks before releasing a losing bid.
                                const uint64_t release = uint64_t{policy->epochs.activation_height} +
                                    (uint64_t{r.epoch} + 1) * policy->epochs.epoch_blocks +
                                    policy->epochs.max_history_depth;
                                if (recycle && release > std::numeric_limits<uint32_t>::max()) continue;
                                adscoin::AdAuctionAward identity;
                                identity.campaign_id = campaign;
                                identity.opportunity = opportunity;
                                if (!batch.ReserveAdBidExposure(params.hashGenesisBlock, campaign,
                                    opportunity, digest, message->bid.price, budget, recycle,
                                    identity.Id(params.hashGenesisBlock),
                                    recycle ? static_cast<uint32_t>(release) : 0)) continue;
                            }
                            DataStream output{};
                            output << *message;
                            (void)node->peerman->SubmitAdvertising(NetMsgType::ADBID, output);
                        } catch (const std::exception& e) {
                            LogPrint(BCLog::NET, "Automatic advertising bid deferred: %s\n", e.what());
                        }
                    }
                    }
                    return;
                }
            }, std::chrono::milliseconds{500});
        } else LogPrintf("Automatic advertising bidding: invalid campaign, terms or budget\n");
    }
    if (context.args->IsArgSet("-adawardwallet") && context.args->IsArgSet("-adawardkey") &&
        context.args->IsArgSet("-adawardrole")) {
        const auto name = context.args->GetArg("-adawardwallet", "");
        const auto dest = DecodeDestination(context.args->GetArg("-adawardkey", ""));
        const auto* pk = std::get_if<PKHash>(&dest);
        const auto role_name = context.args->GetArg("-adawardrole", "");
        const uint8_t role = role_name == "advertiser" ? 1 : role_name == "exchange" ? 2 : 0;
        if (pk && role) {
            const CKeyID key = ToKeyID(*pk);
            if (role == 2) {
                context.scheduler->scheduleEvery([&context, name, key] {
                    auto* node = context.node_context;
                    if (!node || !node->peerman || !node->chainman ||
                        node->chainman->IsInitialBlockDownload()) return;
                    try {
                        std::vector<adscoin::AdExchangeHeartbeat> beats;
                        const auto& params = Params().GetConsensus();
                        const auto now = GetTime<std::chrono::milliseconds>().count();
                        if (now <= 0) return;
                        {
                            LOCK(cs_main);
                            const auto* tip = node->chainman->ActiveChain().Tip();
                            auto* evo = node->chainman->ActiveEvoIfLoaded();
                            if (!tip || !evo || !evo->evodb ||
                                !adscoin::AdvertisingScheduledAt(tip->nHeight, params)) return;
                            adscoin::AdNodeDb nodes(*evo->evodb, params.hashGenesisBlock);
                            if (!nodes.IsAtTip(tip->GetBlockHash())) return;
                            const auto snapshot = nodes.ReadAt(*tip, static_cast<uint32_t>(tip->nHeight), 0);
                            if (!snapshot) return;
                            for (const auto& [id, state] : *snapshot) {
                                if (beats.size() >= 16) break;
                                if (state.IsActive() &&
                                    state.registration.role == static_cast<uint8_t>(adscoin::AdNodeRole::EXCHANGE) &&
                                    state.current_operator_key == key)
                                    beats.push_back({id, key, static_cast<uint64_t>(now), {}});
                            }
                        }
                        for (const auto& wallet : GetWallets(context)) {
                            if (wallet->GetName() != name || wallet->IsLocked() ||
                                wallet->IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS)) continue;
                            for (auto& beat : beats) {
                                {
                                    LOCK(wallet->cs_wallet);
                                    if (!SignAdWalletAuthorization(*wallet, beat.Digest(params.hashGenesisBlock), key, beat.signature)) continue;
                                }
                                DataStream wire{};
                                wire << beat;
                                (void)node->peerman->PublishAdvertisingExchangeHeartbeat(wire);
                            }
                            return;
                        }
                    } catch (const std::exception&) {}
                }, 10s);
            }
            context.scheduler->scheduleEvery([&context, name, key, role] {
                auto* node = context.node_context;
                if (!node || !node->peerman || !node->chainman) return;
                for (const auto& wallet : GetWallets(context)) {
                    if (wallet->GetName() != name || wallet->IsLocked() ||
                        wallet->IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS)) continue;
                    const auto work = node->peerman->ListAdvertisingAwardWork(key, role, 16);
                    if (!work) return;
                    for (const auto& [id, bytes] : *work) {
                        try {
                            DataStream input{Span<const uint8_t>{bytes}};
                            auto proposal = adscoin::DecodeAdPeerAward(input);
                            if (!proposal) continue;
                            adscoin::AdAwardSignatureMessage message;
                            {
                                LOCK(cs_main);
                                const auto* tip = node->chainman->ActiveChain().Tip();
                                auto* evo = node->chainman->ActiveEvoIfLoaded();
                                const auto& params = Params().GetConsensus();
                                const auto now = GetTime<std::chrono::milliseconds>().count();
                                if (!tip || !evo || !evo->evodb || now <= 0 ||
                                    node->chainman->IsInitialBlockDownload()) return;
                                const auto policy = adscoin::BuildAdConsensusPolicy(params, *tip);
                                if (!policy) return;
                                const adscoin::AdPeerValidation validator(*evo->evodb, params.hashGenesisBlock,
                                    *tip, *policy, static_cast<uint64_t>(now));
                                if (!validator.Ready()) return;
                                const auto signers = validator.ResolveAwardSigners(*proposal);
                                if (!signers || (role == 1 ? signers->advertiser : signers->exchange) != key ||
                                    proposal->award.Commitment(params.hashGenesisBlock) != id) continue;
                                LOCK(wallet->cs_wallet);
                                if (wallet->IsLocked()) return;
                                message.role = role;
                                message.proposal = std::move(*proposal);
                                if (!SignAdWalletAuthorization(*wallet, id, key, message.signature)) continue;
                                WalletBatch journal(wallet->GetDatabase());
                                if (!journal.RecordAdAwardDecision(params.hashGenesisBlock,
                                    message.proposal.request.Id(params.hashGenesisBlock), key, role, id)) continue;
                            }
                            DataStream output{};
                            output << message;
                            (void)node->peerman->SubmitAdvertising(NetMsgType::ADAWARDSIG, output);
                        } catch (const std::exception& e) {
                            LogPrint(BCLog::NET, "Automatic award signing deferred: %s\n", e.what());
                        }
                    }
                    return;
                }
            }, 2s);
        } else LogPrintf("Automatic advertising award signing: invalid signer or role\n");
    }
    // The configured advertiser may co-sign authenticated publisher requests
    // only while the original delivery route is absent from the live view.
    if (context.args->IsArgSet("-adawardwallet") &&
        context.args->GetArg("-adawardrole", "") == "advertiser") {
        const auto name = context.args->GetArg("-adawardwallet", "");
        const auto dest = DecodeDestination(context.args->GetArg("-adawardkey", ""));
        if (const auto* pk = std::get_if<PKHash>(&dest)) {
            const CKeyID key = ToKeyID(*pk);
            auto cursor = std::make_shared<std::optional<std::pair<uint256, uint256>>>();
            context.scheduler->scheduleEvery([&context, name, key, cursor] {
                auto* node = context.node_context;
                if (!node || !node->peerman || !node->chainman || node->chainman->IsInitialBlockDownload()) return;
                for (const auto& wallet : GetWallets(context)) {
                    if (wallet->GetName() != name || wallet->IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS)) continue;
                    try {
                        const auto live = node->peerman->LiveAdvertisingDeliveryKeys();
                        if (!live || live->empty()) return;
                        const auto page = node->peerman->ListAdvertisingDelegationWork(key, *cursor, 16);
                        if (page.empty()) { cursor->reset(); return; }
                        for (const auto& [id, bytes] : page) {
                            *cursor = id;
                            if (bytes.size() != adscoin::AdDeliveryDelegation::WIRE_SIZE) continue;
                            DataStream input{Span<const uint8_t>{bytes}};
                            adscoin::AdDeliveryDelegation certificate;
                            input >> certificate;
                            if (!input.empty() || !certificate.ValidShape()) continue;
                            const auto genesis = Params().GetConsensus().hashGenesisBlock;
                            if (certificate.award != id.first || certificate.Commitment(genesis) != id.second) continue;
                            {
                                LOCK(cs_main);
                                const auto* tip = node->chainman->ActiveChain().Tip();
                                auto* evo = node->chainman->ActiveEvoIfLoaded();
                                const auto now = GetTime<std::chrono::milliseconds>().count();
                                if (!tip || !evo || !evo->evodb || now <= 0) return;
                                const auto policy = adscoin::BuildAdConsensusPolicy(Params().GetConsensus(), *tip);
                                if (!policy || certificate.anchor_height > static_cast<uint32_t>(tip->nHeight) ||
                                    static_cast<uint32_t>(tip->nHeight) - certificate.anchor_height > policy->epochs.max_history_depth ||
                                    certificate.ends_ms <= static_cast<uint64_t>(now)) continue;
                                const auto* anchor = tip->GetAncestor(static_cast<int>(certificate.anchor_height));
                                if (!anchor || anchor->GetBlockHash() != certificate.anchor) continue;
                                const auto block = tip->GetBlockHash();
                                adscoin::AdAwardDb awards(*evo->evodb, genesis);
                                adscoin::AdCampaignDb campaigns(*evo->evodb, genesis);
                                adscoin::AdReservationDb reservations(*evo->evodb, genesis);
                                adscoin::AdDisputeDb disputes(*evo->evodb, genesis);
                                adscoin::AdDelegationDb delegations(*evo->evodb, genesis);
                                adscoin::AdNodeDb nodes(*evo->evodb, genesis);
                                if (!awards.IsAtTip(block) || !campaigns.IsAtTip(block) || !reservations.IsAtTip(block) ||
                                    !disputes.IsAtTip(block) || !delegations.IsAtTip(block) || !nodes.IsAtTip(block)) return;
                                if (delegations.Read(certificate.award)) continue;
                                const auto award = awards.Read(certificate.award);
                                if (!award) continue;
                                const auto campaign = campaigns.Read(award->award.campaign_id);
                                const auto reservation = reservations.ReadRecord(block, certificate.award);
                                const auto dispute = disputes.ReadRecord(block, certificate.award);
                                const auto state = nodes.Read(certificate.replacement);
                                if (!campaign || !campaign->ValidShape() || !campaign->IsOpen() ||
                                    campaign->campaign.Id(genesis) != award->award.campaign_id ||
                                    campaign->campaign.advertiser_key != key ||
                                    static_cast<uint64_t>(tip->nHeight) + 1 >= campaign->campaign.expiry_height ||
                                    !reservation || reservation->released || reservation->Outstanding() <= 0 ||
                                    reservation->award_commitment != certificate.award_commitment ||
                                    static_cast<uint64_t>(tip->nHeight) + 1 > reservation->expires_height ||
                                    (dispute && dispute->verdict != static_cast<uint8_t>(adscoin::AdDisputeVerdict::UPHOLD_AWARD)) ||
                                    !state || !certificate.Matches(genesis, award->award, *state, award->recorded_height) ||
                                    !live->count(certificate.replacement) || live->at(certificate.replacement) != certificate.replacement_key ||
                                    (live->count(award->award.delivery_id) && live->at(award->award.delivery_id) == award->award.delivery_key) ||
                                    !adscoin::VerifyAdAwardSignature(id.second, award->award.publisher_key, certificate.publisher_signature)) continue;
                                const auto history = nodes.ReadAt(*tip, certificate.anchor_height, policy->epochs.max_history_depth);
                                if (!history) continue;
                                const auto historical = history->find(certificate.replacement);
                                if (historical == history->end() ||
                                    !certificate.Matches(genesis, award->award, historical->second, award->recorded_height)) continue;
                                LOCK(wallet->cs_wallet);
                                WalletBatch journal(wallet->GetDatabase());
                                std::vector<uint8_t> saved;
                                if (!journal.ReadAdDelegationDecision(genesis, certificate.award, key, 1, saved)) continue;
                                if (!saved.empty()) {
                                    if (saved.size() != adscoin::AdDeliveryDelegation::WIRE_SIZE) continue;
                                    DataStream previous{Span<const uint8_t>{saved}};
                                    adscoin::AdDeliveryDelegation decision;
                                    previous >> decision;
                                    if (!previous.empty() || decision.Commitment(genesis) != id.second ||
                                        !adscoin::VerifyAdAwardSignature(id.second, key, decision.advertiser_signature)) continue;
                                    certificate.advertiser_signature = decision.advertiser_signature;
                                } else {
                                    if (wallet->IsLocked()) continue;
                                    if (!SignAdWalletAuthorization(*wallet, id.second, key, certificate.advertiser_signature) ||
                                        !certificate.Verify(genesis, award->award, *campaign, *state, award->recorded_height)) continue;
                                    DataStream signed_wire{};
                                    signed_wire << certificate;
                                    saved.assign(UCharCast(signed_wire.data()), UCharCast(signed_wire.data()) + signed_wire.size());
                                    if (!journal.RecordAdDelegationDecision(genesis, certificate.award, key, 1, saved)) continue;
                                }
                                if (!certificate.Verify(genesis, award->award, *campaign, *state, award->recorded_height)) continue;
                            }
                            DataStream output{};
                            output << certificate;
                            (void)node->peerman->SubmitAdvertising(NetMsgType::ADDELEGATE, output);
                        }
                    } catch (const std::exception& e) {
                        LogPrint(BCLog::NET, "Automatic delegation signing deferred: %s\\n", e.what());
                    }
                    return;
                }
            }, 2s);
        }
    }
    // A finite ordered key schedule is authorized independently of award spending.
    if (context.args->IsArgSet("-adrotationwallet")) {
        const auto name = context.args->GetArg("-adrotationwallet", "");
        const auto raw_id = context.args->GetArg("-addeliverynode", "");
        const auto interval = context.args->GetIntArg("-adrotationinterval", 0);
        const auto output = ParseMoney(context.args->GetArg("-adrotationoutput", ""));
        const auto max_fee = ParseMoney(context.args->GetArg("-adrotationmaxfee", ""));
        const auto budget = ParseMoney(context.args->GetArg("-adrotationbudget", ""));
        const auto configured = context.args->GetArgs("-adrotationkey");
        std::vector<uint256> commitments;
        bool valid = raw_id.size() == 64 && IsHex(raw_id) && !uint256S(raw_id).IsNull() &&
            interval > 0 && interval <= std::numeric_limits<int>::max() &&
            output && max_fee && budget && MoneyRange(*output) && MoneyRange(*max_fee) &&
            MoneyRange(*budget) && *output > 0 && *max_fee > 0 && *budget >= *max_fee &&
            configured.size() >= 2 && configured.size() <= 17;
        if (valid) {
            for (const auto& raw : configured) {
                adscoin::AdDeliveryKey key{};
                if (raw.size() != 64 || !IsHex(raw)) { valid = false; break; }
                const auto bytes = ParseHex(raw);
                if (bytes.size() != key.size() ||
                    std::all_of(bytes.begin(), bytes.end(), [](uint8_t b) { return b == 0; })) {
                    valid = false; break;
                }
                std::copy(bytes.begin(), bytes.end(), key.begin());
                const auto commitment = adscoin::AdDeliveryKeyCommitment(key);
                if (std::find(commitments.begin(), commitments.end(), commitment) != commitments.end()) {
                    valid = false; break;
                }
                commitments.push_back(commitment);
            }
        }
        if (valid) {
            const auto id = uint256S(raw_id);
            const auto genesis = Params().GetConsensus().hashGenesisBlock;
            context.scheduler->scheduleEvery([&context, name, id, genesis, interval,
                commitments = std::move(commitments), output = *output, max_fee = *max_fee, budget = *budget] {
                auto* node = context.node_context;
                if (!node || !node->chainman || !node->mempool ||
                    node->chainman->IsInitialBlockDownload()) return;
                for (const auto& wallet : GetWallets(context)) {
                    if (wallet->GetName() != name || !wallet->GetBroadcastTransactions() ||
                        wallet->IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS)) continue;
                    try {
                        const auto read_ready = [&]() -> std::optional<adscoin::AdNodeState> {
                            AssertLockHeld(cs_main);
                            const auto* tip = node->chainman->ActiveChain().Tip();
                            auto* evo = node->chainman->ActiveEvoIfLoaded();
                            const auto& params = Params().GetConsensus();
                            if (!tip || tip->nHeight < 0 || !evo || !evo->evodb ||
                                !adscoin::AdvertisingScheduledAt(tip->nHeight, params)) return std::nullopt;
                            const auto policy = adscoin::BuildAdConsensusPolicy(params, *tip);
                            adscoin::AdNodeDb nodes(*evo->evodb, genesis);
                            if (!policy || !nodes.IsAtTip(tip->GetBlockHash())) return std::nullopt;
                            const auto state = nodes.Read(id);
                            if (!state || !state->IsActive() ||
                                state->registration.role != static_cast<uint8_t>(adscoin::AdNodeRole::DELIVERY) ||
                                state->update_sequence == std::numeric_limits<uint32_t>::max()) return std::nullopt;
                            const uint64_t last = std::max(state->registered_height, state->updated_height);
                            if (static_cast<uint64_t>(tip->nHeight) < last +
                                std::max<uint64_t>(interval, policy->epochs.max_history_depth)) return std::nullopt;
                            return state;
                        };
                        std::optional<adscoin::AdNodeState> state;
                        {
                            LOCK(cs_main);
                            state = read_ready();
                        }
                        if (!state) return;
                        const auto current = std::find(commitments.begin(), commitments.end(), state->current_service_hash);
                        if (current == commitments.end() || std::next(current) == commitments.end()) return;
                        adscoin::AdNodeUpdate update;
                        update.node_id = id;
                        update.sequence = state->update_sequence + 1;
                        update.operator_key = state->current_operator_key;
                        update.service_hash = *std::next(current);
                        // Do not register a key unless the service can actually
                        // use its protected secret. Prove possession locally,
                        // without holding chain or wallet locks.
                        adscoin::AdDeliveryKey next_key{};
                        const auto raw_next = context.args->GetArgs("-adrotationkey");
                        const auto index = static_cast<size_t>(std::distance(commitments.cbegin(), current)) + 1;
                        if (index >= raw_next.size() || !IsHex(raw_next[index])) return;
                        const auto next_bytes = ParseHex(raw_next[index]);
                        if (next_bytes.size() != next_key.size()) return;
                        std::copy(next_bytes.begin(), next_bytes.end(), next_key.begin());
                        if (adscoin::AdDeliveryKeyCommitment(next_key) != update.service_hash) return;
                        HashWriter challenge;
                        challenge << std::string_view{"AdsCoin/Wallet/RotationPossession/v1"}
                                  << genesis << id << update.sequence << update.service_hash;
                        adscoin::AdDeliverySignature proof{};
                        if (!adscoin::SignHistoricalDeliveryEvent(next_key, challenge.GetHash(), proof)) return;
                        const CKeyID owner{state->registration.owner_key};
                        const auto dest = PKHash(owner);
                        CMutableTransaction tx;
                        CAmount fee{0};
                        bool replay{false};
                        {
                            LOCK(wallet->cs_wallet);
                            if (!(wallet->IsMine(dest) & ISMINE_SPENDABLE)) return;
                            WalletBatch journal(wallet->GetDatabase());
                            std::pair<int64_t, CMutableTransaction> saved;
                            if (!journal.ReadAdKeyRotation(genesis, id, update.sequence, saved, replay)) return;
                            if (replay) {
                                fee = saved.first;
                                tx = std::move(saved.second);
                                const auto prior = adscoin::DecodeAdNodeUpdate(CTransaction{tx});
                                if (!prior || prior->node_id != id || prior->sequence != update.sequence ||
                                    prior->operator_key != update.operator_key || prior->service_hash != update.service_hash ||
                                    fee <= 0 || fee > max_fee) return;
                            }
                        }
                        bilingual_str error;
                        if (!replay) {
                            if (wallet->IsLocked()) return;
                            tx.nVersion = CTransaction::SPECIAL_VERSION;
                            tx.nType = TRANSACTION_ADSCOIN_AD_NODE_UPDATE;
                            SetAdWalletPayload(tx, update);
                            if (!FundAdWalletTransaction(*wallet, tx, CTxOut{output, GetScriptForDestination(dest)},
                                fee, error) || fee <= 0 || fee > max_fee) return;
                            LOCK(wallet->cs_wallet);
                            if (wallet->IsLocked() || !SignAdWalletAuthorization(*wallet,
                                adscoin::AdNodeUpdateHash(genesis, CTransaction{tx}, update), owner, update.signature)) return;
                            SetAdWalletPayload(tx, update);
                            if (!wallet->SignTransaction(tx)) return;
                        }
                        const auto signed_tx = MakeTransactionRef(tx);
                        const auto result = node::BroadcastTransactionWithAdmission(*node, signed_tx, error,
                            max_fee, true, false, [&](CAmount exact_fee) {
                                const auto now = read_ready();
                                if (!now || now->update_sequence != state->update_sequence ||
                                    now->current_service_hash != state->current_service_hash ||
                                    now->current_operator_key != update.operator_key ||
                                    now->registration.owner_key != state->registration.owner_key ||
                                    exact_fee != fee || exact_fee <= 0 || exact_fee > max_fee) return false;
                                LOCK(wallet->cs_wallet);
                                WalletBatch journal(wallet->GetDatabase());
                                return journal.ReserveAdKeyRotation(genesis, id, update.sequence,
                                    *signed_tx, exact_fee, budget);
                            });
                        if (result != TransactionError::OK)
                            LogPrint(BCLog::NET, "Automatic delivery key rotation deferred: %s\n", error.original);
                    } catch (const std::exception& e) {
                        LogPrint(BCLog::NET, "Automatic delivery key rotation deferred: %s\n", e.what());
                    }
                    return;
                }
            }, 10s);
        } else {
            LogPrint(BCLog::NET, "Invalid automatic delivery key rotation authorization\n");
        }
    }

    // Explicit finite campaign plans and optional successors. Principal and fee limits are
    // independent of bidding exposure and award transaction fees.
    if (context.args->IsArgSet("-adcampaignplan") &&
        context.args->IsArgSet("-adawardwallet") &&
        context.args->GetArg("-adawardrole", "") == "advertiser") {
        const auto name = context.args->GetArg("-adawardwallet", "");
        const auto dest = DecodeDestination(context.args->GetArg("-adawardkey", ""));
        const auto* pk = std::get_if<PKHash>(&dest);
        const auto principal_limit = ParseMoney(context.args->GetArg("-adcampaignprincipal", ""));
        const auto fee_limit = ParseMoney(context.args->GetArg("-adcampaignfees", ""));
        const auto net_limit = context.args->IsArgSet("-adcampaignnetprincipal")
            ? ParseMoney(context.args->GetArg("-adcampaignnetprincipal", "")) : principal_limit;
        const auto max_fee = ParseMoney(context.args->GetArg("-adcampaignmaxfee", ""));
        const auto genesis = Params().GetConsensus().hashGenesisBlock;
        std::vector<ScheduledCampaign> plans;
        bool valid = pk && principal_limit && fee_limit && max_fee && net_limit &&
            MoneyRange(*net_limit) && *net_limit > 0 && *net_limit <= *principal_limit &&
            MoneyRange(*principal_limit) && MoneyRange(*fee_limit) && MoneyRange(*max_fee) &&
            *principal_limit > 0 && *fee_limit > 0 && *max_fee > 0 && *max_fee <= *fee_limit;
        if (valid) {
            const auto schedule = ExpandAutomaticCampaignPlans(*context.args, genesis, ToKeyID(*pk));
            if (!schedule) valid = false;
            else {
                CAmount total{0};
                for (const auto& entry : *schedule) {
                    const auto principal = entry.plan.registration.campaign.budget;
                    if (principal > *principal_limit - total) { valid = false; break; }
                    total += principal;
                    plans.push_back(entry);
                }
            }
        }
        if (valid && !plans.empty()) {
            const CKeyID key = ToKeyID(*pk);
            auto cursor = std::make_shared<size_t>(0);
            context.scheduler->scheduleEvery([&context, name, dest, key, genesis, plans = std::move(plans),
                principal_limit = *principal_limit, net_limit = *net_limit, fee_limit = *fee_limit, max_fee = *max_fee, cursor] {
                auto* node = context.node_context;
                if (!node || !node->chainman || !node->mempool || node->chainman->IsInitialBlockDownload()) return;
                for (const auto& wallet : GetWallets(context)) {
                    if (wallet->GetName() != name || !wallet->GetBroadcastTransactions() ||
                        wallet->IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS)) continue;
                    const auto& entry = plans[*cursor];
                    auto registration = entry.plan.registration;
                    *cursor = (*cursor + 1) % plans.size();
                    const auto& c = registration.campaign;
                    const auto id = c.Id(genesis);
                    try {
                        {
                            LOCK(cs_main);
                            const auto* tip = node->chainman->ActiveChain().Tip();
                            auto* evo = node->chainman->ActiveEvoIfLoaded();
                            if (!tip || !evo || !evo->evodb ||
                                !adscoin::AdvertisingScheduledAt(tip->nHeight, Params().GetConsensus()) ||
                                static_cast<uint64_t>(tip->nHeight) + 1 >= c.expiry_height) return;
                            adscoin::AdCampaignDb campaigns(*evo->evodb, genesis);
                            if (!campaigns.IsAtTip(tip->GetBlockHash()) || campaigns.Read(id)) return;
                            if (entry.predecessor) {
                                const auto policy = adscoin::BuildAdConsensusPolicy(Params().GetConsensus(), *tip);
                                const auto predecessor = campaigns.Read(entry.predecessor->Id(genesis));
                                // Only a fully settled predecessor may renew early.
                                // Reserved or temporarily unavailable funds do not count.
                                // Preserve the same history-depth wait for either trigger.
                                if (!policy || !predecessor) return;
                                const bool exhausted = !predecessor->IsRefunded() &&
                                    predecessor->remaining == 0 &&
                                    predecessor->settled == predecessor->campaign.budget &&
                                    predecessor->last_settlement_height > 0;
                                const uint64_t trigger = exhausted
                                    ? predecessor->last_settlement_height
                                    : predecessor->campaign.expiry_height;
                                if (uint64_t{static_cast<uint32_t>(tip->nHeight)} <
                                    trigger + policy->epochs.max_history_depth) return;
                            }
                        }
                        CMutableTransaction tx;
                        CAmount actual_fee{0};
                        bool replay{false};
                        {
                            LOCK(wallet->cs_wallet);
                            if (!(wallet->IsMine(dest) & ISMINE_SPENDABLE)) return;
                            WalletBatch journal(wallet->GetDatabase());
                            std::pair<int64_t, CMutableTransaction> saved;
                            if (!journal.ReadAutomaticAdCampaign(genesis, id, saved, replay)) return;
                            if (replay) {
                                actual_fee = saved.first;
                                tx = std::move(saved.second);
                                const auto prior = adscoin::DecodeAdCampaignRegistration(CTransaction{tx});
                                if (!prior || prior->campaign.Id(genesis) != id ||
                                    actual_fee <= 0 || actual_fee > max_fee) return;
                            }
                        }
                        bilingual_str error;
                        if (!replay) {
                            if (wallet->IsLocked()) return;
                            tx.nVersion = CTransaction::SPECIAL_VERSION;
                            tx.nType = TRANSACTION_ADSCOIN_AD_CAMPAIGN;
                            SetAdWalletPayload(tx, registration);
                            if (!FundAdWalletTransaction(*wallet, tx,
                                CTxOut{c.budget, adscoin::AdEscrowScript(id)}, actual_fee, error) ||
                                actual_fee <= 0 || actual_fee > max_fee) return;
                            LOCK(wallet->cs_wallet);
                            if (wallet->IsLocked() || !SignAdWalletAuthorization(*wallet,
                                adscoin::AdCampaignSigningHash(genesis, CTransaction{tx}, c),
                                key, registration.signature)) return;
                            SetAdWalletPayload(tx, registration);
                            if (!wallet->SignTransaction(tx)) return;
                        }
                        const auto signed_tx = MakeTransactionRef(tx);
                        if (node->mempool->get(signed_tx->GetHash())) return;
                        const auto result = node::BroadcastTransactionWithAdmission(*node,
                            signed_tx, error, max_fee, true, false, [&](CAmount exact_fee) {
                                AssertLockHeld(cs_main);
                                const auto* tip = node->chainman->ActiveChain().Tip();
                                auto* evo = node->chainman->ActiveEvoIfLoaded();
                                if (!tip || !evo || !evo->evodb || tip->nHeight < 0) return false;
                                const auto policy = adscoin::BuildAdConsensusPolicy(Params().GetConsensus(), *tip);
                                adscoin::AdCampaignDb campaigns(*evo->evodb, genesis);
                                if (!policy || !campaigns.IsAtTip(tip->GetBlockHash())) return false;
                                LOCK(wallet->cs_wallet);
                                WalletBatch journal(wallet->GetDatabase());
                                CAmount credit{0};
                                // Recompute from the active chain at every admission, never
                                // persist a reusable credit that could survive a reorg.
                                if (net_limit < principal_limit) for (const auto& prior : plans) {
                                    const auto prior_id = prior.plan.registration.campaign.Id(genesis);
                                    const auto state = campaigns.Read(prior_id);
                                    if (!state || !state->IsRefunded() ||
                                        uint64_t{static_cast<uint32_t>(tip->nHeight)} <
                                            uint64_t{state->refunded_height} + policy->epochs.max_history_depth) continue;
                                    std::pair<int64_t, CMutableTransaction> funded, refund;
                                    bool funded_exists{false}, refund_exists{false};
                                    if (!journal.ReadAutomaticAdCampaign(genesis, prior_id, funded, funded_exists) ||
                                        !journal.ReadAutomaticAdRefund(genesis, prior_id, refund, refund_exists)) return false;
                                    if (!funded_exists || !refund_exists) continue;
                                    const auto registered = adscoin::DecodeAdCampaignRegistration(CTransaction{funded.second});
                                    const auto returned = adscoin::DecodeAdRefund(CTransaction{refund.second});
                                    if (!registered || registered->campaign.Id(genesis) != prior_id ||
                                        !returned || returned->campaign_id != prior_id ||
                                        CTransaction{refund.second}.GetHash().ToUint256() != state->refund_txid ||
                                        refund.second.vout.size() != 1 || refund.first <= 0 ||
                                        refund.first >= state->refunded ||
                                        refund.second.vout[0].nValue != state->refunded - refund.first ||
                                        refund.second.vout[0].scriptPubKey != GetScriptForDestination(dest)) continue;
                                    const auto value = refund.second.vout[0].nValue;
                                    if (!MoneyRange(value) || value > principal_limit - credit) return false;
                                    credit += value;
                                }
                                const auto effective_limit = net_limit + std::min(credit, principal_limit - net_limit);
                                return exact_fee == actual_fee && exact_fee > 0 && exact_fee <= max_fee &&
                                    journal.ReserveAutomaticAdCampaign(genesis, id, *signed_tx, c.budget,
                                        exact_fee, effective_limit, fee_limit);
                            });
                        if (result != TransactionError::OK && result != TransactionError::ALREADY_IN_CHAIN)
                            LogPrint(BCLog::NET, "Automatic campaign registration deferred: %s\n", error.original);
                    } catch (const std::exception& e) {
                        LogPrint(BCLog::NET, "Automatic campaign funding deferred: %s\n", e.what());
                    }
                    return;
                }
            }, 10s);
        } else LogPrintf("Automatic campaign registration: invalid plan or funding authorization\n");
    }
    // Refund only explicitly configured campaign plans, to their registered
    // owner. Refund fees share the campaign fee authorization, but returned
    // principal never replenishes the lifetime funding authorization.
    if (context.args->IsArgSet("-adcampaignplan") &&
        context.args->IsArgSet("-adawardwallet") &&
        context.args->GetArg("-adawardrole", "") == "advertiser") {
        const auto name = context.args->GetArg("-adawardwallet", "");
        const auto dest = DecodeDestination(context.args->GetArg("-adawardkey", ""));
        const auto* pk = std::get_if<PKHash>(&dest);
        const auto max_fee = ParseMoney(context.args->GetArg("-adcampaignmaxfee", ""));
        const auto fee_limit = ParseMoney(context.args->GetArg("-adcampaignfees", ""));
        const auto genesis = Params().GetConsensus().hashGenesisBlock;
        if (pk && max_fee && fee_limit && MoneyRange(*max_fee) && MoneyRange(*fee_limit) &&
            *max_fee > 0 && *fee_limit >= *max_fee) {
            const CKeyID key = ToKeyID(*pk);
            const auto schedule = ExpandAutomaticCampaignPlans(*context.args, genesis, key);
            if (schedule && !schedule->empty()) {
                auto cursor = std::make_shared<size_t>(0);
                context.scheduler->scheduleEvery([&context, name, dest, key, genesis, plans = *schedule,
                    max_fee = *max_fee, fee_limit = *fee_limit, cursor] {
                    auto* node = context.node_context;
                    if (!node || !node->chainman || !node->mempool || node->chainman->IsInitialBlockDownload()) return;
                    for (const auto& wallet : GetWallets(context)) {
                        if (wallet->GetName() != name || !wallet->GetBroadcastTransactions() ||
                            wallet->IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS)) continue;
                        const auto id = plans[*cursor].plan.registration.campaign.Id(genesis);
                        *cursor = (*cursor + 1) % plans.size();
                        try {
                            CMutableTransaction tx;
                            CAmount fee{0};
                            {
                                LOCK(cs_main);
                                const auto* tip = node->chainman->ActiveChain().Tip();
                                auto* evo = node->chainman->ActiveEvoIfLoaded();
                                const auto& params = Params().GetConsensus();
                                if (!tip || !evo || !evo->evodb ||
                                    !adscoin::AdvertisingScheduledAt(tip->nHeight, params)) return;
                                adscoin::AdCampaignDb campaigns(*evo->evodb, genesis);
                                if (!campaigns.IsAtTip(tip->GetBlockHash())) return;
                                const auto state = campaigns.Read(id);
                                if (!state || !state->IsOpen() || state->campaign.advertiser_key != key ||
                                    int64_t{tip->nHeight} + 1 < state->campaign.expiry_height) return;
                                LOCK(wallet->cs_wallet);
                                if (!(wallet->IsMine(dest) & ISMINE_SPENDABLE)) return;
                                WalletBatch journal(wallet->GetDatabase());
                                std::pair<int64_t, CMutableTransaction> saved;
                                bool exists{false};
                                if (!journal.ReadAutomaticAdRefund(genesis, id, saved, exists)) return;
                                if (exists) {
                                    fee = saved.first;
                                    tx = std::move(saved.second);
                                    const auto payload = adscoin::DecodeAdRefund(CTransaction{tx});
                                    if (!payload || payload->campaign_id != id || fee <= 0 || fee > max_fee ||
                                        tx.vin.size() != 1 || tx.vin[0].prevout != state->escrow ||
                                        tx.vout.size() != 1 || fee >= state->remaining ||
                                        tx.vout[0].nValue != state->remaining - fee ||
                                        tx.vout[0].scriptPubKey != GetScriptForDestination(dest)) return;
                                } else {
                                    if (wallet->IsLocked()) return;
                                    tx.nVersion = CTransaction::SPECIAL_VERSION;
                                    tx.nType = TRANSACTION_ADSCOIN_AD_REFUND;
                                    tx.vin.emplace_back(state->escrow);
                                    tx.vout.emplace_back(state->remaining, GetScriptForDestination(dest));
                                    adscoin::AdRefund refund;
                                    refund.campaign_id = id;
                                    SetAdWalletPayload(tx, refund);
                                    fee = GetRequiredFee(*wallet, GetSerializeSize(CTransaction{tx}));
                                    if (fee <= 0 || fee > max_fee || fee >= state->remaining) return;
                                    tx.vout[0].nValue -= fee;
                                    if (IsDust(tx.vout[0], wallet->chain().relayDustFee()) ||
                                        !SignAdWalletAuthorization(*wallet,
                                            adscoin::AdRefundSigningHash(genesis, CTransaction{tx}, refund),
                                            key, refund.signature)) return;
                                    SetAdWalletPayload(tx, refund);
                                }
                                // Full consensus preflight includes outstanding reservations
                                // and disputes. Never infer refund eligibility from expiry alone.
                                adscoin::AdPendingView pending(*evo->evodb, params, *tip,
                                    node->chainman->ActiveChainstate().CoinsTip());
                                if (!pending.Ready() || !pending.Apply(CTransaction{tx})) return;
                            }
                            const auto signed_tx = MakeTransactionRef(tx);
                            if (node->mempool->get(signed_tx->GetHash())) return;
                            bilingual_str error;
                            const auto result = node::BroadcastTransactionWithAdmission(*node,
                                signed_tx, error, max_fee, true, false, [&](CAmount exact_fee) {
                                    LOCK(wallet->cs_wallet);
                                    WalletBatch journal(wallet->GetDatabase());
                                    return exact_fee == fee && exact_fee > 0 && exact_fee <= max_fee &&
                                        journal.ReserveAutomaticAdRefund(genesis, id, *signed_tx, exact_fee, fee_limit);
                                });
                            if (result != TransactionError::OK && result != TransactionError::ALREADY_IN_CHAIN)
                                LogPrint(BCLog::NET, "Automatic campaign refund deferred: %s\n", error.original);
                        } catch (const std::exception& e) {
                            LogPrint(BCLog::NET, "Automatic campaign refund deferred: %s\n", e.what());
                        }
                        return;
                    }
                }, 10s);
            }
        }
    }
    // Only the explicitly configured advertiser funds its jointly signed
    // awards. The ordinary output returns to its own signer address.
    if (context.args->IsArgSet("-adawardwallet") &&
        context.args->GetArg("-adawardrole", "") == "advertiser" &&
        context.args->IsArgSet("-adawardmaxfee") && context.args->IsArgSet("-adawardbudget") &&
        context.args->IsArgSet("-adawardoutput")) {
        const auto name = context.args->GetArg("-adawardwallet", "");
        const auto dest = DecodeDestination(context.args->GetArg("-adawardkey", ""));
        const auto* pk = std::get_if<PKHash>(&dest);
        const auto fee = ParseMoney(context.args->GetArg("-adawardmaxfee", ""));
        const auto budget = ParseMoney(context.args->GetArg("-adawardbudget", ""));
        const auto amount = ParseMoney(context.args->GetArg("-adawardoutput", ""));
        if (pk && fee && budget && amount && MoneyRange(*fee) && MoneyRange(*budget) &&
            MoneyRange(*amount) && *fee > 0 && *budget > 0 && *amount > 0) {
            const CKeyID key = ToKeyID(*pk);
            auto cursor = std::make_shared<std::optional<uint256>>();
            context.scheduler->scheduleEvery([&context, name, key, dest, fee = *fee,
                budget = *budget, amount = *amount, cursor] {
                auto* node = context.node_context;
                if (!node || !node->peerman || !node->chainman || !node->mempool) return;
                for (const auto& wallet : GetWallets(context)) {
                    if (wallet->GetName() != name || wallet->IsLocked() ||
                        !wallet->GetBroadcastTransactions() ||
                        wallet->IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS)) continue;
                    const auto page = node->peerman->ListCompletedAdvertisingAwards(key, *cursor, 8);
                    if (!page) return;
                    if (page->empty()) { cursor->reset(); return; }
                    for (const auto& [commitment, bytes] : *page) {
                        *cursor = commitment;
                        try {
                            DataStream input{Span<const uint8_t>{bytes}};
                            const auto award = adscoin::DecodeAdPeerAward(input);
                            if (!award) continue;
                            const auto genesis = Params().GetConsensus().hashGenesisBlock;
                            const auto opportunity = award->request.Id(genesis);
                            CMutableTransaction tx;
                            CAmount actual_fee{0};
                            bool replay{false};
                            {
                                LOCK(wallet->cs_wallet);
                                if (!(wallet->IsMine(dest) & ISMINE_SPENDABLE)) return;
                                WalletBatch batch(wallet->GetDatabase());
                                replay = batch.HasFundedAdAward(genesis, opportunity);
                                if (replay) {
                                    std::pair<int64_t, CMutableTransaction> saved;
                                    if (!batch.ReadFundedAdAward(genesis, opportunity, saved)) continue;
                                    actual_fee = saved.first;
                                    tx = std::move(saved.second);
                                    if (actual_fee <= 0 || actual_fee > fee ||
                                        tx.nType != TRANSACTION_ADSCOIN_AD_AWARD ||
                                        tx.vExtraPayload != bytes) continue;
                                }
                            }
                            bilingual_str error;
                            if (!replay) {
                                tx.nVersion = CTransaction::SPECIAL_VERSION;
                                tx.nType = TRANSACTION_ADSCOIN_AD_AWARD;
                                SetAdWalletPayload(tx, *award);
                                if (!FundAdWalletTransaction(*wallet, tx,
                                    CTxOut{amount, GetScriptForDestination(dest)}, actual_fee, error) ||
                                    actual_fee <= 0 || actual_fee > fee) continue;
                                LOCK(wallet->cs_wallet);
                                if (wallet->IsLocked() || !wallet->SignTransaction(tx)) continue;
                            }
                            const auto signed_tx = MakeTransactionRef(tx);
                            if (node->mempool->get(signed_tx->GetHash())) continue;
                            const auto result = node::BroadcastTransactionWithAdmission(*node,
                                signed_tx, error, fee, true, false, [&](CAmount exact_fee) {
                                    LOCK(wallet->cs_wallet);
                                    WalletBatch batch(wallet->GetDatabase());
                                    return exact_fee > 0 && exact_fee <= fee &&
                                        batch.ReserveAdAwardFee(genesis, opportunity, *signed_tx, exact_fee, budget);
                                });
                            if (result != TransactionError::OK && result != TransactionError::ALREADY_IN_CHAIN)
                                LogPrint(BCLog::NET, "Automatic award registration deferred: %s\n", error.original);
                            return; // one funded admission per tick
                        } catch (const std::exception& e) {
                            LogPrint(BCLog::NET, "Automatic award funding deferred: %s\n", e.what());
                        }
                    }
                    return;
                }
            }, 2s);
        } else LogPrintf("Automatic award registration: invalid fee budget or self output\n");
    }
    // Use the same explicit lifetime fee authorization as award funding;
    // delegation registration cannot silently allocate a second budget.
    if (context.args->IsArgSet("-adawardwallet") &&
        context.args->GetArg("-adawardrole", "") == "advertiser" &&
        context.args->IsArgSet("-adawardmaxfee") && context.args->IsArgSet("-adawardbudget") &&
        context.args->IsArgSet("-adawardoutput")) {
        const auto name = context.args->GetArg("-adawardwallet", "");
        const auto dest = DecodeDestination(context.args->GetArg("-adawardkey", ""));
        const auto* pk = std::get_if<PKHash>(&dest);
        const auto fee = ParseMoney(context.args->GetArg("-adawardmaxfee", ""));
        const auto budget = ParseMoney(context.args->GetArg("-adawardbudget", ""));
        const auto amount = ParseMoney(context.args->GetArg("-adawardoutput", ""));
        if (pk && fee && budget && amount && MoneyRange(*fee) && MoneyRange(*budget) &&
            MoneyRange(*amount) && *fee > 0 && *budget > 0 && *amount > 0) {
            const CKeyID key = ToKeyID(*pk);
            auto cursor = std::make_shared<std::optional<std::pair<uint256, uint256>>>();
            context.scheduler->scheduleEvery([&context, name, key, dest, fee = *fee,
                budget = *budget, amount = *amount, cursor] {
                auto* node = context.node_context;
                if (!node || !node->peerman || !node->chainman || !node->mempool ||
                    node->chainman->IsInitialBlockDownload()) return;
                for (const auto& wallet : GetWallets(context)) {
                    if (wallet->GetName() != name || wallet->IsLocked() ||
                        !wallet->GetBroadcastTransactions() ||
                        wallet->IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS)) continue;
                    try {
                        const auto page = node->peerman->ListAdvertisingDelegationWork(key, *cursor, 8);
                        if (page.empty()) { cursor->reset(); return; }
                        for (const auto& [id, bytes] : page) {
                            *cursor = id;
                            if (bytes.size() != adscoin::AdDeliveryDelegation::WIRE_SIZE) continue;
                            DataStream input{Span<const uint8_t>{bytes}};
                            adscoin::AdDeliveryDelegation certificate;
                            input >> certificate;
                            const auto genesis = Params().GetConsensus().hashGenesisBlock;
                            if (!input.empty() || !certificate.ValidShape() || certificate.award != id.first ||
                                certificate.Commitment(genesis) != id.second) continue;
                            {
                                LOCK(cs_main);
                                const auto* tip = node->chainman->ActiveChain().Tip();
                                auto* evo = node->chainman->ActiveEvoIfLoaded();
                                const auto now = GetTime<std::chrono::milliseconds>().count();
                                if (!tip || !evo || !evo->evodb || now <= 0) return;
                                const auto policy = adscoin::BuildAdConsensusPolicy(Params().GetConsensus(), *tip);
                                if (!policy || certificate.anchor_height > static_cast<uint32_t>(tip->nHeight) ||
                                    static_cast<uint32_t>(tip->nHeight) - certificate.anchor_height > policy->epochs.max_history_depth ||
                                    certificate.ends_ms <= static_cast<uint64_t>(now)) continue;
                                const auto* anchor = tip->GetAncestor(static_cast<int>(certificate.anchor_height));
                                if (!anchor || anchor->GetBlockHash() != certificate.anchor) continue;
                                const auto block = tip->GetBlockHash();
                                adscoin::AdAwardDb awards(*evo->evodb, genesis);
                                adscoin::AdCampaignDb campaigns(*evo->evodb, genesis);
                                adscoin::AdReservationDb reservations(*evo->evodb, genesis);
                                adscoin::AdDisputeDb disputes(*evo->evodb, genesis);
                                adscoin::AdDelegationDb delegations(*evo->evodb, genesis);
                                adscoin::AdNodeDb nodes(*evo->evodb, genesis);
                                if (!awards.IsAtTip(block) || !campaigns.IsAtTip(block) || !reservations.IsAtTip(block) ||
                                    !disputes.IsAtTip(block) || !delegations.IsAtTip(block) || !nodes.IsAtTip(block)) return;
                                if (delegations.Read(certificate.award)) continue;
                                const auto award = awards.Read(certificate.award);
                                if (!award) continue;
                                const auto campaign = campaigns.Read(award->award.campaign_id);
                                const auto reservation = reservations.ReadRecord(block, certificate.award);
                                const auto dispute = disputes.ReadRecord(block, certificate.award);
                                const auto state = nodes.Read(certificate.replacement);
                                if (!campaign || campaign->campaign.advertiser_key != key ||
                                    static_cast<uint64_t>(tip->nHeight) + 1 >= campaign->campaign.expiry_height ||
                                    !reservation || reservation->released || reservation->Outstanding() <= 0 ||
                                    reservation->award_commitment != certificate.award_commitment ||
                                    static_cast<uint64_t>(tip->nHeight) + 1 > reservation->expires_height ||
                                    (dispute && dispute->verdict != static_cast<uint8_t>(adscoin::AdDisputeVerdict::UPHOLD_AWARD)) ||
                                    !state || !certificate.Verify(genesis, award->award, *campaign, *state, award->recorded_height)) continue;
                            }
                            CMutableTransaction tx;
                            CAmount actual_fee{0};
                            bool replay{false};
                            {
                                LOCK(wallet->cs_wallet);
                                if (!(wallet->IsMine(dest) & ISMINE_SPENDABLE)) return;
                                WalletBatch batch(wallet->GetDatabase());
                                replay = batch.HasFundedAdDelegation(genesis, certificate.award);
                                if (replay) {
                                    std::pair<int64_t, CMutableTransaction> saved;
                                    if (!batch.ReadFundedAdDelegation(genesis, certificate.award, saved)) continue;
                                    actual_fee = saved.first;
                                    tx = std::move(saved.second);
                                    if (actual_fee <= 0 || actual_fee > fee ||
                                        tx.nType != TRANSACTION_ADSCOIN_AD_DELEGATION ||
                                        tx.vExtraPayload != bytes) continue;
                                }
                            }
                            bilingual_str error;
                            if (!replay) {
                                tx.nVersion = CTransaction::SPECIAL_VERSION;
                                tx.nType = TRANSACTION_ADSCOIN_AD_DELEGATION;
                                SetAdWalletPayload(tx, certificate);
                                if (!FundAdWalletTransaction(*wallet, tx,
                                    CTxOut{amount, GetScriptForDestination(dest)}, actual_fee, error) ||
                                    actual_fee <= 0 || actual_fee > fee) continue;
                                LOCK(wallet->cs_wallet);
                                if (wallet->IsLocked() || !wallet->SignTransaction(tx)) continue;
                            }
                            const auto signed_tx = MakeTransactionRef(tx);
                            if (node->mempool->get(signed_tx->GetHash())) continue;
                            const auto result = node::BroadcastTransactionWithAdmission(*node,
                                signed_tx, error, fee, true, false, [&](CAmount exact_fee) {
                                    LOCK(wallet->cs_wallet);
                                    WalletBatch batch(wallet->GetDatabase());
                                    return exact_fee == actual_fee && exact_fee > 0 && exact_fee <= fee &&
                                        batch.ReserveAdDelegationFee(genesis, certificate.award, *signed_tx, exact_fee, budget);
                                });
                            if (result != TransactionError::OK && result != TransactionError::ALREADY_IN_CHAIN)
                                LogPrint(BCLog::NET, "Automatic delegation registration deferred: %s\n", error.original);
                            return;
                        }
                    } catch (const std::exception& e) {
                        LogPrint(BCLog::NET, "Automatic delegation funding deferred: %s\n", e.what());
                    }
                    return;
                }
            }, 2s);
        }
    }
    if (context.args->IsArgSet("-adresolutionwallet")) {
        const auto name = context.args->GetArg("-adresolutionwallet", "");
        const auto dest = DecodeDestination(context.args->GetArg("-adresolutionaddress", ""));
        const auto fee = ParseMoney(context.args->GetArg("-adresolutionmaxfee", ""));
        const auto budget = ParseMoney(context.args->GetArg("-adresolutionbudget", ""));
        const auto amount = ParseMoney(context.args->GetArg("-adresolutionoutput", ""));
        if (IsValidDestination(dest) && fee && budget && amount &&
            MoneyRange(*fee) && MoneyRange(*budget) && MoneyRange(*amount) &&
            *fee > 0 && *budget > 0 && *amount > 0) {
            auto cursor = std::make_shared<std::optional<uint256>>();
            context.scheduler->scheduleEvery([&context, name, dest, fee = *fee,
                budget = *budget, amount = *amount, cursor] {
                auto* node = context.node_context;
                if (!node || !node->peerman || !node->chainman || !node->mempool) return;
                for (const auto& wallet : GetWallets(context)) {
                    if (wallet->GetName() != name || wallet->IsLocked() ||
                        !wallet->GetBroadcastTransactions() ||
                        wallet->IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS)) continue;
                    try {
                        const auto page = node->peerman->ListAdvertisingResolutions(*cursor, 8);
                        if (page.empty()) { cursor->reset(); return; }
                        for (const auto& [commitment, bytes] : page) {
                            *cursor = commitment;
                            if (bytes.size() != adscoin::AdDisputeResolution::WIRE_SIZE) continue;
                            DataStream input{Span<const uint8_t>{bytes}};
                            adscoin::AdDisputeResolution resolution;
                            input >> resolution;
                            const auto genesis = Params().GetConsensus().hashGenesisBlock;
                            if (!input.empty() || !resolution.ValidShape() ||
                                resolution.Commitment(genesis) != commitment) continue;
                            const auto cert = node->peerman->GetAdvertisingDisputeCertificate(
                                resolution.award_id, resolution.findings, resolution.verdict);
                            if (!cert) continue;
                            CMutableTransaction tx;
                            CAmount actual_fee{0};
                            bool replay{false};
                            {
                                LOCK(wallet->cs_wallet);
                                if (!(wallet->IsMine(dest) & ISMINE_SPENDABLE)) return;
                                WalletBatch batch(wallet->GetDatabase());
                                replay = batch.HasFundedAdResolution(genesis, resolution.award_id);
                                if (replay) {
                                    std::pair<int64_t, CMutableTransaction> saved;
                                    if (!batch.ReadFundedAdResolution(genesis, resolution.award_id, saved)) continue;
                                    actual_fee = saved.first;
                                    tx = std::move(saved.second);
                                    if (actual_fee <= 0 || actual_fee > fee ||
                                        tx.nType != TRANSACTION_ADSCOIN_AD_RESOLUTION ||
                                        tx.vExtraPayload.size() != adscoin::AdDisputeResolution::WIRE_SIZE) continue;
                                    DataStream previous{Span<const uint8_t>{tx.vExtraPayload}};
                                    adscoin::AdDisputeResolution old;
                                    previous >> old;
                                    if (!previous.empty() || old.Commitment(genesis) != commitment) continue;
                                }
                            }
                            bilingual_str error;
                            if (!replay) {
                                tx.nVersion = CTransaction::SPECIAL_VERSION;
                                tx.nType = TRANSACTION_ADSCOIN_AD_RESOLUTION;
                                SetAdWalletPayload(tx, resolution);
                                if (!FundAdWalletTransaction(*wallet, tx,
                                    CTxOut{amount, GetScriptForDestination(dest)}, actual_fee, error) ||
                                    actual_fee <= 0 || actual_fee > fee) continue;
                                LOCK(wallet->cs_wallet);
                                if (wallet->IsLocked() || !wallet->SignTransaction(tx)) continue;
                            }
                            const auto signed_tx = MakeTransactionRef(tx);
                            if (node->mempool->get(signed_tx->GetHash())) continue;
                            const auto sent = node::BroadcastTransactionWithAdmission(*node,
                                signed_tx, error, fee, true, false, [&](CAmount exact_fee) {
                                    LOCK(wallet->cs_wallet);
                                    WalletBatch batch(wallet->GetDatabase());
                                    return exact_fee == actual_fee && exact_fee > 0 && exact_fee <= fee &&
                                        batch.ReserveAdResolutionFee(genesis, resolution.award_id, *signed_tx, exact_fee, budget);
                                });
                            if (sent != TransactionError::OK && sent != TransactionError::ALREADY_IN_CHAIN)
                                LogPrint(BCLog::NET, "Automatic dispute resolution deferred: %s\n", error.original);
                            return;
                        }
                    } catch (const std::exception& e) {
                        LogPrint(BCLog::NET, "Automatic dispute resolution deferred: %s\n", e.what());
                    }
                    return;
                }
            }, 10s);
        } else LogPrintf("Automatic dispute resolution: invalid funding authorization\n");
    }
    if (context.args->IsArgSet("-adverifierwallet") &&
        context.args->IsArgSet("-adverifiernode")) {
        const auto name = context.args->GetArg("-adverifierwallet", "");
        const auto id_hex = context.args->GetArg("-adverifiernode", "");
        if (id_hex.size() == 64 && IsHex(id_hex)) {
            const auto id = uint256S(id_hex);
            if (!id.IsNull()) {
                // The persisted authenticated notice pool is the review inbox.
                // Prefetch ciphertext even while the verifier wallet is locked.
                // Never decrypt, approve or sign a decision in this worker.
                auto evidence_cursor = std::make_shared<std::optional<uint256>>();
                auto evidence_retry = std::make_shared<std::map<uint256, std::chrono::steady_clock::time_point>>();
                context.scheduler->scheduleEvery([&context, name, id, evidence_cursor, evidence_retry] {
                    auto* node = context.node_context;
                    if (!node || !node->peerman || !node->chainman) return;
                    for (const auto& wallet : GetWallets(context)) {
                        if (wallet->GetName() != name) continue;
                        try {
                            const auto now = std::chrono::steady_clock::now();
                            for (auto it = evidence_retry->begin(); it != evidence_retry->end();) {
                                if (it->second <= now) it = evidence_retry->erase(it);
                                else ++it;
                            }
                            const auto page = node->peerman->ListAdvertisingEvidenceWork(id, *evidence_cursor, 8);
                            if (page.empty()) { evidence_cursor->reset(); return; }
                            adscoin::AdCreativeStore store(gArgs.GetDataDirNet());
                            size_t requested{0};
                            for (const auto& raw : page) {
                                DataStream input{Span<const uint8_t>{raw}};
                                adscoin::AdPrivateEvidenceNotice notice;
                                input >> notice;
                                if (!input.empty() || !notice.ValidShape() || notice.recipient != id) continue;
                                *evidence_cursor = notice.award;
                                if (evidence_retry->count(notice.content)) continue;
                                if (evidence_retry->size() >= 4096) break;
                                const bool available = store.Read(notice.content).has_value();
                                if (!available) {
                                    (void)node->peerman->RequestAdvertisingCreative(notice.content);
                                    ++requested;
                                }
                                evidence_retry->emplace(notice.content, now + (available ? std::chrono::seconds{120} : std::chrono::seconds{25}));
                                if (requested >= 2) break;
                            }
                        } catch (const std::exception& e) {
                            LogPrint(BCLog::NET, "Dispute evidence prefetch deferred: %s\n", e.what());
                        }
                        return;
                    }
                }, 10s);
                auto recovery_cursor = std::make_shared<std::optional<uint256>>();
                auto recovery_deadlines = std::make_shared<std::map<uint256,
                    std::pair<uint32_t, std::chrono::steady_clock::time_point>>>();
                context.scheduler->scheduleEvery([&context, name, id, recovery_cursor, recovery_deadlines] {
                    auto* node = context.node_context;
                    if (!node || !node->peerman || !node->chainman) return;
                    for (const auto& wallet : GetWallets(context)) {
                        if (wallet->GetName() != name || wallet->IsLocked()) continue;
                        uint256 commitment;
                        const auto payload = node->peerman->NextAdvertisingRecovery(id, *recovery_cursor, commitment);
                        if (!payload) { recovery_cursor->reset(); return; }
                        *recovery_cursor = commitment;
                        (void)TryAutomaticAdvertisingRecovery(*wallet, *node, id, *payload, *recovery_deadlines);
                        return;
                    }
                }, 10s);
                auto prepare_cursor = std::make_shared<std::optional<uint256>>();
                context.scheduler->scheduleEvery([&context, name, id, prepare_cursor] {
                    auto* node = context.node_context;
                    if (!node || !node->peerman || !node->chainman) return;
                    for (const auto& wallet : GetWallets(context)) {
                        if (wallet->GetName() != name || wallet->IsLocked()) continue;
                        uint256 commitment;
                        const auto payload = node->peerman->NextAdvertisingPrepare(id, *prepare_cursor, commitment);
                        if (!payload) { prepare_cursor->reset(); return; }
                        *prepare_cursor = commitment;
                        (void)TryAutomaticAdvertisingPrepare(*wallet, *node, id, *payload);
                        return;
                    }
                }, 10s);
                auto cursor = std::make_shared<std::optional<uint256>>();
                context.scheduler->scheduleEvery([&context, name, id, cursor] {
                    auto* node = context.node_context;
                    if (!node || !node->peerman || !node->chainman) return;
                    for (const auto& wallet : GetWallets(context)) {
                        if (wallet->GetName() != name || wallet->IsLocked()) continue;
                        uint256 commitment;
                        const auto payload = node->peerman->NextAdvertisingPoADProposal(id, *cursor, commitment);
                        if (!payload) { cursor->reset(); return; }
                        *cursor = commitment;
                        (void)TryAutomaticAdvertisingVote(*wallet, *node, id, *payload);
                        return;
                    }
                }, 10s);
            }
        } else {
            LogPrintf("Automatic PoAD verifier disabled: invalid node identifier\n");
        }
    }
    if (context.args->IsArgSet("-adpenaltywallet") &&
        context.args->IsArgSet("-adpenaltymaxfee") &&
        context.args->IsArgSet("-adpenaltybudget")) {
        const auto max_fee = ParseMoney(context.args->GetArg("-adpenaltymaxfee", ""));
        const auto budget = ParseMoney(context.args->GetArg("-adpenaltybudget", ""));
        if (max_fee && MoneyRange(*max_fee) && *max_fee > 0 &&
            budget && MoneyRange(*budget) && *budget > 0) {
            const auto name = context.args->GetArg("-adpenaltywallet", "");
            auto worker = std::make_shared<AdvertisingPenaltyWorker>();
            context.scheduler->scheduleEvery([&context, name, max_fee, budget, worker] {
                worker->Tick(context, name, *max_fee, *budget);
            }, 30s);
        } else {
            LogPrintf("Automatic advertising penalties disabled: invalid fee cap or budget\n");
        }
    }
    if (context.args->IsArgSet("-adsettlementwallet") &&
        context.args->IsArgSet("-adsettlementmaxfee") &&
        context.args->IsArgSet("-adsettlementbudget")) {
        const auto max_fee = ParseMoney(context.args->GetArg("-adsettlementmaxfee", ""));
        const auto budget = ParseMoney(context.args->GetArg("-adsettlementbudget", ""));
        if (max_fee && MoneyRange(*max_fee) && *max_fee > 0 &&
            budget && MoneyRange(*budget) && *budget > 0) {
            const auto name = context.args->GetArg("-adsettlementwallet", "");
            auto worker = std::make_shared<AdvertisingSettlementWorker>();
            context.scheduler->scheduleEvery([&context, name, max_fee, budget, worker] {
                worker->Tick(context, name, *max_fee, *budget);
            }, 30s);
        } else {
            LogPrintf("Automatic advertising settlement disabled: invalid fee cap or budget\n");
        }
    }
}

void FlushWallets(WalletContext& context)
{
    for (const std::shared_ptr<CWallet>& pwallet : GetWallets(context)) {
        if (CCoinJoinClientOptions::IsEnabled()) {
            // Stop CoinJoin, release keys
            Assert(pwallet->chain().coinJoinLoader())->FlushWallet(pwallet->GetName());
        }
        pwallet->Flush();
    }
}

void UnloadWallets(WalletContext& context)
{
    auto wallets = GetWallets(context);
    while (!wallets.empty()) {
        auto wallet = wallets.back();
        wallets.pop_back();
        std::vector<bilingual_str> warnings;
        RemoveWallet(context, wallet, /*load_on_start=*/std::nullopt, warnings);
        WaitForDeleteWallet(std::move(wallet));
    }
}
} // namespace wallet
