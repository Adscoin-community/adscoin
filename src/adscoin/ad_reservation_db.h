// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#ifndef ADSCOIN_AD_RESERVATION_DB_H
#define ADSCOIN_AD_RESERVATION_DB_H
#include <adscoin/ad_reserved_budget.h>
#include <evo/evodb.h>

namespace adscoin {
using AdReservationRecords = std::map<uint256, AdBudgetReservation>;
struct AdReservationUndo {
    uint256 parent;
    uint32_t height{0};
    AdReservationRecords previous; // changed pre-existing records only
    std::set<uint256> inserted;
    uint256 previous_hash;
    uint256 next_hash;
    SERIALIZE_METHODS(AdReservationUndo, obj) {
        READWRITE(obj.parent, obj.height, obj.previous, obj.inserted, obj.previous_hash, obj.next_hash);
    }
};

// Store independently keyed current records and per-block changed-record undo.
// The enclosing EvoDB block transaction is shared with award and claim DBs.
class AdReservationDb {
    CEvoDB& db;
    const uint256 genesis;
    static std::string TipKey() { return "ads_ad_reservation_tip_v7"; }
    static std::string V6TipKey() { return "ads_ad_reservation_tip_v6"; }
    static std::string V5TipKey() { return "ads_ad_reservation_tip_v5"; }
    struct CampaignBudget {
        CAmount total{0};
        std::set<uint256> awards;
        SERIALIZE_METHODS(CampaignBudget, obj) { READWRITE(obj.total, obj.awards); }
    };
    using CampaignBudgets = std::map<uint256, CampaignBudget>;
    static auto BudgetKey(const uint256& campaign) {
        return std::make_pair(std::string{"ads_ad_reservation_campaign_v6"}, campaign);
    }
    static std::string BudgetHashKey() { return "ads_ad_reservation_campaign_directory_v7"; }
    static std::string BudgetRootKey() { return "ads_ad_reservation_campaign_root_v7"; }
    static auto BudgetShardKey(uint8_t shard) {
        return std::make_pair(std::string{"ads_ad_reservation_campaign_shard_v7"}, shard);
    }
    uint256 BudgetHash(const uint256& campaign, const CampaignBudget& value) const {
        HashWriter h;
        h << std::string_view{"AdsCoin/Reservation/Campaign/v1"} << genesis << campaign << value;
        return h.GetHash();
    }
    static CampaignBudgets BuildBudgets(const AdReservationRecords& records) {
        CampaignBudgets result;
        for (const auto& [id, record] : records) {
            const auto amount = record.Outstanding();
            if (!amount) continue;
            auto& budget = result[record.campaign];
            if (!MoneyRange(amount) || amount > MAX_MONEY - budget.total)
                throw EvoDbInconsistencyError("Invalid campaign reservation sum");
            budget.total += amount;
            budget.awards.insert(id);
        }
        return result;
    }
    using BudgetHashes = std::map<uint256, uint256>;
    using BudgetDirectory = std::map<uint8_t, uint256>;
    uint256 BudgetShardHash(uint8_t shard, const BudgetHashes& hashes) const {
        HashWriter h;
        h << std::string_view{"AdsCoin/Reservation/BudgetShard/v1"} << genesis << shard << hashes;
        return h.GetHash();
    }
    uint256 BudgetRoot(const BudgetDirectory& directory) const {
        HashWriter h;
        h << std::string_view{"AdsCoin/Reservation/BudgetDirectory/v1"} << genesis << directory;
        return h.GetHash();
    }
    BudgetDirectory ReadBudgetDirectory() const {
        BudgetDirectory directory;
        uint256 root;
        if (!db.Read(BudgetHashKey(), directory) || !db.Read(BudgetRootKey(), root) ||
            BudgetRoot(directory) != root)
            throw EvoDbInconsistencyError("Invalid campaign reservation directory");
        return directory;
    }
    BudgetHashes ReadBudgetShard(uint8_t shard, const BudgetDirectory& directory) const {
        BudgetHashes hashes;
        const auto it = directory.find(shard);
        if (it == directory.end()) {
            if (db.Exists(BudgetShardKey(shard)))
                throw EvoDbInconsistencyError("Unindexed campaign budget shard");
            return hashes;
        }
        if (!db.Read(BudgetShardKey(shard), hashes) || hashes.empty() ||
            BudgetShardHash(shard, hashes) != it->second)
            throw EvoDbInconsistencyError("Invalid campaign budget shard");
        for (const auto& [id, hash] : hashes)
            if (id.IsNull() || Shard(id) != shard || hash.IsNull())
                throw EvoDbInconsistencyError("Invalid campaign budget shard member");
        return hashes;
    }
    BudgetHashes ReadBudgetHashes() const {
        const auto directory = ReadBudgetDirectory();
        BudgetHashes hashes;
        for (const auto& [shard, hash] : directory) {
            auto members = ReadBudgetShard(shard, directory);
            hashes.merge(members);
        }
        return hashes;
    }
    void VerifyBudgets(const CampaignBudgets& expected, const BudgetHashes& hashes) const {
        if (expected.size() != hashes.size())
            throw EvoDbInconsistencyError("Campaign reservation directory mismatch");
        for (const auto& [campaign, budget] : expected) {
            CampaignBudget stored;
            const auto it = hashes.find(campaign);
            if (it == hashes.end() || !db.Read(BudgetKey(campaign), stored) ||
                stored.total != budget.total || stored.awards != budget.awards ||
                BudgetHash(campaign, stored) != it->second)
                throw EvoDbInconsistencyError("Campaign reservation index mismatch");
        }
    }
    // Apply the changed records to authenticated campaign aggregates.
    // Remove old contributions before adding new ones to avoid transient
    // overflow when multiple awards for the same campaign change together.
    bool ApplyBudgetDelta(const uint256& tip, const AdReservationRecords& removed,
                          const AdReservationRecords& added,
                          const AdReservedBudget* candidate = nullptr,
                          bool require_empty = false) {
        const auto original_directory = ReadBudgetDirectory();
        auto directory = original_directory;
        std::map<uint8_t, BudgetHashes> shards, originals;
        CampaignBudgets updates;
        const auto load = [&](const uint256& campaign) -> CampaignBudget& {
            auto it = updates.find(campaign);
            if (it != updates.end()) return it->second;
            const auto shard = Shard(campaign);
            if (!shards.count(shard)) {
                auto hashes = ReadBudgetShard(shard, original_directory);
                originals.emplace(shard, hashes);
                shards.emplace(shard, std::move(hashes));
            }
            auto [total, awards] = ReadCampaignBudget(tip, campaign, shards.at(shard));
            return updates.emplace(campaign, CampaignBudget{total, std::move(awards)}).first->second;
        };
        for (const auto& [id, record] : removed) {
            auto& budget = load(record.campaign);
            const auto amount = record.Outstanding();
            if (amount == 0) {
                if (budget.awards.count(id)) return false;
                continue;
            }
            if (budget.total < amount || budget.awards.erase(id) != 1) return false;
            budget.total -= amount;
        }
        for (const auto& [id, record] : added) {
            auto& budget = load(record.campaign);
            const auto amount = record.Outstanding();
            if (amount == 0) {
                if (budget.awards.count(id)) return false;
                continue;
            }
            if (!MoneyRange(amount) || amount > MAX_MONEY - budget.total ||
                !budget.awards.insert(id).second) return false;
            budget.total += amount;
        }
        for (const auto& [campaign, budget] : updates) {
            if (!MoneyRange(budget.total) || (budget.total == 0) != budget.awards.empty()) return false;
            if (candidate && (candidate->Reserved(campaign) != budget.total ||
                candidate->OutstandingAwards(campaign) != budget.awards)) return false;
            auto& hashes = shards.at(Shard(campaign));
            if (budget.total == 0) hashes.erase(campaign);
            else hashes[campaign] = BudgetHash(campaign, budget);
        }
        for (const auto& [shard, hashes] : shards) {
            if (hashes.empty()) directory.erase(shard);
            else directory[shard] = BudgetShardHash(shard, hashes);
        }
        if (require_empty && !directory.empty()) return false;
        for (const auto& [campaign, budget] : updates) {
            const auto& original = originals.at(Shard(campaign));
            const auto& hashes = shards.at(Shard(campaign));
            if (budget.total == 0) {
                if (original.count(campaign)) db.Erase(BudgetKey(campaign));
            } else if (!original.count(campaign) || original.at(campaign) != hashes.at(campaign)) {
                db.Write(BudgetKey(campaign), budget);
            }
        }
        for (const auto& [shard, hashes] : shards) {
            if (hashes == originals.at(shard)) continue;
            if (hashes.empty()) db.Erase(BudgetShardKey(shard));
            else db.Write(BudgetShardKey(shard), hashes);
        }
        if (directory != original_directory) {
            db.Write(BudgetHashKey(), directory);
            db.Write(BudgetRootKey(), BudgetRoot(directory));
        }
        return true;
    }
    static std::string V4TipKey() { return "ads_ad_reservation_tip_v4"; }
    using ShardHashes = std::map<uint8_t, uint256>;
    static std::string ShardHashesKey() { return "ads_ad_reservation_shard_hashes_v5"; }
    uint256 HashShard(uint8_t shard, const AdReservationRecords& records) const {
        HashWriter h;
        h << std::string_view{"AdsCoin/Reservation/Shard/v1"} << genesis << shard << records;
        return h.GetHash();
    }
    uint256 HashDirectory(const ShardHashes& hashes) const {
        HashWriter h;
        h << std::string_view{"AdsCoin/Reservation/Directory/v1"} << genesis << hashes;
        return h.GetHash();
    }
    ShardHashes ReadHashes() const {
        ShardHashes hashes;
        uint256 expected;
        std::set<uint8_t> occupied;
        if (!db.Read(ShardHashesKey(), hashes) || !db.Read(HashKey(), expected) ||
            !db.Read(IndexKey(), occupied) || hashes.size() != occupied.size() ||
            HashDirectory(hashes) != expected)
            throw EvoDbInconsistencyError("Invalid reservation shard commitment directory");
        for (const auto& [shard, hash] : hashes)
            if (!occupied.count(shard) || hash.IsNull())
                throw EvoDbInconsistencyError("Invalid reservation shard commitment");
        return hashes;
    }
    AdReservationRecords ReadShard(uint8_t shard, const ShardHashes& hashes) const {
        const auto hash = hashes.find(shard);
        if (hash == hashes.end()) {
            if (db.Exists(ShardKey(shard)))
                throw EvoDbInconsistencyError("Unindexed reservation shard");
            return {};
        }
        std::set<uint256> members;
        if (!db.Read(ShardKey(shard), members) || members.empty())
            throw EvoDbInconsistencyError("Missing reservation index shard");
        AdReservationRecords records;
        for (const auto& id : members) {
            AdBudgetReservation value;
            if (id.IsNull() || Shard(id) != shard || !db.Read(RecordKey(id), value) ||
                !value.ValidShape())
                throw EvoDbInconsistencyError("Invalid reservation shard record");
            records.emplace(id, std::move(value));
        }
        if (HashShard(shard, records) != hash->second)
            throw EvoDbInconsistencyError("Invalid reservation shard hash");
        return records;
    }
    ShardHashes UpdateHashes(ShardHashes hashes, const AdReservationRecords& records,
                            const std::set<uint8_t>& affected) const {
        std::map<uint8_t, AdReservationRecords> partitions;
        for (const auto& [id, value] : records)
            if (affected.count(Shard(id))) partitions[Shard(id)].emplace(id, value);
        for (const auto shard : affected) {
            const auto it = partitions.find(shard);
            if (it == partitions.end()) hashes.erase(shard);
            else hashes[shard] = HashShard(shard, it->second);
        }
        return hashes;
    }
    static std::string PreviousTipKey() { return "ads_ad_reservation_tip_v3"; }
    static std::string LegacyTipKey() { return "ads_ad_reservation_tip_v1"; }
    static std::string IndexKey() { return "ads_ad_reservation_shards_v4"; }
    static uint8_t Shard(const uint256& id) { return *id.begin(); }
    static auto ShardKey(uint8_t shard) {
        return std::make_pair(std::string{"ads_ad_reservation_shard_v4"}, shard);
    }
    // Only occupied shards are enumerated. Index changes are written to
    // affected shards, using the same EvoDB transaction as record changes.
    void UpdateIndex(const AdReservationRecords& records, const std::set<uint256>& changed) {
        if (changed.empty()) return;
        std::set<uint8_t> occupied;
        if (!db.Read(IndexKey(), occupied))
            throw EvoDbInconsistencyError("Missing reservation shard directory");
        auto next_occupied = occupied;
        std::set<uint8_t> affected;
        for (const auto& id : changed) affected.insert(Shard(id));
        std::map<uint8_t, std::set<uint256>> shards;
        for (const auto& [id, record] : records)
            if (affected.count(Shard(id))) shards[Shard(id)].insert(id);
        for (const auto shard : affected) {
            const auto it = shards.find(shard);
            if (it == shards.end()) {
                db.Erase(ShardKey(shard));
                next_occupied.erase(shard);
            } else {
                db.Write(ShardKey(shard), it->second);
                next_occupied.insert(shard);
            }
        }
        if (next_occupied != occupied) db.Write(IndexKey(), next_occupied);
    }
    static std::string HashKey() { return "ads_ad_reservation_hash_v5"; }
    static auto RecordKey(const uint256& id) {
        return std::make_pair(std::string{"ads_ad_reservation_record_v3"}, id);
    }
    static auto UndoKey(const uint256& block) {
        return std::make_pair(std::string{"ads_ad_reservation_undo_v5"}, block);
    }

    static bool ValidTransition(const AdReservationRecords& previous,
                                const AdReservationRecords& next, uint32_t height) {
        for (const auto& [id, old] : previous) {
            const auto it = next.find(id);
            if (it == next.end()) return false;
            const auto& now = it->second;
            if (old.campaign != now.campaign || old.award_commitment != now.award_commitment ||
                old.prices != now.prices || old.expires_height != now.expires_height ||
                (old.consumed & now.consumed) != old.consumed ||
                (old.released && (!now.released || old.consumed != now.consumed)) ||
                (old.consumed != now.consumed && height > old.expires_height) ||
                (!old.released && now.released && height <= old.expires_height))
                return false;
        }
        for (const auto& [id, now] : next) {
            if (!previous.count(id) && (now.consumed != 0 || now.released ||
                                      now.expires_height <= height)) return false;
        }
        return true;
    }
public:
    AdReservationDb(CEvoDB& database, const uint256& chain_genesis)
        : db(database), genesis(chain_genesis) {}
    [[nodiscard]] bool IsAtTip(const uint256& parent) const {
        uint256 tip;
        return !parent.IsNull() && db.Read(TipKey(), tip) && tip == parent;
    }
    [[nodiscard]] AdReservationRecords Read(const uint256& parent) const {
        if (!IsAtTip(parent)) throw EvoDbInconsistencyError("Reservation ledger parent mismatch");
        const auto hashes = ReadHashes();
        AdReservationRecords records;
        for (const auto& [shard, hash] : hashes) {
            auto members = ReadShard(shard, hashes);
            records.merge(members);
        }
        VerifyBudgets(BuildBudgets(records), ReadBudgetHashes());
        if (!AdReservedBudget(genesis, records).Valid())
            throw EvoDbInconsistencyError("Invalid reservation ledger");
        return records;
    }
    // The loader is bound to the exact committed parent and directory.
    // The DB adapter must outlive the returned candidate map. Callers hold cs_main.
    [[nodiscard]] AdCowMap<AdBudgetReservation> ReadLazy(const uint256& parent) const {
        if (!IsAtTip(parent)) throw EvoDbInconsistencyError("Reservation ledger parent mismatch");
        const auto hashes = ReadHashes();
        std::bitset<256> occupied;
        for (const auto& [shard, hash] : hashes) occupied.set(shard);
        return AdCowMap<AdBudgetReservation>(
            [this, parent, hashes](uint8_t shard) {
                if (!IsAtTip(parent) || ReadHashes() != hashes)
                    throw EvoDbInconsistencyError("Reservation lazy snapshot changed");
                return ReadShard(shard, hashes);
            }, occupied);
    }
    // Verify just the requested shard; full ledger validation remains in Read().
    [[nodiscard]] std::optional<AdBudgetReservation> ReadRecord(const uint256& parent, const uint256& id) const {
        if (!IsAtTip(parent)) throw EvoDbInconsistencyError("Reservation ledger parent mismatch");
        const auto hashes = ReadHashes();
        const auto records = ReadShard(Shard(id), hashes);
        const auto it = records.find(id);
        if (it == records.end()) {
            if (db.Exists(RecordKey(id))) throw EvoDbInconsistencyError("Unindexed reservation record");
            return std::nullopt;
        }
        return it->second;
    }
    // Read a single campaign aggregate without scanning reservation records.
    // Full reads additionally cross-check every aggregate against its records.
    [[nodiscard]] std::pair<CAmount, std::set<uint256>> ReadCampaignBudget(
        const uint256& parent, const uint256& campaign) const {
        if (!IsAtTip(parent)) throw EvoDbInconsistencyError("Reservation ledger parent mismatch");
        return ReadCampaignBudget(parent, campaign, ReadBudgetShard(Shard(campaign), ReadBudgetDirectory()));
    }
private:
    [[nodiscard]] std::pair<CAmount, std::set<uint256>> ReadCampaignBudget(
        const uint256& parent, const uint256& campaign, const BudgetHashes& hashes) const {
        if (!IsAtTip(parent)) throw EvoDbInconsistencyError("Reservation ledger parent mismatch");
        const auto it = hashes.find(campaign);
        CampaignBudget value;
        if (it == hashes.end()) {
            if (db.Exists(BudgetKey(campaign)))
                throw EvoDbInconsistencyError("Unindexed campaign reservation budget");
            return {};
        }
        if (!db.Read(BudgetKey(campaign), value) || value.total <= 0 ||
            !MoneyRange(value.total) || value.awards.empty() ||
            BudgetHash(campaign, value) != it->second)
            throw EvoDbInconsistencyError("Invalid campaign reservation budget");
        return {value.total, std::move(value.awards)};
    }
public:
    [[nodiscard]] AdReservedBudget BeginLedger(const uint256& parent) const {
        auto records = ReadLazy(parent);
        AdReservedBudget ledger(genesis, std::move(records),
            [this, parent](const uint256& campaign) {
                return ReadCampaignBudget(parent, campaign);
            });
        ledger.parent_tip = parent;
        return ledger;
    }
    [[nodiscard]] bool Initialize(const uint256& parent) {
        if (genesis.IsNull() || parent.IsNull() || !db.HasActiveTransaction() ||
            db.Exists(TipKey()) || db.Exists(V6TipKey()) || db.Exists(V5TipKey()) || db.Exists(V4TipKey()) || db.Exists(LegacyTipKey()) || db.Exists(PreviousTipKey()) ||
            db.Exists(IndexKey()) || db.Exists(HashKey()) || db.Exists(BudgetHashKey()) || db.Exists(BudgetRootKey())) return false;
        db.Write(BudgetHashKey(), BudgetDirectory{});
        db.Write(BudgetRootKey(), BudgetRoot(BudgetDirectory{}));
        db.Write(IndexKey(), std::set<uint8_t>{});
        db.Write(ShardHashesKey(), ShardHashes{});
        db.Write(HashKey(), HashDirectory(ShardHashes{}));
        db.Write(TipKey(), parent);
        return true;
    }
    [[nodiscard]] bool Connect(const uint256& parent, const uint256& block,
                                uint32_t height, const AdReservedBudget& ledger) {
        if (!db.HasActiveTransaction() || !IsAtTip(parent) || block.IsNull() ||
            block == parent || height == 0 || !ledger.Valid() || db.Exists(UndoKey(block)))
            return false;
        if (ledger.parent_tip != parent || ledger.genesis != genesis) return false;
        const auto& changes = ledger.Changes();
        AdReservationUndo undo;
        undo.parent = parent;
        undo.height = height;
        const auto before_hashes = ReadHashes();
        undo.previous_hash = HashDirectory(before_hashes);
        std::set<uint8_t> affected;
        for (const auto& [id, now] : changes) {
            if (id.IsNull() || !now.ValidShape()) return false;
            affected.insert(Shard(id));
        }
        AdReservationRecords previous;
        for (const auto shard : affected) {
            auto records = ReadShard(shard, before_hashes);
            previous.merge(records);
        }
        auto next = previous;
        for (const auto& [id, now] : changes) {
            const auto it = previous.find(id);
            if (it == previous.end()) {
                if (db.Exists(RecordKey(id)))
                    throw EvoDbInconsistencyError("Unindexed reservation record");
                undo.inserted.insert(id);
            } else {
                undo.previous.emplace(id, it->second);
            }
            next.insert_or_assign(id, now);
        }
        if (!ValidTransition(previous, next, height)) return false;
        const auto after_hashes = UpdateHashes(before_hashes, next, affected);
        undo.next_hash = HashDirectory(after_hashes);
        if (!ApplyBudgetDelta(parent, undo.previous, changes, &ledger)) return false;
        for (const auto& [id, now] : changes) db.Write(RecordKey(id), now);
        UpdateIndex(next, undo.inserted);
        if (before_hashes != after_hashes) {
            db.Write(ShardHashesKey(), after_hashes);
            db.Write(HashKey(), undo.next_hash);
        }
        db.Write(UndoKey(block), undo);
        db.Write(TipKey(), block);
        return true;
    }
    [[nodiscard]] bool Disconnect(const uint256& block, const uint256& parent,
                                   uint32_t height, bool first_block = false) {
        AdReservationUndo undo;
        if (!db.HasActiveTransaction() || !IsAtTip(block) || parent.IsNull() ||
            parent == block || height == 0 || !db.Read(UndoKey(block), undo) ||
            undo.parent != parent || undo.height != height) return false;
        const auto after_hashes = ReadHashes();
        if (HashDirectory(after_hashes) != undo.next_hash) return false;
        std::set<uint8_t> affected;
        for (const auto& [id, old] : undo.previous) affected.insert(Shard(id));
        for (const auto& id : undo.inserted) affected.insert(Shard(id));
        AdReservationRecords current;
        for (const auto shard : affected) {
            auto records = ReadShard(shard, after_hashes);
            current.merge(records);
        }
        auto previous = current;
        AdReservationRecords removed;
        for (const auto& id : undo.inserted) {
            const auto it = current.find(id);
            if (undo.previous.count(id) || it == current.end()) return false;
            removed.emplace(id, it->second);
            previous.erase(id);
        }
        for (const auto& [id, old] : undo.previous) {
            const auto it = current.find(id);
            if (it == current.end() || !old.ValidShape()) return false;
            removed.emplace(id, it->second);
            previous.insert_or_assign(id, old);
        }
        const auto before_hashes = UpdateHashes(after_hashes, previous, affected);
        if (HashDirectory(before_hashes) != undo.previous_hash ||
            !ValidTransition(previous, current, height) ||
            (first_block && !before_hashes.empty())) return false;
        if (!ApplyBudgetDelta(block, removed, undo.previous, nullptr, first_block)) return false;
        for (const auto& id : undo.inserted) db.Erase(RecordKey(id));
        for (const auto& [id, old] : undo.previous) db.Write(RecordKey(id), old);
        db.Erase(UndoKey(block));
        UpdateIndex(previous, undo.inserted);
        if (first_block) {
            db.Erase(TipKey());
            db.Erase(IndexKey());
            db.Erase(HashKey());
            db.Erase(ShardHashesKey());
            db.Erase(BudgetHashKey());
            db.Erase(BudgetRootKey());
        } else {
            if (before_hashes != after_hashes) {
                db.Write(ShardHashesKey(), before_hashes);
                db.Write(HashKey(), undo.previous_hash);
            }
            db.Write(TipKey(), parent);
        }
        return true;
    }
};
}
#endif
