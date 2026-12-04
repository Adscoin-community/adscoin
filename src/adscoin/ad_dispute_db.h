// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#ifndef ADSCOIN_AD_DISPUTE_DB_H
#define ADSCOIN_AD_DISPUTE_DB_H
#include <adscoin/ad_dispute.h>

namespace adscoin {
using AdDisputeRecords = std::map<uint256, AdDisputeState>;
struct AdDisputeUndo {
    uint256 parent;
    uint32_t height{0};
    AdDisputeRecords previous; // changed pre-existing records only
    std::set<uint256> inserted;
    uint256 previous_hash;
    uint256 next_hash;
    SERIALIZE_METHODS(AdDisputeUndo, obj) {
        READWRITE(obj.parent, obj.height, obj.previous, obj.inserted, obj.previous_hash, obj.next_hash);
    }
};
class AdDisputeDb {
    CEvoDB& db;
    const uint256 genesis;
    static std::string TipKey() { return "ads_ad_dispute_tip_v7"; }
    static std::string V6TipKey() { return "ads_ad_dispute_tip_v6"; }
    static std::string V5TipKey() { return "ads_ad_dispute_tip_v5"; }
    using PendingCampaigns = std::map<uint256, std::set<uint256>>;
    using DeadlineIndex = std::map<uint32_t, std::set<uint256>>;
    struct PendingIndex {
        PendingCampaigns campaigns;
        DeadlineIndex deadlines;
        SERIALIZE_METHODS(PendingIndex, obj) { READWRITE(obj.campaigns, obj.deadlines); }
    };
    struct PendingDirectory {
        std::map<uint256, uint256> campaigns;
        std::map<uint32_t, uint256> deadlines;
        SERIALIZE_METHODS(PendingDirectory, obj) { READWRITE(obj.campaigns, obj.deadlines); }
    };
    static std::string PendingKey() { return "ads_ad_dispute_pending_directory_v7"; }
    static std::string PendingHashKey() { return "ads_ad_dispute_pending_root_v7"; }
    static auto CampaignPendingKey(const uint256& campaign) {
        return std::make_pair(std::string{"ads_ad_dispute_pending_campaign_v7"}, campaign);
    }
    static auto DeadlinePendingKey(uint32_t height) {
        return std::make_pair(std::string{"ads_ad_dispute_pending_deadline_v7"}, height);
    }
    uint256 PendingHash(const PendingDirectory& directory) const {
        HashWriter h;
        h << std::string_view{"AdsCoin/Dispute/PendingDirectory/v1"} << genesis << directory;
        return h.GetHash();
    }
    template <typename Key>
    uint256 MembershipHash(const Key& key, const std::set<uint256>& ids) const {
        HashWriter h;
        h << std::string_view{"AdsCoin/Dispute/PendingMembership/v1"} << genesis << key << ids;
        return h.GetHash();
    }
    PendingDirectory ReadPendingDirectory() const {
        PendingDirectory directory;
        uint256 root;
        if (!db.Read(PendingKey(), directory) || !db.Read(PendingHashKey(), root) ||
            PendingHash(directory) != root)
            throw EvoDbInconsistencyError("Invalid pending dispute directory");
        for (const auto& [campaign, hash] : directory.campaigns)
            if (campaign.IsNull() || hash.IsNull())
                throw EvoDbInconsistencyError("Invalid pending campaign commitment");
        for (const auto& [height, hash] : directory.deadlines)
            if (!height || hash.IsNull())
                throw EvoDbInconsistencyError("Invalid pending deadline commitment");
        return directory;
    }
    template <typename Key, typename DbKey>
    std::set<uint256> ReadMembership(const Key& key, const DbKey& db_key,
                                   const std::map<Key, uint256>& directory) const {
        std::set<uint256> ids;
        const auto it = directory.find(key);
        if (it == directory.end()) {
            if (db.Exists(db_key)) throw EvoDbInconsistencyError("Unindexed dispute membership");
            return ids;
        }
        if (!db.Read(db_key, ids) || ids.empty() ||
            MembershipHash(key, ids) != it->second)
            throw EvoDbInconsistencyError("Invalid dispute membership");
        for (const auto& id : ids)
            if (id.IsNull()) throw EvoDbInconsistencyError("Null dispute membership ID");
        return ids;
    }
    static PendingIndex BuildPending(const AdDisputeRecords& records) {
        PendingIndex index;
        for (const auto& [id, state] : records) {
            if (!state.Pending()) continue;
            index.campaigns[state.campaign].insert(id);
            index.deadlines[state.resolve_by].insert(id);
        }
        return index;
    }
    PendingIndex ReadPending() const {
        PendingIndex index;
        const auto directory = ReadPendingDirectory();
        for (const auto& [campaign, hash] : directory.campaigns)
            index.campaigns.emplace(campaign, ReadMembership(campaign, CampaignPendingKey(campaign), directory.campaigns));
        for (const auto& [height, hash] : directory.deadlines)
            index.deadlines.emplace(height, ReadMembership(height, DeadlinePendingKey(height), directory.deadlines));
        std::set<uint256> campaign_ids, deadline_ids;
        for (const auto& [campaign, ids] : index.campaigns) {
            if (campaign.IsNull() || ids.empty())
                throw EvoDbInconsistencyError("Invalid pending dispute campaign");
            for (const auto& id : ids)
                if (id.IsNull() || !campaign_ids.insert(id).second)
                    throw EvoDbInconsistencyError("Duplicate pending dispute campaign entry");
        }
        for (const auto& [height, ids] : index.deadlines) {
            if (!height || ids.empty()) throw EvoDbInconsistencyError("Invalid dispute deadline");
            for (const auto& id : ids)
                if (id.IsNull() || !deadline_ids.insert(id).second)
                    throw EvoDbInconsistencyError("Duplicate dispute deadline entry");
        }
        if (campaign_ids != deadline_ids)
            throw EvoDbInconsistencyError("Pending dispute index membership mismatch");
        return index;
    }
    void VerifyPending(const AdDisputeRecords& records) const {
        const auto stored = ReadPending();
        const auto expected = BuildPending(records);
        if (stored.campaigns != expected.campaigns || stored.deadlines != expected.deadlines)
            throw EvoDbInconsistencyError("Dispute index disagrees with records");
    }
    // Update only the memberships belonging to changed dispute records.
    // The complete pending index is still authenticated on each read.
    bool ApplyPendingDelta(const AdDisputeRecords& removed,
                           const AdDisputeRecords& added, uint32_t next_height,
                           bool require_empty, const AdDisputeLedger* candidate = nullptr) {
        const auto previous = ReadPending();
        auto next = previous;
        const auto erase = [](auto& index, const auto& key, const uint256& id) {
            const auto it = index.find(key);
            if (it == index.end() || it->second.erase(id) != 1) return false;
            if (it->second.empty()) index.erase(it);
            return true;
        };
        std::set<uint256> pending_ids;
        for (const auto& [campaign, ids] : next.campaigns)
            pending_ids.insert(ids.begin(), ids.end());
        for (const auto& [id, state] : removed) {
            if (!state.Pending()) {
                if (pending_ids.count(id)) return false;
                continue;
            }
            if (pending_ids.erase(id) != 1 ||
                !erase(next.campaigns, state.campaign, id) ||
                !erase(next.deadlines, state.resolve_by, id)) return false;
        }
        for (const auto& [id, state] : added) {
            if (pending_ids.count(id)) return false;
            if (!state.Pending()) continue;
            pending_ids.insert(id);
            if (!next.campaigns[state.campaign].insert(id).second ||
                !next.deadlines[state.resolve_by].insert(id).second) return false;
        }
        // Independently enforce expiration even for shards not touched by
        // explicit transactions. On disconnect next_height is the parent height.
        if (!next.deadlines.empty() && next.deadlines.begin()->first < next_height)
            return false;
        if (require_empty && (!next.campaigns.empty() || !next.deadlines.empty())) return false;
        if (candidate) {
            if (candidate->pending_by_campaign.Materialize() != next.campaigns) return false;
            DeadlineIndex deadlines;
            for (const auto& [height, id] : *candidate->deadlines)
                if (!deadlines[height].insert(id).second) return false;
            if (deadlines != next.deadlines) return false;
        }
        auto directory = ReadPendingDirectory();
        const auto update = [&](const auto& before, const auto& after, auto& hashes, auto key_fn) {
            for (const auto& [key, ids] : before) {
                if (!after.count(key)) {
                    db.Erase(key_fn(key));
                    hashes.erase(key);
                }
            }
            for (const auto& [key, ids] : after) {
                const auto it = before.find(key);
                if (it != before.end() && it->second == ids) continue;
                if (it == before.end() && db.Exists(key_fn(key)))
                    throw EvoDbInconsistencyError("Unindexed dispute membership");
                db.Write(key_fn(key), ids);
                hashes[key] = MembershipHash(key, ids);
            }
        };
        if (previous.campaigns != next.campaigns || previous.deadlines != next.deadlines) {
            update(previous.campaigns, next.campaigns, directory.campaigns,
                   [](const uint256& key) { return CampaignPendingKey(key); });
            update(previous.deadlines, next.deadlines, directory.deadlines,
                   [](uint32_t key) { return DeadlinePendingKey(key); });
            db.Write(PendingKey(), directory);
            db.Write(PendingHashKey(), PendingHash(directory));
        }
        return true;
    }
    static std::string V4TipKey() { return "ads_ad_dispute_tip_v4"; }
    using ShardHashes = std::map<uint8_t, uint256>;
    static std::string ShardHashesKey() { return "ads_ad_dispute_shard_hashes_v5"; }
    uint256 HashShard(uint8_t shard, const AdDisputeRecords& records) const {
        HashWriter h;
        h << std::string_view{"AdsCoin/Dispute/Shard/v1"} << genesis << shard << records;
        return h.GetHash();
    }
    uint256 HashDirectory(const ShardHashes& hashes) const {
        HashWriter h;
        h << std::string_view{"AdsCoin/Dispute/Directory/v1"} << genesis << hashes;
        return h.GetHash();
    }
    ShardHashes ReadHashes() const {
        ShardHashes hashes;
        uint256 expected;
        std::set<uint8_t> occupied;
        if (!db.Read(ShardHashesKey(), hashes) || !db.Read(HashKey(), expected) ||
            !db.Read(IndexKey(), occupied) || hashes.size() != occupied.size() ||
            HashDirectory(hashes) != expected)
            throw EvoDbInconsistencyError("Invalid dispute shard commitment directory");
        for (const auto& [shard, hash] : hashes)
            if (!occupied.count(shard) || hash.IsNull())
                throw EvoDbInconsistencyError("Invalid dispute shard commitment");
        return hashes;
    }
    AdDisputeRecords ReadShard(uint8_t shard, const ShardHashes& hashes) const {
        const auto hash = hashes.find(shard);
        if (hash == hashes.end()) {
            if (db.Exists(ShardKey(shard)))
                throw EvoDbInconsistencyError("Unindexed dispute shard");
            return {};
        }
        std::set<uint256> members;
        if (!db.Read(ShardKey(shard), members) || members.empty())
            throw EvoDbInconsistencyError("Missing dispute index shard");
        AdDisputeRecords records;
        for (const auto& id : members) {
            AdDisputeState value;
            if (id.IsNull() || Shard(id) != shard || !db.Read(RecordKey(id), value) ||
                !value.ValidShape() || value.opening.award_id != id)
                throw EvoDbInconsistencyError("Invalid dispute shard record");
            records.emplace(id, std::move(value));
        }
        if (HashShard(shard, records) != hash->second)
            throw EvoDbInconsistencyError("Invalid dispute shard hash");
        return records;
    }
    ShardHashes UpdateHashes(ShardHashes hashes, const AdDisputeRecords& records,
                            const std::set<uint8_t>& affected) const {
        std::map<uint8_t, AdDisputeRecords> partitions;
        for (const auto& [id, value] : records)
            if (affected.count(Shard(id))) partitions[Shard(id)].emplace(id, value);
        for (const auto shard : affected) {
            const auto it = partitions.find(shard);
            if (it == partitions.end()) hashes.erase(shard);
            else hashes[shard] = HashShard(shard, it->second);
        }
        return hashes;
    }
    static std::string PreviousTipKey() { return "ads_ad_dispute_tip_v3"; }
    static std::string LegacyTipKey() { return "ads_ad_dispute_tip_v1"; }
    static std::string IndexKey() { return "ads_ad_dispute_shards_v4"; }
    static uint8_t Shard(const uint256& id) { return *id.begin(); }
    static auto ShardKey(uint8_t shard) {
        return std::make_pair(std::string{"ads_ad_dispute_shard_v4"}, shard);
    }
    // Only occupied shards are enumerated. Index changes are written to
    // affected shards, using the same EvoDB transaction as record changes.
    void UpdateIndex(const AdDisputeRecords& records, const std::set<uint256>& changed) {
        if (changed.empty()) return;
        std::set<uint8_t> occupied;
        if (!db.Read(IndexKey(), occupied))
            throw EvoDbInconsistencyError("Missing dispute shard directory");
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
    static std::string HashKey() { return "ads_ad_dispute_hash_v5"; }
    static auto RecordKey(const uint256& id) {
        return std::make_pair(std::string{"ads_ad_dispute_record_v3"}, id);
    }
    static auto UndoKey(const uint256& block) {
        return std::make_pair(std::string{"ads_ad_dispute_undo_v5"}, block);
    }

    bool Valid(const AdDisputeRecords& records) const {
        if (genesis.IsNull()) return false;
        for (const auto& [id, state] : records)
            if (id.IsNull() || id != state.opening.award_id || !state.ValidShape()) return false;
        return true;
    }
    bool ValidTransition(const AdDisputeRecords& old, const AdDisputeRecords& next,
                         uint32_t height) const {
        if (!Valid(old) || !Valid(next)) return false;
        for (const auto& [id, before] : old) {
            const auto it = next.find(id);
            if (it == next.end()) return false;
            const auto& after = it->second;
            DataStream a{}, b{};
            a << before.opening;
            b << after.opening;
            if (a.size() != b.size() || !std::equal(a.begin(), a.end(), b.begin()) ||
                before.campaign != after.campaign ||
                before.opened_height != after.opened_height ||
                before.resolve_by != after.resolve_by) return false;
            if (!before.Pending()) {
                if (before.verdict != after.verdict || before.resolution != after.resolution ||
                    before.resolved_height != after.resolved_height) return false;
            } else {
                if (after.Pending() && height > before.resolve_by) return false;
                if (!after.Pending() && after.resolved_height != height) return false;
                if (after.verdict == static_cast<uint8_t>(AdDisputeVerdict::EXPIRED) &&
                    after.resolution != before.TimeoutCommitment(genesis)) return false;
            }
        }
        for (const auto& [id, state] : next)
            if (!old.count(id) && (!state.Pending() || state.opened_height != height)) return false;
        return true;
    }
public:
    AdDisputeDb(CEvoDB& database, const uint256& chain_genesis)
        : db(database), genesis(chain_genesis) {}
    [[nodiscard]] bool IsAtTip(const uint256& parent) const {
        uint256 tip;
        return !parent.IsNull() && db.Read(TipKey(), tip) && tip == parent;
    }
    [[nodiscard]] AdDisputeRecords Read(const uint256& parent) const {
        if (!IsAtTip(parent)) throw EvoDbInconsistencyError("Dispute ledger parent mismatch");
        const auto hashes = ReadHashes();
        AdDisputeRecords records;
        for (const auto& [shard, hash] : hashes) {
            auto members = ReadShard(shard, hashes);
            records.merge(members);
        }
        if (!Valid(records))
            throw EvoDbInconsistencyError("Invalid dispute ledger");
        VerifyPending(records);
        return records;
    }
    // The loader is bound to the exact committed parent and directory.
    // The DB adapter must outlive the returned candidate map. Callers hold cs_main.
    [[nodiscard]] AdCowMap<AdDisputeState> ReadLazy(const uint256& parent) const {
        if (!IsAtTip(parent)) throw EvoDbInconsistencyError("Dispute ledger parent mismatch");
        const auto hashes = ReadHashes();
        std::bitset<256> occupied;
        for (const auto& [shard, hash] : hashes) occupied.set(shard);
        return AdCowMap<AdDisputeState>(
            [this, parent, hashes](uint8_t shard) {
                if (!IsAtTip(parent) || ReadHashes() != hashes)
                    throw EvoDbInconsistencyError("Dispute lazy snapshot changed");
                return ReadShard(shard, hashes);
            }, occupied);
    }
    // Verify just the requested shard; full ledger validation remains in Read().
    [[nodiscard]] std::optional<AdDisputeState> ReadRecord(const uint256& parent, const uint256& id) const {
        if (!IsAtTip(parent)) throw EvoDbInconsistencyError("Dispute ledger parent mismatch");
        const auto hashes = ReadHashes();
        const auto records = ReadShard(Shard(id), hashes);
        const auto it = records.find(id);
        if (it == records.end()) {
            if (db.Exists(RecordKey(id))) throw EvoDbInconsistencyError("Unindexed dispute record");
            return std::nullopt;
        }
        return it->second;
    }
    [[nodiscard]] std::set<uint256> ReadPendingCampaign(const uint256& parent,
                                                       const uint256& campaign) const {
        if (!IsAtTip(parent)) throw EvoDbInconsistencyError("Dispute ledger parent mismatch");
        const auto directory = ReadPendingDirectory();
        return ReadMembership(campaign, CampaignPendingKey(campaign), directory.campaigns);
    }
    [[nodiscard]] std::vector<uint256> ReadDue(const uint256& parent, uint32_t height) const {
        if (!IsAtTip(parent)) throw EvoDbInconsistencyError("Dispute ledger parent mismatch");
        const auto directory = ReadPendingDirectory();
        std::vector<uint256> ids;
        for (auto it = directory.deadlines.begin(); it != directory.deadlines.end() && it->first < height; ++it) {
            const auto members = ReadMembership(it->first, DeadlinePendingKey(it->first), directory.deadlines);
            ids.insert(ids.end(), members.begin(), members.end());
        }
        return ids;
    }
    [[nodiscard]] AdDisputeLedger BeginLedger(const uint256& parent) const {
        auto records = ReadLazy(parent);
        auto pending = ReadPending();
        AdDisputeLedger ledger(genesis, std::move(records),
            std::move(pending.campaigns), pending.deadlines);
        ledger.parent_tip = parent;
        return ledger;
    }
    [[nodiscard]] bool Initialize(const uint256& parent) {
        if (genesis.IsNull() || parent.IsNull() || !db.HasActiveTransaction() ||
            db.Exists(TipKey()) || db.Exists(V6TipKey()) || db.Exists(V5TipKey()) || db.Exists(V4TipKey()) || db.Exists(LegacyTipKey()) || db.Exists(PreviousTipKey()) ||
            db.Exists(IndexKey()) || db.Exists(HashKey()) || db.Exists(PendingKey()) || db.Exists(PendingHashKey())) return false;
        db.Write(PendingKey(), PendingDirectory{});
        db.Write(PendingHashKey(), PendingHash(PendingDirectory{}));
        db.Write(IndexKey(), std::set<uint8_t>{});
        db.Write(ShardHashesKey(), ShardHashes{});
        db.Write(HashKey(), HashDirectory(ShardHashes{}));
        db.Write(TipKey(), parent);
        return true;
    }
    [[nodiscard]] bool Connect(const uint256& parent, const uint256& block,
                                uint32_t height, const AdDisputeLedger& ledger) {
        if (!db.HasActiveTransaction() || !IsAtTip(parent) || block.IsNull() ||
            block == parent || height == 0 || db.Exists(UndoKey(block))) return false;
        if (ledger.parent_tip != parent || ledger.genesis != genesis) return false;
        const auto& changes = ledger.Changes();
        AdDisputeUndo undo;
        undo.parent = parent;
        undo.height = height;
        const auto before_hashes = ReadHashes();
        undo.previous_hash = HashDirectory(before_hashes);
        std::set<uint8_t> affected;
        for (const auto& [id, now] : changes) {
            if (id.IsNull() || id != now.opening.award_id || !now.ValidShape()) return false;
            affected.insert(Shard(id));
        }
        AdDisputeRecords previous;
        for (const auto shard : affected) {
            auto records = ReadShard(shard, before_hashes);
            previous.merge(records);
        }
        auto next = previous;
        for (const auto& [id, now] : changes) {
            const auto it = previous.find(id);
            if (it == previous.end()) {
                if (db.Exists(RecordKey(id)))
                    throw EvoDbInconsistencyError("Unindexed dispute record");
                undo.inserted.insert(id);
            } else {
                undo.previous.emplace(id, it->second);
            }
            next.insert_or_assign(id, now);
        }
        if (!ValidTransition(previous, next, height)) return false;
        const auto after_hashes = UpdateHashes(before_hashes, next, affected);
        undo.next_hash = HashDirectory(after_hashes);
        if (!ApplyPendingDelta(undo.previous, changes, height, false, &ledger)) return false;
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
        AdDisputeUndo undo;
        if (!db.HasActiveTransaction() || !IsAtTip(block) || parent.IsNull() ||
            block == parent || height == 0 || !db.Read(UndoKey(block), undo) ||
            undo.parent != parent || undo.height != height) return false;
        const auto after_hashes = ReadHashes();
        if (HashDirectory(after_hashes) != undo.next_hash) return false;
        std::set<uint8_t> affected;
        for (const auto& [id, old] : undo.previous) affected.insert(Shard(id));
        for (const auto& id : undo.inserted) affected.insert(Shard(id));
        AdDisputeRecords current;
        for (const auto shard : affected) {
            auto records = ReadShard(shard, after_hashes);
            current.merge(records);
        }
        auto previous = current;
        AdDisputeRecords removed;
        for (const auto& id : undo.inserted) {
            const auto it = current.find(id);
            if (undo.previous.count(id) || it == current.end()) return false;
            removed.emplace(id, it->second);
            previous.erase(id);
        }
        for (const auto& [id, old] : undo.previous) {
            const auto it = current.find(id);
            if (it == current.end() || !old.ValidShape() || old.opening.award_id != id) return false;
            removed.emplace(id, it->second);
            previous.insert_or_assign(id, old);
        }
        const auto before_hashes = UpdateHashes(after_hashes, previous, affected);
        if (HashDirectory(before_hashes) != undo.previous_hash ||
            !ValidTransition(previous, current, height) ||
            (first_block && !before_hashes.empty())) return false;
        if (!ApplyPendingDelta(removed, undo.previous, height - 1, first_block)) return false;
        for (const auto& id : undo.inserted) db.Erase(RecordKey(id));
        for (const auto& [id, old] : undo.previous) db.Write(RecordKey(id), old);
        db.Erase(UndoKey(block));
        UpdateIndex(previous, undo.inserted);
        if (first_block) {
            db.Erase(TipKey());
            db.Erase(IndexKey());
            db.Erase(HashKey());
            db.Erase(ShardHashesKey());
            db.Erase(PendingKey());
            db.Erase(PendingHashKey());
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
