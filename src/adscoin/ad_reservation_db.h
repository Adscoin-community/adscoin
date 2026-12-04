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
    static std::string TipKey() { return "ads_ad_reservation_tip_v4"; }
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
    static std::string HashKey() { return "ads_ad_reservation_hash_v3"; }
    static auto RecordKey(const uint256& id) {
        return std::make_pair(std::string{"ads_ad_reservation_record_v3"}, id);
    }
    static auto UndoKey(const uint256& block) {
        return std::make_pair(std::string{"ads_ad_reservation_undo_v3"}, block);
    }
    uint256 Hash(const AdReservationRecords& records) const {
        HashWriter h;
        h << std::string_view{"AdsCoin/Reservation/Ledger/v1"} << genesis << records;
        return h.GetHash();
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
        std::set<uint8_t> occupied;
        uint256 expected;
        if (!db.Read(IndexKey(), occupied) || !db.Read(HashKey(), expected))
            throw EvoDbInconsistencyError("Missing reservation index or commitment");
        std::set<uint256> ids;
        for (const auto shard : occupied) {
            std::set<uint256> members;
            if (!db.Read(ShardKey(shard), members) || members.empty())
                throw EvoDbInconsistencyError("Missing reservation index shard");
            for (const auto& id : members)
                if (Shard(id) != shard || !ids.insert(id).second)
                    throw EvoDbInconsistencyError("Invalid reservation index shard");
        }
        AdReservationRecords records;
        for (const auto& id : ids) {
            AdBudgetReservation value;
            if (id.IsNull() || !db.Read(RecordKey(id), value) || !value.ValidShape())
                throw EvoDbInconsistencyError("Missing or invalid reservation record");
            records.emplace(id, std::move(value));
        }
        if (Hash(records) != expected || !AdReservedBudget(genesis, records).Valid())
            throw EvoDbInconsistencyError("Invalid reservation ledger");
        return records;
    }
    [[nodiscard]] bool Initialize(const uint256& parent) {
        if (genesis.IsNull() || parent.IsNull() || !db.HasActiveTransaction() ||
            db.Exists(TipKey()) || db.Exists(LegacyTipKey()) || db.Exists(PreviousTipKey()) ||
            db.Exists(IndexKey()) || db.Exists(HashKey())) return false;
        db.Write(IndexKey(), std::set<uint8_t>{});
        db.Write(HashKey(), Hash(AdReservationRecords{}));
        db.Write(TipKey(), parent);
        return true;
    }
    [[nodiscard]] bool Connect(const uint256& parent, const uint256& block,
                                uint32_t height, const AdReservedBudget& ledger) {
        if (!db.HasActiveTransaction() || !IsAtTip(parent) || block.IsNull() ||
            block == parent || height == 0 || !ledger.Valid() || db.Exists(UndoKey(block)))
            return false;
        const auto previous = Read(parent);
        const auto& next = ledger.Records();
        if (!AdReservedBudget(genesis, next).Valid() || !ValidTransition(previous, next, height))
            return false;
        AdReservationUndo undo;
        undo.parent = parent;
        undo.height = height;
        undo.previous_hash = Hash(previous);
        undo.next_hash = Hash(next);
        for (const auto& [id, now] : next) {
            const auto it = previous.find(id);
            if (it == previous.end()) {
                undo.inserted.insert(id);
                continue;
            }
            DataStream before{}, after{};
            before << it->second;
            after << now;
            if (before.size() != after.size() ||
                !std::equal(before.begin(), before.end(), after.begin()))
                undo.previous.emplace(id, it->second);
        }
        // Validate new keys before staging any writes.
        for (const auto& id : undo.inserted)
            if (db.Exists(RecordKey(id)))
                throw EvoDbInconsistencyError("Unindexed reservation record");
        for (const auto& [id, old] : undo.previous)
            db.Write(RecordKey(id), next.at(id));
        for (const auto& id : undo.inserted)
            db.Write(RecordKey(id), next.at(id));
        UpdateIndex(next, undo.inserted);
        if (undo.previous_hash != undo.next_hash) db.Write(HashKey(), undo.next_hash);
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
        const auto current = Read(block);
        if (Hash(current) != undo.next_hash) return false;
        auto previous = current;
        for (const auto& id : undo.inserted) {
            if (undo.previous.count(id) || previous.erase(id) != 1) return false;
        }
        for (const auto& [id, old] : undo.previous) {
            const auto it = previous.find(id);
            if (it == previous.end()) return false;
            it->second = old;
        }
        if (Hash(previous) != undo.previous_hash ||
            !AdReservedBudget(genesis, previous).Valid() ||
            !ValidTransition(previous, current, height) ||
            (first_block && !previous.empty())) return false;
        for (const auto& id : undo.inserted) db.Erase(RecordKey(id));
        for (const auto& [id, old] : undo.previous) db.Write(RecordKey(id), old);
        db.Erase(UndoKey(block));
        UpdateIndex(previous, undo.inserted);
        if (first_block) {
            db.Erase(TipKey());
            db.Erase(IndexKey());
            db.Erase(HashKey());
        } else {
            if (undo.previous_hash != undo.next_hash) db.Write(HashKey(), undo.previous_hash);
            db.Write(TipKey(), parent);
        }
        return true;
    }
};
}
#endif
