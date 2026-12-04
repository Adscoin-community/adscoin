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

// Store one current ledger and per-block changed-record undo.
// The enclosing EvoDB block transaction is shared with award and claim DBs.
class AdReservationDb {
    CEvoDB& db;
    const uint256 genesis;
    static std::string TipKey() { return "ads_ad_reservation_tip_v1"; }
    static std::string LedgerKey() { return "ads_ad_reservation_ledger_v1"; }
    static auto UndoKey(const uint256& block) {
        return std::make_pair(std::string{"ads_ad_reservation_undo_v2"}, block);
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
        AdReservationRecords records;
        if (!db.Read(LedgerKey(), records) || !AdReservedBudget(genesis, records).Valid())
            throw EvoDbInconsistencyError("Invalid reservation ledger");
        return records;
    }
    [[nodiscard]] bool Initialize(const uint256& parent) {
        if (genesis.IsNull() || parent.IsNull() || !db.HasActiveTransaction() ||
            db.Exists(TipKey()) || db.Exists(LedgerKey())) return false;
        db.Write(LedgerKey(), AdReservationRecords{});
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
        db.Write(UndoKey(block), undo);
        if (!undo.previous.empty() || !undo.inserted.empty()) db.Write(LedgerKey(), next);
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
        db.Erase(UndoKey(block));
        if (first_block) {
            db.Erase(TipKey());
            db.Erase(LedgerKey());
        } else {
            if (!undo.previous.empty() || !undo.inserted.empty()) db.Write(LedgerKey(), previous);
            db.Write(TipKey(), parent);
        }
        return true;
    }
};
}
#endif
