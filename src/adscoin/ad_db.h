// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#ifndef ADSCOIN_AD_DB_H
#define ADSCOIN_AD_DB_H
#include <adscoin/ad_state.h>
#include <evo/evodb.h>
#include <set>
#include <string>
#include <vector>

namespace adscoin {
struct AdDbUndoEntry {
    uint256 id;
    bool existed{false};
    AdCampaignState previous;
    SERIALIZE_METHODS(AdDbUndoEntry, obj) {
        READWRITE(obj.id, obj.existed);
        if (obj.existed) READWRITE(obj.previous);
    }
};
struct AdDbBlockUndo {
    uint256 parent;
    std::vector<AdDbUndoEntry> entries;
    SERIALIZE_METHODS(AdDbBlockUndo, obj) { READWRITE(obj.parent, obj.entries); }
};

// Persist registration and refund transitions with the exact parent state.
// The caller owns the enclosing EvoDB block transaction and rollback.
class AdCampaignDb {
    CEvoDB& db;
    const uint256 genesis;
    static auto RecordKey(const uint256& id) {
        return std::make_pair(std::string{"ads_ad_campaign_v4"}, id);
    }
    static auto UndoKey(const uint256& block) {
        return std::make_pair(std::string{"ads_ad_undo_v4"}, block);
    }
    static bool ValidTransition(const AdCampaignState& previous, const AdCampaignState& next) {
        if (!previous.IsOpen() || previous.registered_height != next.registered_height ||
            next.settled < previous.settled || next.remaining >= previous.remaining ||
            next.last_settlement_height < previous.last_settlement_height ||
            next.settlement_sequence < previous.settlement_sequence) return false;
        if (next.settled == previous.settled) {
            return next.IsRefunded() && next.refunded == previous.remaining &&
                next.settlement_sequence == previous.settlement_sequence &&
                next.last_settlement_height == previous.last_settlement_height &&
                next.last_settlement_txid == previous.last_settlement_txid;
        }
        // Settlement precedes expiry; refund cannot share its candidate block.
        return !next.IsRefunded() && next.settlement_sequence > previous.settlement_sequence && next.last_settlement_txid != previous.last_settlement_txid &&
            next.escrow != previous.escrow;
    }
    static std::string TipKey() { return "ads_ad_tip_v4"; }

public:
    AdCampaignDb(CEvoDB& database, const uint256& genesis_hash)
        : db(database), genesis(genesis_hash) {}

    [[nodiscard]] std::optional<AdCampaignState> Read(const uint256& id) const {
        const auto key = RecordKey(id);
        AdCampaignState value;
        if (db.Read(key, value)) {
            if (!value.ValidShape() || value.campaign.Id(genesis) != id)
                throw EvoDbInconsistencyError("Invalid advertising campaign record");
            return value;
        }
        if (db.Exists(key))
            throw EvoDbInconsistencyError("Unreadable advertising campaign record");
        return std::nullopt;
    }
    [[nodiscard]] bool IsAtTip(const uint256& expected) const {
        uint256 tip;
        return !expected.IsNull() && db.Read(TipKey(), tip) && tip == expected;
    }
    [[nodiscard]] bool Initialize(const uint256& parent) {
        if (genesis.IsNull() || parent.IsNull() || !db.HasActiveTransaction() ||
            db.Exists(TipKey())) return false;
        db.Write(TipKey(), parent);
        return true;
    }
    [[nodiscard]] bool Connect(const uint256& parent, const uint256& block,
                                const std::map<uint256, AdCampaignState>& changes) {
        if (!db.HasActiveTransaction() || genesis.IsNull() || block.IsNull() ||
            block == parent || !IsAtTip(parent) || db.Exists(UndoKey(block))) return false;
        AdDbBlockUndo undo{parent, {}};
        std::set<COutPoint> outpoints;
        for (const auto& [id, value] : changes) {
            if (id.IsNull() || !value.ValidShape() || value.campaign.Id(genesis) != id ||
                (value.IsOpen() && !outpoints.insert(value.escrow).second)) return false;
            const auto previous = Read(id);
            if (previous) {
                if (!ValidTransition(*previous, value)) return false;
            } else if (!value.IsOpen() || value.settled != 0) {
                // Registration and expiry refund cannot occur at the same height.
                return false;
            }
            AdDbUndoEntry entry;
            entry.id = id;
            entry.existed = previous.has_value();
            if (previous) entry.previous = *previous;
            undo.entries.push_back(std::move(entry));
        }
        for (const auto& [id, value] : changes) db.Write(RecordKey(id), value);
        db.Write(UndoKey(block), undo);
        db.Write(TipKey(), block);
        return true;
    }
    [[nodiscard]] bool Disconnect(const uint256& block, const uint256& parent,
                                   bool first_block = false) {
        AdDbBlockUndo undo;
        if (!db.HasActiveTransaction() || !IsAtTip(block) || parent.IsNull() ||
            parent == block || !db.Read(UndoKey(block), undo) || undo.parent != parent)
            return false;
        std::set<uint256> seen;
        for (const auto& entry : undo.entries) {
            const auto current = Read(entry.id);
            if (entry.id.IsNull() || !seen.insert(entry.id).second || !current) return false;
            if (entry.existed && (!entry.previous.ValidShape() ||
                entry.previous.campaign.Id(genesis) != entry.id ||
                !ValidTransition(entry.previous, *current))) return false;
            if (!entry.existed && (!current->IsOpen() || current->settled != 0)) return false;
            if (first_block && entry.existed) return false;
        }
        for (const auto& entry : undo.entries) {
            if (entry.existed) db.Write(RecordKey(entry.id), entry.previous);
            else db.Erase(RecordKey(entry.id));
        }
        db.Erase(UndoKey(block));
        if (first_block) db.Erase(TipKey());
        else db.Write(TipKey(), parent);
        return true;
    }
};
}
#endif
