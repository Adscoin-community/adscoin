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
struct AdDbBlockUndo {
    uint256 parent;
    std::vector<uint256> registrations;
    SERIALIZE_METHODS(AdDbBlockUndo, obj) { READWRITE(obj.parent, obj.registrations); }
};

// Registration-only persistence. Future spending transitions require undo
// records containing previous state, not just newly inserted identifiers.
// The caller owns the enclosing EvoDB block transaction and rollback.
class AdCampaignDb {
    CEvoDB& db;
    const uint256 genesis;
    static auto RecordKey(const uint256& id) {
        return std::make_pair(std::string{"ads_ad_campaign_v1"}, id);
    }
    static auto UndoKey(const uint256& block) {
        return std::make_pair(std::string{"ads_ad_registration_undo_v1"}, block);
    }
    static std::string TipKey() { return "ads_ad_tip_v1"; }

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
                Read(id) || !outpoints.insert(value.escrow).second) return false;
            undo.registrations.push_back(id);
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
        for (const auto& id : undo.registrations)
            if (id.IsNull() || !seen.insert(id).second || !Read(id)) return false;
        for (const auto& id : undo.registrations) db.Erase(RecordKey(id));
        db.Erase(UndoKey(block));
        if (first_block) db.Erase(TipKey());
        else db.Write(TipKey(), parent);
        return true;
    }
};
}
#endif
