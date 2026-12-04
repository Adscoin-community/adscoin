// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#ifndef ADSCOIN_AD_CLAIM_DB_H
#define ADSCOIN_AD_CLAIM_DB_H
#include <adscoin/ad_poad_batch.h>
#include <evo/evodb.h>
#include <string>

namespace adscoin {
struct AdClaimRecord {
    uint256 settlement;
    uint256 campaign;
    uint256 batch;
    uint32_t height{0};
    SERIALIZE_METHODS(AdClaimRecord, obj) {
        READWRITE(obj.settlement, obj.campaign, obj.batch, obj.height);
    }
    [[nodiscard]] bool ValidShape() const {
        return !settlement.IsNull() && !campaign.IsNull() && !batch.IsNull() && height > 0;
    }
};
struct AdClaimUndo {
    uint256 parent;
    uint32_t height{0};
    std::vector<std::pair<uint256, AdClaimRecord>> entries;
    SERIALIZE_METHODS(AdClaimUndo, obj) { READWRITE(obj.parent, obj.height, obj.entries); }
};

class AdClaimDb {
    CEvoDB& db;
    static auto Key(const uint256& id) {
        return std::make_pair(std::string{"ads_poad_claim_v1"}, id);
    }
    static auto UndoKey(const uint256& block) {
        return std::make_pair(std::string{"ads_poad_claim_undo_v1"}, block);
    }
    static std::string TipKey() { return "ads_poad_claim_tip_v1"; }
public:
    explicit AdClaimDb(CEvoDB& database) : db(database) {}
    [[nodiscard]] std::optional<AdClaimRecord> Read(const uint256& id) const {
        AdClaimRecord value;
        if (db.Read(Key(id), value)) {
            if (id.IsNull() || !value.ValidShape())
                throw EvoDbInconsistencyError("Invalid PoAD claim record");
            return value;
        }
        if (db.Exists(Key(id))) throw EvoDbInconsistencyError("Unreadable PoAD claim record");
        return std::nullopt;
    }
    [[nodiscard]] bool IsAtTip(const uint256& parent) const {
        uint256 tip;
        return !parent.IsNull() && db.Read(TipKey(), tip) && tip == parent;
    }
    [[nodiscard]] bool Initialize(const uint256& parent) {
        if (!db.HasActiveTransaction() || parent.IsNull() || db.Exists(TipKey())) return false;
        db.Write(TipKey(), parent);
        return true;
    }
    // Called only after all settlement transactions and inputs are validated.
    // The enclosing EvoDB block transaction also owns campaign state writes.
    [[nodiscard]] bool Connect(const uint256& parent, const uint256& block,
                               uint32_t height, const std::map<uint256, AdClaimRecord>& claims) {
        if (!db.HasActiveTransaction() || !IsAtTip(parent) || block.IsNull() ||
            block == parent || height == 0 || db.Exists(UndoKey(block))) return false;
        AdClaimUndo undo{parent, height, {}};
        for (const auto& [id, record] : claims) {
            if (id.IsNull() || !record.ValidShape() || record.height != height || Read(id)) return false;
            undo.entries.emplace_back(id, record);
        }
        for (const auto& [id, record] : claims) db.Write(Key(id), record);
        db.Write(UndoKey(block), undo);
        db.Write(TipKey(), block);
        return true;
    }
    [[nodiscard]] bool Disconnect(const uint256& block, const uint256& parent,
                                  uint32_t height, bool first_block = false) {
        AdClaimUndo undo;
        if (!db.HasActiveTransaction() || !IsAtTip(block) || parent.IsNull() ||
            block == parent || height == 0 || !db.Read(UndoKey(block), undo) ||
            undo.parent != parent || undo.height != height) return false;
        std::set<uint256> seen;
        for (const auto& [id, expected] : undo.entries) {
            const auto current = Read(id);
            if (id.IsNull() || !seen.insert(id).second || !current ||
                !expected.ValidShape() || expected.height != height ||
                current->height != expected.height || current->settlement != expected.settlement ||
                current->campaign != expected.campaign || current->batch != expected.batch) return false;
        }
        for (const auto& [id, record] : undo.entries) db.Erase(Key(id));
        db.Erase(UndoKey(block));
        if (first_block) db.Erase(TipKey());
        else db.Write(TipKey(), parent);
        return true;
    }
};

// Candidate-local journal. A batch is staged atomically only after all its
// events, certificate, and settlement value checks succeed.
class AdClaimOverlay {
    const AdClaimDb& db;
    const uint256 parent;
    std::map<uint256, AdClaimRecord> pending;
public:
    AdClaimOverlay(const AdClaimDb& database, const uint256& candidate_parent)
        : db(database), parent(candidate_parent) {}
    [[nodiscard]] bool Claimed(const uint256& key) const {
        if (!db.IsAtTip(parent)) throw EvoDbInconsistencyError("PoAD claim parent mismatch");
        return pending.count(key) != 0 || db.Read(key).has_value();
    }
    [[nodiscard]] bool Stage(const uint256& genesis, const AdPoADBatch& batch,
                             const AdClaimSet& claims, const uint256& settlement,
                             uint32_t height) {
        if (genesis.IsNull() || !batch.ValidShape() || settlement.IsNull() ||
            height <= batch.anchor_height || claims.Changes().size() != batch.count) return false;
        const AdClaimRecord record{settlement, batch.campaign_id, batch.Commitment(genesis), height};
        if (!record.ValidShape()) return false;
        for (const auto& key : claims.Changes())
            if (key.IsNull() || Claimed(key)) return false;
        for (const auto& key : claims.Changes()) pending.emplace(key, record);
        return true;
    }
    [[nodiscard]] const std::map<uint256, AdClaimRecord>& Changes() const { return pending; }
};
}
#endif
