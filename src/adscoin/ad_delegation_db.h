// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#ifndef ADSCOIN_AD_DELEGATION_DB_H
#define ADSCOIN_AD_DELEGATION_DB_H
#include <adscoin/ad_auction_db.h>

namespace adscoin {
struct AdDelegationRecord {
    AdDeliveryDelegation certificate;
    uint32_t height{0};
    SERIALIZE_METHODS(AdDelegationRecord, obj) { READWRITE(obj.certificate, obj.height); }
    bool ValidShape() const { return certificate.ValidShape() && height > certificate.anchor_height; }
};
struct AdDelegationUndo {
    uint256 parent;
    uint32_t height{0};
    std::map<uint256, AdDelegationRecord> inserted;
    SERIALIZE_METHODS(AdDelegationUndo, obj) { READWRITE(obj.parent, obj.height, obj.inserted); }
};
class AdDelegationDb {
    CEvoDB& db;
    const uint256 genesis;
    static auto Key(const uint256& id) { return std::make_pair(std::string{"ads_ad_delegation_v1"}, id); }
    static auto UndoKey(const uint256& block) { return std::make_pair(std::string{"ads_ad_delegation_undo_v1"}, block); }
    static std::string TipKey() { return "ads_ad_delegation_tip_v1"; }
public:
    AdDelegationDb(CEvoDB& database, const uint256& network) : db(database), genesis(network) {}
    bool IsAtTip(const uint256& block) const {
        uint256 tip;
        return !block.IsNull() && db.Read(TipKey(), tip) && tip == block;
    }
    bool Initialize(const uint256& parent) {
        if (!db.HasActiveTransaction() || genesis.IsNull() || parent.IsNull() || db.Exists(TipKey())) return false;
        db.Write(TipKey(), parent);
        return true;
    }
    std::optional<AdDelegationRecord> Read(const uint256& id) const {
        AdDelegationRecord record;
        if (!db.Read(Key(id), record)) {
            if (db.Exists(Key(id))) throw EvoDbInconsistencyError("Unreadable delivery delegation");
            return std::nullopt;
        }
        if (!record.ValidShape() || record.certificate.award != id)
            throw EvoDbInconsistencyError("Invalid delivery delegation");
        return record;
    }
    bool Connect(const uint256& parent, const uint256& block, uint32_t height,
        const std::map<uint256, AdDelegationRecord>& inserted) {
        if (!db.HasActiveTransaction() || !IsAtTip(parent) || block.IsNull() ||
            block == parent || !height || db.Exists(UndoKey(block))) return false;
        for (const auto& [id, record] : inserted)
            if (record.certificate.award != id || !record.ValidShape() || record.height != height || Read(id)) return false;
        for (const auto& [id, record] : inserted) db.Write(Key(id), record);
        db.Write(UndoKey(block), AdDelegationUndo{parent, height, inserted});
        db.Write(TipKey(), block);
        return true;
    }
    bool Disconnect(const uint256& block, const uint256& parent, uint32_t height, bool first_block) {
        AdDelegationUndo undo;
        if (!db.HasActiveTransaction() || !IsAtTip(block) || parent.IsNull() || block == parent ||
            !db.Read(UndoKey(block), undo) || undo.parent != parent || undo.height != height) return false;
        for (const auto& [id, record] : undo.inserted) {
            const auto current = Read(id);
            if (!current || !record.ValidShape() || record.certificate.award != id ||
                current->height != height || record.height != height ||
                current->certificate.Commitment(genesis) != record.certificate.Commitment(genesis) ||
                current->certificate.advertiser_signature != record.certificate.advertiser_signature ||
                current->certificate.publisher_signature != record.certificate.publisher_signature) return false;
        }
        for (const auto& [id, record] : undo.inserted) db.Erase(Key(id));
        db.Erase(UndoKey(block));
        if (first_block) db.Erase(TipKey()); else db.Write(TipKey(), parent);
        return true;
    }
};
}
#endif
