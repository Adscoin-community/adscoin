// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#ifndef ADSCOIN_AD_NODE_DB_H
#define ADSCOIN_AD_NODE_DB_H
#include <adscoin/ad_node_state.h>
#include <evo/evodb.h>
#include <string>
#include <vector>

namespace adscoin {
struct AdNodeUndoEntry {
    uint256 id;
    bool existed{false};
    AdNodeState previous;
    SERIALIZE_METHODS(AdNodeUndoEntry, obj) {
        READWRITE(obj.id, obj.existed);
        if (obj.existed) READWRITE(obj.previous);
    }
};
struct AdNodeBlockUndo {
    uint256 parent;
    std::vector<AdNodeUndoEntry> entries;
    SERIALIZE_METHODS(AdNodeBlockUndo, obj) { READWRITE(obj.parent, obj.entries); }
};

// Registration-only registry. The owner must hold cs_main and the
// enclosing EvoDB block transaction, rolling back on any failure.
class AdNodeDb {
    CEvoDB& db;
    const uint256 genesis;
    static auto RecordKey(const uint256& id) {
        return std::make_pair(std::string{"ads_ad_node_v1"}, id);
    }
    static auto UndoKey(const uint256& block) {
        return std::make_pair(std::string{"ads_ad_node_undo_v1"}, block);
    }
    static auto BondKey(const COutPoint& bond) {
        return std::make_pair(std::string{"ads_ad_node_bond_v1"}, bond);
    }
    static std::string TipKey() { return "ads_ad_node_tip_v1"; }

public:
    AdNodeDb(CEvoDB& database, const uint256& genesis_hash)
        : db(database), genesis(genesis_hash) {}

    [[nodiscard]] std::optional<AdNodeState> Read(const uint256& id) const {
        const auto key = RecordKey(id);
        AdNodeState value;
        if (db.Read(key, value)) {
            if (!value.ValidShape() || value.registration.Id(genesis) != id)
                throw EvoDbInconsistencyError("Invalid advertising node record");
            if (!value.bond.IsNull()) {
                uint256 owner;
                if (!db.Read(BondKey(value.bond), owner) || owner != id)
                    throw EvoDbInconsistencyError("Invalid advertising node bond index");
            }
            return value;
        }
        if (db.Exists(key))
            throw EvoDbInconsistencyError("Unreadable advertising node record");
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
                              const std::map<uint256, AdNodeState>& changes) {
        if (!db.HasActiveTransaction() || genesis.IsNull() || block.IsNull() ||
            block == parent || !IsAtTip(parent) || db.Exists(UndoKey(block))) return false;
        AdNodeBlockUndo undo{parent, {}};
        std::set<COutPoint> bonds;
        for (const auto& [id, value] : changes) {
            if (id.IsNull() || !value.ValidShape() || value.registration.Id(genesis) != id ||
                Read(id)) return false;
            if (!value.bond.IsNull() &&
                (!bonds.insert(value.bond).second || db.Exists(BondKey(value.bond))))
                return false;
            undo.entries.push_back(AdNodeUndoEntry{id, false, {}});
        }
        for (const auto& [id, value] : changes) {
            db.Write(RecordKey(id), value);
            if (!value.bond.IsNull()) db.Write(BondKey(value.bond), id);
        }
        db.Write(UndoKey(block), undo);
        db.Write(TipKey(), block);
        return true;
    }
    [[nodiscard]] bool Disconnect(const uint256& block, const uint256& parent,
                                  bool first_block = false) {
        AdNodeBlockUndo undo;
        if (!db.HasActiveTransaction() || !IsAtTip(block) || parent.IsNull() ||
            parent == block || !db.Read(UndoKey(block), undo) || undo.parent != parent)
            return false;
        std::map<uint256, AdNodeState> current;
        for (const auto& entry : undo.entries) {
            const auto state = Read(entry.id);
            if (entry.id.IsNull() || entry.existed || !state ||
                !current.emplace(entry.id, *state).second) return false;
        }
        for (const auto& [id, state] : current) {
            if (!state.bond.IsNull()) db.Erase(BondKey(state.bond));
            db.Erase(RecordKey(id));
        }
        db.Erase(UndoKey(block));
        if (first_block) db.Erase(TipKey());
        else db.Write(TipKey(), parent);
        return true;
    }
};
}
#endif
