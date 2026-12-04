// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#ifndef ADSCOIN_AD_NODE_DB_H
#define ADSCOIN_AD_NODE_DB_H
#include <adscoin/ad_node_state.h>
#include <evo/evodb.h>
#include <chain.h>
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

// Registration and service revision registry. The owner must hold cs_main and the
// enclosing EvoDB block transaction, rolling back on any failure.
class AdNodeDb {
    CEvoDB& db;
    const uint256 genesis;
    static auto RecordKey(const uint256& id) {
        return std::make_pair(std::string{"ads_ad_node_v5"}, id);
    }
    static auto UndoKey(const uint256& block) {
        return std::make_pair(std::string{"ads_ad_node_undo_v5"}, block);
    }
    static auto BondKey(const COutPoint& bond) {
        return std::make_pair(std::string{"ads_ad_node_bond_v5"}, bond);
    }
    static std::string RegistryKey() { return "ads_ad_node_registry_v5"; }
    // Compare the immutable registration bytes, including the original signature.
    static bool SameRegistration(const AdNodeState& a, const AdNodeState& b) {
        DataStream left{}, right{};
        left << a.registration;
        right << b.registration;
        return left.size() == right.size() && std::equal(left.begin(), left.end(), right.begin()) &&
            a.bond == b.bond && a.registered_height == b.registered_height;
    }
    static bool ValidUpdate(const AdNodeState& previous, const AdNodeState& next) {
        if (!SameRegistration(previous, next) || !previous.HasLockedBond() ||
            next.update_sequence < previous.update_sequence ||
            next.updated_height < previous.updated_height) return false;
        const bool same_revision = next.update_sequence == previous.update_sequence;
        if (same_revision && (next.updated_height != previous.updated_height ||
            next.current_operator_key != previous.current_operator_key ||
            next.current_service_hash != previous.current_service_hash)) return false;
        if (previous.IsRetiring()) {
            return same_revision && next.IsRetiring() &&
                next.retire_txid == previous.retire_txid &&
                next.retired_height == previous.retired_height && !next.HasLockedBond();
        }
        if (next.IsRetiring() && next.retired_height < previous.updated_height) return false;
        if (next.IsExited()) return false; // retirement must precede the exit block
        return !same_revision || next.IsRetiring() || next.IsSlashed();
    }
    static std::string TipKey() { return "ads_ad_node_tip_v5"; }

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
        if (db.Exists(RegistryKey())) return false;
        db.Write(RegistryKey(), std::set<uint256>{});
        db.Write(TipKey(), parent);
        return true;
    }
    // Reconstruct an ancestor snapshot without modifying the database.
    // The caller holds cs_main. Missing undo is local corruption, not an
    // invalid candidate. Bound the walk using a consensus-defined horizon.
    [[nodiscard]] std::optional<std::map<uint256, AdNodeState>> ReadAt(
        const CBlockIndex& parent, uint32_t height, uint32_t max_depth) const {
        if (parent.nHeight < 0 || height == 0 ||
            height > static_cast<uint32_t>(parent.nHeight) ||
            static_cast<uint32_t>(parent.nHeight) - height > max_depth) return std::nullopt;
        if (!IsAtTip(parent.GetBlockHash()))
            throw EvoDbInconsistencyError("Advertising registry parent mismatch");
        std::set<uint256> ids;
        if (!db.Read(RegistryKey(), ids))
            throw EvoDbInconsistencyError("Missing advertising registry index");
        std::map<uint256, AdNodeState> snapshot;
        for (const auto& id : ids) {
            const auto value = Read(id);
            if (!value || id.IsNull())
                throw EvoDbInconsistencyError("Invalid advertising registry index");
            snapshot.emplace(id, *value);
        }
        for (auto cursor = &parent; static_cast<uint32_t>(cursor->nHeight) > height;
             cursor = cursor->pprev) {
            AdNodeBlockUndo undo;
            if (!cursor->pprev || !db.Read(UndoKey(cursor->GetBlockHash()), undo) ||
                undo.parent != cursor->pprev->GetBlockHash())
                throw EvoDbInconsistencyError("Missing advertising historical undo");
            std::set<uint256> seen;
            for (const auto& entry : undo.entries) {
                const auto current = snapshot.find(entry.id);
                if (!seen.insert(entry.id).second || current == snapshot.end())
                    throw EvoDbInconsistencyError("Invalid advertising historical undo");
                if (entry.existed) {
                    if (!entry.previous.ValidShape() ||
                        entry.previous.registration.Id(genesis) != entry.id ||
                        !ValidUpdate(entry.previous, current->second))
                        throw EvoDbInconsistencyError("Invalid advertising historical revision");
                    current->second = entry.previous;
                } else {
                    if (current->second.registered_height != static_cast<uint32_t>(cursor->nHeight))
                        throw EvoDbInconsistencyError("Invalid advertising historical registration");
                    snapshot.erase(current);
                }
            }
        }
        return snapshot;
    }
    [[nodiscard]] bool Connect(const uint256& parent, const uint256& block,
                              const std::map<uint256, AdNodeState>& changes) {
        if (!db.HasActiveTransaction() || genesis.IsNull() || block.IsNull() ||
            block == parent || !IsAtTip(parent) || db.Exists(UndoKey(block))) return false;
        std::set<uint256> ids;
        if (!db.Read(RegistryKey(), ids)) throw EvoDbInconsistencyError("Missing advertising registry index");
        AdNodeBlockUndo undo{parent, {}};
        std::set<COutPoint> bonds;
        for (const auto& [id, value] : changes) {
            if (id.IsNull() || !value.ValidShape() || value.registration.Id(genesis) != id)
                return false;
            const auto previous = Read(id);
            if (ids.count(id) != previous.has_value()) throw EvoDbInconsistencyError("Advertising registry index mismatch");
            ids.insert(id);
            if (previous && !ValidUpdate(*previous, value)) return false;
            if (!previous && !value.IsActive()) return false;
            if (!value.bond.IsNull() && !bonds.insert(value.bond).second) return false;
            if (!previous && !value.bond.IsNull() && db.Exists(BondKey(value.bond)))
                return false;
            AdNodeUndoEntry entry{id, previous.has_value(), {}};
            if (previous) entry.previous = *previous;
            undo.entries.push_back(std::move(entry));
        }
        for (const auto& [id, value] : changes) {
            db.Write(RecordKey(id), value);
            if (!value.bond.IsNull()) db.Write(BondKey(value.bond), id);
        }
        db.Write(RegistryKey(), ids);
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
        std::set<uint256> ids;
        if (!db.Read(RegistryKey(), ids)) throw EvoDbInconsistencyError("Missing advertising registry index");
        std::map<uint256, AdNodeState> current;
        for (const auto& entry : undo.entries) {
            const auto state = Read(entry.id);
            if (entry.id.IsNull() || !ids.count(entry.id) || !state ||
                !current.emplace(entry.id, *state).second) return false;
            if (!entry.existed && !state->IsActive()) return false;
            if (entry.existed && (first_block || !entry.previous.ValidShape() ||
                entry.previous.registration.Id(genesis) != entry.id ||
                !ValidUpdate(entry.previous, *state))) return false;
        }
        if (first_block && ids.size() != undo.entries.size()) return false;
        for (const auto& entry : undo.entries) {
            const auto& state = current.at(entry.id);
            if (entry.existed) {
                db.Write(RecordKey(entry.id), entry.previous);
            } else {
                if (!state.bond.IsNull()) db.Erase(BondKey(state.bond));
                db.Erase(RecordKey(entry.id));
                ids.erase(entry.id);
            }
        }
        db.Erase(UndoKey(block));
        if (first_block) { db.Erase(TipKey()); db.Erase(RegistryKey()); }
        else { db.Write(TipKey(), parent); db.Write(RegistryKey(), ids); }
        return true;
    }
};
}
#endif
