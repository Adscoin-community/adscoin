// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#ifndef ADSCOIN_TREASURY_DB_H
#define ADSCOIN_TREASURY_DB_H
#include <adscoin/treasury_state.h>
#include <evo/evodb.h>
#include <string>
#include <utility>
#include <vector>

namespace adscoin {
// Reserved EvoDB namespace. Not connected to block validation yet.
// Only the caller's existing block transaction may write these records.
struct TreasuryDbUndoEntry {
    uint256 id;
    bool existed{false};
    TreasuryProposalState previous;
    SERIALIZE_METHODS(TreasuryDbUndoEntry, obj)
    {
        READWRITE(obj.id, obj.existed);
        if (obj.existed) READWRITE(obj.previous);
    }
};
struct TreasuryDbBlockUndo {
    uint256 parent;
    std::vector<TreasuryDbUndoEntry> entries;
    SERIALIZE_METHODS(TreasuryDbBlockUndo, obj) { READWRITE(obj.parent, obj.entries); }
};
class TreasuryDb {
    CEvoDB& db;
    static auto RecordKey(const uint256& id) { return std::make_pair(std::string{"ads_treasury_record_v1"}, id); }
    static auto UndoKey(const uint256& hash) { return std::make_pair(std::string{"ads_treasury_undo_v1"}, hash); }
    static std::string TipKey() { return "ads_treasury_tip_v1"; }
public:
    explicit TreasuryDb(CEvoDB& database) : db(database) {}

    bool Read(const uint256& id, TreasuryProposalState& value) const
    {
        const auto key = RecordKey(id);
        if (db.Read(key, value)) return true;
        if (db.Exists(key)) throw EvoDbInconsistencyError("Unreadable treasury proposal");
        return false;
    }
    [[nodiscard]] bool IsAtTip(const uint256& expected) const
    {
        uint256 tip;
        return !expected.IsNull() && db.Read(TipKey(), tip) && tip == expected;
    }
    bool HasTip() const { return db.Exists(TipKey()); }
    // Initialize only at a separately validated activation parent.
    bool Initialize(const uint256& parent)
    {
        if (!db.HasActiveTransaction() || parent.IsNull() || db.Exists(TipKey())) return false;
        db.Write(TipKey(), parent);
        return true;
    }
    // Changes are final per-proposal records after validated state transitions.
    // The surrounding caller must roll back its block transaction on failure.
    bool Connect(const uint256& parent, const uint256& block,
                 const std::map<uint256, TreasuryProposalState>& changes)
    {
        uint256 tip;
        if (!db.HasActiveTransaction() || parent.IsNull() || block.IsNull() ||
            parent == block || !db.Read(TipKey(), tip) || tip != parent ||
            db.Exists(UndoKey(block))) return false;
        TreasuryDbBlockUndo undo{parent, {}};
        for (const auto& [id, value] : changes) {
            if (id.IsNull() || !value.proposal.ValidShape()) return false;
            TreasuryDbUndoEntry entry;
            entry.id = id;
            entry.existed = Read(id, entry.previous);
            undo.entries.push_back(std::move(entry));
        }
        for (const auto& [id, value] : changes) db.Write(RecordKey(id), value);
        db.Write(UndoKey(block), undo);
        db.Write(TipKey(), block);
        return true;
    }
    bool Disconnect(const uint256& block, const uint256& expected_parent, bool first_block = false)
    {
        uint256 tip;
        TreasuryDbBlockUndo undo;
        if (!db.HasActiveTransaction() || !db.Read(TipKey(), tip) || tip != block ||
            !db.Read(UndoKey(block), undo) || undo.parent != expected_parent ||
            expected_parent.IsNull()) return false;
        std::set<uint256> seen;
        for (const auto& entry : undo.entries)
            if (entry.id.IsNull() || !seen.insert(entry.id).second) return false;
        for (const auto& entry : undo.entries) {
            if (entry.existed) db.Write(RecordKey(entry.id), entry.previous);
            else db.Erase(RecordKey(entry.id));
        }
        db.Erase(UndoKey(block));
        if (first_block) db.Erase(TipKey());
        else db.Write(TipKey(), expected_parent);
        return true;
    }
};
}
#endif
