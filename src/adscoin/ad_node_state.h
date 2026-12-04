// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#ifndef ADSCOIN_AD_NODE_STATE_H
#define ADSCOIN_AD_NODE_STATE_H
#include <adscoin/ad_node_update.h>
#include <adscoin/ad_node_exit.h>
#include <adscoin/ad_node_retire.h>
#include <adscoin/ad_node_slash.h>
#include <functional>
#include <map>
#include <utility>

namespace adscoin {
// Candidate-local registry. Parent reads must use the same chain tip as
// the candidate UTXO view. Ordinary input validation remains mandatory.
class AdNodeOverlay {
public:
    using Reader = std::function<std::optional<AdNodeState>(const uint256&)>;
private:
    const uint256 genesis;
    Reader read_parent;
    std::map<uint256, AdNodeState> changes;
public:
    AdNodeOverlay(const uint256& genesis_hash, Reader reader)
        : genesis(genesis_hash), read_parent(std::move(reader)) {}

    [[nodiscard]] std::optional<AdNodeState> Read(const uint256& id) const {
        const auto it = changes.find(id);
        if (it != changes.end()) return it->second;
        return read_parent(id);
    }

    [[nodiscard]] bool Register(const CTransaction& tx, uint32_t height) {
        const auto state = BuildAdNodeState(genesis, tx, height);
        if (!state) return false;
        const auto id = state->registration.Id(genesis);
        if (Read(id)) return false;
        for (const auto& [existing_id, existing] : changes) {
            if (!state->bond.IsNull() && existing.bond == state->bond)
                return false;
        }
        return changes.emplace(id, *state).second;
    }

    [[nodiscard]] bool Update(const CTransaction& tx, uint32_t height) {
        const auto payload = DecodeAdNodeUpdate(tx);
        if (!payload) return false;
        auto state = Read(payload->node_id);
        if (!state || !CheckAdNodeUpdate(genesis, tx, *state, height)) return false;
        state->update_sequence = payload->sequence;
        state->updated_height = height;
        state->current_operator_key = payload->operator_key;
        state->current_service_hash = payload->service_hash;
        if (!state->ValidShape()) return false;
        changes.insert_or_assign(payload->node_id, *state);
        return true;
    }

    [[nodiscard]] bool Retire(const CTransaction& tx, uint32_t height,
                              const CCoinsViewCache& view) {
        const auto p = DecodeAdNodeRetire(tx);
        if (!p) return false;
        auto state = Read(p->node_id);
        if (!state || !CheckAdNodeRetire(genesis, tx, *state, height, view)) return false;
        state->retire_txid = tx.GetHash().ToUint256();
        state->retired_height = height;
        if (!state->ValidShape() || !state->IsRetiring()) return false;
        changes.insert_or_assign(p->node_id, *state);
        return true;
    }
    [[nodiscard]] bool Exit(const CTransaction& tx, uint32_t height,
                            std::optional<uint32_t> exit_not_before,
                            const CCoinsViewCache& view) {
        const auto payload = DecodeAdNodeExit(tx);
        if (!payload) return false;
        auto state = Read(payload->node_id);
        if (!state || !CheckAdNodeExit(genesis, tx, *state, height, exit_not_before, view))
            return false;
        state->exit_txid = tx.GetHash().ToUint256();
        state->exited_height = height;
        if (!state->IsExited() || !state->ValidShape()) return false;
        changes.insert_or_assign(payload->node_id, *state);
        return true;
    }

    template <typename AssignmentResolver>
    [[nodiscard]] bool Slash(const CTransaction& tx, uint32_t height,
                             const std::optional<AdSlashPolicy>& policy,
                             const CCoinsViewCache& view, AssignmentResolver&& resolve) {
        const auto proof = DecodeAdNodeSlash(tx);
        if (!proof || !policy) return false;
        auto state = Read(proof->slot.node_id);
        if (!state || !CheckAdNodeSlash(genesis, tx, *state, height, policy, view,
                                        std::forward<AssignmentResolver>(resolve))) return false;
        state->slash_txid = tx.GetHash().ToUint256();
        state->slash_evidence = proof->Id(genesis);
        state->slashed_height = height;
        state->slashed_amount = policy->penalty;
        if (!state->IsSlashed() || !state->ValidShape()) return false;
        changes.insert_or_assign(proof->slot.node_id, *state);
        return true;
    }

    [[nodiscard]] const std::map<uint256, AdNodeState>& Changes() const {
        return changes;
    }
};
}
#endif
