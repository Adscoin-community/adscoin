// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#ifndef ADSCOIN_AD_SLASH_ASSIGNMENT_H
#define ADSCOIN_AD_SLASH_ASSIGNMENT_H
#include <adscoin/ad_chain_state.h>
#include <adscoin/ad_epoch.h>

namespace adscoin {
// The proof supplies an assignment preimage, never an operator key or
// a purported membership list. Both are reconstructed from chain state.
struct AdSlashAssignment {
    uint8_t kind{0}; // 1: campaign/epoch; 2: dispute award
    uint256 subject;
    uint32_t epoch{0};
    SERIALIZE_METHODS(AdSlashAssignment, obj) {
        READWRITE(obj.kind, obj.subject, obj.epoch);
    }
    [[nodiscard]] bool ValidShape() const {
        return !subject.IsNull() && (kind == 1 || (kind == 2 && epoch == 0));
    }
};
inline std::optional<AdNodeState> ResolveAdSlashAssignment(
    AdChainState::Candidate& candidate, const uint256& genesis,
    const AdEpochRules& rules, uint32_t min_age,
    const AdVerifierSlot& slot, const AdSlashAssignment& context)
{
    if (genesis.IsNull() || !rules.Valid() || min_age == 0 ||
        !slot.ValidShape() || !context.ValidShape() ||
        slot.anchor_height >= candidate.Height()) return std::nullopt;
    if (context.kind == 1) {
        if (!ValidAdEpochAnchor(rules, candidate.Parent(), context.epoch,
            slot.anchor_height, slot.anchor)) return std::nullopt;
        const auto campaign = candidate.Market().ReadCampaign(context.subject);
        if (!campaign || !campaign->ValidShape() ||
            campaign->campaign.Id(genesis) != context.subject ||
            campaign->registered_height > slot.anchor_height ||
            campaign->campaign.expiry_height <= slot.anchor_height) return std::nullopt;
        const auto epoch_start = uint64_t{rules.activation_height} +
            uint64_t{context.epoch} * rules.epoch_blocks;
        if (epoch_start >= campaign->campaign.expiry_height ||
            epoch_start >= candidate.Height()) return std::nullopt;
        AdPoADBatch batch;
        batch.campaign_id = context.subject;
        batch.epoch = context.epoch;
        if (batch.Assignment(genesis) != slot.assignment) return std::nullopt;
    } else {
        const auto dispute = candidate.Market().ReadDispute(context.subject);
        if (!dispute || !dispute->ValidShape() ||
            dispute->opened_height != slot.anchor_height ||
            dispute->Assignment(genesis) != slot.assignment) return std::nullopt;
    }
    const auto snapshot = candidate.Snapshot(slot.anchor_height, slot.anchor,
        rules.max_history_depth);
    if (!snapshot) return std::nullopt;
    const auto quorum = SelectAdQuorum(genesis, slot.anchor, slot.anchor_height,
        slot.assignment, min_age, *snapshot);
    if (!quorum) return std::nullopt;
    const auto it = snapshot->find(slot.node_id);
    if (it == snapshot->end()) return std::nullopt;
    for (const auto& member : quorum->members) {
        if (member.id == slot.node_id && member.sequence == slot.operator_sequence &&
            member.operator_key == it->second.current_operator_key) return it->second;
    }
    return std::nullopt;
}
}
#endif
