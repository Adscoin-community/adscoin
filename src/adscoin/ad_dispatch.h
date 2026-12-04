// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#ifndef ADSCOIN_AD_DISPATCH_H
#define ADSCOIN_AD_DISPATCH_H
#include <adscoin/ad_chain_state.h>
#include <adscoin/ad_award_payload.h>

namespace adscoin {
// Consensus-derived policy inputs. No default authorizations are provided.
struct AdDispatchPolicy {
    uint32_t min_verifier_age{0};
    uint32_t max_history_depth{0};
    uint32_t max_events{0};
    uint32_t max_bids{0};
    std::function<std::optional<uint32_t>(const AdAwardPayload&)> award_expiry;
    std::function<bool(const AdOpportunity&)> valid_opportunity;
    std::function<bool(const AdOpportunity&, const AdBid&, const AdCampaignState&)> valid_bid;
    std::function<bool(const AdAuctionAward&, const AdCampaign&)> valid_award;
    CScript fee_destination;
    std::function<std::optional<uint32_t>(const uint256&)> exit_not_before;
    std::function<std::optional<AdSlashPolicy>(const AdEquivocationProof&)> slash_policy;
    std::function<std::optional<AdNodeState>(const AdVerifierSlot&)> slash_assignment;
    std::function<std::optional<uint32_t>(const uint256&)> dispute_deadline;
    std::function<std::optional<AdQuorum>(const AdDisputeResolution&)> dispute_quorum;
    std::function<bool(const AdDeliveryKey&, const uint256&, const AdDeliverySignature&)> verify_delivery;
    std::function<bool(const AdPoADBatch&)> valid_batch_assignment;
};

// Non-spending advertising operations must never consume protected inputs.
// Ordinary input checks, scripts and treasury rules remain mandatory.
inline bool HasProtectedAdInput(const CTransaction& tx, const CCoinsViewCache& view)
{
    for (const auto& in : tx.vin) {
        const auto& coin = view.AccessCoin(in.prevout);
        if (!coin.IsSpent() && (AdEscrowCampaign(coin.out.scriptPubKey) ||
                               AdNodeBondId(coin.out.scriptPubKey))) return true;
    }
    return false;
}

// This dispatcher is an integration boundary, not a consensus activation.
// All policy functions must derive from the candidate chain and serialized
// block data, never network lookups or local configuration.
inline bool ProcessAdTransaction(AdChainState::Candidate& candidate,
    const CTransaction& tx, const CCoinsViewCache& view, const uint256& genesis,
    const AdDispatchPolicy& policy)
{
    if (!IsAdTransaction(tx))
        return !HasAdEscrowOutput(tx) && !HasAdNodeBondOutput(tx) &&
            !HasProtectedAdInput(tx, view);
    if (genesis.IsNull() || tx.nVersion != CTransaction::SPECIAL_VERSION ||
        tx.IsCoinBase() || tx.vin.empty() || tx.vout.empty()) return false;
    const auto height = candidate.Height();
    switch (tx.nType) {
    case TRANSACTION_ADSCOIN_AD_CAMPAIGN:
        return !HasProtectedAdInput(tx, view) && candidate.Market().Register(tx);
    case TRANSACTION_ADSCOIN_AD_NODE_REGISTER:
        return !HasProtectedAdInput(tx, view) && candidate.Nodes().Register(tx, height);
    case TRANSACTION_ADSCOIN_AD_NODE_UPDATE:
        return !HasProtectedAdInput(tx, view) && candidate.Nodes().Update(tx, height);
    case TRANSACTION_ADSCOIN_AD_NODE_EXIT: {
        const auto p = DecodeAdNodeExit(tx);
        return p && policy.exit_not_before &&
            candidate.Nodes().Exit(tx, height, policy.exit_not_before(p->node_id), view);
    }
    case TRANSACTION_ADSCOIN_AD_NODE_SLASH: {
        const auto p = DecodeAdNodeSlash(tx);
        return p && policy.slash_policy && policy.slash_assignment &&
            candidate.Nodes().Slash(tx, height, policy.slash_policy(*p), view,
                                    policy.slash_assignment);
    }
    case TRANSACTION_ADSCOIN_AD_REFUND:
        return candidate.Market().Refund(tx, view);
    case TRANSACTION_ADSCOIN_AD_DISPUTE: {
        const auto p = DecodeAdDisputePayload<AdDispute>(tx, TRANSACTION_ADSCOIN_AD_DISPUTE);
        if (!p || !policy.dispute_deadline || HasProtectedAdInput(tx, view)) return false;
        const auto deadline = policy.dispute_deadline(p->award_id);
        return deadline && candidate.Market().OpenDispute(tx, *deadline);
    }
    case TRANSACTION_ADSCOIN_AD_RESOLUTION: {
        const auto p = DecodeAdDisputePayload<AdDisputeResolution>(tx, TRANSACTION_ADSCOIN_AD_RESOLUTION);
        if (!p || !policy.dispute_quorum || HasProtectedAdInput(tx, view)) return false;
        const auto quorum = policy.dispute_quorum(*p);
        return quorum && candidate.Market().ResolveDispute(tx, *quorum);
    }
    case TRANSACTION_ADSCOIN_AD_SETTLEMENT: {
        const auto p = DecodeAdSettlement(tx);
        if (!p || !policy.verify_delivery ||
            !policy.valid_batch_assignment || !policy.valid_batch_assignment(p->batch) ||
            policy.max_events == 0 || p->batch.count > policy.max_events ||
            policy.min_verifier_age == 0 || policy.max_history_depth == 0) return false;
        const auto quorum = candidate.Quorum(p->batch.anchor_height, p->batch.anchor,
            p->batch.Assignment(genesis), policy.min_verifier_age, policy.max_history_depth);
        if (!quorum) return false;
        return candidate.Market().Settle(tx, view, p->events, *quorum,
            policy.max_events, policy.fee_destination, policy.verify_delivery);
    }
    case TRANSACTION_ADSCOIN_AD_AWARD: {
        const auto p = DecodeAdAward(tx);
        if (!p || HasProtectedAdInput(tx, view) || !policy.award_expiry ||
            !policy.valid_opportunity || !policy.valid_bid || !policy.valid_award ||
            policy.max_bids == 0 || p->bids.size() > policy.max_bids ||
            policy.max_history_depth == 0) return false;
        const auto expiry = policy.award_expiry(*p);
        const auto snapshot = candidate.Snapshot(p->request.anchor_height,
            p->request.anchor, policy.max_history_depth);
        if (!expiry || !snapshot) return false;
        const AdAwardContext context{p->award.campaign_id, p->request.anchor,
            p->request.anchor_height, p->request.epoch};
        return candidate.Market().Award(p->request, p->bids, p->award, context,
            *snapshot, policy.max_bids, *expiry, policy.valid_opportunity,
            policy.valid_bid, policy.valid_award);
    }
    // Standalone escrow funding remains disabled.
    default:
        return false;
    }
}
}
#endif
