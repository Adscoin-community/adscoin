// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#ifndef ADSCOIN_AD_DISPATCH_H
#define ADSCOIN_AD_DISPATCH_H
#include <adscoin/ad_chain_state.h>
#include <adscoin/ad_award_payload.h>
#include <adscoin/ad_epoch.h>
#include <adscoin/ad_liability.h>
#include <adscoin/ad_slash_assignment.h>
#include <crypto/ed25519_verify.h>

namespace adscoin {
// Consensus-derived policy inputs. No default authorizations are provided.
struct AdDispatchPolicy {
    uint32_t min_verifier_age{0};
    AdEpochRules epochs;
    uint32_t max_events{0};
    uint32_t max_bids{0};
    uint32_t max_campaign_blocks{0};
    std::function<bool(const AdOpportunity&)> valid_opportunity;
    std::function<bool(const AdOpportunity&, const AdBid&, const AdCampaignState&)> valid_bid;
    std::function<bool(const AdAuctionAward&, const AdCampaign&)> valid_award;
    CScript fee_destination;
    AdLiabilityRules liability;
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
    if (!policy.epochs.Valid() || height < policy.epochs.activation_height) return false;
    switch (tx.nType) {
    case TRANSACTION_ADSCOIN_AD_CAMPAIGN: {
        const auto p = DecodeAdCampaignRegistration(tx);
        if (!p || policy.max_campaign_blocks == 0 ||
            p->campaign.expiry_height <= height ||
            p->campaign.expiry_height - height > policy.max_campaign_blocks ||
            p->campaign.expiry_height - height <= policy.epochs.award_lifetime ||
            HasProtectedAdInput(tx, view)) return false;
        return candidate.Market().Register(tx);
    }
    case TRANSACTION_ADSCOIN_AD_NODE_REGISTER:
        return !HasProtectedAdInput(tx, view) && candidate.Nodes().Register(tx, height);
    case TRANSACTION_ADSCOIN_AD_NODE_UPDATE:
        return !HasProtectedAdInput(tx, view) && candidate.Nodes().Update(tx, height);
    case TRANSACTION_ADSCOIN_AD_NODE_RETIRE:
        return policy.liability.Valid(policy.epochs) && candidate.Nodes().Retire(tx, height, view);
    case TRANSACTION_ADSCOIN_AD_NODE_EXIT: {
        const auto p = DecodeAdNodeExit(tx);
        if (!p) return false;
        const auto node = candidate.Nodes().Read(p->node_id);
        if (!node || !node->IsRetiring()) return false;
        return candidate.Nodes().Exit(tx, height,
            AdBondReleaseHeight(policy.epochs, policy.liability, node->retired_height), view);
    }
    case TRANSACTION_ADSCOIN_AD_NODE_SLASH: {
        const auto p = DecodeAdNodeSlash(tx);
        if (!p) return false;
        const auto resolve = [&](const AdVerifierSlot& slot) {
            return ResolveAdSlashAssignment(candidate, genesis, policy.epochs,
                policy.min_verifier_age, slot, p->context);
        };
        return candidate.Nodes().Slash(tx, height,
            DeriveAdSlashPolicy(policy.epochs, policy.liability, *p), view, resolve);
    }
    case TRANSACTION_ADSCOIN_AD_REFUND:
        return candidate.Market().Refund(tx, view);
    case TRANSACTION_ADSCOIN_AD_DISPUTE: {
        const auto p = DecodeAdDisputePayload<AdDispute>(tx, TRANSACTION_ADSCOIN_AD_DISPUTE);
        if (!p || HasProtectedAdInput(tx, view)) return false;
        const auto reservation = candidate.Market().ReadReservation(p->award_id);
        if (!reservation) return false;
        const auto deadline = AdDisputeDeadline(policy.epochs, height, reservation->expires_height);
        return deadline && candidate.Market().OpenDispute(tx, *deadline);
    }
    case TRANSACTION_ADSCOIN_AD_RESOLUTION: {
        const auto p = DecodeAdDisputePayload<AdDisputeResolution>(tx, TRANSACTION_ADSCOIN_AD_RESOLUTION);
        if (!p || HasProtectedAdInput(tx, view)) return false;
        const auto dispute = candidate.Market().ReadDispute(p->award_id);
        if (!dispute || !dispute->Pending() || dispute->opened_height >= height ||
            policy.min_verifier_age == 0) return false;
        const auto* anchor = candidate.Parent().GetAncestor(static_cast<int>(dispute->opened_height));
        if (!anchor) return false;
        const auto quorum = candidate.Quorum(dispute->opened_height, anchor->GetBlockHash(),
            dispute->Assignment(genesis), policy.min_verifier_age, policy.epochs.max_history_depth);
        return quorum && candidate.Market().ResolveDispute(tx, *quorum);
    }
    case TRANSACTION_ADSCOIN_AD_SETTLEMENT: {
        const auto p = DecodeAdSettlement(tx);
        if (!p ||
            !ValidAdEpochAnchor(policy.epochs, candidate.Parent(), p->batch.epoch,
                p->batch.anchor_height, p->batch.anchor) ||
            policy.max_events == 0 || p->batch.count > policy.max_events ||
            policy.min_verifier_age == 0) return false;
        const auto quorum = candidate.Quorum(p->batch.anchor_height, p->batch.anchor,
            p->batch.Assignment(genesis), policy.min_verifier_age, policy.epochs.max_history_depth);
        if (!quorum) return false;
        return candidate.Market().Settle(tx, view, p->events, *quorum,
            policy.max_events, policy.fee_destination,
            [](const AdDeliveryKey& key, const uint256& digest, const AdDeliverySignature& sig) {
                return VerifyEd25519Strict(key,
                    std::span<const uint8_t>{digest.begin(), digest.size()}, sig);
            });
    }
    case TRANSACTION_ADSCOIN_AD_AWARD: {
        const auto p = DecodeAdAward(tx);
        if (!p || HasProtectedAdInput(tx, view) ||
            !policy.valid_opportunity || !policy.valid_bid || !policy.valid_award ||
            policy.max_bids == 0 || p->bids.size() > policy.max_bids ||
            !ValidAdEpochAnchor(policy.epochs, candidate.Parent(), p->request.epoch,
                p->request.anchor_height, p->request.anchor)) return false;
        const auto epoch = AdEpochAt(policy.epochs, height);
        const auto campaign = candidate.Market().ReadCampaign(p->award.campaign_id);
        if (!epoch || *epoch != p->request.epoch || !campaign) return false;
        const auto expiry = AdAwardExpiry(policy.epochs, height, campaign->campaign.expiry_height);
        const auto snapshot = candidate.Snapshot(p->request.anchor_height,
            p->request.anchor, policy.epochs.max_history_depth);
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
