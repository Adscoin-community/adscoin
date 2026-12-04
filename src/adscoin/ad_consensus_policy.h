// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#ifndef ADSCOIN_AD_CONSENSUS_POLICY_H
#define ADSCOIN_AD_CONSENSUS_POLICY_H
#include <adscoin/ad_dispatch.h>
#include <consensus/params.h>

namespace adscoin {
inline bool AdvertisingScheduledAt(int64_t height, const Consensus::Params& p)
{
    return p.adscoinAdvertisingHeight > 0 &&
        p.adscoinAdvertisingHeight != std::numeric_limits<int>::max() &&
        height >= p.adscoinAdvertisingHeight;
}

// Construct only the objective chain rules. Campaign/placement authorization
// still requires authenticated terms; absent authorization remains fail closed.
inline std::optional<AdDispatchPolicy> BuildAdConsensusPolicy(
    const Consensus::Params& p, const CBlockIndex& parent)
{
    if (parent.nHeight < 0 || !AdvertisingScheduledAt(int64_t{parent.nHeight}+1,p))
        return std::nullopt;
    AdDispatchPolicy policy;
    policy.epochs = {static_cast<uint32_t>(p.adscoinAdvertisingHeight),
        p.adscoinAdEpochBlocks, p.adscoinAdAnchorConfirmations,
        p.adscoinAdAwardLifetime, p.adscoinAdDisputeWindow, p.adscoinAdHistoryDepth};
    policy.liability = {p.adscoinAdChallengeBlocks,p.adscoinAdSlashBps};
    policy.min_verifier_age = p.adscoinAdVerifierMinAge;
    policy.max_events = p.adscoinAdMaxEvents;
    policy.max_bids = p.adscoinAdMaxBids;
    policy.max_campaign_blocks = p.adscoinAdMaxCampaignBlocks;
    if (!policy.epochs.Valid() || !policy.liability.Valid(policy.epochs) ||
        policy.min_verifier_age == 0 || policy.max_events == 0 ||
        policy.max_events > AdSettlement::MAX_EVENTS || policy.max_bids == 0 ||
        policy.max_bids > AdAwardPayload::MAX_BIDS ||
        policy.max_campaign_blocks <= policy.epochs.award_lifetime ||
        p.adscoinAdMaxAuctionMs == 0 || p.adscoinAdMaxDeliveryMs == 0 ||
        p.adscoinAdMaxClockSkewMs == 0 || p.adscoinAdFeeKey.IsNull())
        return std::nullopt;
    const auto& key = p.adscoinAdFeeKey;
    policy.fee_destination = CScript{} << OP_DUP << OP_HASH160
        << std::vector<unsigned char>(key.begin(),key.end()) << OP_EQUALVERIFY << OP_CHECKSIG;
    const auto median = parent.GetMedianTimePast();
    if (median < 0 || uint64_t{static_cast<uint64_t>(median)} >
        std::numeric_limits<uint64_t>::max()/1000) return std::nullopt;
    const uint64_t now = static_cast<uint64_t>(median)*1000;
    const uint64_t skew = p.adscoinAdMaxClockSkewMs;
    const uint64_t auction = p.adscoinAdMaxAuctionMs;
    const uint64_t delivery = p.adscoinAdMaxDeliveryMs;
    policy.valid_opportunity = [now,skew,auction,delivery](const AdOpportunity& request) {
        if (!request.ValidShape() || request.closes_ms-request.opens_ms > auction ||
            request.delivery_end_ms-request.closes_ms > delivery) return false;
        // MTP is deterministic across nodes. Do not read wall-clock time.
        return request.closes_ms <= now ? now-request.closes_ms <= skew :
            request.closes_ms-now <= skew;
    };
    return policy;
}
}
#endif
