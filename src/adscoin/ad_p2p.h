// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#ifndef ADSCOIN_AD_P2P_H
#define ADSCOIN_AD_P2P_H

#include <adscoin/ad_award_payload.h>
#include <streams.h>
#include <string_view>

namespace adscoin {
// Off-chain messages never authorize escrow spending. Only the existing
// on-chain special transaction validation can change confirmed state.
enum class AdPeerKind : uint8_t { REQUEST = 1, BID = 2, AWARD = 3 };

struct AdPeerRequest {
    uint8_t version{1};
    AdOpportunity opportunity;
    uint256 placement_nonce;
    SERIALIZE_METHODS(AdPeerRequest, obj) {
        READWRITE(obj.version, obj.opportunity, obj.placement_nonce);
    }
    [[nodiscard]] bool ValidShape() const {
        return version == 1 && opportunity.ValidShape() && !placement_nonce.IsNull();
    }
    [[nodiscard]] bool Verify(const uint256& genesis) const {
        return !genesis.IsNull() && ValidShape() &&
            opportunity.publisher_id == AdPublisherId(genesis, opportunity.publisher_key) &&
            opportunity.placement_id == AdPlacementId(genesis, opportunity.publisher_id, placement_nonce) &&
            VerifyAdAwardSignature(opportunity.Commitment(genesis), opportunity.publisher_key,
                                   opportunity.signature);
    }
};

// Carry the signed request with the bid, so a receiver can validate its
// scope without relying on the delivery order of two peer messages.
struct AdPeerBid {
    uint8_t version{1};
    AdPeerRequest request;
    AdBid bid;
    AdCampaignTerms terms;
    SERIALIZE_METHODS(AdPeerBid, obj) {
        READWRITE(obj.version, obj.request, obj.bid, obj.terms);
    }
    [[nodiscard]] bool ValidShape() const {
        return version == 1 && request.ValidShape() && bid.version == 1 &&
            !bid.request.IsNull() && !bid.campaign_id.IsNull() &&
            !bid.creative_hash.IsNull() && bid.price >= request.opportunity.reserve &&
            MoneyRange(bid.price) && terms.ValidShape();
    }
    [[nodiscard]] bool Verify(const uint256& genesis, const AdCampaignState& campaign) const {
        return ValidShape() && request.Verify(genesis) && campaign.ValidShape() &&
            campaign.IsOpen() && campaign.campaign.Id(genesis) == bid.campaign_id &&
            campaign.registered_height <= request.opportunity.anchor_height &&
            request.opportunity.anchor_height < campaign.campaign.expiry_height &&
            bid.request == request.opportunity.Commitment(genesis) &&
            bid.price <= campaign.remaining && terms.Authenticates(genesis, campaign.campaign) &&
            terms.Allows(request.opportunity, bid) &&
            VerifyAdAwardSignature(bid.Commitment(genesis), campaign.campaign.advertiser_key,
                                   bid.signature);
    }
};

template <typename Payload>
inline std::optional<Payload> DecodeAdPeerPayload(DataStream& stream, size_t limit) {
    if (stream.empty() || stream.size() > limit) return std::nullopt;
    try {
        Payload payload;
        stream >> payload;
        if (!stream.empty() || !payload.ValidShape()) return std::nullopt;
        return payload;
    } catch (const std::ios_base::failure&) {
        return std::nullopt;
    }
}

inline constexpr size_t AD_PEER_REQUEST_LIMIT = 512;
inline constexpr size_t AD_PEER_BID_LIMIT = 1024;
inline constexpr size_t AD_PEER_AWARD_LIMIT = AdAwardPayload::MAX_WIRE_BYTES;

inline std::optional<AdPeerRequest> DecodeAdPeerRequest(DataStream& stream) {
    return DecodeAdPeerPayload<AdPeerRequest>(stream, AD_PEER_REQUEST_LIMIT);
}
inline std::optional<AdPeerBid> DecodeAdPeerBid(DataStream& stream) {
    return DecodeAdPeerPayload<AdPeerBid>(stream, AD_PEER_BID_LIMIT);
}
inline std::optional<AdAwardPayload> DecodeAdPeerAward(DataStream& stream) {
    return DecodeAdPeerPayload<AdAwardPayload>(stream, AD_PEER_AWARD_LIMIT);
}

// Semantic replay keys exclude malleable signature encodings. Conflicting
// bids for the same request and campaign share a slot.
inline uint256 AdPeerReplayKey(const uint256& genesis, const AdPeerRequest& message) {
    HashWriter h;
    h << std::string_view{"AdsCoin/Peer/Request/v1"} << genesis
      << message.opportunity.Id(genesis);
    return h.GetHash();
}
inline uint256 AdPeerReplayKey(const uint256& genesis, const AdPeerBid& message) {
    HashWriter h;
    h << std::string_view{"AdsCoin/Peer/Bid/v1"} << genesis
      << message.request.opportunity.Id(genesis) << message.bid.campaign_id;
    return h.GetHash();
}
inline uint256 AdPeerReplayKey(const uint256& genesis, const AdAwardPayload& message) {
    HashWriter h;
    h << std::string_view{"AdsCoin/Peer/Award/v1"} << genesis
      << message.request.Id(genesis);
    return h.GetHash();
}
}
#endif
