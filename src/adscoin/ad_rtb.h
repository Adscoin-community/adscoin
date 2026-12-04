// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#ifndef ADSCOIN_AD_RTB_H
#define ADSCOIN_AD_RTB_H
#include <adscoin/ad_auction.h>

namespace adscoin {
struct AdOpportunity {
    uint8_t version{1};
    uint256 nonce;
    uint256 publisher_id, placement_id, exchange_id, delivery_id;
    uint256 anchor;
    uint32_t anchor_height{0}, epoch{0};
    uint64_t opens_ms{0}, closes_ms{0}, delivery_end_ms{0};
    uint8_t event_type{0};
    CAmount reserve{0};
    uint160 publisher_key;
    AdDeliveryKey delivery_key{};
    std::array<uint8_t, 65> signature{};
    SERIALIZE_METHODS(AdOpportunity, obj) {
        READWRITE(obj.version, obj.nonce, obj.publisher_id, obj.placement_id,
            obj.exchange_id, obj.delivery_id, obj.anchor, obj.anchor_height,
            obj.epoch, obj.opens_ms, obj.closes_ms, obj.delivery_end_ms,
            obj.event_type, obj.reserve, obj.publisher_key, obj.delivery_key, obj.signature);
    }
    [[nodiscard]] bool ValidShape() const {
        return version == 1 && !nonce.IsNull() && !publisher_id.IsNull() &&
            !placement_id.IsNull() && !exchange_id.IsNull() && !delivery_id.IsNull() &&
            exchange_id != delivery_id && !anchor.IsNull() && anchor_height > 0 &&
            opens_ms > 0 && closes_ms > opens_ms && delivery_end_ms >= closes_ms &&
            event_type >= 1 && event_type <= 3 && reserve > 0 && MoneyRange(reserve) &&
            !publisher_key.IsNull() && std::any_of(delivery_key.begin(), delivery_key.end(),
                [](uint8_t b) { return b != 0; });
    }
    [[nodiscard]] uint256 Id(const uint256& genesis) const {
        HashWriter h;
        h << std::string_view{"AdsCoin/RTB/Opportunity/v1"} << genesis
          << publisher_id << placement_id << nonce;
        return h.GetHash();
    }
    [[nodiscard]] uint256 Commitment(const uint256& genesis) const {
        HashWriter h;
        h << std::string_view{"AdsCoin/RTB/Request/v1"} << genesis << version
          << nonce << publisher_id << placement_id << exchange_id << delivery_id
          << anchor << anchor_height << epoch << opens_ms << closes_ms << delivery_end_ms
          << event_type << reserve << publisher_key << delivery_key;
        return h.GetHash();
    }
};

struct AdBid {
    uint8_t version{1};
    uint256 request;
    uint256 campaign_id;
    uint256 creative_hash;
    CAmount price{0};
    std::array<uint8_t, 65> signature{};
    SERIALIZE_METHODS(AdBid, obj) {
        READWRITE(obj.version, obj.request, obj.campaign_id, obj.creative_hash,
            obj.price, obj.signature);
    }
    [[nodiscard]] uint256 Commitment(const uint256& genesis) const {
        HashWriter h;
        h << std::string_view{"AdsCoin/RTB/Bid/v1"} << genesis << version
          << request << campaign_id << creative_hash << price;
        return h.GetHash();
    }
};

// Bids are supplied by an authenticated closed bid book. Arrival deadlines,
// placement ownership and creative policy must be checked by the owner.
// This routine does not prove completeness of a network-visible bid book.
template <typename CampaignReader, typename OpportunityPolicy, typename BidPolicy>
[[nodiscard]] std::optional<AdBid> SelectAdWinningBid(
    const uint256& genesis, const AdOpportunity& request,
    const std::vector<AdBid>& bids, uint32_t max_bids,
    CampaignReader&& read_campaign, OpportunityPolicy&& allow_request, BidPolicy&& allow_bid)
{
    if (genesis.IsNull() || !request.ValidShape() || max_bids == 0 ||
        bids.empty() || bids.size() > max_bids ||
        !VerifyAdAwardSignature(request.Commitment(genesis), request.publisher_key, request.signature) ||
        !allow_request(request)) return std::nullopt;
    std::optional<AdBid> winner;
    std::set<uint256> seen;
    const auto request_hash = request.Commitment(genesis);
    for (const auto& bid : bids) {
        if (bid.version != 1 || bid.request != request_hash || bid.campaign_id.IsNull() ||
            bid.creative_hash.IsNull() || bid.price < request.reserve || !MoneyRange(bid.price) ||
            !seen.insert(bid.campaign_id).second) return std::nullopt;
        const auto campaign = read_campaign(bid.campaign_id);
        if (!campaign || !campaign->ValidShape() || !campaign->IsOpen() ||
            campaign->campaign.Id(genesis) != bid.campaign_id ||
            campaign->registered_height > request.anchor_height ||
            request.anchor_height >= campaign->campaign.expiry_height ||
            bid.price > campaign->remaining ||
            !VerifyAdAwardSignature(bid.Commitment(genesis), campaign->campaign.advertiser_key,
                                    bid.signature) || !allow_bid(request, bid, *campaign))
            return std::nullopt;
        if (!winner || bid.price > winner->price ||
            (bid.price == winner->price && bid.campaign_id < winner->campaign_id))
            winner = bid;
    }
    return winner;
}

// First-price settlement: the signed bid price must match the selected
// event price. Award signatures remain mandatory and are not synthesized.
inline bool MatchAdWinningAward(const uint256& genesis, const AdOpportunity& request,
                                 const AdBid& winner, const AdAuctionAward& award)
{
    if (genesis.IsNull() || !request.ValidShape() || !award.ValidShape() ||
        winner.version != 1 || winner.request != request.Commitment(genesis) ||
        winner.price < request.reserve || !MoneyRange(winner.price)) return false;
    return award.opportunity == request.Id(genesis) &&
        award.campaign_id == winner.campaign_id && award.creative_hash == winner.creative_hash &&
        award.publisher_id == request.publisher_id && award.placement_id == request.placement_id &&
        award.exchange_id == request.exchange_id && award.delivery_id == request.delivery_id &&
        award.anchor == request.anchor && award.anchor_height == request.anchor_height &&
        award.epoch == request.epoch && award.publisher_key == request.publisher_key &&
        award.delivery_key == request.delivery_key &&
        award.earliest_ms == request.closes_ms && award.latest_ms == request.delivery_end_ms &&
        award.impression == (request.event_type == 1 ? winner.price : 0) &&
        award.click == (request.event_type == 2 ? winner.price : 0) &&
        award.conversion == (request.event_type == 3 ? winner.price : 0);
}
}
#endif
