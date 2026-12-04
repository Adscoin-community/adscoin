// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#ifndef ADSCOIN_AD_BID_BOOK_H
#define ADSCOIN_AD_BID_BOOK_H

#include <adscoin/ad_p2p.h>
#include <map>

namespace adscoin {
// Local observations, not a proof that every network bid was received.
// The caller authenticates messages against the active chain before insertion.
class AdBidBook {
    struct BidEntry {
        AdBid bid;
        AdCampaignTerms terms;
    };
    struct Auction {
        AdPeerRequest request;
        std::map<uint256, BidEntry> bids;
        bool awarded{false};
    };
    std::map<uint256, Auction> auctions;
    uint256 tip;
    size_t bid_count{0};
    static constexpr size_t MAX_AUCTIONS = 2048;
    static constexpr size_t MAX_TOTAL_BIDS = 8192;
    Auction* FindOrCreate(const uint256& genesis, const AdPeerRequest& request, uint64_t now) {
        if (tip.IsNull() || genesis.IsNull() || !request.ValidShape() ||
            now < request.opportunity.opens_ms || now >= request.opportunity.closes_ms)
            return nullptr;
        const auto id = request.opportunity.Id(genesis);
        auto it = auctions.find(id);
        if (it != auctions.end()) {
            if (it->second.request.opportunity.Commitment(genesis) !=
                request.opportunity.Commitment(genesis) || it->second.awarded) return nullptr;
            return &it->second;
        }
        if (auctions.size() >= MAX_AUCTIONS) return nullptr;
        return &auctions.emplace(id, Auction{request, {}, false}).first->second;
    }
public:
    void ResetTip(const uint256& next) {
        if (next == tip) return;
        auctions.clear();
        bid_count = 0;
        tip = next;
    }
    void Prune(uint64_t now) {
        for (auto it = auctions.begin(); it != auctions.end();) {
            if (now > it->second.request.opportunity.delivery_end_ms) {
                bid_count -= it->second.bids.size();
                it = auctions.erase(it);
            } else ++it;
        }
    }
    [[nodiscard]] bool Accept(const uint256& genesis, const AdPeerRequest& request,
                              uint64_t now, uint32_t /*max_bids*/) {
        Prune(now);
        return FindOrCreate(genesis, request, now) != nullptr;
    }
    [[nodiscard]] bool Accept(const uint256& genesis, const AdPeerBid& message,
                              uint64_t now, uint32_t max_bids) {
        Prune(now);
        if (!message.ValidShape() || !max_bids || bid_count >= MAX_TOTAL_BIDS ||
            message.bid.request != message.request.opportunity.Commitment(genesis)) return false;
        auto* auction = FindOrCreate(genesis, message.request, now);
        if (!auction || auction->bids.size() >= max_bids ||
            auction->bids.size() >= AdAwardPayload::MAX_BIDS) return false;
        if (!auction->bids.emplace(message.bid.campaign_id,
                                  BidEntry{message.bid, message.terms}).second) return false;
        ++bid_count;
        return true;
    }
    [[nodiscard]] bool Accept(const uint256& genesis, const AdAwardPayload& message,
                              uint64_t now, uint32_t /*max_bids*/) {
        Prune(now);
        const auto it = auctions.find(message.request.Id(genesis));
        if (it == auctions.end()) return true;
        if (it->second.request.opportunity.Commitment(genesis) !=
            message.request.Commitment(genesis)) return false;
        it->second.awarded = true;
        return true;
    }
    // Produces an unsigned proposal only. Both award signatures and current
    // chain validation are still required before publication or settlement.
    [[nodiscard]] std::optional<AdAwardPayload> Propose(const uint256& id, uint64_t now) const {
        const auto it = auctions.find(id);
        if (it == auctions.end()) return std::nullopt;
        const auto& auction = it->second;
        const auto& r = auction.request.opportunity;
        if (auction.awarded || auction.bids.empty() || now < r.closes_ms ||
            now > r.delivery_end_ms) return std::nullopt;
        AdAwardPayload result;
        result.request = r;
        result.placement_nonce = auction.request.placement_nonce;
        const AdBid* winner = nullptr;
        for (const auto& [campaign, entry] : auction.bids) {
            result.bids.push_back(entry.bid);
            result.terms.push_back(entry.terms);
            if (!winner || entry.bid.price > winner->price ||
                (entry.bid.price == winner->price && campaign < winner->campaign_id))
                winner = &entry.bid;
        }
        auto& award = result.award;
        award.opportunity = id;
        award.campaign_id = winner->campaign_id;
        award.creative_hash = winner->creative_hash;
        award.publisher_id = r.publisher_id;
        award.placement_id = r.placement_id;
        award.exchange_id = r.exchange_id;
        award.delivery_id = r.delivery_id;
        award.anchor = r.anchor;
        award.anchor_height = r.anchor_height;
        award.epoch = r.epoch;
        award.earliest_ms = r.closes_ms;
        award.latest_ms = r.delivery_end_ms;
        award.publisher_key = r.publisher_key;
        award.delivery_key = r.delivery_key;
        award.impression = r.event_type == 1 ? winner->price : 0;
        award.click = r.event_type == 2 ? winner->price : 0;
        award.conversion = r.event_type == 3 ? winner->price : 0;
        return result.ValidShape() ? std::optional<AdAwardPayload>{std::move(result)} : std::nullopt;
    }
};
}
#endif
