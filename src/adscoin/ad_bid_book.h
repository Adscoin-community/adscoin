// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#ifndef ADSCOIN_AD_BID_BOOK_H
#define ADSCOIN_AD_BID_BOOK_H

#include <adscoin/ad_p2p.h>
#include <map>
#include <tuple>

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
        std::optional<AdAwardPayload> proposal;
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
        return &auctions.emplace(id, Auction{request, {}, false, std::nullopt}).first->second;
    }
public:
    void ResetTip(const uint256& next) {
        if (next == tip) return;
        auctions.clear();
        bid_count = 0;
        tip = next;
    }
    [[nodiscard]] bool IsAtTip(const uint256& next) const { return tip == next; }
    // Revalidate observations rather than discarding every auction on an
    // ordinary block connection. Publish the new book only after validation
    // completes so exceptions cannot leave a partially updated snapshot.
    template <typename Validator>
    void RevalidateTip(const uint256& genesis, const uint256& next, uint64_t now,
                       uint32_t max_bids, const Validator& validator) {
        if (tip == next) return;
        if (next.IsNull()) { ResetTip(next); return; }
        auto updated = auctions;
        size_t count{0};
        for (auto it = updated.begin(); it != updated.end();) {
            auto& auction = it->second;
            if (auction.awarded || now > auction.request.opportunity.delivery_end_ms ||
                it->first != auction.request.opportunity.Id(genesis) ||
                !validator.Revalidate(auction.request)) {
                it = updated.erase(it);
                continue;
            }
            auction.proposal.reset();
            for (auto bid = auction.bids.begin(); bid != auction.bids.end();) {
                const AdPeerBid message{1, auction.request, bid->second.bid, bid->second.terms};
                if (!validator.Revalidate(message)) bid = auction.bids.erase(bid);
                else ++bid;
            }
            if (auction.bids.size() > max_bids) {
                it = updated.erase(it);
                continue;
            }
            count += auction.bids.size();
            ++it;
        }
        auctions.swap(updated);
        bid_count = count;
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
        it->second.proposal.reset();
        return true;
    }
    // Called by the message loop even when no new advertising messages arrive.
    // Proposals are cached once, and invalidated by a chain change or signed award.
    size_t CloseDue(uint64_t now, uint64_t max_close_age, size_t limit) {
        Prune(now);
        size_t generated{0};
        for (auto& [id, auction] : auctions) {
            if (generated >= limit) break;
            const auto closes = auction.request.opportunity.closes_ms;
            if (auction.awarded || auction.proposal || now < closes ||
                now - closes > max_close_age) continue;
            auto proposal = Propose(id, now);
            if (!proposal) continue;
            auction.proposal = std::move(proposal);
            ++generated;
        }
        return generated;
    }
    [[nodiscard]] std::optional<AdAwardPayload> ReadProposal(const uint256& id, uint64_t now,
                                                              uint64_t max_close_age) const {
        const auto it = auctions.find(id);
        if (it == auctions.end() || it->second.awarded || !it->second.proposal) return std::nullopt;
        const auto& r = it->second.request.opportunity;
        if (now < r.closes_ms || now > r.delivery_end_ms ||
            now - r.closes_ms > max_close_age) return std::nullopt;
        return it->second.proposal;
    }
    // First-price bidding: exceed the highest currently valid competing
    // bid by one atomic unit, unless our campaign wins the deterministic tie.
    // Never bid above the local cap, and never chase a bid we cannot beat.
    template <typename Validator>
    [[nodiscard]] std::optional<CAmount> CompetitivePrice(const uint256& genesis,
        const AdPeerRequest& request, const uint256& campaign, CAmount cap,
        const Validator& validator) const {
        const auto it = auctions.find(request.opportunity.Id(genesis));
        if (it == auctions.end() || cap < request.opportunity.reserve || !MoneyRange(cap))
            return std::nullopt;
        CAmount price = request.opportunity.reserve;
        for (const auto& [id, entry] : it->second.bids) {
            if (id == campaign ||
                !validator.Verify(AdPeerBid{1, request, entry.bid, entry.terms})) continue;
            if (entry.bid.price > cap || (entry.bid.price == cap && id < campaign))
                return std::nullopt;
            const CAmount required = entry.bid.price + (id < campaign ? 1 : 0);
            price = std::max(price, required);
        }
        return price <= cap ? std::optional<CAmount>{price} : std::nullopt;
    }
    [[nodiscard]] std::vector<AdPeerRequest> OpenRequests(const uint256& campaign,
        const AdCampaignTerms& terms, uint64_t now) const {
        std::vector<AdPeerRequest> result;
        for (const auto& [id, auction] : auctions) {
            const auto& r = auction.request.opportunity;
            if (!auction.awarded && now >= r.opens_ms && now < r.closes_ms &&
                !auction.bids.count(campaign) && r.publisher_id == terms.publisher_id &&
                r.placement_id == terms.placement_id &&
                (terms.event_mask & (1U << (r.event_type - 1))))
                result.push_back(auction.request);
        }
        std::sort(result.begin(), result.end(), [](const auto& a, const auto& b) {
            return std::tie(a.opportunity.closes_ms, a.opportunity.nonce) <
                std::tie(b.opportunity.closes_ms, b.opportunity.nonce);
        });
        return result;
    }
    // Count authenticated outstanding assignments from the local bid book.
    // These observations are not global capacity claims or consensus facts.
    [[nodiscard]] std::pair<std::map<uint256, uint32_t>, std::map<uint256, uint32_t>>
    AssignmentLoad(uint64_t now, uint64_t max_close_age) const {
        std::pair<std::map<uint256, uint32_t>, std::map<uint256, uint32_t>> result;
        for (const auto& [id, auction] : auctions) {
            const auto& r = auction.request.opportunity;
            if (now < r.opens_ms || now > r.delivery_end_ms) continue;
            if (!auction.awarded && (now < r.closes_ms ||
                (!auction.bids.empty() && now - r.closes_ms <= max_close_age)))
                ++result.first[r.exchange_id];
            // Include in-flight opportunities and completed awards retained
            // in the book until delivery ends.
            if (auction.awarded || now < r.closes_ms ||
                (!auction.bids.empty() && now - r.closes_ms <= max_close_age))
                ++result.second[r.delivery_id];
        }
        return result;
    }
    [[nodiscard]] std::vector<uint256> ClosedOpportunities(uint64_t now, uint64_t max_age) const {
        std::vector<uint256> result;
        for (const auto& [id, auction] : auctions) {
            const auto& r = auction.request.opportunity;
            if (!auction.awarded && !auction.bids.empty() && now >= r.closes_ms &&
                now <= r.delivery_end_ms && now - r.closes_ms <= max_age)
                result.push_back(id);
        }
        return result;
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
