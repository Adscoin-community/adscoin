// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#ifndef ADSCOIN_AD_PEER_VALIDATION_H
#define ADSCOIN_AD_PEER_VALIDATION_H

#include <adscoin/ad_p2p.h>
#include <adscoin/ad_auction_db.h>
#include <tuple>
#include <adscoin/ad_consensus_policy.h>

namespace adscoin {
// Local arrival time is relay policy only, never a block validity rule.
inline bool ValidAdPeerTime(const AdOpportunity& r, const AdDispatchPolicy& policy,
                            uint64_t now, bool closed) {
    if (!r.ValidShape() || r.closes_ms - r.opens_ms > policy.max_auction_ms ||
        r.delivery_end_ms - r.closes_ms > policy.max_delivery_ms) return false;
    if (closed)
        return now >= r.closes_ms && now <= r.delivery_end_ms &&
            now - r.closes_ms <= policy.max_clock_skew_ms;
    return now >= r.opens_ms && now < r.closes_ms;
}

class AdPeerValidation {
    const uint256 genesis;
    const CBlockIndex& parent;
    const AdDispatchPolicy& policy;
    AdCampaignDb campaigns;
    AdNodeDb nodes;
    AdReservationDb reservations;
    AdAwardDb awards;
    uint64_t now;
    [[nodiscard]] bool Request(const AdPeerRequest& p, bool closed, bool signed_request = true) const {
        const auto& r = p.opportunity;
        const auto epoch = AdEpochAt(policy.epochs, static_cast<uint32_t>(parent.nHeight) + 1);
        return epoch && *epoch == r.epoch && ValidAdPeerTime(r, policy, now, closed) &&
            ValidAdEpochAnchor(policy.epochs, parent, r.epoch, r.anchor_height, r.anchor) &&
            p.ValidShape() && r.publisher_id == AdPublisherId(genesis, r.publisher_key) &&
            r.placement_id == AdPlacementId(genesis, r.publisher_id, p.placement_nonce) &&
            (!signed_request || p.Verify(genesis));
    }
    [[nodiscard]] bool Eligible(const AdOpportunity& r,
                                 const std::map<uint256, AdNodeState>& snapshot) const {
        const auto eligible = [&](const uint256& id, AdNodeRole role) {
            const auto it = snapshot.find(id);
            return it != snapshot.end() && it->second.ValidShape() && it->second.IsActive() &&
                it->second.registration.Id(genesis) == id &&
                it->second.registration.role == static_cast<uint8_t>(role) &&
                it->second.registered_height <= r.anchor_height &&
                it->second.updated_height <= r.anchor_height;
        };
        return eligible(r.exchange_id, AdNodeRole::EXCHANGE) &&
            eligible(r.delivery_id, AdNodeRole::DELIVERY) &&
            snapshot.at(r.delivery_id).current_service_hash == AdDeliveryKeyCommitment(r.delivery_key);
    }
    [[nodiscard]] bool Budget(const AdCampaignState& c, const AdBid& b) const {
        const auto [reserved, ids] = reservations.ReadCampaignBudget(parent.GetBlockHash(), b.campaign_id);
        return reserved <= c.remaining && b.price <= c.remaining - reserved &&
            AdAwardExpiry(policy.epochs, static_cast<uint32_t>(parent.nHeight) + 1,
                          c.campaign.expiry_height).has_value();
    }
public:
    AdPeerValidation(CEvoDB& db, const uint256& chain_genesis, const CBlockIndex& tip,
                     const AdDispatchPolicy& rules, uint64_t now_ms)
        : genesis(chain_genesis), parent(tip), policy(rules), campaigns(db, genesis),
          nodes(db, genesis), reservations(db, genesis), awards(db, genesis), now(now_ms) {}
    [[nodiscard]] bool Ready() const {
        const auto tip = parent.GetBlockHash();
        return campaigns.IsAtTip(tip) && nodes.IsAtTip(tip) && reservations.IsAtTip(tip) && awards.IsAtTip(tip);
    }
    [[nodiscard]] bool OpportunityAvailable(const AdOpportunity& r) const {
        return Ready() && !awards.OpportunityUsed(r.Id(genesis));
    }
    [[nodiscard]] bool Revalidate(const AdPeerRequest& p) const {
        if (!Request(p, now >= p.opportunity.closes_ms) || !OpportunityAvailable(p.opportunity)) return false;
        const auto snapshot = nodes.ReadAt(parent, p.opportunity.anchor_height, policy.epochs.max_history_depth);
        return snapshot && Eligible(p.opportunity, *snapshot);
    }
    [[nodiscard]] bool Revalidate(const AdPeerBid& p) const {
        if (!Revalidate(p.request)) return false;
        const auto campaign = campaigns.Read(p.bid.campaign_id);
        return campaign && p.Verify(genesis, *campaign) && Budget(*campaign, p.bid);
    }
    [[nodiscard]] bool Verify(const AdPeerRequest& p) const {
        return now < p.opportunity.closes_ms && Revalidate(p);
    }
    [[nodiscard]] bool Verify(const AdPeerBid& p) const {
        return now < p.request.opportunity.closes_ms && Revalidate(p);
    }
    // Rendezvous selection is local policy, not a consensus change. Public
    // delivery keys are preimages of the registered service commitments;
    // never infer a public key from a hash or select an unknown preimage.
    [[nodiscard]] bool SelectAssignment(AdOpportunity& r,
        const std::vector<AdDeliveryKey>& keys, const std::set<uint256>& active = {},
        const std::set<uint256>& active_exchange = {},
        const std::map<uint256, uint32_t>& exchange_load = {},
        const std::map<uint256, uint32_t>& delivery_load = {},
        bool require_live_auto = false) const {
        if (!Ready() || keys.empty() || keys.size() > 256) return false;
        // Automatic production assignments must have fresh authenticated
        // heartbeats. Explicit IDs remain available for intentional/manual use.
        const bool auto_exchange = r.exchange_id.IsNull();
        const bool auto_delivery = r.delivery_id.IsNull();
        if (require_live_auto && ((auto_exchange && active_exchange.empty()) ||
            (auto_delivery && active.empty()))) return false;
        const auto snapshot = nodes.ReadAt(parent, r.anchor_height, policy.epochs.max_history_depth);
        if (!snapshot) return false;
        std::map<uint256, AdDeliveryKey> known;
        for (const auto& key : keys) {
            if (std::all_of(key.begin(), key.end(), [](uint8_t b) { return b == 0; })) continue;
            known.emplace(AdDeliveryKeyCommitment(key), key);
        }
        const auto score = [&](const uint256& id, uint8_t role) {
            HashWriter hash;
            hash << std::string_view{"AdsCoin/RTB/Assignment/v1"} << genesis
                 << r.anchor << r.Id(genesis) << role << id;
            return std::make_pair(hash.GetHash(), id);
        };
        // Coarse load bands prevent tiny observation differences from
        // continuously overriding the stable rendezvous distribution.
        const auto band = [](const std::map<uint256, uint32_t>& load, const uint256& id) {
            const auto it = load.find(id);
            const uint32_t count = it == load.end() ? 0 : it->second;
            return std::min<uint32_t>(count / 4, 16);
        };
        using Rank = std::tuple<bool, uint32_t, uint256, uint256>;
        std::optional<Rank> exchange, delivery;
        AdDeliveryKey chosen{};

        for (const auto& [id, state] : *snapshot) {
            if (!state.ValidShape() || !state.IsActive() || state.registration.Id(genesis) != id ||
                state.registered_height > r.anchor_height || state.updated_height > r.anchor_height) continue;
            // Avoid nodes retired or rotated since the anchor for new work.
            const auto current = nodes.Read(id);
            if (!current || !current->IsActive() ||
                current->current_operator_key != state.current_operator_key ||
                current->current_service_hash != state.current_service_hash) continue;
            if (state.registration.role == static_cast<uint8_t>(AdNodeRole::EXCHANGE) &&
                (r.exchange_id.IsNull() || r.exchange_id == id)) {
                if (require_live_auto && auto_exchange && !active_exchange.count(id)) continue;
                const Rank rank{active_exchange.count(id) == 0,
                    band(exchange_load, id), score(id, state.registration.role).first, id};
                if (!exchange || rank < *exchange) exchange = rank;
            } else if (state.registration.role == static_cast<uint8_t>(AdNodeRole::DELIVERY) &&
                (r.delivery_id.IsNull() || r.delivery_id == id)) {
                if (require_live_auto && auto_delivery && !active.count(id)) continue;
                const auto key = known.find(state.current_service_hash);
                if (key == known.end()) continue;
                const Rank rank{active.count(id) == 0,
                    band(delivery_load, id), score(id, state.registration.role).first, id};
                if (!delivery || rank < *delivery) {
                    delivery = rank;
                    chosen = key->second;
                }
            }
        }
        if (!exchange || !delivery || std::get<3>(*exchange) == std::get<3>(*delivery)) return false;
        r.exchange_id = std::get<3>(*exchange);
        r.delivery_id = std::get<3>(*delivery);
        r.delivery_key = chosen;
        return Eligible(r, *snapshot);
    }
    [[nodiscard]] bool CanSign(const AdPeerRequest& p, const uint160& key) const {
        if (p.opportunity.publisher_key != key || !Request(p, false, false) ||
            !OpportunityAvailable(p.opportunity)) return false;
        const auto snapshot = nodes.ReadAt(parent, p.opportunity.anchor_height, policy.epochs.max_history_depth);
        return snapshot && Eligible(p.opportunity, *snapshot);
    }
    [[nodiscard]] bool CanSign(const AdPeerBid& p, const uint160& key) const {
        if (!p.ValidShape() || !Verify(p.request)) return false;
        const auto& r = p.request.opportunity;
        const auto c = campaigns.Read(p.bid.campaign_id);
        return c && c->ValidShape() && c->IsOpen() && c->campaign.Id(genesis) == p.bid.campaign_id &&
            c->campaign.advertiser_key == key && c->registered_height <= r.anchor_height &&
            r.anchor_height < c->campaign.expiry_height &&
            p.bid.request == r.Commitment(genesis) && p.terms.Authenticates(genesis, c->campaign) &&
            p.terms.Allows(r, p.bid) && Budget(*c, p.bid);
    }
    struct AwardSigners { uint160 advertiser; uint160 exchange; };
    [[nodiscard]] std::optional<AwardSigners> ResolveAwardSigners(const AdAwardPayload& p) const {
        if (!p.ValidShape() || p.bids.size() > policy.max_bids ||
            !Request(AdPeerRequest{1, p.request, p.placement_nonce}, true) ||
            !OpportunityAvailable(p.request)) return std::nullopt;
        const auto snapshot = nodes.ReadAt(parent, p.request.anchor_height, policy.epochs.max_history_depth);
        if (!snapshot || !Eligible(p.request, *snapshot)) return std::nullopt;
        std::map<uint256, const AdCampaignTerms*> terms;
        for (size_t i = 0; i < p.bids.size(); ++i) terms.emplace(p.bids[i].campaign_id, &p.terms[i]);
        const auto winner = SelectAdWinningBid(genesis, p.request, p.bids, policy.max_bids,
            [&](const uint256& id) { return campaigns.Read(id); },
            [](const AdOpportunity&) { return true; },
            [&](const AdOpportunity& r, const AdBid& b, const AdCampaignState& c) {
                const auto it = terms.find(b.campaign_id);
                return it != terms.end() && it->second->Authenticates(genesis, c.campaign) &&
                    it->second->Allows(r, b) && Budget(c, b);
            });
        if (!winner || !MatchAdWinningAward(genesis, p.request, *winner, p.award)) return std::nullopt;
        const auto campaign = campaigns.Read(winner->campaign_id);
        if (!campaign) return std::nullopt;
        const auto terms_it = terms.find(p.award.campaign_id);
        if (terms_it == terms.end() || !terms_it->second->Authenticates(genesis, campaign->campaign) ||
            !terms_it->second->Allows(p.award)) return std::nullopt;
        return AwardSigners{campaign->campaign.advertiser_key,
                            snapshot->at(p.award.exchange_id).current_operator_key};
    }
    [[nodiscard]] bool Verify(const AdAwardPayload& p) const {
        const auto signers = ResolveAwardSigners(p);
        if (!signers) return false;
        const auto digest = p.award.Commitment(genesis);
        return VerifyAdAwardSignature(digest, signers->advertiser, p.award.advertiser_signature) &&
            VerifyAdAwardSignature(digest, signers->exchange, p.award.exchange_signature);
    }
};
}
#endif
