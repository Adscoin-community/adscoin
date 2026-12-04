// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#ifndef ADSCOIN_AD_MARKET_BLOCK_H
#define ADSCOIN_AD_MARKET_BLOCK_H
#include <adscoin/ad_db.h>
#include <adscoin/ad_reservation_db.h>
#include <adscoin/ad_refund.h>

namespace adscoin {
// Owns the market candidate. All transitions use trial copies, so a rejected
// transaction cannot leave a consumed reservation or a partially staged award.
// The caller owns the chain lock, ordinary UTXO checks and EvoDB transaction.
class AdMarketBlock {
    const uint256 genesis, parent;
    const uint32_t height;
    AdCampaignDb& campaign_db;
    AdAwardDb& award_db;
    AdClaimDb& claim_db;
    AdReservationDb& reservation_db;
    AdCampaignOverlay campaigns;
    AdAwardOverlay awards;
    AdClaimOverlay claims;
    AdReservedBudget reservations;
    bool staged{false};
    bool failed{false};
public:
    AdMarketBlock(const uint256& chain_genesis, const uint256& candidate_parent,
        uint32_t candidate_height, AdCampaignDb& c, AdAwardDb& a,
        AdClaimDb& p, AdReservationDb& r)
        : genesis(chain_genesis), parent(candidate_parent), height(candidate_height),
          campaign_db(c), award_db(a), claim_db(p), reservation_db(r),
          campaigns([&c](const uint256& id) { return c.Read(id); }),
          awards(a, chain_genesis, candidate_parent), claims(p, candidate_parent),
          reservations(chain_genesis, r.Read(candidate_parent)) {
        if (genesis.IsNull() || height == 0 || !c.IsAtTip(parent) ||
            !a.IsAtTip(parent) || !p.IsAtTip(parent) || !reservations.Valid())
            throw EvoDbInconsistencyError("Advertising market parent mismatch");
    }
    AdMarketBlock(const AdMarketBlock&) = delete;
    AdMarketBlock& operator=(const AdMarketBlock&) = delete;

    [[nodiscard]] bool Register(const CTransaction& tx) {
        return !staged && !failed && !HasAdNodeBondOutput(tx) &&
            campaigns.Register(genesis, tx, height);
    }
    [[nodiscard]] std::optional<AdCampaignState> ReadCampaign(const uint256& id) const {
        return campaigns.Read(id);
    }
    template <typename OpportunityPolicy, typename BidPolicy, typename AwardPolicy>
    [[nodiscard]] bool Award(const AdOpportunity& request, const std::vector<AdBid>& bids,
        const AdAuctionAward& award, const AdPoADBatch& context,
        const std::map<uint256, AdNodeState>& snapshot, uint32_t max_bids,
        uint32_t expires_height, OpportunityPolicy&& allow_request,
        BidPolicy&& allow_bid, AwardPolicy&& allow_award) {
        if (staged || failed) return false;
        const auto campaign = campaigns.Read(award.campaign_id);
        if (!campaign) return false;
        auto trial = reservations;
        if (!trial.Reserve(AdAwardRecord{award, height}, *campaign, expires_height, height))
            return false;
        const auto reader = [&](const uint256& id) -> std::optional<AdCampaignState> {
            // Stage verifies the award against the real campaign state.
            return campaigns.Read(id);
        };
        const auto budget_policy = [&](const AdOpportunity& req, const AdBid& bid,
                                       const AdCampaignState& state) {
            const auto reserved = reservations.Reserved(bid.campaign_id);
            return reserved <= state.remaining && bid.price <= state.remaining - reserved &&
                allow_bid(req, bid, state);
        };
        if (!awards.Stage(request, bids, award, context, snapshot, height, max_bids,
                          reader, allow_request, budget_policy, allow_award)) return false;
        // Same genesis is guaranteed because the trial was copied from this ledger.
        reservations.ReplaceWith(std::move(trial));
        return true;
    }
    template <typename StrictVerifier>
    [[nodiscard]] bool Settle(const CTransaction& tx, const CCoinsViewCache& view,
        const std::vector<AdDeliveryEvent>& events, const AdQuorum& quorum,
        uint32_t max_events, const CScript& fee_destination, StrictVerifier&& verify) {
        if (staged || failed) return false;
        const auto payload = DecodeAdSettlement(tx);
        if (!payload || max_events == 0 || events.size() > max_events ||
            events.size() != payload->batch.count) return false;
        const auto& batch = payload->batch;
        const auto state = campaigns.Read(batch.campaign_id);
        if (!state || !state->IsOpen() || !state->ValidShape()) return false;
        const CAmount before = reservations.Reserved(batch.campaign_id);
        if (before > state->remaining) return false;
        auto trial = reservations;
        std::map<uint256, AdAuthorizedClaim> authorized;
        CAmount gross = 0;
        for (const auto& event : events) {
            const auto record = awards.Read(event.auction_id);
            if (!record || record->award.campaign_id != batch.campaign_id ||
                record->award.anchor != batch.anchor ||
                record->award.anchor_height != batch.anchor_height ||
                record->award.epoch != batch.epoch) return false;
            const auto item = trial.Consume(*record, event, height);
            if (!item || item->price.gross > state->remaining - gross ||
                !authorized.emplace(event.Id(genesis), *item).second) return false;
            gross += item->price.gross;
        }
        if (gross > before || trial.Reserved(batch.campaign_id) != before - gross ||
            trial.Reserved(batch.campaign_id) > state->remaining - gross) return false;
        const auto facts = [&](const AdDeliveryEvent& e) -> std::optional<AdDeliveryFacts> {
            const auto it = authorized.find(e.Id(genesis));
            if (it == authorized.end()) return std::nullopt;
            return it->second.facts;
        };
        const auto price = [&](const AdDeliveryEvent& e) -> std::optional<AdPricedClaim> {
            const auto it = authorized.find(e.Id(genesis));
            if (it == authorized.end()) return std::nullopt;
            return it->second.price;
        };
        if (!campaigns.Settle(genesis, tx, height, view, events, quorum, max_events,
                              fee_destination, claims, facts, verify, price)) return false;
        reservations.ReplaceWith(std::move(trial));
        return true;
    }
    [[nodiscard]] bool Release(const uint256& id, bool dispute_cleared) {
        return !staged && !failed && reservations.Release(id, height, dispute_cleared);
    }
    [[nodiscard]] bool Refund(const CTransaction& tx, const CCoinsViewCache& view,
                              bool dispute_cleared) {
        if (staged || failed || !dispute_cleared) return false;
        const auto payload = DecodeAdRefund(tx);
        return payload && reservations.Reserved(payload->campaign_id) == 0 &&
            campaigns.Refund(genesis, tx, height, view);
    }
    // Stage once after complete block validation; on any failure the caller
    // MUST roll back the enclosing EvoDB transaction.
    [[nodiscard]] bool Stage(const uint256& block) {
        if (staged || failed || block.IsNull() || block == parent) return false;
        for (const auto& [id, state] : campaigns.Changes())
            if (reservations.Reserved(id) > state.remaining) return false;
        failed = true;
        if (!campaign_db.Connect(parent, block, campaigns.Changes()) ||
            !award_db.Connect(parent, block, height, awards.Changes()) ||
            !claim_db.Connect(parent, block, height, claims.Changes()) ||
            !reservation_db.Connect(parent, block, height, reservations)) return false;
        staged = true;
        failed = false;
        return true;
    }
};
}
#endif
