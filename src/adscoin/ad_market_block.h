// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#ifndef ADSCOIN_AD_MARKET_BLOCK_H
#define ADSCOIN_AD_MARKET_BLOCK_H
#include <adscoin/ad_db.h>
#include <adscoin/ad_reservation_db.h>
#include <adscoin/ad_refund.h>
#include <adscoin/ad_dispute_db.h>
#include <adscoin/ad_delegation_db.h>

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
    AdDisputeDb& dispute_db;
    AdDelegationDb* delegation_db;
    std::map<uint256, AdDelegationRecord> delegations;
    AdCampaignOverlay campaigns;
    AdAwardOverlay awards;
    AdClaimOverlay claims;
    AdReservedBudget reservations;
    AdDisputeLedger disputes;
    bool staged{false};
    bool failed{false};
public:
    AdMarketBlock(const uint256& chain_genesis, const uint256& candidate_parent,
        uint32_t candidate_height, AdCampaignDb& c, AdAwardDb& a,
        AdClaimDb& p, AdReservationDb& r, AdDisputeDb& d, AdDelegationDb* f = nullptr)
        : genesis(chain_genesis), parent(candidate_parent), height(candidate_height),
          campaign_db(c), award_db(a), claim_db(p), reservation_db(r), dispute_db(d), delegation_db(f),
          campaigns([&c](const uint256& id) { return c.Read(id); }),
          awards(a, chain_genesis, candidate_parent), claims(p, candidate_parent),
          reservations(r.BeginLedger(candidate_parent)),
          disputes(d.BeginLedger(candidate_parent)) {
        if (genesis.IsNull() || height == 0 || !c.IsAtTip(parent) ||
            !a.IsAtTip(parent) || !p.IsAtTip(parent) || !reservations.Valid())
            throw EvoDbInconsistencyError("Advertising market parent mismatch");
        disputes.Expire(height);
    }
    AdMarketBlock(const AdMarketBlock&) = default;
    AdMarketBlock& operator=(const AdMarketBlock&) = delete;

    [[nodiscard]] bool Register(const CTransaction& tx) {
        return !staged && !failed && !HasAdNodeBondOutput(tx) &&
            campaigns.Register(genesis, tx, height);
    }
    [[nodiscard]] std::optional<AdAwardRecord> ReadAward(const uint256& id) const {
        return awards.Read(id);
    }
    [[nodiscard]] std::optional<AdCampaignState> ReadCampaign(const uint256& id) const {
        return campaigns.Read(id);
    }
    template <typename OpportunityPolicy, typename BidPolicy, typename AwardPolicy>
    [[nodiscard]] bool Award(const AdOpportunity& request, const std::vector<AdBid>& bids,
        const AdAuctionAward& award, const AdAwardContext& context,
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
    // Read-only preflight for verifier signing and settlement construction.
    // No reservation, claim or campaign transition is published.
    template <typename StrictVerifier>
    [[nodiscard]] std::optional<AdSettlementAmounts> PreviewPoAD(
        const AdPoADBatch& batch, const std::vector<AdDeliveryEvent>& events,
        uint32_t max_events, const CScript& fee_destination, StrictVerifier&& verify) const {
        if (staged || failed || !batch.ValidShape() || events.empty() ||
            events.size() != batch.count || events.size() > max_events) return std::nullopt;
        const auto state = campaigns.Read(batch.campaign_id);
        if (!state || !state->ValidShape() || !state->IsOpen() ||
            height >= state->campaign.expiry_height ||
            batch.anchor_height < state->registered_height ||
            state->settlement_sequence == std::numeric_limits<uint32_t>::max() ||
            batch.sequence != state->settlement_sequence + 1) return std::nullopt;
        auto canonical = events;
        const auto expected = BuildAdPoADBatch(genesis, batch.campaign_id, batch.anchor,
            batch.anchor_height, batch.epoch, canonical, max_events, batch.sequence);
        if (!expected || expected->Commitment(genesis) != batch.Commitment(genesis))
            return std::nullopt;
        auto trial = reservations;
        AdClaimSet verified;
        std::vector<AdPricedClaim> prices;
        for (size_t i = 0; i < events.size(); ++i) {
            const auto& event = events[i];
            if (event.ClaimKey(genesis) != canonical[i].ClaimKey(genesis) ||
                disputes.BlocksSettlement(event.auction_id)) return std::nullopt;
            const auto record = awards.Read(event.auction_id);
            if (!record || record->award.campaign_id != batch.campaign_id ||
                record->award.anchor != batch.anchor ||
                record->award.anchor_height != batch.anchor_height ||
                record->award.epoch != batch.epoch) return std::nullopt;
            const auto delegation = ReadDelegation(event.auction_id);
            // A pre-cutover receipt still belongs to the original signer.
            // Replacement receipts require a delegation in an earlier block;
            // a staged delegation is not yet replacement spending authority.
            if (delegation && delegation->height >= height &&
                event.timestamp_ms >= delegation->certificate.starts_ms) return std::nullopt;
            const auto item = trial.Consume(*record, event, height,
                delegation ? &delegation->certificate : nullptr);
            if (!item || !VerifyAdDeliveryEvent(genesis, event, item->facts, verify) ||
                !verified.Insert(genesis, event, [&](const uint256& key) { return claims.Claimed(key); }))
                return std::nullopt;
            prices.push_back(item->price);
        }
        const auto amounts = ComputeAdSettlement(state->campaign, state->remaining,
            verified, prices, fee_destination);
        if (!amounts || trial.Reserved(batch.campaign_id) > amounts->remaining ||
            reservations.Reserved(batch.campaign_id) < amounts->gross ||
            trial.Reserved(batch.campaign_id) != reservations.Reserved(batch.campaign_id) - amounts->gross)
            return std::nullopt;
        return amounts;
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
            if (disputes.BlocksSettlement(event.auction_id)) return false;
            const auto record = awards.Read(event.auction_id);
            if (!record || record->award.campaign_id != batch.campaign_id ||
                record->award.anchor != batch.anchor ||
                record->award.anchor_height != batch.anchor_height ||
                record->award.epoch != batch.epoch) return false;
            const auto delegation = ReadDelegation(event.auction_id);
            // A pre-cutover receipt still belongs to the original signer.
            // Replacement receipts require a delegation in an earlier block;
            // a staged delegation is not yet replacement spending authority.
            if (delegation && delegation->height >= height &&
                event.timestamp_ms >= delegation->certificate.starts_ms) return false;
            const auto item = trial.Consume(*record, event, height,
                delegation ? &delegation->certificate : nullptr);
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
    [[nodiscard]] std::optional<AdBudgetReservation> ReadReservation(const uint256& id) const {
        return reservations.Read(id);
    }
    [[nodiscard]] std::optional<AdDisputeState> ReadDispute(const uint256& id) const {
        return disputes.Read(id);
    }
    [[nodiscard]] std::optional<AdDelegationRecord> ReadDelegation(const uint256& id) const {
        const auto it = delegations.find(id);
        if (it != delegations.end()) return it->second;
        if (!delegation_db) return std::nullopt;
        if (!delegation_db->IsAtTip(parent)) throw EvoDbInconsistencyError("Delegation parent mismatch");
        return delegation_db->Read(id);
    }
    [[nodiscard]] bool Delegate(const AdDeliveryDelegation& certificate, const AdNodeState& historical, const AdNodeState& current) {
        if (staged || failed || !delegation_db || ReadDelegation(certificate.award) || disputes.BlocksSettlement(certificate.award)) return false;
        const auto award = awards.Read(certificate.award);
        const auto reservation = reservations.Read(certificate.award);
        if (!award || award->recorded_height >= height || !reservation || reservation->released ||
            reservation->Outstanding() <= 0 || reservation->expires_height < height ||
            reservation->campaign != award->award.campaign_id || reservation->award_commitment != certificate.award_commitment) return false;
        const auto campaign = campaigns.Read(award->award.campaign_id);
        if (!campaign || height >= campaign->campaign.expiry_height ||
            !certificate.Verify(genesis, award->award, *campaign, historical, award->recorded_height) ||
            !certificate.Verify(genesis, award->award, *campaign, current, award->recorded_height)) return false;
        const AdDelegationRecord record{certificate, height};
        return record.ValidShape() && delegations.emplace(certificate.award, record).second;
    }
    [[nodiscard]] bool OpenDispute(const CTransaction& tx, uint32_t resolve_by) {
        if (staged || failed) return false;
        const auto p = DecodeAdDisputePayload<AdDispute>(tx, TRANSACTION_ADSCOIN_AD_DISPUTE);
        if (!p) return false;
        const auto award = awards.Read(p->award_id);
        const auto reservation = reservations.Read(p->award_id);
        if (!award || !reservation) return false;
        const auto campaign = campaigns.Read(award->award.campaign_id);
        return campaign && disputes.Open(tx, *award, *campaign, *reservation, height, resolve_by);
    }
    [[nodiscard]] bool ResolveDispute(const CTransaction& tx, const AdQuorum& quorum) {
        if (staged || failed) return false;
        return disputes.Resolve(tx, quorum, height);
    }
    [[nodiscard]] bool Release(const uint256& id) {
        return !staged && !failed && !disputes.PendingAward(id) &&
            reservations.Release(id, height, true);
    }
    [[nodiscard]] bool Refund(const CTransaction& tx, const CCoinsViewCache& view) {
        if (staged || failed) return false;
        const auto payload = DecodeAdRefund(tx);
        if (!payload || disputes.PendingCampaign(payload->campaign_id)) return false;
        // Expired reservations are released on a trial ledger so a rejected
        // refund cannot modify any reservation. Cancelled or timed-out
        // disputes never authorize payment; funds unlock at normal expiry.
        auto trial = reservations;
        for (const auto& id : reservations.OutstandingAwards(payload->campaign_id)) {
            if (disputes.PendingAward(id) || !trial.Release(id, height, true)) return false;
        }
        if (trial.Reserved(payload->campaign_id) != 0 ||
            !campaigns.Refund(genesis, tx, height, view)) return false;
        reservations.ReplaceWith(std::move(trial));
        return true;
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
            !reservation_db.Connect(parent, block, height, reservations) ||
            !dispute_db.Connect(parent, block, height, disputes) ||
            (delegation_db && !delegation_db->Connect(parent, block, height, delegations))) return false;
        staged = true;
        failed = false;
        return true;
    }
};
}
#endif
