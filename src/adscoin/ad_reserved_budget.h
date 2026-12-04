// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#ifndef ADSCOIN_AD_RESERVED_BUDGET_H
#define ADSCOIN_AD_RESERVED_BUDGET_H
#include <adscoin/ad_auction_db.h>
#include <adscoin/ad_cow_map.h>

namespace adscoin {
// A reservation is denominated in gross ADS, including protocol fees.
// Each event type can consume its authorized price at most once.
struct AdBudgetReservation {
    uint256 campaign;
    uint256 award_commitment;
    std::array<CAmount, 3> prices{};
    uint8_t consumed{0};
    uint32_t expires_height{0};
    bool released{false};
    SERIALIZE_METHODS(AdBudgetReservation, obj) {
        READWRITE(obj.campaign, obj.award_commitment);
        for (auto& price : obj.prices) READWRITE(price);
        READWRITE(obj.consumed, obj.expires_height, obj.released);
    }
    [[nodiscard]] bool ValidShape() const {
        if (campaign.IsNull() || award_commitment.IsNull() || expires_height == 0 ||
            (consumed & ~7U)) return false;
        CAmount total = 0;
        for (size_t i = 0; i < prices.size(); ++i) {
            if (!MoneyRange(prices[i]) || prices[i] > MAX_MONEY - total ||
                (prices[i] == 0 && (consumed & (1U << i)))) return false;
            total += prices[i];
        }
        return total > 0;
    }
    [[nodiscard]] CAmount Outstanding() const {
        if (released) return 0;
        CAmount total = 0;
        for (size_t i = 0; i < prices.size(); ++i)
            if (!(consumed & (1U << i))) total += prices[i];
        return total;
    }
};

// Candidate-local ledger. The parent supplies complete authenticated
// reservation state. Failed candidates must discard the entire ledger.
class AdReservedBudget {
    const uint256 genesis;
    AdCowMap<AdBudgetReservation> records;
    std::map<uint256, AdBudgetReservation> changes;
    uint256 parent_tip;
    friend class AdReservationDb;
    mutable AdCowMap<CAmount> totals;
    mutable AdCowMap<std::set<uint256>> by_campaign;
    using BudgetReader = std::function<std::pair<CAmount, std::set<uint256>>(const uint256&)>;
    BudgetReader read_budget;
    void EnsureBudget(const uint256& campaign) const {
        if (!read_budget || totals.Contains(campaign)) return;
        auto [amount, ids] = read_budget(campaign);
        if (!MoneyRange(amount) || (amount == 0) != ids.empty())
            throw EvoDbInconsistencyError("Invalid lazy reservation aggregate");
        // Zero is cached explicitly so a consumed campaign never reloads
        // its previous confirmed budget.
        totals.Set(campaign, amount);
        if (!ids.empty()) by_campaign.Set(campaign, std::move(ids));
    }
    bool valid{true};
    void RemoveOutstanding(const uint256& campaign, const uint256& id) {
        auto ids = OutstandingAwards(campaign);
        ids.erase(id);
        if (ids.empty()) by_campaign.Erase(campaign);
        else by_campaign.Set(campaign, std::move(ids));
    }
public:
    [[nodiscard]] std::set<uint256> OutstandingAwards(const uint256& campaign) const {
        EnsureBudget(campaign);
        const auto* ids = by_campaign.Find(campaign);
        return ids ? *ids : std::set<uint256>{};
    }
    AdReservedBudget(const uint256& chain_genesis,
                     std::map<uint256, AdBudgetReservation> parent)
        : genesis(chain_genesis) {
        if (genesis.IsNull()) valid = false;
        std::map<uint256, CAmount> amounts;
        std::map<uint256, std::set<uint256>> index;
        for (const auto& [id, record] : parent) {
            if (id.IsNull() || !record.ValidShape()) { valid = false; break; }
            auto& total = amounts[record.campaign];
            if (record.Outstanding() > MAX_MONEY - total) { valid = false; break; }
            total += record.Outstanding();
            if (record.Outstanding() > 0) index[record.campaign].insert(id);
        }
        records = AdCowMap<AdBudgetReservation>(std::move(parent));
        totals = AdCowMap<CAmount>(std::move(amounts));
        by_campaign = AdCowMap<std::set<uint256>>(std::move(index));
    }
    // The caller supplies a parent-bound authenticated record map and
    // matching campaign aggregates from the same EvoDB snapshot.
    AdReservedBudget(const uint256& chain_genesis,
                     AdCowMap<AdBudgetReservation> parent, BudgetReader reader)
        : genesis(chain_genesis), records(std::move(parent)), read_budget(std::move(reader)),
          valid(!genesis.IsNull() && bool(read_budget)) {}
    [[nodiscard]] bool Valid() const { return valid; }
    // Only replace with a validated trial derived from the same chain.
    void ReplaceWith(AdReservedBudget&& trial) {
        if (genesis != trial.genesis || !trial.valid)
            throw EvoDbInconsistencyError("Invalid reservation trial ledger");
        if (parent_tip != trial.parent_tip)
            throw EvoDbInconsistencyError("Reservation trial parent mismatch");
        records = std::move(trial.records);
        changes = std::move(trial.changes);
        totals = std::move(trial.totals);
        by_campaign = std::move(trial.by_campaign);
        read_budget = std::move(trial.read_budget);
        valid = true;
    }
    [[nodiscard]] CAmount Reserved(const uint256& campaign) const {
        EnsureBudget(campaign);
        const auto* total = totals.Find(campaign);
        return total ? *total : 0;
    }
    [[nodiscard]] bool Reserve(const AdAwardRecord& record, const AdCampaignState& state,
                               uint32_t expiry_height, uint32_t height) {
        const auto& a = record.award;
        if (!valid || !record.ValidShape() || !state.ValidShape() || !state.IsOpen() ||
            a.campaign_id != state.campaign.Id(genesis) || record.recorded_height != height ||
            expiry_height <= height || expiry_height >= state.campaign.expiry_height)
            return false;
        const auto id = a.Id(genesis);
        AdBudgetReservation r{a.campaign_id, a.Commitment(genesis),
            {a.impression, a.click, a.conversion}, 0, expiry_height, false};
        if (id.IsNull() || records.Contains(id) || !r.ValidShape() ||
            Reserved(r.campaign) > state.remaining ||
            r.Outstanding() > state.remaining - Reserved(r.campaign)) return false;
        auto ids = OutstandingAwards(r.campaign);
        ids.insert(id);
        totals.Set(r.campaign, Reserved(r.campaign) + r.Outstanding());
        by_campaign.Set(r.campaign, std::move(ids));
        records.Set(id, r);
        changes.insert_or_assign(id, r);
        return true;
    }
    [[nodiscard]] std::optional<AdAuthorizedClaim> Consume(
        const AdAwardRecord& award, const AdDeliveryEvent& event, uint32_t height,
        const AdDeliveryDelegation* delegation = nullptr) {
        if (!valid || !award.ValidShape() || height <= award.recorded_height) return std::nullopt;
        const auto claim = ResolveAdAwardClaim(genesis, award.award, event, delegation);
        if (!claim) return std::nullopt;
        const auto* found = records.Find(event.auction_id);
        if (!found) return std::nullopt;
        const auto r = *found;
        const size_t i = event.event_type - 1;
        if (r.released || height > r.expires_height ||
            r.campaign != event.campaign_id || r.award_commitment != award.award.Commitment(genesis) ||
            (r.consumed & (1U << i)) || r.prices[i] != claim->price.gross ||
            Reserved(r.campaign) < claim->price.gross) return std::nullopt;
        auto updated = r;
        updated.consumed |= static_cast<uint8_t>(1U << i);
        totals.Set(updated.campaign, Reserved(updated.campaign) - claim->price.gross);
        if (updated.Outstanding() == 0) RemoveOutstanding(updated.campaign, event.auction_id);
        records.Set(event.auction_id, updated);
        changes.insert_or_assign(event.auction_id, updated);
        return claim;
    }
    // Expiry is not sufficient if a dispute or unresolved claim exists.
    // The caller derives clearance from consensus state.
    [[nodiscard]] bool Release(const uint256& id, uint32_t height, bool cleared) {
        const auto* found = records.Find(id);
        if (!valid || !cleared || !found) return false;
        const auto r = *found;
        if (r.released || height <= r.expires_height ||
            Reserved(r.campaign) < r.Outstanding()) return false;
        auto updated = r;
        totals.Set(updated.campaign, Reserved(updated.campaign) - updated.Outstanding());
        updated.released = true;
        RemoveOutstanding(updated.campaign, id);
        records.Set(id, updated);
        changes.insert_or_assign(id, updated);
        return true;
    }
    [[nodiscard]] std::optional<AdBudgetReservation> Read(const uint256& id) const {
        const auto* value = records.Find(id);
        return value ? std::optional<AdBudgetReservation>{*value} : std::nullopt;
    }
    [[nodiscard]] const std::map<uint256, AdBudgetReservation>& Changes() const { return changes; }
    // Full materialization is reserved for the existing persistence boundary.
    [[nodiscard]] std::map<uint256, AdBudgetReservation> Records() const { return records.Materialize(); }
};
}
#endif
