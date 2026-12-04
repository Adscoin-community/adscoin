// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#ifndef ADSCOIN_AD_RESERVED_BUDGET_H
#define ADSCOIN_AD_RESERVED_BUDGET_H
#include <adscoin/ad_auction_db.h>
#include <memory>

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
    struct Storage {
        std::map<uint256, AdBudgetReservation> records;
        std::map<uint256, CAmount> totals;
        std::map<uint256, std::set<uint256>> by_campaign;
    };
    std::shared_ptr<Storage> storage;
    void Detach() {
        if (!storage.unique()) storage = std::make_shared<Storage>(*storage);
    }
    bool valid{true};
    void RemoveOutstanding(const uint256& campaign, const uint256& id) {
        const auto it = storage->by_campaign.find(campaign);
        if (it == storage->by_campaign.end()) return;
        it->second.erase(id);
        if (it->second.empty()) storage->by_campaign.erase(it);
    }
public:
    [[nodiscard]] std::set<uint256> OutstandingAwards(const uint256& campaign) const {
        const auto it = storage->by_campaign.find(campaign);
        return it == storage->by_campaign.end() ? std::set<uint256>{} : it->second;
    }
    AdReservedBudget(const uint256& chain_genesis,
                     std::map<uint256, AdBudgetReservation> parent)
        : genesis(chain_genesis), storage(std::make_shared<Storage>()) {
        storage->records = std::move(parent);
        if (genesis.IsNull()) valid = false;
        for (const auto& [id, record] : storage->records) {
            if (id.IsNull() || !record.ValidShape()) { valid = false; break; }
            auto& total = storage->totals[record.campaign];
            if (record.Outstanding() > MAX_MONEY - total) { valid = false; break; }
            total += record.Outstanding();
            if (record.Outstanding() > 0) storage->by_campaign[record.campaign].insert(id);
        }
    }
    [[nodiscard]] bool Valid() const { return valid; }
    // Only replace with a validated trial derived from the same chain.
    void ReplaceWith(AdReservedBudget&& trial) {
        if (genesis != trial.genesis || !trial.valid)
            throw EvoDbInconsistencyError("Invalid reservation trial ledger");
        storage.swap(trial.storage);
        valid = true;
    }
    [[nodiscard]] CAmount Reserved(const uint256& campaign) const {
        const auto it = storage->totals.find(campaign);
        return it == storage->totals.end() ? 0 : it->second;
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
        if (id.IsNull() || storage->records.count(id) || !r.ValidShape() ||
            Reserved(r.campaign) > state.remaining ||
            r.Outstanding() > state.remaining - Reserved(r.campaign)) return false;
        Detach();
        storage->records.emplace(id, r);
        storage->by_campaign[r.campaign].insert(id);
        storage->totals[r.campaign] += r.Outstanding();
        return true;
    }
    [[nodiscard]] std::optional<AdAuthorizedClaim> Consume(
        const AdAwardRecord& award, const AdDeliveryEvent& event, uint32_t height) {
        if (!valid || !award.ValidShape() || height <= award.recorded_height) return std::nullopt;
        const auto claim = ResolveAdAwardClaim(genesis, award.award, event);
        if (!claim) return std::nullopt;
        const auto it = storage->records.find(event.auction_id);
        if (it == storage->records.end()) return std::nullopt;
        const auto& r = it->second;
        const size_t i = event.event_type - 1;
        if (r.released || height > r.expires_height ||
            r.campaign != event.campaign_id || r.award_commitment != award.award.Commitment(genesis) ||
            (r.consumed & (1U << i)) || r.prices[i] != claim->price.gross ||
            storage->totals.at(r.campaign) < claim->price.gross) return std::nullopt;
        Detach();
        auto& updated = storage->records.at(event.auction_id);
        updated.consumed |= static_cast<uint8_t>(1U << i);
        storage->totals.at(updated.campaign) -= claim->price.gross;
        if (updated.Outstanding() == 0) RemoveOutstanding(updated.campaign, event.auction_id);
        return claim;
    }
    // Expiry is not sufficient if a dispute or unresolved claim exists.
    // The caller derives clearance from consensus state.
    [[nodiscard]] bool Release(const uint256& id, uint32_t height, bool cleared) {
        const auto it = storage->records.find(id);
        if (!valid || !cleared || it == storage->records.end()) return false;
        const auto& r = it->second;
        if (r.released || height <= r.expires_height ||
            storage->totals.at(r.campaign) < r.Outstanding()) return false;
        Detach();
        auto& updated = storage->records.at(id);
        storage->totals.at(updated.campaign) -= updated.Outstanding();
        updated.released = true;
        RemoveOutstanding(updated.campaign, id);
        return true;
    }
    [[nodiscard]] const std::map<uint256, AdBudgetReservation>& Records() const { return storage->records; }
};
}
#endif
