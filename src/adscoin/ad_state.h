// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#ifndef ADSCOIN_AD_STATE_H
#define ADSCOIN_AD_STATE_H
#include <adscoin/ad_campaign.h>
#include <functional>
#include <map>
#include <utility>

class CCoinsViewCache;
namespace adscoin { class AdClaimOverlay; struct AdDeliveryEvent; struct AdQuorum; }

namespace adscoin {
struct AdCampaignState {
    AdCampaign campaign;
    COutPoint escrow;
    uint32_t registered_height{0};
    CAmount remaining{0};
    CAmount settled{0};
    CAmount refunded{0};
    uint32_t escrow_height{0};
    uint32_t last_settlement_height{0};
    uint256 last_settlement_txid;
    uint256 refund_txid;
    uint32_t refunded_height{0};
    uint32_t settlement_sequence{0};
    [[nodiscard]] bool IsRefunded() const { return !refund_txid.IsNull(); }
    [[nodiscard]] bool IsOpen() const { return !IsRefunded() && remaining > 0; }
    SERIALIZE_METHODS(AdCampaignState, obj) {
        READWRITE(obj.campaign, obj.escrow, obj.registered_height, obj.remaining, obj.settled,
                  obj.refunded, obj.escrow_height, obj.last_settlement_height,
                  obj.last_settlement_txid, obj.refund_txid, obj.refunded_height, obj.settlement_sequence);
    }
    [[nodiscard]] bool ValidShape() const {
        if (!campaign.ValidShape() || registered_height == 0 ||
            registered_height >= campaign.expiry_height || !MoneyRange(remaining) ||
            !MoneyRange(settled) || !MoneyRange(refunded) ||
            settled > campaign.budget || refunded > campaign.budget - settled ||
            remaining != campaign.budget - settled - refunded) return false;
        if (settled == 0) {
            if (!last_settlement_txid.IsNull() || last_settlement_height != 0 || settlement_sequence != 0) return false;
        } else if (settlement_sequence == 0 || last_settlement_txid.IsNull() ||
                   last_settlement_height <= registered_height ||
                   last_settlement_height >= campaign.expiry_height) return false;
        if (IsRefunded()) {
            if (refunded <= 0 || remaining != 0 ||
                refunded_height < campaign.expiry_height) return false;
        } else if (refunded != 0 || refunded_height != 0) return false;
        if (!IsOpen()) return escrow.IsNull() && escrow_height == 0;
        return !escrow.hash.IsNull() && escrow.n != COutPoint::NULL_INDEX &&
            escrow_height == (settled == 0 ? registered_height : last_settlement_height) &&
            (settled == 0 || escrow.hash == last_settlement_txid);
    }
};

inline std::optional<AdCampaignState> BuildAdCampaignState(
    const uint256& genesis, const CTransaction& tx, uint32_t height)
{
    if (genesis.IsNull() || !VerifyAdCampaignRegistration(genesis, tx, height))
        return std::nullopt;
    const auto payload = DecodeAdCampaignRegistration(tx);
    if (!payload) return std::nullopt;
    const auto id = payload->campaign.Id(genesis);
    for (size_t i = 0; i < tx.vout.size(); ++i) {
        if (AdEscrowCampaign(tx.vout[i].scriptPubKey) != id) continue;
        if (i >= COutPoint::NULL_INDEX) return std::nullopt;
        AdCampaignState state{payload->campaign,
            COutPoint{tx.GetHash().ToUint256(), static_cast<uint32_t>(i)}, height, payload->campaign.budget, 0, 0, height, 0, {}, {}, 0};
        if (!state.ValidShape()) return std::nullopt;
        return state;
    }
    return std::nullopt;
}

// Candidate-local changes. Ordinary input validation remains the caller's
// responsibility; discard the overlay whenever the candidate fails.
class AdCampaignOverlay {
public:
    using Reader = std::function<std::optional<AdCampaignState>(const uint256&)>;
private:
    Reader read_parent;
    std::map<uint256, AdCampaignState> changes;
public:
    explicit AdCampaignOverlay(Reader reader) : read_parent(std::move(reader)) {}
    [[nodiscard]] std::optional<AdCampaignState> Read(const uint256& id) const {
        const auto it = changes.find(id);
        if (it != changes.end()) return it->second;
        return read_parent(id);
    }
    [[nodiscard]] bool Register(const uint256& genesis, const CTransaction& tx,
                                uint32_t height) {
        const auto state = BuildAdCampaignState(genesis, tx, height);
        if (!state) return false;
        const auto id = state->campaign.Id(genesis);
        if (id.IsNull() || Read(id)) return false;
        return changes.emplace(id, *state).second;
    }
    // Defined in ad_refund.h alongside the complete authorization checker.
    [[nodiscard]] bool Refund(const uint256& genesis, const CTransaction& tx,
                              uint32_t height, const CCoinsViewCache& view);
    // Defined in ad_settlement.h; requires full receipt and value checks.
    template <typename FactsResolver, typename StrictVerifier, typename PriceResolver>
    [[nodiscard]] bool Settle(const uint256& genesis, const CTransaction& tx,
                              uint32_t height, const CCoinsViewCache& view,
                              const std::vector<AdDeliveryEvent>& events,
                              const AdQuorum& quorum, uint32_t max_events,
                              const CScript& fee_destination, AdClaimOverlay& claims,
                              FactsResolver&& facts, StrictVerifier&& verify,
                              PriceResolver&& price);
    [[nodiscard]] const std::map<uint256, AdCampaignState>& Changes() const {
        return changes;
    }
};
}
#endif
