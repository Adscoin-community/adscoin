// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#ifndef ADSCOIN_AD_STATE_H
#define ADSCOIN_AD_STATE_H
#include <adscoin/ad_campaign.h>
#include <functional>
#include <map>
#include <utility>

class CCoinsViewCache;

namespace adscoin {
struct AdCampaignState {
    AdCampaign campaign;
    COutPoint escrow;
    uint32_t registered_height{0};
    uint256 refund_txid;
    uint32_t refunded_height{0};
    [[nodiscard]] bool IsRefunded() const { return !refund_txid.IsNull(); }
    SERIALIZE_METHODS(AdCampaignState, obj) {
        READWRITE(obj.campaign, obj.escrow, obj.registered_height, obj.refund_txid, obj.refunded_height);
    }
    [[nodiscard]] bool ValidShape() const {
        return campaign.ValidShape() && !escrow.hash.IsNull() &&
            escrow.n != COutPoint::NULL_INDEX && registered_height > 0 &&
            registered_height < campaign.expiry_height &&
            (IsRefunded() ? refunded_height >= campaign.expiry_height : refunded_height == 0);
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
            COutPoint{tx.GetHash().ToUint256(), static_cast<uint32_t>(i)}, height, {}, 0};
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
    [[nodiscard]] const std::map<uint256, AdCampaignState>& Changes() const {
        return changes;
    }
};
}
#endif
