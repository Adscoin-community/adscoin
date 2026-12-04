// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#ifndef ADSCOIN_AD_TERMS_H
#define ADSCOIN_AD_TERMS_H
#include <adscoin/ad_rtb.h>

namespace adscoin {
// A publisher identity is self-certifying. Placement ownership is scoped
// to that publisher; this does not certify ownership of an external website.
inline uint256 AdPublisherId(const uint256& genesis, const uint160& key)
{
    HashWriter h;
    h << std::string_view{"AdsCoin/Publisher/v1"} << genesis << key;
    return h.GetHash();
}
inline uint256 AdPlacementId(const uint256& genesis, const uint256& publisher,
                             const uint256& placement_nonce)
{
    HashWriter h;
    h << std::string_view{"AdsCoin/Placement/v1"} << genesis << publisher << placement_nonce;
    return h.GetHash();
}
inline uint256 AdVerifierPolicyV1(const uint256& genesis)
{
    HashWriter h;
    h << std::string_view{"AdsCoin/VerifierPolicy/v1"} << genesis
      << uint8_t{AD_QUORUM_SIZE} << uint8_t{AD_QUORUM_THRESHOLD};
    return h.GetHash();
}

// V1 deliberately uses one creative and one publisher/placement per campaign.
// No private targeting data is serialized. A future version may commit to
// a Merkle allowlist without changing the meaning of these fields.
struct AdCampaignTerms {
    uint8_t version{1};
    uint256 creative_hash;
    uint256 publisher_id;
    uint256 placement_id;
    uint8_t event_mask{0};
    CAmount max_impression{0}, max_click{0}, max_conversion{0};
    SERIALIZE_METHODS(AdCampaignTerms, obj) {
        READWRITE(obj.version, obj.creative_hash, obj.publisher_id, obj.placement_id,
                  obj.event_mask, obj.max_impression, obj.max_click, obj.max_conversion);
    }
    [[nodiscard]] bool ValidShape() const {
        return version == 1 && !creative_hash.IsNull() && !publisher_id.IsNull() &&
            !placement_id.IsNull() && event_mask != 0 && !(event_mask & ~7U) &&
            MoneyRange(max_impression) && MoneyRange(max_click) && MoneyRange(max_conversion) &&
            ((event_mask & 1U) != 0) == (max_impression > 0) &&
            ((event_mask & 2U) != 0) == (max_click > 0) &&
            ((event_mask & 4U) != 0) == (max_conversion > 0);
    }
    [[nodiscard]] uint256 Commitment(const uint256& genesis) const {
        HashWriter h;
        h << std::string_view{"AdsCoin/Campaign/Terms/v1"} << genesis << *this;
        return h.GetHash();
    }
    [[nodiscard]] bool Authenticates(const uint256& genesis, const AdCampaign& campaign) const {
        return !genesis.IsNull() && ValidShape() && campaign.ValidShape() &&
            campaign.terms_hash == Commitment(genesis) &&
            campaign.verifier_policy_hash == AdVerifierPolicyV1(genesis);
    }
    [[nodiscard]] bool Allows(const AdOpportunity& request, const AdBid& bid) const {
        if (!ValidShape() || !request.ValidShape() || bid.creative_hash != creative_hash ||
            request.publisher_id != publisher_id || request.placement_id != placement_id ||
            bid.price <= 0 || !(event_mask & (1U << (request.event_type - 1)))) return false;
        const auto limit = request.event_type == 1 ? max_impression :
            request.event_type == 2 ? max_click : max_conversion;
        return bid.price <= limit;
    }
    [[nodiscard]] bool Allows(const AdAuctionAward& award) const {
        return ValidShape() && award.ValidShape() && award.creative_hash == creative_hash &&
            award.publisher_id == publisher_id && award.placement_id == placement_id &&
            award.impression <= max_impression && award.click <= max_click &&
            award.conversion <= max_conversion;
    }
};
}
#endif
