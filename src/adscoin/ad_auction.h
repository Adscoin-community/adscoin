// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#ifndef ADSCOIN_AD_AUCTION_H
#define ADSCOIN_AD_AUCTION_H
#include <adscoin/ad_settlement.h>

namespace adscoin {
struct AdAuctionAward {
    uint8_t version{1};
    uint256 opportunity;
    uint256 campaign_id;
    uint256 publisher_id;
    uint256 placement_id;
    uint256 creative_hash;
    uint256 exchange_id;
    uint256 delivery_id;
    uint256 anchor;
    uint32_t anchor_height{0};
    uint32_t epoch{0};
    uint64_t earliest_ms{0};
    uint64_t latest_ms{0};
    uint160 publisher_key;
    AdDeliveryKey delivery_key{};
    CAmount impression{0}, click{0}, conversion{0};
    std::array<uint8_t, 65> advertiser_signature{};
    std::array<uint8_t, 65> exchange_signature{};
    SERIALIZE_METHODS(AdAuctionAward, obj) {
        READWRITE(obj.version, obj.opportunity, obj.campaign_id, obj.publisher_id,
            obj.placement_id, obj.creative_hash, obj.exchange_id, obj.delivery_id,
            obj.anchor, obj.anchor_height, obj.epoch, obj.earliest_ms, obj.latest_ms,
            obj.publisher_key, obj.delivery_key, obj.impression, obj.click,
            obj.conversion, obj.advertiser_signature, obj.exchange_signature);
    }
    [[nodiscard]] uint256 Id(const uint256& genesis) const {
        HashWriter h;
        // Stable opportunity identity, independent of price or signatures.
        h << std::string_view{"AdsCoin/Auction/Id/v1"} << genesis << campaign_id << opportunity;
        return h.GetHash();
    }
    [[nodiscard]] uint256 Commitment(const uint256& genesis) const {
        HashWriter h;
        h << std::string_view{"AdsCoin/Auction/Award/v1"} << genesis
          << version << opportunity << campaign_id << publisher_id << placement_id
          << creative_hash << exchange_id << delivery_id << anchor << anchor_height
          << epoch << earliest_ms << latest_ms << publisher_key << delivery_key
          << impression << click << conversion;
        return h.GetHash();
    }
    [[nodiscard]] bool ValidShape() const {
        return version == 1 && !opportunity.IsNull() && !campaign_id.IsNull() &&
            !publisher_id.IsNull() && !placement_id.IsNull() && !creative_hash.IsNull() &&
            !exchange_id.IsNull() && !delivery_id.IsNull() && exchange_id != delivery_id &&
            !anchor.IsNull() && anchor_height > 0 && earliest_ms > 0 &&
            latest_ms >= earliest_ms && !publisher_key.IsNull() &&
            std::any_of(delivery_key.begin(), delivery_key.end(), [](uint8_t b) { return b != 0; }) &&
            MoneyRange(impression) && MoneyRange(click) && MoneyRange(conversion) &&
            (impression > 0 || click > 0 || conversion > 0);
    }
};
inline bool VerifyAdAwardSignature(const uint256& digest, const uint160& key,
                                   const std::array<uint8_t, 65>& signature)
{
    if (key.IsNull() || signature[0] < 31 || signature[0] > 34) return false;
    CPubKey pub;
    return pub.RecoverCompact(digest, std::vector<unsigned char>(signature.begin(), signature.end())) &&
        pub.IsFullyValid() && pub.IsCompressed() && pub.GetID() == key;
}
inline uint256 AdDeliveryKeyCommitment(const AdDeliveryKey& key)
{
    HashWriter h;
    h << std::string_view{"AdsCoin/Delivery/Key/v1"} << key;
    return h.GetHash();
}

// A replacement is jointly authorized by advertiser and publisher, not
// inferred from a missing heartbeat. It cannot change the award or price.
struct AdDeliveryDelegation {
    uint8_t version{1};
    uint256 award, award_commitment, replacement, anchor;
    uint32_t anchor_height{0}, operator_sequence{0};
    uint64_t starts_ms{0}, ends_ms{0};
    AdDeliveryKey replacement_key{};
    std::array<uint8_t, 65> advertiser_signature{}, publisher_signature{};
    static constexpr size_t WIRE_SIZE = 1 + 32 * 4 + 8 + 16 + 32 + 130;
    SERIALIZE_METHODS(AdDeliveryDelegation, obj) {
        READWRITE(obj.version, obj.award, obj.award_commitment, obj.replacement,
            obj.anchor, obj.anchor_height, obj.operator_sequence, obj.starts_ms,
            obj.ends_ms, obj.replacement_key, obj.advertiser_signature, obj.publisher_signature);
    }
    [[nodiscard]] bool ValidShape() const {
        return version == 1 && !award.IsNull() && !award_commitment.IsNull() &&
            !replacement.IsNull() && !anchor.IsNull() && anchor_height > 0 &&
            starts_ms > 0 && ends_ms >= starts_ms &&
            std::any_of(replacement_key.begin(), replacement_key.end(), [](uint8_t b) { return b != 0; });
    }
    [[nodiscard]] uint256 Commitment(const uint256& genesis) const {
        HashWriter h;
        h << std::string_view{"AdsCoin/Delivery/Delegation/v1"} << genesis << version
          << award << award_commitment << replacement << anchor << anchor_height
          << operator_sequence << starts_ms << ends_ms << replacement_key;
        return h.GetHash();
    }
    [[nodiscard]] bool Matches(const uint256& genesis, const AdAuctionAward& original,
        const AdNodeState& node, uint32_t recorded_height) const {
        return !genesis.IsNull() && ValidShape() && original.ValidShape() &&
            award == original.Id(genesis) && award_commitment == original.Commitment(genesis) &&
            replacement != original.delivery_id && replacement != original.exchange_id &&
            anchor_height >= recorded_height && starts_ms >= original.earliest_ms &&
            ends_ms <= original.latest_ms && node.ValidShape() && node.IsActive() &&
            node.registration.Id(genesis) == replacement &&
            node.registration.role == static_cast<uint8_t>(AdNodeRole::DELIVERY) &&
            node.registered_height <= anchor_height && node.updated_height <= anchor_height &&
            node.update_sequence == operator_sequence &&
            node.current_service_hash == AdDeliveryKeyCommitment(replacement_key);
    }
    [[nodiscard]] bool Verify(const uint256& genesis, const AdAuctionAward& original,
        const AdCampaignState& campaign, const AdNodeState& node, uint32_t recorded_height) const {
        if (!Matches(genesis, original, node, recorded_height) || !campaign.ValidShape() ||
            !campaign.IsOpen() || campaign.campaign.Id(genesis) != original.campaign_id) return false;
        const auto digest = Commitment(genesis);
        return VerifyAdAwardSignature(digest, campaign.campaign.advertiser_key, advertiser_signature) &&
            VerifyAdAwardSignature(digest, original.publisher_key, publisher_signature);
    }
};

struct AdAwardContext {
    uint256 campaign_id;
    uint256 anchor;
    uint32_t anchor_height{0};
    uint32_t epoch{0};
    [[nodiscard]] bool ValidShape() const {
        return !campaign_id.IsNull() && !anchor.IsNull() && anchor_height > 0;
    }
};

// Snapshot must be resolved at the validated award anchor. The policy
// authenticates publisher/placement ownership, opportunity uniqueness,
// campaign terms, and the permitted time window. No policy means no award.
template <typename Policy>
[[nodiscard]] bool VerifyAdAuctionAward(const uint256& genesis, const AdAuctionAward& award,
    const AdCampaignState& campaign, const AdAwardContext& batch,
    const std::map<uint256, AdNodeState>& snapshot, Policy&& policy)
{
    if (genesis.IsNull() || !award.ValidShape() || !campaign.ValidShape() ||
        !campaign.IsOpen() || !batch.ValidShape() ||
        award.campaign_id != campaign.campaign.Id(genesis) ||
        award.campaign_id != batch.campaign_id || award.anchor != batch.anchor ||
        award.anchor_height != batch.anchor_height || award.epoch != batch.epoch ||
        award.anchor_height < campaign.registered_height ||
        award.anchor_height >= campaign.campaign.expiry_height ||
        award.impression > campaign.campaign.budget ||
        award.click > campaign.campaign.budget - award.impression ||
        award.conversion > campaign.campaign.budget - award.impression - award.click)
        return false;
    const auto exchange = snapshot.find(award.exchange_id);
    const auto delivery = snapshot.find(award.delivery_id);
    if (exchange == snapshot.end() || delivery == snapshot.end()) return false;
    const auto eligible = [&](const AdNodeState& node, const uint256& id, AdNodeRole role) {
        return node.ValidShape() && node.IsActive() && node.registration.Id(genesis) == id &&
            node.registration.role == static_cast<uint8_t>(role) &&
            node.registered_height <= award.anchor_height && node.updated_height <= award.anchor_height;
    };
    if (!eligible(exchange->second, award.exchange_id, AdNodeRole::EXCHANGE) ||
        !eligible(delivery->second, award.delivery_id, AdNodeRole::DELIVERY) ||
        delivery->second.current_service_hash != AdDeliveryKeyCommitment(award.delivery_key) ||
        !policy(award, campaign.campaign)) return false;
    const auto digest = award.Commitment(genesis);
    return VerifyAdAwardSignature(digest, campaign.campaign.advertiser_key, award.advertiser_signature) &&
        VerifyAdAwardSignature(digest, exchange->second.current_operator_key, award.exchange_signature);
}

// Both receipt facts and price derive from the same authenticated award.
struct AdAuthorizedClaim {
    AdDeliveryFacts facts;
    AdPricedClaim price;
};
inline std::optional<AdAuthorizedClaim> ResolveAdAwardClaim(const uint256& genesis,
    const AdAuctionAward& award, const AdDeliveryEvent& event,
    const AdDeliveryDelegation* delegation = nullptr)
{
    if (genesis.IsNull() || !award.ValidShape() || !event.ValidShape() ||
        event.auction_id != award.Id(genesis) || event.campaign_id != award.campaign_id ||
        event.publisher_id != award.publisher_id || event.placement_id != award.placement_id ||
        event.creative_hash != award.creative_hash ||
        event.timestamp_ms < award.earliest_ms || event.timestamp_ms > award.latest_ms)
        return std::nullopt;
    // A confirmed delegation permanently cuts over at its signed start.
    // Earlier receipts retain their original signer; there is no fallback
    // to the old signer after cutover, even if the replacement is unavailable.
    const bool replaced = delegation && event.timestamp_ms >= delegation->starts_ms;
    if (delegation && (!delegation->ValidShape() || delegation->award != award.Id(genesis) ||
        delegation->award_commitment != award.Commitment(genesis))) return std::nullopt;
    if (replaced && event.timestamp_ms > delegation->ends_ms) return std::nullopt;
    const auto& delivery = replaced ? delegation->replacement : award.delivery_id;
    const auto& delivery_key = replaced ? delegation->replacement_key : award.delivery_key;
    if (event.delivery_node_id != delivery) return std::nullopt;
    const CAmount price = event.event_type == 1 ? award.impression :
        event.event_type == 2 ? award.click : award.conversion;
    if (price <= 0) return std::nullopt;
    const uint8_t mask = (award.impression > 0 ? 1 : 0) |
        (award.click > 0 ? 2 : 0) | (award.conversion > 0 ? 4 : 0);
    const auto& key = award.publisher_key;
    const CScript recipient = CScript{} << OP_DUP << OP_HASH160
        << std::vector<unsigned char>(key.begin(), key.end()) << OP_EQUALVERIFY << OP_CHECKSIG;
    return AdAuthorizedClaim{
        AdDeliveryFacts{award.campaign_id, award.Id(genesis), award.publisher_id,
            award.placement_id, award.creative_hash, delivery,
            delivery_key, replaced ? delegation->starts_ms : award.earliest_ms,
            replaced ? delegation->ends_ms : award.latest_ms, mask},
        AdPricedClaim{event.ClaimKey(genesis), price, recipient}};
}
}
#endif
