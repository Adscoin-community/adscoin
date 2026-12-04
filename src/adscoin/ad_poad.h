// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#ifndef ADSCOIN_AD_POAD_H
#define ADSCOIN_AD_POAD_H
#include <adscoin/ad_escrow.h>
#include <set>

namespace adscoin {
enum class AdEventType : uint8_t { IMPRESSION = 1, CLICK = 2, CONVERSION = 3 };
using AdDeliveryKey = std::array<uint8_t, 32>;
using AdDeliverySignature = std::array<uint8_t, 64>;

struct AdDeliveryEvent {
    uint8_t version{1};
    uint256 auction_id;
    uint256 campaign_id;
    uint256 publisher_id;
    uint256 placement_id;
    uint256 creative_hash;
    uint8_t event_type{0};
    uint64_t timestamp_ms{0};
    uint256 nonce;
    uint256 evidence_hash;
    uint256 delivery_node_id;
    AdDeliverySignature delivery_signature{};
    SERIALIZE_METHODS(AdDeliveryEvent, obj) {
        READWRITE(obj.version, obj.auction_id, obj.campaign_id, obj.publisher_id,
                  obj.placement_id, obj.creative_hash, obj.event_type, obj.timestamp_ms,
                  obj.nonce, obj.evidence_hash, obj.delivery_node_id, obj.delivery_signature);
    }
    [[nodiscard]] bool ValidShape() const {
        return version == 1 && !auction_id.IsNull() && !campaign_id.IsNull() &&
            !publisher_id.IsNull() && !placement_id.IsNull() && !creative_hash.IsNull() &&
            event_type >= static_cast<uint8_t>(AdEventType::IMPRESSION) &&
            event_type <= static_cast<uint8_t>(AdEventType::CONVERSION) &&
            timestamp_ms > 0 && !nonce.IsNull() && !evidence_hash.IsNull() &&
            !delivery_node_id.IsNull();
    }
    [[nodiscard]] uint256 Id(const uint256& genesis) const {
        HashWriter h;
        h << std::string_view{"AdsCoin/PoAD/Event/v1"} << genesis << version
          << auction_id << campaign_id << publisher_id << placement_id << creative_hash
          << event_type << timestamp_ms << nonce << evidence_hash << delivery_node_id;
        return h.GetHash();
    }
    // One billable event of each type per authorized auction. Mutable
    // evidence, timestamps, nonce and delivery keys cannot evade deduplication.
    [[nodiscard]] uint256 ClaimKey(const uint256& genesis) const {
        HashWriter h;
        h << std::string_view{"AdsCoin/PoAD/Claim/v1"} << genesis
          << campaign_id << auction_id << event_type;
        return h.GetHash();
    }
};

// Facts must be derived from authenticated auction/campaign records and the
// delivery registry at the assignment anchor, never supplied by the receipt.
struct AdDeliveryFacts {
    uint256 campaign_id, auction_id, publisher_id, placement_id, creative_hash, delivery_node_id;
    AdDeliveryKey public_key{};
    uint64_t earliest_ms{0}, latest_ms{0};
    uint8_t allowed_event_mask{0};
};

// StrictVerifier must implement RFC 8032 Ed25519 verification of the raw
// 32-byte event ID, including canonical scalar/point and subgroup checks.
// There is deliberately no fallback to ECDSA or a permissive default.
template <typename StrictVerifier>
[[nodiscard]] bool VerifyAdDeliveryEvent(const uint256& genesis, const AdDeliveryEvent& event,
                                         const AdDeliveryFacts& facts, StrictVerifier&& verify)
{
    if (genesis.IsNull() || !event.ValidShape() ||
        event.campaign_id != facts.campaign_id || event.auction_id != facts.auction_id ||
        event.publisher_id != facts.publisher_id || event.placement_id != facts.placement_id ||
        event.creative_hash != facts.creative_hash || event.delivery_node_id != facts.delivery_node_id ||
        facts.earliest_ms == 0 || facts.latest_ms < facts.earliest_ms ||
        event.timestamp_ms < facts.earliest_ms || event.timestamp_ms > facts.latest_ms ||
        !(facts.allowed_event_mask & (1U << (event.event_type - 1))) ||
        std::all_of(facts.public_key.begin(), facts.public_key.end(), [](uint8_t b) { return b == 0; }))
        return false;
    return verify(facts.public_key, event.Id(genesis), event.delivery_signature);
}

// Candidate-local deduplication. Persistent lookups must be against the
// candidate parent; a failed batch must be discarded by the owner.
class AdClaimSet {
    std::set<uint256> pending;
public:
    template <typename AlreadyClaimed>
    [[nodiscard]] bool Insert(const uint256& genesis, const AdDeliveryEvent& event,
                              AlreadyClaimed&& already_claimed) {
        if (genesis.IsNull() || !event.ValidShape()) return false;
        const auto key = event.ClaimKey(genesis);
        if (key.IsNull() || pending.count(key) || already_claimed(key)) return false;
        return pending.insert(key).second;
    }
    [[nodiscard]] const std::set<uint256>& Changes() const { return pending; }
};
}
#endif
