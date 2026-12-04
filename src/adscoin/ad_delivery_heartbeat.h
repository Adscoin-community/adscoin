// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#ifndef ADSCOIN_AD_DELIVERY_HEARTBEAT_H
#define ADSCOIN_AD_DELIVERY_HEARTBEAT_H
#include <adscoin/ad_poad.h>
#include <crypto/ed25519_verify.h>
namespace adscoin {
struct AdDeliveryHeartbeat {
    uint256 node;
    AdDeliveryKey key{};
    uint64_t timestamp_ms{0};
    AdDeliverySignature signature{};
    static constexpr uint64_t MAX_AGE_MS = 120000;
    static constexpr uint64_t MAX_FUTURE_MS = 5000;
    static constexpr size_t WIRE_SIZE = 136;
    SERIALIZE_METHODS(AdDeliveryHeartbeat, obj) {
        READWRITE(obj.node, obj.key, obj.timestamp_ms, obj.signature);
    }
    [[nodiscard]] bool Fresh(uint64_t now) const {
        return now && timestamp_ms && !node.IsNull() &&
            (timestamp_ms > now ? timestamp_ms - now <= MAX_FUTURE_MS :
             now - timestamp_ms <= MAX_AGE_MS);
    }
    [[nodiscard]] uint256 Digest(const uint256& genesis) const {
        HashWriter h;
        h << std::string_view{"AdsCoin/Delivery/Heartbeat/v1"} << genesis << node << key << timestamp_ms;
        return h.GetHash();
    }
    [[nodiscard]] bool Verify(const uint256& genesis, uint64_t now) const {
        if (!Fresh(now)) return false;
        const auto digest = Digest(genesis);
        return VerifyEd25519Strict(key, std::span<const uint8_t>{digest.begin(), digest.size()}, signature);
    }
};
}
#endif
