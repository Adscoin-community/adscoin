// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#ifndef ADSCOIN_AD_EXCHANGE_HEARTBEAT_H
#define ADSCOIN_AD_EXCHANGE_HEARTBEAT_H
#include <adscoin/ad_auction.h>
namespace adscoin {
struct AdExchangeHeartbeat {
    uint256 node;
    uint160 operator_key;
    uint64_t timestamp_ms{0};
    std::array<uint8_t, 65> signature{};
    static constexpr size_t WIRE_SIZE = 125;
    SERIALIZE_METHODS(AdExchangeHeartbeat, obj) {
        READWRITE(obj.node, obj.operator_key, obj.timestamp_ms, obj.signature);
    }
    [[nodiscard]] bool Fresh(uint64_t now) const {
        return now && timestamp_ms && !node.IsNull() && !operator_key.IsNull() &&
            (timestamp_ms > now ? timestamp_ms - now <= 5000 : now - timestamp_ms <= 120000);
    }
    [[nodiscard]] uint256 Digest(const uint256& genesis) const {
        HashWriter h;
        h << std::string_view{"AdsCoin/Exchange/Heartbeat/v1"} << genesis << node << operator_key << timestamp_ms;
        return h.GetHash();
    }
    [[nodiscard]] bool Verify(const uint256& genesis, uint64_t now) const {
        return Fresh(now) && VerifyAdAwardSignature(Digest(genesis), operator_key, signature);
    }
};
}
#endif
