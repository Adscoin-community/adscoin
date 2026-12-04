// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#ifndef ADSCOIN_AD_PEER_STORE_H
#define ADSCOIN_AD_PEER_STORE_H

#include <adscoin/ad_p2p.h>
#include <chrono>
#include <variant>
#include <map>

namespace adscoin {
inline constexpr uint16_t AD_PEER_PROTOCOL_VERSION = 1;
using AdPeerMessage = std::variant<AdPeerRequest, AdPeerBid, AdAwardPayload>;

// This is transient relay data, not confirmed auction state. Every entry
// has passed the active-chain validator before insertion.
class AdPeerStore {
    using Clock = std::chrono::steady_clock;
    struct Entry {
        AdPeerMessage message;
        size_t bytes;
        Clock::time_point expires;
    };
    uint256 tip;
    std::map<uint256, Entry> entries;
    size_t bytes{0};
    static constexpr size_t MAX_BYTES = 16 * 1024 * 1024;
    static constexpr size_t MAX_ENTRIES = 8192;
public:
    void ResetTip(const uint256& next) {
        if (tip == next) return;
        entries.clear();
        bytes = 0;
        tip = next;
    }
    void Prune(uint64_t wall_ms, Clock::time_point now = Clock::now()) {
        for (auto it = entries.begin(); it != entries.end();) {
            const auto deadline = std::visit([](const auto& message) -> uint64_t {
                using T = std::decay_t<decltype(message)>;
                if constexpr (std::is_same_v<T, AdPeerRequest>) return message.opportunity.closes_ms;
                else if constexpr (std::is_same_v<T, AdPeerBid>) return message.request.opportunity.closes_ms;
                else return message.request.delivery_end_ms;
            }, it->second.message);
            if (deadline <= wall_ms || it->second.expires <= now) {
                bytes -= it->second.bytes;
                it = entries.erase(it);
            } else ++it;
        }
    }
    template <typename Payload>
    [[nodiscard]] bool Insert(const uint256& key, const Payload& payload, size_t wire_bytes,
                              uint64_t wall_ms, Clock::time_point now = Clock::now()) {
        Prune(wall_ms, now);
        if (tip.IsNull() || key.IsNull() || !wire_bytes ||
            entries.size() >= MAX_ENTRIES || wire_bytes > MAX_BYTES - bytes) return false;
        if (!entries.emplace(key, Entry{payload, wire_bytes, now + std::chrono::minutes{10}}).second)
            return false;
        bytes += wire_bytes;
        return true;
    }
    [[nodiscard]] const AdPeerMessage* Find(const uint256& key) const {
        const auto it = entries.find(key);
        return it == entries.end() ? nullptr : &it->second.message;
    }
};
}
#endif
