// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#ifndef ADSCOIN_AD_PEER_CACHE_H
#define ADSCOIN_AD_PEER_CACHE_H

#include <uint256.h>
#include <adscoin/ad_award_signing.h>
#include <chrono>
#include <cstdint>
#include <map>
#include <set>

namespace adscoin {
// Message-processing thread owns this cache. Monotonic time controls resource
// limits; wall-clock time is used separately for signed auction deadlines.
class AdPeerCache {
    using Clock = std::chrono::steady_clock;
    using Time = Clock::time_point;
    struct Rate {
        Time window;
        size_t messages{0};
        size_t bytes{0};
    };
    std::map<int64_t, Rate> peers;
    Rate global{};
    Rate outbound{};
    uint256 replay_tip;
    std::map<uint256, Time> replay;
    std::multimap<Time, uint256> expiry;
    static constexpr size_t MAX_PEERS = 4096;
    static constexpr size_t MAX_REPLAY = 32768;
    static constexpr auto WINDOW = std::chrono::seconds{10};
    static constexpr auto TTL = std::chrono::minutes{10};
    static bool Charge(Rate& rate, Time now, size_t bytes, size_t count_limit, size_t byte_limit) {
        if (now - rate.window >= WINDOW) rate = Rate{now};
        if (rate.messages >= count_limit || bytes > byte_limit - rate.bytes) return false;
        ++rate.messages;
        rate.bytes += bytes;
        return true;
    }
    void Prune(Time now) {
        while (!expiry.empty() && expiry.begin()->first <= now) {
            replay.erase(expiry.begin()->second);
            expiry.erase(expiry.begin());
        }
    }
public:
    void ResetTip(const uint256& tip) {
        if (replay_tip == tip) return;
        replay.clear();
        expiry.clear();
        replay_tip = tip;
    }
    [[nodiscard]] bool AdmitOutbound(size_t bytes, Time now = Clock::now()) {
        return bytes > 0 && Charge(outbound, now, bytes, 2048, 8 * 1024 * 1024);
    }
    [[nodiscard]] bool Admit(int64_t peer, size_t bytes, Time now = Clock::now()) {
        if (!bytes || bytes > AD_PEER_SIGNATURE_LIMIT) return false;
        if (!Charge(global, now, bytes, 1024, 4 * 1024 * 1024)) return false;
        auto it = peers.find(peer);
        if (it == peers.end()) {
            if (peers.size() >= MAX_PEERS) {
                for (auto old = peers.begin(); old != peers.end();) {
                    if (now - old->second.window >= WINDOW) old = peers.erase(old);
                    else ++old;
                }
                if (peers.size() >= MAX_PEERS) return false;
            }
            it = peers.emplace(peer, Rate{now}).first;
        }
        return Charge(it->second, now, bytes, 32, 128 * 1024);
    }
    [[nodiscard]] bool Seen(const uint256& key, Time now = Clock::now()) {
        Prune(now);
        return replay.count(key) != 0;
    }
    // Call only after complete message authentication. Do not let an invalid
    // message reserve a semantic slot. Saturation rejects new entries rather
    // than prematurely forgetting a live replay key.
    [[nodiscard]] bool Remember(const uint256& key, Time now = Clock::now()) {
        Prune(now);
        if (key.IsNull() || replay.count(key) || replay.size() >= MAX_REPLAY) return false;
        const auto until = now + TTL;
        auto it = replay.emplace(key, until).first;
        try { expiry.emplace(until, key); }
        catch (...) { replay.erase(it); throw; }
        return true;
    }
};
}
#endif
