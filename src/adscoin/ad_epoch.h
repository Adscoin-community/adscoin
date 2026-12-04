// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#ifndef ADSCOIN_AD_EPOCH_H
#define ADSCOIN_AD_EPOCH_H
#include <chain.h>
#include <cstdint>
#include <limits>
#include <optional>

namespace adscoin {
// Zero values deliberately leave the advertising schedule disabled.
// Chain parameters, not RPC arguments or local configuration, own these values.
struct AdEpochRules {
    uint32_t activation_height{0};
    uint32_t epoch_blocks{0};
    uint32_t anchor_confirmations{0};
    uint32_t award_lifetime{0};
    uint32_t dispute_window{0};
    uint32_t max_history_depth{0};
    [[nodiscard]] bool Valid() const {
        return activation_height > 0 && epoch_blocks > 0 &&
            anchor_confirmations > 0 && award_lifetime > 0 &&
            dispute_window > 0 && dispute_window < award_lifetime &&
            uint64_t{max_history_depth} >= uint64_t{epoch_blocks} +
                anchor_confirmations + award_lifetime &&
            activation_height <= static_cast<uint32_t>(std::numeric_limits<int>::max());
    }
};
inline std::optional<uint32_t> AdHeightAdd(uint32_t height, uint32_t delta)
{
    if (delta > static_cast<uint32_t>(std::numeric_limits<int>::max()) ||
        height > static_cast<uint32_t>(std::numeric_limits<int>::max()) - delta)
        return std::nullopt;
    return height + delta;
}
inline std::optional<uint32_t> AdEpochAt(const AdEpochRules& rules, uint32_t height)
{
    if (!rules.Valid() || height < rules.activation_height) return std::nullopt;
    return (height - rules.activation_height) / rules.epoch_blocks;
}
inline std::optional<uint32_t> AdEpochAnchor(const AdEpochRules& rules, uint32_t epoch)
{
    if (!rules.Valid()) return std::nullopt;
    const uint64_t start = uint64_t{rules.activation_height} +
        uint64_t{epoch} * rules.epoch_blocks;
    // No snapshot before the registry activation. Early epochs are ineligible.
    if (start > static_cast<uint64_t>(std::numeric_limits<int>::max()) ||
        start < uint64_t{rules.activation_height} + rules.anchor_confirmations)
        return std::nullopt;
    return static_cast<uint32_t>(start - rules.anchor_confirmations);
}
inline bool ValidAdEpochAnchor(const AdEpochRules& rules, const CBlockIndex& parent,
    uint32_t epoch, uint32_t anchor_height, const uint256& anchor)
{
    const auto expected = AdEpochAnchor(rules, epoch);
    if (!expected || *expected != anchor_height || anchor.IsNull() ||
        parent.nHeight < 0 || anchor_height > static_cast<uint32_t>(parent.nHeight) ||
        static_cast<uint32_t>(parent.nHeight) - anchor_height > rules.max_history_depth)
        return false;
    const auto* index = parent.GetAncestor(static_cast<int>(anchor_height));
    return index && index->GetBlockHash() == anchor;
}
inline std::optional<uint32_t> AdAwardExpiry(const AdEpochRules& rules,
    uint32_t recorded_height, uint32_t campaign_expiry)
{
    if (!rules.Valid() || recorded_height < rules.activation_height) return std::nullopt;
    const auto end = AdHeightAdd(recorded_height, rules.award_lifetime);
    if (!end || *end >= campaign_expiry) return std::nullopt;
    return end;
}
inline std::optional<uint32_t> AdDisputeDeadline(const AdEpochRules& rules,
    uint32_t opened_height, uint32_t reservation_expiry)
{
    if (!rules.Valid() || opened_height < rules.activation_height) return std::nullopt;
    const auto end = AdHeightAdd(opened_height, rules.dispute_window);
    if (!end || *end >= reservation_expiry) return std::nullopt;
    return end;
}
}
#endif
