// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#ifndef ADSCOIN_AD_LIABILITY_H
#define ADSCOIN_AD_LIABILITY_H
#include <adscoin/ad_epoch.h>
#include <adscoin/ad_node_slash.h>

namespace adscoin {
struct AdLiabilityRules {
    uint32_t challenge_blocks{0};
    uint16_t slash_bps{0};
    [[nodiscard]] bool Valid(const AdEpochRules& epochs) const {
        return epochs.Valid() && slash_bps > 0 && slash_bps <= 10000 &&
            uint64_t{challenge_blocks} >= uint64_t{epochs.anchor_confirmations} +
                epochs.epoch_blocks + epochs.award_lifetime &&
            challenge_blocks <= epochs.max_history_depth;
    }
};
inline std::optional<uint32_t> AdChallengeEnd(const AdEpochRules& epochs,
    const AdLiabilityRules& rules, uint32_t anchor_height)
{
    if (!rules.Valid(epochs) || anchor_height < epochs.activation_height)
        return std::nullopt;
    return AdHeightAdd(anchor_height, rules.challenge_blocks);
}
inline std::optional<AdSlashPolicy> DeriveAdSlashPolicy(const AdEpochRules& epochs,
    const AdLiabilityRules& rules, const AdEquivocationProof& proof)
{
    if (!proof.ValidShape()) return std::nullopt;
    const auto end = AdChallengeEnd(epochs, rules, proof.slot.anchor_height);
    const auto bond = AdNodeCollateral(static_cast<uint8_t>(AdNodeRole::VERIFIER));
    if (!end || !bond || !MoneyRange(*bond)) return std::nullopt;
    const CAmount penalty = (*bond / 10000) * rules.slash_bps +
        ((*bond % 10000) * rules.slash_bps) / 10000;
    if (penalty <= 0) return std::nullopt;
    return AdSlashPolicy{penalty, *end};
}

// A retirement notice must first remove the node from future assignments.
// An active node cannot simply wait from registration and then exit while
// it is still eligible to receive a fresh assignment.
inline std::optional<uint32_t> AdBondReleaseHeight(const AdEpochRules& epochs,
    const AdLiabilityRules& rules, uint32_t retirement_height)
{
    if (!rules.Valid(epochs) || retirement_height <= epochs.activation_height)
        return std::nullopt;
    const auto end = AdHeightAdd(retirement_height - 1, rules.challenge_blocks);
    if (!end) return std::nullopt;
    return AdHeightAdd(*end, 1);
}
}
#endif
