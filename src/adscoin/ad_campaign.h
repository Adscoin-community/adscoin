// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#ifndef ADSCOIN_AD_CAMPAIGN_H
#define ADSCOIN_AD_CAMPAIGN_H
#include <adscoin/ad_escrow.h>
#include <pubkey.h>
#include <streams.h>
#include <set>

namespace adscoin {
struct AdCampaignRegistration {
    AdCampaign campaign;
    std::array<uint8_t, 65> signature{};
    static constexpr size_t WIRE_SIZE = 1 + 32 + 32 + 32 + 20 + 8 + 4 + 2 + 65;
    SERIALIZE_METHODS(AdCampaignRegistration, obj) {
        READWRITE(obj.campaign, obj.signature);
    }
};

inline std::optional<AdCampaignRegistration> DecodeAdCampaignRegistration(const CTransaction& tx)
{
    if (tx.nVersion != CTransaction::SPECIAL_VERSION ||
        tx.nType != TRANSACTION_ADSCOIN_AD_CAMPAIGN ||
        tx.vExtraPayload.size() != AdCampaignRegistration::WIRE_SIZE) return std::nullopt;
    try {
        DataStream wire{Span<const uint8_t>{tx.vExtraPayload}};
        AdCampaignRegistration payload;
        wire >> payload;
        if (!wire.empty() || !payload.campaign.ValidShape()) return std::nullopt;
        return payload;
    } catch (const std::ios_base::failure&) {
        return std::nullopt;
    }
}

// Exclude scriptSig and the registration signature so wallet input signatures
// can be produced after the advertiser has approved the exact funding body.
inline uint256 AdCampaignSigningHash(const uint256& genesis, const CTransaction& tx,
                                    const AdCampaign& campaign)
{
    HashWriter h;
    h << std::string_view{"AdsCoin/AdCampaign/Register/v1"} << genesis << campaign
      << tx.nVersion << tx.nType << COMPACTSIZE(tx.vin.size());
    for (const auto& in : tx.vin) h << in.prevout << in.nSequence;
    h << tx.vout << tx.nLockTime;
    return h.GetHash();
}

inline bool VerifyAdCampaignRegistration(const uint256& genesis, const CTransaction& tx,
                                         uint32_t height)
{
    const auto payload = DecodeAdCampaignRegistration(tx);
    if (!payload || !ValidAdCampaignFunding(genesis, tx, payload->campaign, height)) return false;
    std::set<COutPoint> seen;
    for (const auto& in : tx.vin)
        if (in.prevout.IsNull() || !seen.insert(in.prevout).second) return false;
    // Compressed-key recoverable ECDSA only. The recovered key must be the
    // advertiser committed by the campaign terms, not a caller-provided key.
    if (payload->signature[0] < 31 || payload->signature[0] > 34) return false;
    CPubKey pub;
    return pub.RecoverCompact(AdCampaignSigningHash(genesis, tx, payload->campaign),
        std::vector<unsigned char>(payload->signature.begin(), payload->signature.end())) &&
        pub.IsFullyValid() && pub.IsCompressed() && pub.GetID() == payload->campaign.advertiser_key;
}
}
#endif
