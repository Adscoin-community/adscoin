// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#ifndef ADSCOIN_AD_AWARD_PAYLOAD_H
#define ADSCOIN_AD_AWARD_PAYLOAD_H
#include <adscoin/ad_terms.h>

namespace adscoin {
struct AdAwardPayload {
    uint8_t version{2};
    AdOpportunity request;
    uint256 placement_nonce;
    AdAuctionAward award;
    static constexpr size_t MAX_BIDS = 128;
    static constexpr size_t MAX_WIRE_BYTES = 2048 + MAX_BIDS * 300;
    std::vector<AdBid> bids;
    std::vector<AdCampaignTerms> terms;
    SERIALIZE_METHODS(AdAwardPayload, obj) {
        READWRITE(obj.version, obj.request, obj.placement_nonce, obj.award,
                  LIMITED_VECTOR(obj.bids, MAX_BIDS), LIMITED_VECTOR(obj.terms, MAX_BIDS));
    }
    [[nodiscard]] bool ValidShape() const {
        if (version != 2 || placement_nonce.IsNull() || !request.ValidShape() || !award.ValidShape() ||
            bids.empty() || bids.size() > MAX_BIDS || terms.size() != bids.size()) return false;
        std::optional<uint256> previous;
        for (const auto& bid : bids) {
            if (bid.version != 1 || bid.campaign_id.IsNull() ||
                bid.request.IsNull() || bid.creative_hash.IsNull() ||
                bid.price <= 0 || !MoneyRange(bid.price) ||
                (previous && !(*previous < bid.campaign_id))) return false;
            previous = bid.campaign_id;
        }
        return std::all_of(terms.begin(), terms.end(), [](const auto& t) { return t.ValidShape(); });
    }
};

inline std::optional<AdAwardPayload> DecodeAdAward(const CTransaction& tx)
{
    if (tx.nVersion != CTransaction::SPECIAL_VERSION ||
        tx.nType != TRANSACTION_ADSCOIN_AD_AWARD ||
        tx.vExtraPayload.empty() || tx.vExtraPayload.size() > AdAwardPayload::MAX_WIRE_BYTES ||
        tx.IsCoinBase() || tx.vin.empty() || tx.vout.empty() ||
        HasAdEscrowOutput(tx) || HasAdNodeBondOutput(tx)) return std::nullopt;
    try {
        DataStream stream{Span<const uint8_t>{tx.vExtraPayload}};
        AdAwardPayload p;
        stream >> p;
        if (!stream.empty() || !p.ValidShape()) return std::nullopt;
        return p;
    } catch (const std::ios_base::failure&) {
        return std::nullopt;
    }
}
}
#endif
