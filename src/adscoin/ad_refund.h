// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#ifndef ADSCOIN_AD_REFUND_H
#define ADSCOIN_AD_REFUND_H
#include <adscoin/ad_state.h>
#include <coins.h>

namespace adscoin {
struct AdRefund {
    uint8_t version{1};
    uint256 campaign_id;
    std::array<uint8_t, 65> signature{};
    static constexpr size_t WIRE_SIZE = 1 + 32 + 65;
    SERIALIZE_METHODS(AdRefund, obj) {
        READWRITE(obj.version, obj.campaign_id, obj.signature);
    }
};

inline std::optional<AdRefund> DecodeAdRefund(const CTransaction& tx)
{
    if (tx.nVersion != CTransaction::SPECIAL_VERSION ||
        tx.nType != TRANSACTION_ADSCOIN_AD_REFUND ||
        tx.vExtraPayload.size() != AdRefund::WIRE_SIZE) return std::nullopt;
    try {
        DataStream wire{Span<const uint8_t>{tx.vExtraPayload}};
        AdRefund payload;
        wire >> payload;
        if (!wire.empty() || payload.version != 1 || payload.campaign_id.IsNull())
            return std::nullopt;
        return payload;
    } catch (const std::ios_base::failure&) {
        return std::nullopt;
    }
}

inline uint256 AdRefundSigningHash(const uint256& genesis, const CTransaction& tx,
                                   const AdRefund& refund)
{
    HashWriter h;
    h << std::string_view{"AdsCoin/AdCampaign/Refund/v1"} << genesis
      << refund.version << refund.campaign_id << tx.nVersion << tx.nType
      << COMPACTSIZE(tx.vin.size());
    for (const auto& in : tx.vin) h << in.prevout << in.nSequence;
    h << tx.vout << tx.nLockTime;
    return h.GetHash();
}

// Refund the current escrow. The consensus caller must independently
// exclude outstanding disputes and claims before applying this transition.
inline bool CheckAdRefund(const uint256& genesis, const CTransaction& tx,
                          const AdCampaignState& state, uint32_t height,
                          const CCoinsViewCache& view)
{
    const auto refund = DecodeAdRefund(tx);
    if (!refund || genesis.IsNull() || !state.ValidShape() || !state.IsOpen() ||
        refund->campaign_id != state.campaign.Id(genesis) ||
        height < state.campaign.expiry_height || tx.IsCoinBase() ||
        tx.vin.size() != 1 || tx.vout.size() != 1 ||
        tx.vin[0].prevout != state.escrow || !tx.vin[0].scriptSig.empty())
        return false;
    const auto& coin = view.AccessCoin(state.escrow);
    if (coin.IsSpent() || coin.IsCoinBase() || coin.nHeight != state.escrow_height ||
        coin.out.nValue != state.remaining ||
        coin.out.scriptPubKey != AdEscrowScript(refund->campaign_id))
        return false;
    // The only output is a P2PKH payment to the registered advertiser.
    const auto& key = state.campaign.advertiser_key;
    const CScript destination = CScript{} << OP_DUP << OP_HASH160
        << std::vector<unsigned char>(key.begin(), key.end())
        << OP_EQUALVERIFY << OP_CHECKSIG;
    if (tx.vout[0].scriptPubKey != destination || tx.vout[0].nValue <= 0 ||
        !MoneyRange(tx.vout[0].nValue) || tx.vout[0].nValue > coin.out.nValue)
        return false;
    if (refund->signature[0] < 31 || refund->signature[0] > 34) return false;
    CPubKey pub;
    return pub.RecoverCompact(AdRefundSigningHash(genesis, tx, *refund),
        std::vector<unsigned char>(refund->signature.begin(), refund->signature.end())) &&
        pub.IsFullyValid() && pub.IsCompressed() && pub.GetID() == key;
}
inline bool AdCampaignOverlay::Refund(const uint256& genesis, const CTransaction& tx,
                                      uint32_t height, const CCoinsViewCache& view)
{
    const auto refund = DecodeAdRefund(tx);
    if (!refund) return false;
    auto state = Read(refund->campaign_id);
    if (!state || !CheckAdRefund(genesis, tx, *state, height, view)) return false;
    state->refunded = state->remaining;
    state->remaining = 0;
    state->escrow.SetNull();
    state->escrow_height = 0;
    state->refund_txid = tx.GetHash().ToUint256();
    state->refunded_height = height;
    if (!state->ValidShape() || !state->IsRefunded()) return false;
    changes.insert_or_assign(refund->campaign_id, *state);
    return true;
}
}
#endif
