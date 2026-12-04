// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#ifndef ADSCOIN_AD_SETTLEMENT_H
#define ADSCOIN_AD_SETTLEMENT_H
#include <adscoin/ad_claim_db.h>
#include <adscoin/ad_state.h>
#include <coins.h>

namespace adscoin {
struct AdSettlement {
    uint8_t version{1};
    AdPoADBatch batch;
    AdQuorumCertificate certificate;
    SERIALIZE_METHODS(AdSettlement, obj) {
        READWRITE(obj.version, obj.batch, obj.certificate);
    }
    static constexpr size_t WIRE_SIZE = 1 + (1 + 32 + 32 + 4 + 4 + 4 + 32)
        + (1 + 32 + AD_QUORUM_THRESHOLD * (1 + 65));
};

inline std::optional<AdSettlement> DecodeAdSettlement(const CTransaction& tx)
{
    if (tx.nVersion != CTransaction::SPECIAL_VERSION ||
        tx.nType != TRANSACTION_ADSCOIN_AD_SETTLEMENT ||
        tx.vExtraPayload.size() != AdSettlement::WIRE_SIZE) return std::nullopt;
    try {
        DataStream wire{Span<const uint8_t>{tx.vExtraPayload}};
        AdSettlement p;
        wire >> p;
        if (!wire.empty() || p.version != 1 || !p.batch.ValidShape() ||
            p.certificate.version != 1 || p.certificate.commitment.IsNull()) return std::nullopt;
        return p;
    } catch (const std::ios_base::failure&) {
        return std::nullopt;
    }
}

// Prices and recipients must be derived from authenticated auction terms.
struct AdPricedClaim {
    uint256 claim;
    CAmount gross{0};
    CScript recipient;
};
struct AdSettlementAmounts {
    CAmount gross{0};
    CAmount protocol_fee{0};
    CAmount remaining{0};
    std::map<CScript, CAmount> payouts;
};

inline bool ValidAdPayee(const CScript& script)
{
    return !script.empty() && !script.IsUnspendable() &&
        !AdEscrowCampaign(script) && !AdNodeBondId(script);
}

inline std::optional<AdSettlementAmounts> ComputeAdSettlement(
    const AdCampaign& campaign, CAmount available, const AdClaimSet& claims,
    const std::vector<AdPricedClaim>& prices, const CScript& fee_destination)
{
    if (!campaign.ValidShape() || available <= 0 || available > campaign.budget ||
        prices.empty() || prices.size() != claims.Changes().size() ||
        !ValidAdPayee(fee_destination)) return std::nullopt;
    AdSettlementAmounts result;
    std::set<uint256> seen;
    for (const auto& p : prices) {
        if (!claims.Changes().count(p.claim) || !seen.insert(p.claim).second ||
            p.gross <= 0 || p.gross > available - result.gross ||
            !ValidAdPayee(p.recipient)) return std::nullopt;
        const CAmount fee = (p.gross / 10000) * campaign.protocol_fee_bps +
            ((p.gross % 10000) * campaign.protocol_fee_bps) / 10000;
        result.gross += p.gross;
        result.protocol_fee += fee;
        result.payouts[p.recipient] += p.gross - fee;
    }
    if (result.protocol_fee > 0) result.payouts[fee_destination] += result.protocol_fee;
    result.remaining = available - result.gross;
    return result;
}

// Initial escrow spend only. The expected payouts must come exclusively
// from ComputeAdSettlement over verified claims and authenticated prices.
// Ordinary UTXO signatures and consensus activation are separate.
inline bool CheckAdSettlementValue(const uint256& genesis, const CTransaction& tx,
    const AdCampaignState& state, const AdSettlementAmounts& amounts,
    const CCoinsViewCache& view, uint32_t height)
{
    const auto payload = DecodeAdSettlement(tx);
    if (!payload || genesis.IsNull() || !state.ValidShape() || state.IsRefunded() ||
        payload->batch.campaign_id != state.campaign.Id(genesis) ||
        height <= payload->batch.anchor_height || height <= state.registered_height ||
        height >= state.campaign.expiry_height || tx.IsCoinBase() ||
        amounts.gross <= 0 || amounts.gross > state.campaign.budget ||
        amounts.remaining != state.campaign.budget - amounts.gross) return false;
    const auto& escrow = view.AccessCoin(state.escrow);
    if (escrow.IsSpent() || escrow.IsCoinBase() || escrow.nHeight != state.registered_height ||
        escrow.out.nValue != state.campaign.budget ||
        escrow.out.scriptPubKey != AdEscrowScript(payload->batch.campaign_id)) return false;
    std::set<COutPoint> seen;
    size_t escrow_count = 0;
    CAmount ordinary = 0;
    for (const auto& in : tx.vin) {
        if (in.prevout.IsNull() || !seen.insert(in.prevout).second) return false;
        const auto& coin = view.AccessCoin(in.prevout);
        if (coin.IsSpent() || !MoneyRange(coin.out.nValue)) return false;
        if (in.prevout == state.escrow) {
            if (!in.scriptSig.empty()) return false;
            ++escrow_count;
        } else {
            if (AdEscrowCampaign(coin.out.scriptPubKey) || AdNodeBondId(coin.out.scriptPubKey) ||
                ordinary > MAX_MONEY - coin.out.nValue) return false;
            ordinary += coin.out.nValue;
        }
    }
    if (escrow_count != 1 || ordinary > MAX_MONEY - state.campaign.budget) return false;
    // Canonical prefix: payouts in script order, then optional rollover.
    size_t index = 0;
    CAmount paid = 0;
    for (const auto& [script, value] : amounts.payouts) {
        if (!ValidAdPayee(script) || value <= 0 || value > amounts.gross - paid ||
            index >= tx.vout.size() || tx.vout[index] != CTxOut{value, script}) return false;
        paid += value;
        ++index;
    }
    if (paid != amounts.gross) return false;
    if (amounts.remaining > 0) {
        if (index >= tx.vout.size() || tx.vout[index] !=
            CTxOut{amounts.remaining, AdEscrowScript(payload->batch.campaign_id)}) return false;
        ++index;
    }
    CAmount change = 0;
    for (; index < tx.vout.size(); ++index) {
        const auto& out = tx.vout[index];
        if (!MoneyRange(out.nValue) || !ValidAdPayee(out.scriptPubKey) ||
            out.nValue > ordinary - change) return false;
        change += out.nValue;
    }
    return true;
}
}
#endif
