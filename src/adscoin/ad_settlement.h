// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#ifndef ADSCOIN_AD_SETTLEMENT_H
#define ADSCOIN_AD_SETTLEMENT_H
#include <adscoin/ad_claim_db.h>
#include <adscoin/ad_state.h>
#include <coins.h>

namespace adscoin {
struct AdSettlement {
    uint8_t version{3};
    AdPoADBatch batch;
    AdQuorumCertificate certificate;
    static constexpr size_t MAX_EVENTS = 256;
    std::vector<AdDeliveryEvent> events;
    SERIALIZE_METHODS(AdSettlement, obj) {
        READWRITE(obj.version, obj.batch, obj.certificate, LIMITED_VECTOR(obj.events, MAX_EVENTS));
    }
    static constexpr size_t HEADER_SIZE = 1 + (1 + 32 + 32 + 4 + 4 + 4 + 32 + 4)
        + (1 + 32 + AD_QUORUM_THRESHOLD * (1 + 65));
    static constexpr size_t MAX_WIRE_BYTES = HEADER_SIZE + 3 + MAX_EVENTS * 330;
    [[nodiscard]] bool ValidShape() const {
        return version == 3 && batch.ValidShape() && events.size() == batch.count &&
            events.size() <= MAX_EVENTS && certificate.version == 1 && !certificate.commitment.IsNull();
    }
};

inline std::optional<AdSettlement> DecodeAdSettlement(const CTransaction& tx)
{
    if (tx.nVersion != CTransaction::SPECIAL_VERSION ||
        tx.nType != TRANSACTION_ADSCOIN_AD_SETTLEMENT ||
        tx.vExtraPayload.size() <= AdSettlement::HEADER_SIZE ||
        tx.vExtraPayload.size() > AdSettlement::HEADER_SIZE + 3 + AdSettlement::MAX_EVENTS * 330) return std::nullopt;
    try {
        DataStream wire{Span<const uint8_t>{tx.vExtraPayload}};
        AdSettlement p;
        wire >> p;
        if (!wire.empty() || p.version != 3 || !p.batch.ValidShape() ||
            p.events.size() != p.batch.count ||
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

// The expected payouts must come exclusively
// from ComputeAdSettlement over verified claims and authenticated prices.
// Ordinary UTXO signatures and consensus activation are separate.
inline bool CheckAdSettlementValue(const uint256& genesis, const CTransaction& tx,
    const AdCampaignState& state, const AdSettlementAmounts& amounts,
    const CCoinsViewCache& view, uint32_t height)
{
    const auto payload = DecodeAdSettlement(tx);
    if (!payload || genesis.IsNull() || !state.ValidShape() || !state.IsOpen() ||
        payload->batch.campaign_id != state.campaign.Id(genesis) ||
        height <= payload->batch.anchor_height || height <= state.registered_height ||
        height < state.last_settlement_height || height >= state.campaign.expiry_height || tx.IsCoinBase() ||
        amounts.gross <= 0 || amounts.gross > state.remaining ||
        amounts.remaining != state.remaining - amounts.gross) return false;
    const auto& escrow = view.AccessCoin(state.escrow);
    if (escrow.IsSpent() || escrow.IsCoinBase() || escrow.nHeight != state.escrow_height ||
        escrow.out.nValue != state.remaining ||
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
    if (escrow_count != 1 || ordinary > MAX_MONEY - state.remaining) return false;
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
template <typename FactsResolver, typename StrictVerifier, typename PriceResolver>
bool AdCampaignOverlay::Settle(const uint256& genesis, const CTransaction& tx,
    uint32_t height, const CCoinsViewCache& view,
    const std::vector<AdDeliveryEvent>& events, const AdQuorum& quorum,
    uint32_t max_events, const CScript& fee_destination, AdClaimOverlay& claims,
    FactsResolver&& facts, StrictVerifier&& verify, PriceResolver&& price)
{
    const auto p = DecodeAdSettlement(tx);
    if (!p || events.size() != p->events.size()) return false;
    for (size_t i = 0; i < events.size(); ++i) {
        DataStream supplied{}, embedded{};
        supplied << events[i];
        embedded << p->events[i];
        if (supplied.size() != embedded.size() ||
            !std::equal(supplied.begin(), supplied.end(), embedded.begin())) return false;
    }
    auto state = Read(p->batch.campaign_id);
    if (!state || !state->ValidShape() || !state->IsOpen() ||
        p->batch.anchor_height < state->registered_height ||
        state->settlement_sequence == std::numeric_limits<uint32_t>::max() ||
        p->batch.sequence != state->settlement_sequence + 1) return false;
    const auto verified = VerifyAdPoADBatch(genesis, p->batch, events, quorum,
        p->certificate, max_events, facts, verify,
        [&](const uint256& key) { return claims.Claimed(key); });
    if (!verified) return false;
    std::vector<AdPricedClaim> prices;
    prices.reserve(events.size());
    for (const auto& event : events) {
        const auto item = price(event);
        if (!item || item->claim != event.ClaimKey(genesis)) return false;
        prices.push_back(*item);
    }
    const auto amounts = ComputeAdSettlement(state->campaign, state->remaining,
        *verified, prices, fee_destination);
    if (!amounts || !CheckAdSettlementValue(genesis, tx, *state, *amounts, view, height))
        return false;
    const auto txid = tx.GetHash().ToUint256();
    state->remaining = amounts->remaining;
    state->settled += amounts->gross;
    ++state->settlement_sequence;
    state->last_settlement_height = height;
    state->last_settlement_txid = txid;
    if (state->remaining > 0) {
        if (amounts->payouts.size() >= COutPoint::NULL_INDEX) return false;
        state->escrow = COutPoint{txid, static_cast<uint32_t>(amounts->payouts.size())};
        state->escrow_height = height;
    } else {
        state->escrow.SetNull();
        state->escrow_height = 0;
    }
    if (!state->ValidShape() || !claims.Stage(genesis, p->batch, *verified, txid, height))
        return false;
    changes.insert_or_assign(p->batch.campaign_id, *state);
    return true;
}
}
#endif
