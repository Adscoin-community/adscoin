// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#ifndef ADSCOIN_TREASURY_PAYLOAD_H
#define ADSCOIN_TREASURY_PAYLOAD_H
#include <adscoin/treasury_governance.h>
#include <streams.h>
#include <optional>
#include <ios>
#include <utility>

namespace adscoin {
// Offline parser only; all three types remain disabled in consensus.
// Bound the entire wire payload before allocating or decoding vectors.
template<typename Payload>
std::optional<Payload> DecodeTreasuryPayload(const CTransaction& tx, uint16_t type, size_t max_size,
                                             size_t exact_size = 0)
{
    if (!tx.IsSpecialTxVersion() || tx.nType != type ||
        tx.vExtraPayload.empty() || tx.vExtraPayload.size() > max_size ||
        (exact_size && tx.vExtraPayload.size() != exact_size)) return std::nullopt;
    try {
        DataStream stream{Span<const uint8_t>{tx.vExtraPayload}};
        Payload payload;
        stream >> payload;
        if (!stream.empty()) return std::nullopt;
        return payload;
    } catch (const std::ios_base::failure&) {
        return std::nullopt;
    }
}
inline std::optional<TreasuryProposal> DecodeTreasuryProposal(const CTransaction& tx)
{
    auto p = DecodeTreasuryPayload<TreasuryProposal>(tx, TRANSACTION_ADSCOIN_TREASURY_PROPOSAL, 32768);
    if (!p || !p->ValidShape()) return std::nullopt;
    return p;
}
inline std::optional<TreasuryVote> DecodeTreasuryVote(const CTransaction& tx)
{
    constexpr size_t size = 1 + 32 + 32 + 32 + 1 + 96;
    auto v = DecodeTreasuryPayload<TreasuryVote>(tx, TRANSACTION_ADSCOIN_TREASURY_VOTE, size, size);
    if (!v || !v->ValidShape()) return std::nullopt;
    return v;
}
inline std::optional<TreasuryAuthorization> DecodeTreasuryAuthorization(const CTransaction& tx)
{
    return DecodeTreasuryPayload<TreasuryAuthorization>(tx, TRANSACTION_ADSCOIN_TREASURY_SPEND,
        TreasuryAuthorization::WIRE_SIZE, TreasuryAuthorization::WIRE_SIZE);
}
// Proposal registration and a vote have separate conflict namespaces.
// A vote is unique per proposal and registered masternode, not per txid.
using TreasuryConflictKey = std::pair<uint256, uint256>;
inline std::optional<TreasuryConflictKey> GetTreasuryConflictKey(
    const CTransaction& tx, const uint256& genesis)
{
    if (const auto p = DecodeTreasuryProposal(tx))
        return TreasuryConflictKey{p->Id(genesis), uint256{}};
    if (const auto v = DecodeTreasuryVote(tx))
        return TreasuryConflictKey{v->proposal_id, v->voter_protx_hash};
    if (const auto a = DecodeTreasuryAuthorization(tx))
        return TreasuryConflictKey{a->proposal_id, uint256{}};
    return std::nullopt;
}
}
#endif
