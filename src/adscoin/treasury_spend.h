// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#ifndef ADSCOIN_TREASURY_SPEND_H
#define ADSCOIN_TREASURY_SPEND_H
#include <adscoin/treasury_payload.h>
#include <adscoin/treasury_quorum.h>
#include <adscoin/treasury_state.h>
#include <adscoin/treasury_value.h>
#include <coins.h>

namespace adscoin {
// Offline integration helper; does not change the closed consensus gate.
// State must be loaded from the candidate parent plus the candidate block's
// validated preceding transitions. No writes, no script bypass.
inline bool CheckTreasurySpend(const uint256& genesis, const CTransaction& tx,
                              const TreasuryProposalState& state,
                              const CBlockIndex& parent,
                              const llmq::CQuorumBlockProcessor& processor,
                              const CCoinsViewCache& view)
{
    if (parent.nHeight < 0) return false;
    const auto height = static_cast<uint32_t>(parent.nHeight) + 1;
    const auto auth = DecodeTreasuryAuthorization(tx);
    if (!auth || !state.Approved(height) ||
        !MatchesTreasuryProposal(genesis, state.proposal, *auth, tx, height)) return false;
    if (!CheckTreasuryValue(tx, *auth, height, [&](const COutPoint& outpoint)
            -> std::optional<TreasuryCoinFacts> {
        const auto& coin = view.AccessCoin(outpoint);
        if (coin.IsSpent()) return std::nullopt;
        return TreasuryCoinFacts{coin.out, coin.nHeight, coin.IsCoinBase()};
    })) return false;
    const auto key = ResolveTreasuryQuorumKey(processor, parent, *auth, height);
    return key && VerifyTreasuryAuthorizationSignature(genesis, tx, *auth, height, *key);
}
}
#endif
