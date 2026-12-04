// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#ifndef ADSCOIN_TREASURY_ELECTORATE_H
#define ADSCOIN_TREASURY_ELECTORATE_H
#include <adscoin/treasury_state.h>
#include <chain.h>
#include <evo/deterministicmns.h>
#include <evo/dmnstate.h>
#include <evo/evodb.h>

namespace adscoin {
// Resolve against the candidate parent, never the global active tip.
// Missing historical state must propagate as local-state failure.
inline std::optional<TreasuryElectorate> ResolveTreasuryElectorate(
    CDeterministicMNManager& manager, const CBlockIndex& parent, uint32_t height)
{
    if (height == 0 || parent.nHeight < 0 ||
        height > static_cast<uint32_t>(parent.nHeight)) return std::nullopt;
    const auto* snapshot = parent.GetAncestor(static_cast<int>(height));
    if (!snapshot) return std::nullopt;
    const auto list = manager.GetListForBlock(snapshot);
    if (list.GetHeight() != snapshot->nHeight || list.GetBlockHash() != snapshot->GetBlockHash()) {
        throw EvoDbInconsistencyError("Treasury electorate snapshot mismatch");
    }
    TreasuryElectorate result{height, snapshot->GetBlockHash(), {}};
    bool invalid = false;
    std::set<std::array<uint8_t, CBLSPublicKey::SerSize>> unique_keys;
    list.ForEachMN(true, [&](const CDeterministicMN& mn) {
        const auto& state = *mn.pdmnState;
        if (state.confirmedHash.IsNull()) return;
        const auto key = state.pubKeyOperator.Get();
        if (mn.proTxHash.IsNull() || !key.IsValid() ||
            !unique_keys.insert(key.ToBytes(BLSScheme::Basic)).second ||
            !result.operators.emplace(mn.proTxHash, key).second) invalid = true;
    });
    if (invalid) return std::nullopt;
    return result;
}
}
#endif
