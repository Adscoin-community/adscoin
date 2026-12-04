// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#ifndef ADSCOIN_TREASURY_H
#define ADSCOIN_TREASURY_H
#include <adscoin/subsidy.h>
#include <consensus/params.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <vector>

namespace adscoin {
// Reserved exact script. This is not a standalone authorization script:
// consensus must additionally enforce a governance-authorized spend.
// Until that validation exists, all funding and spending are prohibited.
inline CScript TreasuryScript()
{
    const std::vector<unsigned char> tag{'A','D','S','C','O','I','N','/','T','R','E','A','S','U','R','Y','/','1'};
    return CScript{} << tag << OP_DROP << OP_TRUE;
}
inline bool IsTreasuryScript(const CScript& script)
{
    return script == TreasuryScript();
}
inline bool HasTreasuryOutput(const CTransaction& tx)
{
    for (const auto& output : tx.vout) {
        if (IsTreasuryScript(output.scriptPubKey)) return true;
    }
    return false;
}
// One closed-gate predicate for all admission/replay paths. Activation must
// replace this with explicit height-based consensus rules, not a runtime flag.
inline bool IsTreasuryTransaction(const CTransaction& tx)
{
    return tx.nType == TRANSACTION_ADSCOIN_TREASURY_SPEND ||
           tx.nType == TRANSACTION_ADSCOIN_TREASURY_PROPOSAL ||
           tx.nType == TRANSACTION_ADSCOIN_TREASURY_VOTE;
}
inline bool ViolatesClosedTreasuryGate(const CTransaction& tx)
{
    return IsTreasuryTransaction(tx) || HasTreasuryOutput(tx);
}
// The height policy is defined independently of implementation readiness.
// Do not use it to bypass the closed gate until all validation paths agree.
inline constexpr bool TreasuryScheduledAt(int64_t height, const Consensus::Params& params)
{
    return height > 0 && params.adscoinTreasuryHeight > 0 &&
           params.adscoinTreasuryHeight != std::numeric_limits<int>::max() &&
           height >= params.adscoinTreasuryHeight;
}
// Governance-only phase: proposal/vote transactions pay ordinary UTXO fees.
// Treasury outputs and spends remain forbidden even after this activation.
inline bool IsTreasuryGovernance(const CTransaction& tx)
{
    return tx.nType == TRANSACTION_ADSCOIN_TREASURY_PROPOSAL ||
           tx.nType == TRANSACTION_ADSCOIN_TREASURY_VOTE;
}
inline bool ViolatesTreasuryGovernanceGate(const CTransaction& tx, bool active)
{
    return HasTreasuryOutput(tx) ||
           (IsTreasuryTransaction(tx) && (!active || !IsTreasuryGovernance(tx) ||
                                         !tx.IsSpecialTxVersion() || tx.IsCoinBase()));
}
// Funding and spending activate together, strictly after governance starts.
inline constexpr bool TreasurySpendActiveAt(int64_t height, const Consensus::Params& params)
{
    return TreasuryScheduledAt(height, params) &&
           params.adscoinTreasurySpendHeight > params.adscoinTreasuryHeight &&
           params.adscoinTreasurySpendHeight != std::numeric_limits<int>::max() &&
           height >= params.adscoinTreasurySpendHeight;
}
inline constexpr CAmount TreasuryIssuance(int64_t height, const Consensus::Params& params)
{
    return TreasurySpendActiveAt(height, params) ? SplitSubsidy(height).treasury : 0;
}
inline bool ViolatesTreasuryGate(const CTransaction& tx, int64_t height,
                                 const Consensus::Params& params)
{
    if (!TreasurySpendActiveAt(height, params))
        return ViolatesTreasuryGovernanceGate(tx, TreasuryScheduledAt(height, params));
    if (tx.nType == TRANSACTION_ADSCOIN_TREASURY_SPEND)
        return !tx.IsSpecialTxVersion() || tx.IsCoinBase();
    if (tx.IsCoinBase()) return IsTreasuryTransaction(tx);
    return ViolatesTreasuryGovernanceGate(tx, true);
}
inline bool ValidTreasuryCoinbase(const CTransaction& coinbase, CAmount expected)
{
    size_t count = 0;
    for (const auto& out : coinbase.vout) {
        if (!IsTreasuryScript(out.scriptPubKey)) continue;
        if (++count > 1 || expected <= 0 || out.nValue != expected) return false;
    }
    return count == (expected > 0 ? 1u : 0u);
}
// No minting or retrospective accumulation while the spend gate is closed.
inline constexpr CAmount TreasuryIssuance(int64_t /*height*/) { return 0; }
}
#endif
