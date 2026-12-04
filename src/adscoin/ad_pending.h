// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#ifndef ADSCOIN_AD_PENDING_H
#define ADSCOIN_AD_PENDING_H
#include <adscoin/ad_consensus_policy.h>

namespace adscoin {
// A disposable, ordered projection of confirmed state. Never stages DB
// writes. Callers must hold cs_main and any relevant mempool lock.
// Pending advertising inputs must be confirmed and mutually disjoint.
class AdPendingView {
    const uint256 genesis;
    AdChainState db;
    std::optional<AdDispatchPolicy> policy;
    std::unique_ptr<AdChainState::Candidate> candidate;
    const CCoinsViewCache& confirmed;
    std::set<COutPoint> spent;
    bool failed{false};
public:
    AdPendingView(CEvoDB& database, const Consensus::Params& params,
                  const CBlockIndex& parent, const CCoinsViewCache& coins)
        : genesis(params.hashGenesisBlock), db(database, genesis),
          policy(BuildAdConsensusPolicy(params, parent)), confirmed(coins) {
        if (policy && db.IsAtTip(parent.GetBlockHash()))
            candidate = db.Begin(parent);
    }
    [[nodiscard]] bool Ready() const { return candidate && !failed; }
    [[nodiscard]] bool Apply(const CTransaction& tx) {
        if (!Ready() || !IsAdTransaction(tx) || tx.IsCoinBase()) return false;
        // Poison the projection on failure. A caller can rebuild from its
        // accepted prefix instead of relying on partial transition rollback.
        failed = true;
        for (const auto& in : tx.vin) {
            if (in.prevout.IsNull() || confirmed.AccessCoin(in.prevout).IsSpent() ||
                !spent.insert(in.prevout).second) return false;
        }
        if (!ProcessAdTransaction(*candidate, tx, confirmed, genesis, *policy)) return false;
        failed = false;
        return true;
    }
};
}
#endif
