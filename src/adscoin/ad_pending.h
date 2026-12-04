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
public:
    AdPendingView(CEvoDB& database, const Consensus::Params& params,
                  const CBlockIndex& parent, const CCoinsViewCache& coins)
        : genesis(params.hashGenesisBlock), db(database, genesis),
          policy(BuildAdConsensusPolicy(params, parent)), confirmed(coins) {
        if (policy && db.IsAtTip(parent.GetBlockHash()))
            candidate = db.Begin(parent);
    }
    [[nodiscard]] bool Ready() const { return bool(candidate); }
    // Admission probes never publish the unaccepted transaction into the
    // cached prefix. The confirmed-state owner remains unchanged.
    [[nodiscard]] bool Probe(const CTransaction& tx) {
        if (!Ready()) return false;
        auto previous = candidate->Fork();
        if (!previous) return false;
        auto previous_spent = spent;
        const bool valid = Apply(tx);
        candidate = std::move(previous);
        spent = std::move(previous_spent);
        return valid;
    }
    // Preserve the cached prefix even if a later action fails or throws.
    [[nodiscard]] bool ProbePackage(const std::vector<CTransactionRef>& actions) {
        if (!Ready()) return false;
        auto previous = candidate->Fork();
        if (!previous) return false;
        auto previous_spent = spent;
        try {
            const bool valid = ApplyPackage(actions);
            candidate = std::move(previous);
            spent = std::move(previous_spent);
            return valid;
        } catch (...) {
            candidate = std::move(previous);
            spent = std::move(previous_spent);
            throw;
        }
    }
    [[nodiscard]] bool ApplyPackage(const std::vector<CTransactionRef>& actions) {
        if (!Ready()) return false;
        auto previous = candidate->Fork();
        if (!previous) return false;
        auto previous_spent = spent;
        for (const auto& tx : actions) {
            if (!tx || !Apply(*tx)) {
                candidate = std::move(previous);
                spent = std::move(previous_spent);
                return false;
            }
        }
        return true;
    }
    [[nodiscard]] bool Apply(const CTransaction& tx) {
        if (!Ready() || !IsAdTransaction(tx) || tx.IsCoinBase()) return false;
        // Validate against a private copy and publish only on success.
        auto trial = candidate->Fork();
        if (!trial) return false;
        std::set<COutPoint> inputs;
        for (const auto& in : tx.vin) {
            if (in.prevout.IsNull() || confirmed.AccessCoin(in.prevout).IsSpent() ||
                spent.count(in.prevout) || !inputs.insert(in.prevout).second) return false;
        }
        if (!ProcessAdTransaction(*trial, tx, confirmed, genesis, *policy)) return false;
        candidate = std::move(trial);
        spent.insert(inputs.begin(), inputs.end());
        return true;
    }
};
}
#endif
