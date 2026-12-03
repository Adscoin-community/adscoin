// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#ifndef ADSCOIN_TREASURY_OVERLAY_H
#define ADSCOIN_TREASURY_OVERLAY_H
#include <adscoin/treasury_state.h>
#include <functional>

namespace adscoin {
// Candidate-local overlay. No persistent writes or UTXO mutations.
// A failed transition does not publish a changed proposal. Discard the
// entire overlay when any other validation step rejects the candidate.
class TreasuryOverlay {
public:
    using Reader = std::function<std::optional<TreasuryProposalState>(const uint256&)>;
private:
    Reader read_parent;
    std::map<uint256, TreasuryProposalState> changes;
public:
    explicit TreasuryOverlay(Reader reader) : read_parent(std::move(reader)) {}

    [[nodiscard]] std::optional<TreasuryProposalState> Read(const uint256& id) const
    {
        const auto it = changes.find(id);
        if (it != changes.end()) return it->second;
        return read_parent(id);
    }

    [[nodiscard]] bool Register(const uint256& genesis, const TreasuryProposal& proposal,
                                const TreasuryElectorate& electorate, uint32_t height)
    {
        if (!proposal.ValidShape()) return false;
        const auto id = proposal.Id(genesis);
        if (Read(id)) return false;
        TreasuryState local;
        if (!local.Register(genesis, proposal, electorate, height)) return false;
        changes.emplace(id, *local.Find(id));
        return true;
    }

    [[nodiscard]] bool Vote(const uint256& genesis, const TreasuryVote& vote,
                            const TreasuryElectorate& electorate, uint32_t height)
    {
        const auto current = Read(vote.proposal_id);
        if (!current || current->proposal.Id(genesis) != vote.proposal_id) return false;
        TreasuryState local;
        local.Undo(TreasuryUndo{vote.proposal_id, current});
        if (!local.Vote(genesis, vote, electorate, height)) return false;
        changes.insert_or_assign(vote.proposal_id, *local.Find(vote.proposal_id));
        return true;
    }

    // The supplied checker must establish full UTXO and mined-quorum
    // authorization using the same candidate parent and transaction.
    template<typename Checker>
    [[nodiscard]] bool Execute(const uint256& genesis, const TreasuryAuthorization& auth,
                               const CTransaction& tx, uint32_t height, Checker&& check)
    {
        const auto current = Read(auth.proposal_id);
        if (!current || !current->Approved(height) ||
            !MatchesTreasuryProposal(genesis, current->proposal, auth, tx, height) ||
            !check(*current, tx)) return false;
        TreasuryState local;
        local.Undo(TreasuryUndo{auth.proposal_id, current});
        if (!local.RecordVerifiedExecution(genesis, auth, tx, height)) return false;
        changes.insert_or_assign(auth.proposal_id, *local.Find(auth.proposal_id));
        return true;
    }

    [[nodiscard]] const std::map<uint256, TreasuryProposalState>& Changes() const { return changes; }
};
}
#endif
