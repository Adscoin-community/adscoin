// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#ifndef ADSCOIN_TREASURY_STATE_H
#define ADSCOIN_TREASURY_STATE_H

#include <adscoin/treasury_crypto.h>
#include <map>
#include <optional>
#include <limits>

namespace adscoin {
// Offline state machine. Snapshot and quorum keys MUST be obtained from
// the candidate parent branch by the future consensus integration.
struct TreasuryElectorate {
    uint32_t height{0};
    uint256 block_hash;
    std::map<uint256, CBLSPublicKey> operators;
};

struct TreasuryProposalState {
    TreasuryProposal proposal;
    uint256 snapshot_hash;
    uint32_t eligible{0};
    std::map<uint256, uint8_t> votes;
    uint32_t executed_height{0};

    SERIALIZE_METHODS(TreasuryProposalState, obj)
    {
        READWRITE(obj.proposal, obj.snapshot_hash, obj.eligible, obj.votes, obj.executed_height);
    }

    [[nodiscard]] bool Approved(uint32_t height) const
    {
        if (height <= proposal.vote_end_height || height > proposal.expiry_height ||
            executed_height != 0 || votes.size() > eligible) return false;
        uint32_t yes = 0, no = 0;
        for (const auto& [id, vote] : votes) {
            if (id.IsNull() || vote > 1) return false;
            vote ? ++yes : ++no;
        }
        return TreasuryApproved(eligible, yes, no);
    }
};

// Full prior record per modified proposal: deliberately simple offline undo
// representation. Persistence must apply state and undo atomically.
struct TreasuryUndo {
    uint256 proposal_id;
    std::optional<TreasuryProposalState> previous;
};

class TreasuryState {
    std::map<uint256, TreasuryProposalState> records;

public:
    [[nodiscard]] const TreasuryProposalState* Find(const uint256& id) const
    {
        const auto it = records.find(id);
        return it == records.end() ? nullptr : &it->second;
    }

    [[nodiscard]] std::optional<TreasuryUndo> Register(const uint256& genesis,
        const TreasuryProposal& proposal, const TreasuryElectorate& electorate,
        uint32_t height)
    {
        if (!proposal.ValidShape() || electorate.block_hash.IsNull() ||
            electorate.height != proposal.snapshot_height ||
            height <= electorate.height || height >= proposal.vote_end_height ||
            electorate.operators.size() < 25 ||
            electorate.operators.size() > std::numeric_limits<uint32_t>::max()) return std::nullopt;
        for (const auto& [id, key] : electorate.operators)
            if (id.IsNull() || !key.IsValid()) return std::nullopt;
        const auto id = proposal.Id(genesis);
        if (records.contains(id)) return std::nullopt;
        records.emplace(id, TreasuryProposalState{proposal, electorate.block_hash,
            static_cast<uint32_t>(electorate.operators.size()), {}, 0});
        return TreasuryUndo{id, std::nullopt};
    }

    [[nodiscard]] std::optional<TreasuryUndo> Vote(const uint256& genesis,
        const TreasuryVote& vote, const TreasuryElectorate& electorate, uint32_t height)
    {
        auto it = records.find(vote.proposal_id);
        if (it == records.end()) return std::nullopt;
        auto& state = it->second;
        if (state.executed_height || height <= state.proposal.snapshot_height ||
            height > state.proposal.vote_end_height ||
            electorate.height != state.proposal.snapshot_height ||
            electorate.block_hash != state.snapshot_hash ||
            vote.snapshot_hash != state.snapshot_hash ||
            electorate.operators.size() != state.eligible ||
            state.votes.contains(vote.voter_protx_hash)) return std::nullopt;
        const auto key = electorate.operators.find(vote.voter_protx_hash);
        if (key == electorate.operators.end() ||
            !VerifyTreasuryVoteSignature(genesis, vote, key->second)) return std::nullopt;
        TreasuryUndo undo{vote.proposal_id, state};
        state.votes.emplace(vote.voter_protx_hash, vote.approve);
        return undo;
    }

    // Call only AFTER all UTXO conservation and committed quorum authorization
    // checks succeed. This does not perform those checks or authorize spending.
    [[nodiscard]] std::optional<TreasuryUndo> RecordVerifiedExecution(
        const uint256& genesis, const TreasuryAuthorization& auth,
        const CTransaction& tx, uint32_t height)
    {
        auto it = records.find(auth.proposal_id);
        if (it == records.end() || !it->second.Approved(height) ||
            !MatchesTreasuryProposal(genesis, it->second.proposal, auth, tx, height))
            return std::nullopt;
        TreasuryUndo undo{auth.proposal_id, it->second};
        it->second.executed_height = height;
        return undo;
    }

    // Apply in reverse transition order to a discarded candidate or disconnected block.
    void Undo(const TreasuryUndo& undo)
    {
        if (undo.previous) records.insert_or_assign(undo.proposal_id, *undo.previous);
        else records.erase(undo.proposal_id);
    }
};
}
#endif
