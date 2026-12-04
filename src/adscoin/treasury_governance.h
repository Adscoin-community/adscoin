// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#ifndef ADSCOIN_TREASURY_GOVERNANCE_H
#define ADSCOIN_TREASURY_GOVERNANCE_H

#include <adscoin/treasury.h>
#include <adscoin/treasury_auth.h>
#include <hash.h>
#include <serialize.h>
#include <string_view>
#include <ios>

namespace adscoin {
// Draft wire structures. No proposal or vote is accepted by consensus yet.
// One proposal authorizes one ordered payout vector and an explicit fee cap.
struct TreasuryProposal {
    uint8_t version{1};
    uint256 nonce;
    uint256 description_hash;
    uint32_t snapshot_height{0};
    uint32_t vote_end_height{0};
    uint32_t expiry_height{0};
    CAmount max_fee{0};
    static constexpr size_t MAX_PAYOUTS = 128;
    std::vector<CTxOut> payouts;

    SERIALIZE_METHODS(TreasuryProposal, obj)
    {
        READWRITE(obj.version, obj.nonce, obj.description_hash, obj.snapshot_height,
                  obj.vote_end_height, obj.expiry_height, obj.max_fee);
        // Reject excessive vector counts before allocation. Wire encoding is
        // unchanged: CompactSize count followed by serialized CTxOut items.
        uint64_t count{0};
        SER_WRITE(obj, count = obj.payouts.size());
        READWRITE(COMPACTSIZE(count));
        if (count > MAX_PAYOUTS) throw std::ios_base::failure("Too many treasury payouts");
        SER_READ(obj, obj.payouts.resize(static_cast<size_t>(count)));
        for (auto& output : obj.payouts) READWRITE(output);
    }

    [[nodiscard]] bool ValidShape() const
    {
        if (version != 1 || nonce.IsNull() || description_hash.IsNull() ||
            snapshot_height == 0 || snapshot_height >= vote_end_height ||
            vote_end_height >= expiry_height || !MoneyRange(max_fee) ||
            payouts.empty() || payouts.size() > MAX_PAYOUTS) return false;
        CAmount sum = 0;
        for (const auto& output : payouts) {
            if (output.nValue <= 0 || !MoneyRange(output.nValue) ||
                output.scriptPubKey.empty() || output.scriptPubKey.IsUnspendable() ||
                IsTreasuryScript(output.scriptPubKey) ||
                output.nValue > MAX_MONEY - sum) return false;
            sum += output.nValue;
        }
        return max_fee <= MAX_MONEY - sum;
    }

    [[nodiscard]] uint256 Id(const uint256& genesis) const
    {
        HashWriter h;
        h << std::string_view{"AdsCoin/Treasury/Proposal/v1"} << genesis << *this;
        return h.GetHash();
    }
};

struct TreasuryVote {
    uint8_t version{1};
    uint256 proposal_id;
    uint256 voter_protx_hash;
    uint256 snapshot_hash;
    uint8_t approve{0}; // exactly 0 or 1
    std::array<uint8_t, 96> signature{};

    SERIALIZE_METHODS(TreasuryVote, obj)
    {
        READWRITE(obj.version, obj.proposal_id, obj.voter_protx_hash,
                  obj.snapshot_hash, obj.approve, obj.signature);
    }

    [[nodiscard]] bool ValidShape() const
    {
        return version == 1 && !proposal_id.IsNull() &&
               !voter_protx_hash.IsNull() && !snapshot_hash.IsNull() && approve <= 1;
    }

    [[nodiscard]] uint256 SigningHash(const uint256& genesis) const
    {
        HashWriter h;
        h << std::string_view{"AdsCoin/Treasury/Vote/v1"} << genesis << version
          << proposal_id << voter_protx_hash << snapshot_hash << approve;
        return h.GetHash();
    }
};

// Draft approval policy: >= 2/3 of the entire eligible snapshot, rounded up.
// Count unique eligible voters only. Reject impossible tallies.
inline constexpr bool TreasuryApproved(uint32_t eligible, uint32_t yes, uint32_t no)
{
    return eligible >= 25 && uint64_t{yes} + no <= eligible &&
           uint64_t{yes} * 3 >= uint64_t{eligible} * 2;
}

// The proposal authorizes the exact ordered payouts, followed by optional
// positive treasury change. Input ownership, fee conservation, and proposal
// execution state must be checked independently.
inline bool MatchesTreasuryProposal(const uint256& genesis, const TreasuryProposal& proposal,
                                    const TreasuryAuthorization& auth, const CTransaction& tx,
                                    uint32_t spend_height)
{
    if (!proposal.ValidShape() || !auth.ValidMetadata(spend_height) ||
        !ValidTreasuryInputsShape(tx) || auth.proposal_id != proposal.Id(genesis) ||
        auth.epoch_height < proposal.vote_end_height ||
        auth.expiry_height > proposal.expiry_height || auth.fee > proposal.max_fee ||
        tx.vout.size() < proposal.payouts.size() ||
        tx.vout.size() > proposal.payouts.size() + 1) return false;
    for (size_t i = 0; i < proposal.payouts.size(); ++i) {
        if (tx.vout[i].nValue != proposal.payouts[i].nValue ||
            tx.vout[i].scriptPubKey != proposal.payouts[i].scriptPubKey) return false;
    }
    if (tx.vout.size() != proposal.payouts.size()) {
        const auto& change = tx.vout.back();
        if (!MoneyRange(change.nValue) || change.nValue <= 0 ||
            !IsTreasuryScript(change.scriptPubKey)) return false;
    }
    return true;
}
}
#endif
