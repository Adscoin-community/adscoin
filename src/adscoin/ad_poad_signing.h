// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#ifndef ADSCOIN_AD_POAD_SIGNING_H
#define ADSCOIN_AD_POAD_SIGNING_H
#include <adscoin/ad_poad_batch.h>

namespace adscoin {
// In-memory collection only. A certificate does not authorize payment
// without the confirmed award, reservation and claim checks.
class AdPoADSigningPool {
    struct Pending {
        AdPoADBatch batch;
        AdQuorum quorum;
        std::map<uint8_t, AdQuorumSignature> votes;
    };
    std::map<uint256, Pending> pending;
    uint256 tip;
    static constexpr size_t MAX_PENDING = 256;
public:
    void ResetTip(const uint256& next) {
        if (tip == next) return;
        pending.clear();
        tip = next;
    }
    // Caller reconstructs the quorum from chain state and authenticates
    // all receipts before admitting a batch.
    [[nodiscard]] bool Accept(const uint256& genesis, const AdPoADBatch& batch,
        const AdQuorum& quorum, const AdQuorumSignature& vote) {
        if (tip.IsNull() || genesis.IsNull() || !batch.ValidShape() ||
            batch.anchor != quorum.anchor || batch.anchor_height != quorum.anchor_height ||
            batch.Assignment(genesis) != quorum.assignment ||
            vote.member_index >= AD_QUORUM_SIZE) return false;
        const auto digest = batch.Commitment(genesis);
        const auto& member = quorum.members[vote.member_index];
        const AdVerifierSlot slot{quorum.anchor, quorum.assignment, member.id,
            quorum.anchor_height, member.sequence};
        if (!VerifyAdVerifierDecision(genesis, slot,
            AdVerifierDecision{digest, vote.signature}, member.operator_key)) return false;
        auto it = pending.find(digest);
        if (it == pending.end()) {
            if (pending.size() >= MAX_PENDING) return false;
            it = pending.emplace(digest, Pending{batch, quorum, {}}).first;
        }
        for (size_t i = 0; i < AD_QUORUM_SIZE; ++i) {
            const auto& a = it->second.quorum.members[i];
            const auto& b = quorum.members[i];
            if (a.id != b.id || a.operator_key != b.operator_key || a.sequence != b.sequence)
                return false;
        }
        return it->second.votes.emplace(vote.member_index, vote).second;
    }
    [[nodiscard]] std::optional<AdQuorumCertificate> Complete(const uint256& genesis,
        const uint256& commitment) const {
        const auto it = pending.find(commitment);
        if (it == pending.end() || it->second.votes.size() < AD_QUORUM_THRESHOLD)
            return std::nullopt;
        AdQuorumCertificate cert;
        cert.commitment = commitment;
        size_t index{0};
        for (const auto& [member, vote] : it->second.votes) {
            cert.signatures[index++] = vote;
            if (index == AD_QUORUM_THRESHOLD) break;
        }
        if (!VerifyAdQuorumCertificate(genesis, it->second.quorum, cert)) return std::nullopt;
        return cert;
    }
    void Erase(const uint256& commitment) { pending.erase(commitment); }
};
}
#endif
