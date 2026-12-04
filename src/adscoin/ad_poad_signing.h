// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#ifndef ADSCOIN_AD_POAD_SIGNING_H
#define ADSCOIN_AD_POAD_SIGNING_H
#include <adscoin/ad_poad_batch.h>
#include <iterator>

namespace adscoin {
// In-memory collection only. A certificate does not authorize payment
// without the confirmed award, reservation and claim checks.
class AdPoADSigningPool {
    struct Pending {
        AdPoADBatch batch;
        std::vector<AdDeliveryEvent> events;
        AdQuorum quorum;
        std::map<uint8_t, AdQuorumSignature> votes;
    };
    std::map<uint256, Pending> pending;
    uint256 tip;
    static constexpr size_t MAX_PENDING = 256;
public:
    // Disk records contain signed data only; never trust a stored quorum.
    struct SavedBatch {
        AdPoADBatch batch;
        std::vector<AdDeliveryEvent> events;
        std::vector<AdQuorumSignature> votes;
        SERIALIZE_METHODS(SavedBatch, obj) {
            READWRITE(obj.batch, LIMITED_VECTOR(obj.events, 256),
                      LIMITED_VECTOR(obj.votes, AD_QUORUM_SIZE));
        }
    };
    struct Snapshot {
        uint8_t version{1};
        uint256 genesis;
        std::vector<SavedBatch> batches;
        SERIALIZE_METHODS(Snapshot, obj) {
            READWRITE(obj.version, obj.genesis, LIMITED_VECTOR(obj.batches, MAX_PENDING));
        }
    };
    [[nodiscard]] Snapshot Save(const uint256& genesis) const {
        Snapshot result;
        result.genesis = genesis;
        for (const auto& [digest, entry] : pending) {
            SavedBatch saved{entry.batch, entry.events, {}};
            for (const auto& [index, vote] : entry.votes) saved.votes.push_back(vote);
            result.batches.push_back(std::move(saved));
        }
        return result;
    }
    // Restore only against the current chain, not the tip at save time.
    // Invalid records are discarded; database exceptions leave this pool intact.
    template <typename Validator>
    [[nodiscard]] bool Restore(const uint256& genesis, const uint256& next,
                               const Snapshot& saved, Validator&& validate) {
        if (genesis.IsNull() || next.IsNull() || saved.version != 1 ||
            saved.genesis != genesis || saved.batches.size() > MAX_PENDING) return false;
        AdPoADSigningPool trial;
        trial.ResetTip(next);
        for (const auto& entry : saved.batches) {
            if (!entry.batch.ValidShape() || entry.events.size() != entry.batch.count ||
                entry.events.size() > 256 || entry.votes.empty() ||
                entry.votes.size() > AD_QUORUM_SIZE) continue;
            const auto quorum = validate(entry.batch, entry.events);
            if (!quorum) continue;
            for (const auto& vote : entry.votes) {
                (void)trial.Accept(genesis, entry.batch, *quorum, vote, entry.events);
            }
        }
        pending.swap(trial.pending);
        tip = next;
        return true;
    }
    void ResetTip(const uint256& next) {
        if (tip == next) return;
        pending.clear();
        tip = next;
    }
    // Retain votes only after rechecking the full proposal at the new tip.
    template <typename Validator>
    void RevalidateTip(const uint256& next, Validator&& validate) {
        if (tip == next) return;
        if (next.IsNull()) { ResetTip(next); return; }
        auto trial = pending;
        for (auto it = trial.begin(); it != trial.end();) {
            const auto quorum = validate(it->second.batch, it->second.events);
            bool same = quorum && quorum->anchor == it->second.quorum.anchor &&
                quorum->assignment == it->second.quorum.assignment &&
                quorum->anchor_height == it->second.quorum.anchor_height;
            if (same) {
                for (size_t i = 0; i < AD_QUORUM_SIZE; ++i) {
                    const auto& a = quorum->members[i];
                    const auto& b = it->second.quorum.members[i];
                    if (a.id != b.id || a.operator_key != b.operator_key || a.sequence != b.sequence) {
                        same = false;
                        break;
                    }
                }
            }
            if (!same) it = trial.erase(it);
            else ++it;
        }
        pending.swap(trial);
        tip = next;
    }
    [[nodiscard]] bool IsAtTip(const uint256& expected) const { return tip == expected; }
    // Caller reconstructs the quorum from chain state and authenticates
    // all receipts before admitting a batch.
    [[nodiscard]] bool Accept(const uint256& genesis, const AdPoADBatch& batch,
        const AdQuorum& quorum, const AdQuorumSignature& vote,
        const std::vector<AdDeliveryEvent>& events) {
        if (tip.IsNull() || genesis.IsNull() || !batch.ValidShape() ||
            batch.anchor != quorum.anchor || batch.anchor_height != quorum.anchor_height ||
            batch.Assignment(genesis) != quorum.assignment ||
            vote.member_index >= AD_QUORUM_SIZE || events.size() != batch.count || events.size() > 256) return false;
        const auto digest = batch.Commitment(genesis);
        const auto& member = quorum.members[vote.member_index];
        const AdVerifierSlot slot{quorum.anchor, quorum.assignment, member.id,
            quorum.anchor_height, member.sequence};
        if (!VerifyAdVerifierDecision(genesis, slot,
            AdVerifierDecision{digest, vote.signature}, member.operator_key)) return false;
        auto it = pending.find(digest);
        if (it == pending.end()) {
            if (pending.size() >= MAX_PENDING) return false;
            it = pending.emplace(digest, Pending{batch, events, quorum, {}}).first;
        }
        for (size_t i = 0; i < AD_QUORUM_SIZE; ++i) {
            const auto& a = it->second.quorum.members[i];
            const auto& b = quorum.members[i];
            if (a.id != b.id || a.operator_key != b.operator_key || a.sequence != b.sequence)
                return false;
        }
        return it->second.votes.emplace(vote.member_index, vote).second;
    }
    // Admit a fully authenticated certificate atomically, even if individual
    // votes were never received. Caller validates every receipt first.
    [[nodiscard]] bool AcceptCertificate(const uint256& genesis, const AdPoADBatch& batch,
        const AdQuorum& quorum, const AdQuorumCertificate& cert,
        const std::vector<AdDeliveryEvent>& events) {
        if (tip.IsNull() || genesis.IsNull() || !batch.ValidShape() || events.size() != batch.count ||
            events.size() > 256 || batch.anchor != quorum.anchor ||
            batch.anchor_height != quorum.anchor_height || batch.Assignment(genesis) != quorum.assignment ||
            cert.commitment != batch.Commitment(genesis) ||
            !VerifyAdQuorumCertificate(genesis, quorum, cert)) return false;
        auto it = pending.find(cert.commitment);
        if (it != pending.end() && it->second.votes.size() >= AD_QUORUM_THRESHOLD) return false;
        // A fully verified certificate must not be starved by a pool of
        // incomplete proposals. Never evict an already certified batch.
        auto victim = pending.end();
        if (it == pending.end() && pending.size() >= MAX_PENDING) {
            for (auto candidate = pending.begin(); candidate != pending.end(); ++candidate) {
                if (candidate->second.votes.size() >= AD_QUORUM_THRESHOLD) continue;
                if (victim == pending.end() ||
                    candidate->second.votes.size() < victim->second.votes.size()) {
                    victim = candidate;
                }
            }
            if (victim == pending.end()) return false;
        }
        Pending entry{batch, events, quorum, {}};
        for (const auto& vote : cert.signatures) entry.votes.emplace(vote.member_index, vote);
        pending.insert_or_assign(cert.commitment, std::move(entry));
        if (victim != pending.end()) pending.erase(victim);
        return true;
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
    // Enumerate commitments without copying potentially large receipt vectors.
    [[nodiscard]] std::vector<uint256> CertifiedCommitments(const uint256& genesis,
        const std::optional<uint256>& after, size_t limit) const {
        std::vector<uint256> result;
        if (tip.IsNull() || !limit) return result;
        for (auto it = after ? pending.upper_bound(*after) : pending.begin();
             it != pending.end() && result.size() < limit; ++it) {
            if (it->second.votes.size() >= AD_QUORUM_THRESHOLD &&
                Complete(genesis, it->first)) result.push_back(it->first);
        }
        return result;
    }
    // Compare only authenticated decisions for the identical historical
    // slot. Different epochs or operator revisions are not equivocation.
    [[nodiscard]] std::vector<AdEquivocationProof> Conflicts(
        const uint256& genesis, const AdPoADBatch& batch, const AdQuorum& quorum,
        const AdQuorumSignature& vote) const {
        std::vector<AdEquivocationProof> result;
        if (vote.member_index >= AD_QUORUM_SIZE || !batch.ValidShape() ||
            batch.anchor != quorum.anchor || batch.anchor_height != quorum.anchor_height ||
            batch.Assignment(genesis) != quorum.assignment) return result;
        const auto& member = quorum.members[vote.member_index];
        const AdVerifierSlot slot{quorum.anchor, quorum.assignment, member.id,
            quorum.anchor_height, member.sequence};
        const AdVerifierDecision current{batch.Commitment(genesis), vote.signature};
        if (!VerifyAdVerifierDecision(genesis, slot, current, member.operator_key)) return result;
        for (const auto& [id, entry] : pending) {
            if (id == current.commitment || entry.quorum.anchor != slot.anchor ||
                entry.quorum.anchor_height != slot.anchor_height ||
                entry.quorum.assignment != slot.assignment) continue;
            for (const auto& [index, previous] : entry.votes) {
                const auto& other = entry.quorum.members[index];
                if (other.id != member.id || other.sequence != member.sequence ||
                    other.operator_key != member.operator_key) continue;
                const AdVerifierDecision prior{id, previous.signature};
                if (!VerifyAdVerifierDecision(genesis, slot, prior, member.operator_key)) continue;
                AdEquivocationProof proof;
                proof.slot = slot;
                proof.context = AdSlashAssignment{1, batch.campaign_id, batch.epoch, batch.sequence};
                proof.first = prior;
                proof.second = current;
                if (proof.second.commitment < proof.first.commitment)
                    std::swap(proof.first, proof.second);
                if (proof.ValidShape()) result.push_back(std::move(proof));
                // One canonical pair is sufficient to demonstrate this offence.
                if (!result.empty()) return result;
            }
        }
        return result;
    }

    // Caller supplies a verified prepare certificate separately. Validate
    // every final signature before changing the pool, preserving old votes.
    bool AcceptFour(const uint256& genesis, const AdPoADBatch& batch,
        const AdQuorum& quorum, const AdQuorumCertificate& cert,
        const AdQuorumSignature& fourth, const std::vector<AdDeliveryEvent>& events) {
        if (tip.IsNull() || !batch.ValidShape() || batch.count != events.size() ||
            events.size() > 256 || batch.anchor != quorum.anchor ||
            batch.anchor_height != quorum.anchor_height || batch.Assignment(genesis) != quorum.assignment ||
            cert.commitment != batch.Commitment(genesis) ||
            !VerifyAdQuorumCertificate(genesis, quorum, cert) ||
            fourth.member_index >= AD_QUORUM_SIZE ||
            fourth.member_index <= cert.signatures.back().member_index) return false;
        const auto& member = quorum.members[fourth.member_index];
        const AdVerifierSlot slot{quorum.anchor, quorum.assignment, member.id,
            quorum.anchor_height, member.sequence};
        if (!VerifyAdVerifierDecision(genesis, slot,
                AdVerifierDecision{cert.commitment, fourth.signature}, member.operator_key)) return false;
        auto it = pending.find(cert.commitment);
        auto victim = pending.end();
        if (it == pending.end() && pending.size() >= MAX_PENDING) {
            for (auto p = pending.begin(); p != pending.end(); ++p) {
                if (p->second.votes.size() >= 4) continue;
                if (victim == pending.end() || p->second.votes.size() < victim->second.votes.size())
                    victim = p;
            }
            if (victim == pending.end()) return false;
        }
        Pending entry{batch, events, quorum, {}};
        if (it != pending.end()) {
            for (size_t i = 0; i < AD_QUORUM_SIZE; ++i) {
                const auto& a = it->second.quorum.members[i];
                const auto& b = quorum.members[i];
                if (a.id != b.id || a.sequence != b.sequence || a.operator_key != b.operator_key)
                    return false;
            }
            entry.votes = it->second.votes;
        }
        for (const auto& vote : cert.signatures) entry.votes.insert_or_assign(vote.member_index, vote);
        entry.votes.insert_or_assign(fourth.member_index, fourth);
        pending.insert_or_assign(cert.commitment, std::move(entry));
        if (victim != pending.end()) pending.erase(victim);
        return true;
    }

    [[nodiscard]] const AdQuorum* Quorum(const uint256& commitment) const {
        const auto it = pending.find(commitment);
        return it == pending.end() ? nullptr : &it->second.quorum;
    }
    [[nodiscard]] std::optional<AdQuorumSignature> FourthVote(const uint256& commitment) const {
        const auto it = pending.find(commitment);
        if (it == pending.end() || it->second.votes.size() < 4) return std::nullopt;
        return std::next(it->second.votes.begin(), 3)->second;
    }
    [[nodiscard]] std::vector<uint256> FourVoteCommitments(const std::optional<uint256>& after) const {
        std::vector<uint256> result;
        for (auto it = after ? pending.upper_bound(*after) : pending.begin(); it != pending.end(); ++it)
            if (it->second.votes.size() >= 4) result.push_back(it->first);
        return result;
    }
    [[nodiscard]] size_t VoteCount(const uint256& commitment) const {
        const auto it = pending.find(commitment);
        return it == pending.end() ? 0 : it->second.votes.size();
    }

    [[nodiscard]] bool HasVote(const uint256& commitment, uint8_t member) const {
        const auto it = pending.find(commitment);
        return it != pending.end() && it->second.votes.count(member) != 0;
    }

    [[nodiscard]] bool HasCertifiedSequence(const uint256& campaign, uint32_t sequence) const {
        for (const auto& [id, entry] : pending) {
            if (entry.batch.campaign_id == campaign && entry.batch.sequence == sequence &&
                entry.votes.size() >= AD_QUORUM_THRESHOLD) return true;
        }
        return false;
    }

    // Retrieve one incomplete batch's next authenticated vote without
    // copying its receipt vector until the relay selects this commitment.
    [[nodiscard]] std::optional<AdQuorumSignature> NextVote(
        const uint256& commitment, const std::optional<uint8_t>& after) const {
        const auto it = pending.find(commitment);
        if (it == pending.end()) return std::nullopt;
        const auto& votes = it->second.votes;
        const auto vote = after ? votes.upper_bound(*after) : votes.begin();
        if (vote == votes.end()) return std::nullopt;
        return vote->second;
    }

    [[nodiscard]] const AdPoADBatch* Batch(const uint256& commitment) const {
        const auto it = pending.find(commitment);
        return it == pending.end() ? nullptr : &it->second.batch;
    }
    [[nodiscard]] const std::vector<AdDeliveryEvent>* Events(const uint256& commitment) const {
        const auto it = pending.find(commitment);
        return it == pending.end() ? nullptr : &it->second.events;
    }
    void Erase(const uint256& commitment) { pending.erase(commitment); }
};
}
#endif
