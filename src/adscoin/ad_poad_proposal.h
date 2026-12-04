// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#ifndef ADSCOIN_AD_POAD_PROPOSAL_H
#define ADSCOIN_AD_POAD_PROPOSAL_H
#include <adscoin/ad_consensus_policy.h>
#include <adscoin/ad_poad_signing.h>
#include <adscoin/ad_poad_round.h>
#include <crypto/ed25519_verify.h>
#include <tuple>

namespace adscoin {
struct AdPoADProposal {
    uint8_t version{1};
    AdPoADBatch batch;
    std::vector<AdDeliveryEvent> events;
    static constexpr size_t MAX_WIRE_BYTES = 256 + AdSettlement::MAX_EVENTS * 330;
    SERIALIZE_METHODS(AdPoADProposal, obj) {
        READWRITE(obj.version, obj.batch, LIMITED_VECTOR(obj.events, AdSettlement::MAX_EVENTS));
    }
    [[nodiscard]] bool ValidShape() const {
        return version == 1 && batch.ValidShape() && events.size() == batch.count &&
            events.size() <= AdSettlement::MAX_EVENTS;
    }
};
struct AdPoADVoteMessage {
    uint8_t version{1};
    AdPoADProposal proposal;
    AdQuorumSignature vote;
    static constexpr size_t MAX_WIRE_BYTES = AdPoADProposal::MAX_WIRE_BYTES + 67;
    SERIALIZE_METHODS(AdPoADVoteMessage, obj) {
        READWRITE(obj.version, obj.proposal, obj.vote);
    }
    [[nodiscard]] bool ValidShape() const {
        return version == 1 && proposal.ValidShape() && vote.member_index < AD_QUORUM_SIZE;
    }
};

struct AdPoADPrepareMessage {
    AdPoADProposal proposal;
    AdPoADPrepare prepare;
    static constexpr size_t MAX_WIRE_BYTES = AdPoADProposal::MAX_WIRE_BYTES + 103;
    SERIALIZE_METHODS(AdPoADPrepareMessage, obj) {
        READWRITE(obj.proposal, obj.prepare);
    }
    [[nodiscard]] bool ValidShape() const {
        return proposal.ValidShape() && prepare.version == 1 &&
            !prepare.commitment.IsNull() && prepare.vote.member_index < AD_QUORUM_SIZE;
    }
};

// Local work item carrying the authenticated prepare quorum into the
// wallet. Not a settlement certificate and not a new consensus wire type.
struct AdPoADPreparedProposal {
    AdPoADProposal proposal;
    AdPoADPrepareCertificate certificate;
    static constexpr size_t MAX_WIRE_BYTES = AdPoADProposal::MAX_WIRE_BYTES +
        1 + 4 + 32 + AD_POAD_PREPARE_THRESHOLD * 66;
    SERIALIZE_METHODS(AdPoADPreparedProposal, obj) {
        READWRITE(obj.proposal, obj.certificate);
    }
    [[nodiscard]] bool ValidShape() const {
        return proposal.ValidShape() && certificate.version == 1 && !certificate.commitment.IsNull();
    }
};

struct AdPoADViewMessage {
    AdPoADProposal proposal;
    AdPoADViewChange change;
    std::vector<AdPoADPrepareCertificate> locks;
    static constexpr size_t MAX_WIRE_BYTES = AdPoADProposal::MAX_WIRE_BYTES + 512;
    SERIALIZE_METHODS(AdPoADViewMessage, obj) {
        READWRITE(obj.proposal, obj.change, LIMITED_VECTOR(obj.locks, 1));
    }
    bool ValidShape() const {
        return proposal.ValidShape() && change.version == 1 && change.next_round > 0 &&
            locks.size() == (change.locked.IsNull() ? 0 : 1);
    }
};

class AdPoADViewPool {
    using Key = std::tuple<uint256, uint256, uint32_t>;
    struct Entry {
        AdPoADProposal proposal;
        std::map<uint8_t, AdPoADViewMessage> votes;
    };
    std::map<Key, Entry> entries;
public:
    bool Accept(const uint256& genesis, const AdQuorum& quorum, const AdPoADViewMessage& message) {
        const auto& batch = message.proposal.batch;
        const auto& change = message.change;
        if (!message.ValidShape() || batch.anchor != quorum.anchor ||
            batch.anchor_height != quorum.anchor_height || batch.Assignment(genesis) != quorum.assignment ||
            !VerifyAdPoADViewChange(genesis, quorum, change)) return false;
        if (!message.locks.empty()) {
            const auto& lock = message.locks.front();
            if (lock.round != change.locked_round || lock.commitment != change.locked ||
                !VerifyAdPoADPrepareCertificate(genesis, quorum, lock)) return false;
        }
        const Key key{quorum.anchor, quorum.assignment, change.next_round};
        auto it = entries.find(key);
        if (it == entries.end()) {
            if (entries.size() >= 256) return false;
            it = entries.emplace(key, Entry{message.proposal, {}}).first;
        }
        return it->second.votes.emplace(change.vote.member_index, message).second;
    }
    std::optional<AdPoADViewCertificate> Complete(const uint256& genesis, const AdQuorum& quorum,
        uint32_t next_round) const {
        const auto it = entries.find({quorum.anchor, quorum.assignment, next_round});
        if (it == entries.end() || it->second.votes.size() < AD_POAD_PREPARE_THRESHOLD)
            return std::nullopt;
        // Five members permit at most five distinct four-vote subsets.
        // Do not let an incompatible extra vote hide a valid certificate.
        for (uint8_t omitted = 0; omitted <= AD_QUORUM_SIZE; ++omitted) {
            AdPoADViewCertificate cert;
            cert.next_round = next_round;
            std::map<std::pair<uint32_t, uint256>, AdPoADPrepareCertificate> locks;
            size_t n{0};
            for (const auto& [index, message] : it->second.votes) {
                if (index == omitted) continue;
                cert.changes[n++] = message.change;
                for (const auto& lock : message.locks)
                    locks.try_emplace(std::make_pair(lock.round, lock.commitment), lock);
                if (n == cert.changes.size()) break;
            }
            if (n != cert.changes.size()) continue;
            for (const auto& [key, lock] : locks) cert.locks.push_back(lock);
            if (VerifyAdPoADViewCertificate(genesis, quorum, cert)) return cert;
        }
        return std::nullopt;
    }
    std::optional<AdPoADViewCertificate> Latest(const uint256& genesis, const AdQuorum& quorum) const {
        auto it = entries.upper_bound({quorum.anchor, quorum.assignment,
            std::numeric_limits<uint32_t>::max()});
        while (it != entries.begin()) {
            --it;
            if (std::get<0>(it->first) != quorum.anchor ||
                std::get<1>(it->first) != quorum.assignment) break;
            const auto certificate = Complete(genesis, quorum, std::get<2>(it->first));
            if (certificate) return certificate;
        }
        return std::nullopt;
    }
    // Admit a full verified view certificate without depending on earlier
    // individual messages. Preserve existing entries on failure.
    bool AcceptCertificate(const uint256& genesis, const AdQuorum& quorum,
        const AdPoADProposal& proposal, const AdPoADViewCertificate& cert) {
        if (!proposal.ValidShape() || proposal.batch.anchor != quorum.anchor ||
            proposal.batch.anchor_height != quorum.anchor_height ||
            proposal.batch.Assignment(genesis) != quorum.assignment ||
            !VerifyAdPoADViewCertificate(genesis, quorum, cert)) return false;
        const Key key{quorum.anchor, quorum.assignment, cert.next_round};
        auto existing = entries.find(key);
        auto victim = entries.end();
        if (existing == entries.end() && entries.size() >= 256) {
            for (auto it = entries.begin(); it != entries.end(); ++it) {
                if (it->second.votes.size() >= AD_POAD_PREPARE_THRESHOLD) continue;
                if (victim == entries.end() || it->second.votes.size() < victim->second.votes.size())
                    victim = it;
            }
            if (victim == entries.end()) return false;
        }
        Entry entry{proposal, {}};
        if (existing != entries.end()) entry = existing->second;
        for (const auto& change : cert.changes) {
            AdPoADViewMessage message;
            message.proposal = proposal;
            message.change = change;
            if (!change.locked.IsNull()) {
                const auto lock = std::find_if(cert.locks.begin(), cert.locks.end(), [&](const auto& p) {
                    return p.round == change.locked_round && p.commitment == change.locked;
                });
                if (lock == cert.locks.end()) return false;
                message.locks.push_back(*lock);
            }
            entry.votes.insert_or_assign(change.vote.member_index, std::move(message));
        }
        entries.insert_or_assign(key, std::move(entry));
        if (victim != entries.end()) entries.erase(victim);
        return true;
    }
    template <typename Validator>
    void Revalidate(const uint256& genesis, Validator&& validate) {
        AdPoADViewPool trial;
        for (const auto& [key, entry] : entries)
            for (const auto& [index, message] : entry.votes) {
                const auto quorum = validate(message.proposal.batch, message.proposal.events);
                if (quorum) (void)trial.Accept(genesis, *quorum, message);
            }
        entries.swap(trial.entries);
    }
    using RelayCursor = std::tuple<uint256, uint256, uint32_t, uint8_t>;
    std::vector<AdPoADViewMessage> Save() const {
        std::vector<AdPoADViewMessage> saved;
        for (const auto& [key, entry] : entries)
            for (const auto& [index, message] : entry.votes) saved.push_back(message);
        return saved;
    }
    template <typename Validator>
    void Restore(const uint256& genesis, const std::vector<AdPoADViewMessage>& saved, Validator&& validate) {
        if (saved.size() > 256 * AD_QUORUM_SIZE) return;
        AdPoADViewPool trial;
        for (const auto& message : saved) {
            const auto quorum = validate(message.proposal.batch, message.proposal.events);
            if (quorum) (void)trial.Accept(genesis, *quorum, message);
        }
        entries.swap(trial.entries);
    }
    std::optional<std::pair<RelayCursor, AdPoADViewMessage>> Next(
        const std::optional<RelayCursor>& after) const {
        auto it = after ? entries.lower_bound({std::get<0>(*after), std::get<1>(*after),
            std::get<2>(*after)}) : entries.begin();
        for (; it != entries.end(); ++it) {
            const auto& [anchor, assignment, round] = it->first;
            const bool same = after && anchor == std::get<0>(*after) &&
                assignment == std::get<1>(*after) && round == std::get<2>(*after);
            const auto vote = same ? it->second.votes.upper_bound(std::get<3>(*after)) : it->second.votes.begin();
            if (vote != it->second.votes.end())
                return std::make_pair(RelayCursor{anchor, assignment, round, vote->first}, vote->second);
        }
        return std::nullopt;
    }
    void Clear() { entries.clear(); }
};

class AdPoADPreparePool {
    using Key = std::pair<uint256, uint32_t>;
    struct Entry {
        AdPoADProposal proposal;
        std::map<uint8_t, AdQuorumSignature> votes;
    };
    std::map<Key, Entry> entries;
public:
    bool Accept(const uint256& genesis, const AdQuorum& quorum, const AdPoADPrepareMessage& message) {
        if (!message.ValidShape() || message.prepare.commitment != message.proposal.batch.Commitment(genesis) ||
            quorum.anchor != message.proposal.batch.anchor ||
            quorum.anchor_height != message.proposal.batch.anchor_height ||
            quorum.assignment != message.proposal.batch.Assignment(genesis) ||
            !VerifyAdPoADPrepare(genesis, quorum, message.prepare)) return false;
        const Key key{message.prepare.commitment, message.prepare.round};
        auto it = entries.find(key);
        if (it == entries.end()) {
            if (entries.size() >= 256) return false;
            it = entries.emplace(key, Entry{message.proposal, {}}).first;
        }
        return it->second.votes.emplace(message.prepare.vote.member_index, message.prepare.vote).second;
    }
    std::optional<AdEquivocationProof> Conflicts(const uint256& genesis, const AdQuorum& quorum,
        const AdPoADPrepareMessage& message) const {
        const auto& batch = message.proposal.batch;
        const auto& prepare = message.prepare;
        if (!message.ValidShape() || prepare.commitment != batch.Commitment(genesis) ||
            batch.anchor != quorum.anchor || batch.anchor_height != quorum.anchor_height ||
            batch.Assignment(genesis) != quorum.assignment ||
            !VerifyAdPoADPrepare(genesis, quorum, prepare)) return std::nullopt;
        const auto& member = quorum.members[prepare.vote.member_index];
        for (const auto& [key, entry] : entries) {
            if (key.first == prepare.commitment || key.second != prepare.round ||
                entry.proposal.batch.anchor != quorum.anchor ||
                entry.proposal.batch.anchor_height != quorum.anchor_height ||
                entry.proposal.batch.Assignment(genesis) != quorum.assignment) continue;
            const auto prior = entry.votes.find(prepare.vote.member_index);
            if (prior == entry.votes.end() || !VerifyAdPoADPrepare(genesis, quorum,
                AdPoADPrepare{1, key.second, key.first, prior->second})) continue;
            AdEquivocationProof proof;
            proof.version = 4;
            proof.round = prepare.round;
            proof.slot = {quorum.anchor, quorum.assignment, member.id, quorum.anchor_height, member.sequence};
            proof.context = {1, batch.campaign_id, batch.epoch, batch.sequence};
            proof.first = {key.first, prior->second.signature};
            proof.second = {prepare.commitment, prepare.vote.signature};
            if (proof.second.commitment < proof.first.commitment) std::swap(proof.first, proof.second);
            if (proof.ValidShape()) return proof;
        }
        return std::nullopt;
    }
    bool AcceptCertificate(const uint256& genesis, const AdQuorum& quorum,
        const AdPoADProposal& proposal, const AdPoADPrepareCertificate& cert) {
        if (!proposal.ValidShape() || cert.commitment != proposal.batch.Commitment(genesis) ||
            quorum.anchor != proposal.batch.anchor || quorum.anchor_height != proposal.batch.anchor_height ||
            quorum.assignment != proposal.batch.Assignment(genesis) ||
            !VerifyAdPoADPrepareCertificate(genesis, quorum, cert)) return false;
        const Key key{cert.commitment, cert.round};
        auto it = entries.find(key);
        auto victim = entries.end();
        if (it == entries.end() && entries.size() >= 256) {
            for (auto p = entries.begin(); p != entries.end(); ++p) {
                if (p->second.votes.size() >= AD_POAD_PREPARE_THRESHOLD) continue;
                if (victim == entries.end() || p->second.votes.size() < victim->second.votes.size())
                    victim = p;
            }
            if (victim == entries.end()) return false;
        }
        Entry entry{proposal, {}};
        if (it != entries.end()) {
            for (const auto& [index, vote] : it->second.votes) {
                if (VerifyAdPoADPrepare(genesis, quorum, AdPoADPrepare{1, cert.round, cert.commitment, vote}))
                    entry.votes.emplace(index, vote);
            }
        }
        for (const auto& vote : cert.signatures) entry.votes.insert_or_assign(vote.member_index, vote);
        entries.insert_or_assign(key, std::move(entry));
        if (victim != entries.end()) entries.erase(victim);
        return true;
    }
    std::optional<AdPoADPrepareCertificate> Complete(const uint256& genesis, const AdQuorum& quorum,
        const uint256& commitment, uint32_t round) const {
        const auto it = entries.find({commitment, round});
        if (it == entries.end() || it->second.votes.size() < AD_POAD_PREPARE_THRESHOLD) return std::nullopt;
        AdPoADPrepareCertificate cert;
        cert.round = round;
        cert.commitment = commitment;
        size_t n{0};
        for (const auto& [index, vote] : it->second.votes) {
            cert.signatures[n++] = vote;
            if (n == cert.signatures.size()) break;
        }
        if (!VerifyAdPoADPrepareCertificate(genesis, quorum, cert)) return std::nullopt;
        return cert;
    }
    template <typename Validator>
    void Revalidate(const uint256& genesis, Validator&& validate) {
        for (auto it = entries.begin(); it != entries.end();) {
            const auto quorum = validate(it->second.proposal.batch, it->second.proposal.events);
            if (!quorum) { it = entries.erase(it); continue; }
            auto& votes = it->second.votes;
            for (auto v = votes.begin(); v != votes.end();) {
                if (!VerifyAdPoADPrepare(genesis, *quorum,
                        AdPoADPrepare{1, it->first.second, it->first.first, v->second}))
                    v = votes.erase(v);
                else ++v;
            }
            if (votes.empty()) it = entries.erase(it);
            else ++it;
        }
    }
    struct SavedEntry {
        AdPoADProposal proposal;
        uint32_t round{0};
        std::vector<AdQuorumSignature> votes;
        SERIALIZE_METHODS(SavedEntry, obj) {
            READWRITE(obj.proposal, obj.round, LIMITED_VECTOR(obj.votes, AD_QUORUM_SIZE));
        }
    };
    using RelayCursor = std::tuple<uint256, uint32_t, uint8_t>;
    std::vector<SavedEntry> Save() const {
        std::vector<SavedEntry> result;
        for (const auto& [key, entry] : entries) {
            SavedEntry saved{entry.proposal, key.second, {}};
            for (const auto& [index, vote] : entry.votes) saved.votes.push_back(vote);
            result.push_back(std::move(saved));
        }
        return result;
    }
    template <typename Validator>
    void Restore(const uint256& genesis, const std::vector<SavedEntry>& saved, Validator&& validate) {
        AdPoADPreparePool trial;
        if (saved.size() > 256) return;
        for (const auto& entry : saved) {
            if (!entry.proposal.ValidShape() || entry.votes.size() > AD_QUORUM_SIZE) continue;
            const auto quorum = validate(entry.proposal.batch, entry.proposal.events);
            if (!quorum) continue;
            const auto id = entry.proposal.batch.Commitment(genesis);
            for (const auto& vote : entry.votes)
                (void)trial.Accept(genesis, *quorum,
                    AdPoADPrepareMessage{entry.proposal, AdPoADPrepare{1, entry.round, id, vote}});
        }
        entries.swap(trial.entries);
    }
    std::optional<AdPoADPrepareMessage> Next(const std::optional<RelayCursor>& after) const {
        auto it = after ? entries.lower_bound({std::get<0>(*after), std::get<1>(*after)}) : entries.begin();
        for (; it != entries.end(); ++it) {
            const bool same = after && it->first.first == std::get<0>(*after) &&
                it->first.second == std::get<1>(*after);
            const auto vote = same ? it->second.votes.upper_bound(std::get<2>(*after)) : it->second.votes.begin();
            if (vote != it->second.votes.end())
                return AdPoADPrepareMessage{it->second.proposal,
                    AdPoADPrepare{1, it->first.second, it->first.first, vote->second}};
        }
        return std::nullopt;
    }
    // Return only actual collected rounds, not a scan over an attacker-
    // controlled round number.
    std::vector<uint32_t> CertifiedRounds(const uint256& commitment) const {
        std::vector<uint32_t> rounds;
        for (auto it = entries.lower_bound({commitment, 0});
             it != entries.end() && it->first.first == commitment; ++it)
            if (it->second.votes.size() >= AD_POAD_PREPARE_THRESHOLD)
                rounds.push_back(it->first.second);
        std::reverse(rounds.begin(), rounds.end());
        return rounds;
    }
    size_t VoteCount(const uint256& commitment, uint32_t round) const {
        const auto it = entries.find({commitment, round});
        return it == entries.end() ? 0 : it->second.votes.size();
    }
    bool HasVote(const uint256& commitment, uint32_t round, uint8_t member) const {
        const auto it = entries.find({commitment, round});
        return it != entries.end() && it->second.votes.count(member);
    }
    void Clear() { entries.clear(); }
};

inline std::optional<AdSettlement> CompleteAdPoADSettlement(
    const uint256& genesis, const AdPoADSigningPool& signing,
    const AdPoADPreparePool& prepares, const AdPoADViewPool& views, const uint256& commitment)
{
    const auto cert = signing.Complete(genesis, commitment);
    const auto fourth = signing.FourthVote(commitment);
    const auto* quorum = signing.Quorum(commitment);
    const auto* batch = signing.Batch(commitment);
    const auto* events = signing.Events(commitment);
    if (!cert || !fourth || !quorum || !batch || !events) return std::nullopt;
    for (const auto round : prepares.CertifiedRounds(commitment)) {
        const auto prepare = prepares.Complete(genesis, *quorum, commitment, round);
        if (!prepare) continue;
        AdSettlement result;
        result.version = 4;
        result.batch = *batch;
        result.events = *events;
        result.certificate = *cert;
        result.prepare = *prepare;
        result.fourth = *fourth;
        if (round) {
            const auto view = views.Complete(genesis, *quorum, round);
            if (!view) continue;
            result.view = *view;
        }
        if (VerifyAdSettlementCertificate(genesis, *quorum, result)) return result;
    }
    return std::nullopt;
}

struct AdPoADPreflight {
    AdQuorum quorum;
    AdSettlementAmounts amounts;
};

inline std::optional<AdPoADPreflight> ValidateAdPoADProposal(
    const uint256& genesis, AdChainState::Candidate& candidate,
    const AdDispatchPolicy& policy, const AdPoADProposal& proposal)
{
    const auto& batch = proposal.batch;
    if (!proposal.ValidShape() ||
        !ValidAdEpochAnchor(policy.epochs, candidate.Parent(), batch.epoch,
            batch.anchor_height, batch.anchor)) return std::nullopt;
    const auto quorum = candidate.Quorum(batch.anchor_height, batch.anchor,
        batch.Assignment(genesis), policy.min_verifier_age, policy.epochs.max_history_depth);
    if (!quorum) return std::nullopt;
    const auto amounts = candidate.Market().PreviewPoAD(batch, proposal.events,
        policy.max_events, policy.fee_destination,
        [](const AdDeliveryKey& key, const uint256& digest, const AdDeliverySignature& sig) {
            return VerifyEd25519Strict(key, std::span<const uint8_t>{digest.begin(), digest.size()}, sig);
        });
    if (!amounts) return std::nullopt;
    return AdPoADPreflight{*quorum, *amounts};
}

// Shared construction for manual submission and the receipt collector.
// A proposal always belongs to the next confirmed campaign sequence and
// the anchor of its authenticated award.
inline std::optional<AdPoADProposal> BuildValidatedAdPoADProposal(
    const uint256& genesis, AdChainState::Candidate& candidate,
    const AdDispatchPolicy& policy, std::vector<AdDeliveryEvent> events)
{
    if (events.empty() || events.size() > policy.max_events) return std::nullopt;
    const auto first = events.front();
    const auto award = candidate.Market().ReadAward(first.auction_id);
    const auto campaign = candidate.Market().ReadCampaign(first.campaign_id);
    if (!award || !campaign || campaign->settlement_sequence == std::numeric_limits<uint32_t>::max())
        return std::nullopt;
    const auto batch = BuildAdPoADBatch(genesis, first.campaign_id,
        award->award.anchor, award->award.anchor_height, award->award.epoch,
        events, policy.max_events, campaign->settlement_sequence + 1);
    if (!batch) return std::nullopt;
    AdPoADProposal proposal;
    proposal.batch = *batch;
    proposal.events = std::move(events);
    if (!ValidateAdPoADProposal(genesis, candidate, policy, proposal)) return std::nullopt;
    return proposal;
}

inline uint256 AdVerifierJournalKey(const uint256& genesis, const AdVerifierSlot& slot)
{
    HashWriter h;
    h << std::string_view{"AdsCoin/Verifier/Journal/v1"} << genesis << slot;
    return h.GetHash();
}
}
#endif
