// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#ifndef ADSCOIN_AD_POAD_PROPOSAL_H
#define ADSCOIN_AD_POAD_PROPOSAL_H
#include <adscoin/ad_consensus_policy.h>
#include <adscoin/ad_poad_signing.h>
#include <adscoin/ad_poad_round.h>
#include <crypto/ed25519_verify.h>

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
    void Clear() { entries.clear(); }
};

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
