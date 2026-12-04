// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#ifndef ADSCOIN_AD_POAD_PROPOSAL_H
#define ADSCOIN_AD_POAD_PROPOSAL_H
#include <adscoin/ad_consensus_policy.h>
#include <adscoin/ad_poad_signing.h>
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

inline uint256 AdVerifierJournalKey(const uint256& genesis, const AdVerifierSlot& slot)
{
    HashWriter h;
    h << std::string_view{"AdsCoin/Verifier/Journal/v1"} << genesis << slot;
    return h.GetHash();
}
}
#endif
