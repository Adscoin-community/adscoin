// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#ifndef ADSCOIN_AD_NODE_SLASH_H
#define ADSCOIN_AD_NODE_SLASH_H
#include <adscoin/ad_node.h>
#include <coins.h>

namespace adscoin {
// A verifier may authorize only one decision commitment for a given
// assignment, anchored to a specific historical chain state. Different
// assignments, epochs or operator revisions are not conflicting votes.
struct AdVerifierSlot {
    uint256 anchor;
    uint256 assignment;
    uint256 node_id;
    uint32_t anchor_height{0};
    uint32_t operator_sequence{0};
    SERIALIZE_METHODS(AdVerifierSlot, obj) {
        READWRITE(obj.anchor, obj.assignment, obj.node_id, obj.anchor_height,
                  obj.operator_sequence);
    }
    [[nodiscard]] bool ValidShape() const {
        return !anchor.IsNull() && !assignment.IsNull() && !node_id.IsNull() &&
            anchor_height > 0;
    }
};

struct AdVerifierDecision {
    uint256 commitment;
    std::array<uint8_t, 65> signature{};
    SERIALIZE_METHODS(AdVerifierDecision, obj) {
        READWRITE(obj.commitment, obj.signature);
    }
};

struct AdEquivocationProof {
    uint8_t version{1};
    AdVerifierSlot slot;
    AdVerifierDecision first;
    AdVerifierDecision second;
    static constexpr size_t WIRE_SIZE = 1 + 32 * 3 + 4 * 2 + (32 + 65) * 2;
    SERIALIZE_METHODS(AdEquivocationProof, obj) {
        READWRITE(obj.version, obj.slot, obj.first, obj.second);
    }
    [[nodiscard]] bool ValidShape() const {
        // Strict ordering gives one encoding for either ordering of the votes.
        return version == 1 && slot.ValidShape() &&
            !first.commitment.IsNull() && !second.commitment.IsNull() &&
            first.commitment < second.commitment;
    }
    [[nodiscard]] uint256 Id(const uint256& genesis) const {
        HashWriter h;
        // Signature malleability cannot produce a different evidence ID.
        h << std::string_view{"AdsCoin/AdVerifier/Equivocation/v1"} << genesis
          << version << slot << first.commitment << second.commitment;
        return h.GetHash();
    }
};

inline uint256 AdVerifierDecisionHash(const uint256& genesis, const AdVerifierSlot& slot,
                                      const uint256& commitment)
{
    HashWriter h;
    h << std::string_view{"AdsCoin/AdVerifier/Decision/v1"} << genesis
      << slot << commitment;
    return h.GetHash();
}
inline bool VerifyAdVerifierDecision(const uint256& genesis, const AdVerifierSlot& slot,
                                     const AdVerifierDecision& decision, const uint160& key)
{
    if (genesis.IsNull() || !slot.ValidShape() || decision.commitment.IsNull() ||
        key.IsNull() || decision.signature[0] < 31 || decision.signature[0] > 34)
        return false;
    CPubKey pub;
    return pub.RecoverCompact(AdVerifierDecisionHash(genesis, slot, decision.commitment),
        std::vector<unsigned char>(decision.signature.begin(), decision.signature.end())) &&
        pub.IsFullyValid() && pub.IsCompressed() && pub.GetID() == key;
}

inline std::optional<AdEquivocationProof> DecodeAdNodeSlash(const CTransaction& tx)
{
    if (tx.nVersion != CTransaction::SPECIAL_VERSION ||
        tx.nType != TRANSACTION_ADSCOIN_AD_NODE_SLASH ||
        tx.vExtraPayload.size() != AdEquivocationProof::WIRE_SIZE) return std::nullopt;
    try {
        DataStream wire{Span<const uint8_t>{tx.vExtraPayload}};
        AdEquivocationProof proof;
        wire >> proof;
        if (!wire.empty() || !proof.ValidShape()) return std::nullopt;
        return proof;
    } catch (const std::ios_base::failure&) {
        return std::nullopt;
    }
}

// The consensus owner must resolve the assignment and historical node state
// from the candidate parent's chain, not from transaction-provided facts.
// The resolver returns no state for an invalid anchor, assignment or member.
// The height deadline must likewise come from consensus rules, never payload.
template <typename AssignmentResolver>
[[nodiscard]] bool VerifyAdEquivocation(const uint256& genesis,
                                         const AdEquivocationProof& proof,
                                         uint32_t height,
                                         std::optional<uint32_t> challenge_end,
                                         AssignmentResolver&& resolve)
{
    if (genesis.IsNull() || !proof.ValidShape() || !challenge_end ||
        proof.slot.anchor_height >= height || *challenge_end <= proof.slot.anchor_height ||
        height > *challenge_end) return false;
    const auto state = resolve(proof.slot);
    if (!state || !state->ValidShape() || state->IsExited() ||
        state->registration.Id(genesis) != proof.slot.node_id ||
        state->registration.role != static_cast<uint8_t>(AdNodeRole::VERIFIER) ||
        state->registered_height > proof.slot.anchor_height ||
        state->updated_height > proof.slot.anchor_height ||
        state->update_sequence != proof.slot.operator_sequence) return false;
    return VerifyAdVerifierDecision(genesis, proof.slot, proof.first, state->current_operator_key) &&
           VerifyAdVerifierDecision(genesis, proof.slot, proof.second, state->current_operator_key);
}

// Evidence alone never authorizes a spend. Check the exact currently locked
// bond independently; a future penalty transition must also enforce all
// destination, amount, fee, dispute and ordinary-input rules.
inline bool CheckAdSlashBond(const uint256& genesis, const AdEquivocationProof& proof,
                             const AdNodeState& state, const CCoinsViewCache& view)
{
    if (genesis.IsNull() || !proof.ValidShape() || !state.ValidShape() ||
        state.IsExited() || state.bond.IsNull() ||
        state.registration.Id(genesis) != proof.slot.node_id ||
        state.registration.role != static_cast<uint8_t>(AdNodeRole::VERIFIER))
        return false;
    const auto amount = AdNodeCollateral(state.registration.role);
    const auto& coin = view.AccessCoin(state.bond);
    return amount && *amount > 0 && !coin.IsSpent() && !coin.IsCoinBase() &&
        coin.nHeight == state.registered_height && coin.out.nValue == *amount &&
        coin.out.scriptPubKey == AdNodeBondScript(proof.slot.node_id);
}
}
#endif
