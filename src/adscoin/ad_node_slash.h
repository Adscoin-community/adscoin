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

// Assignment preimage is authenticated by reconstructing its chain-derived hash.
struct AdSlashAssignment {
    uint8_t kind{0};
    uint256 subject;
    uint32_t epoch{0};
    uint32_t sequence{0};
    SERIALIZE_METHODS(AdSlashAssignment, obj) {
        READWRITE(obj.kind, obj.subject, obj.epoch, obj.sequence);
    }
    [[nodiscard]] bool ValidShape() const {
        return !subject.IsNull() && ((kind == 1 && sequence > 0) || (kind == 2 && epoch == 0 && sequence == 0));
    }
};

struct AdEquivocationProof {
    uint8_t version{3};
    AdVerifierSlot slot;
    AdSlashAssignment context;
    AdVerifierDecision first;
    AdVerifierDecision second;
    uint32_t round{0}; // v4: conflicting prepare votes within one round
    static constexpr size_t LEGACY_WIRE_SIZE = 1 + 32 * 3 + 4 * 2 + 1 + 32 + 4 + 4 + (32 + 65) * 2;
    static constexpr size_t WIRE_SIZE = LEGACY_WIRE_SIZE + 4;
    SERIALIZE_METHODS(AdEquivocationProof, obj) {
        READWRITE(obj.version, obj.slot, obj.context, obj.first, obj.second);
        if (obj.version == 4) READWRITE(obj.round);
    }
    [[nodiscard]] bool ValidShape() const {
        // Strict ordering gives one encoding for either ordering of the votes.
        return ((version == 3 && round == 0) || (version == 4 && context.kind == 1)) && slot.ValidShape() && context.ValidShape() &&
            !first.commitment.IsNull() && !second.commitment.IsNull() &&
            first.commitment < second.commitment;
    }
    [[nodiscard]] uint256 Id(const uint256& genesis) const {
        HashWriter h;
        // Signature malleability cannot produce a different evidence ID.
        h << std::string_view{"AdsCoin/AdVerifier/Equivocation/v3"} << genesis
          << version << slot << context << first.commitment << second.commitment;
        if (version == 4) h << round;
        return h.GetHash();
    }
};

inline uint256 AdPoADPrepareHash(const uint256& genesis, const AdVerifierSlot& slot,
    uint32_t round, const uint256& commitment)
{
    HashWriter h;
    h << std::string_view{"AdsCoin/PoAD/Prepare/v1"} << genesis << slot << round << commitment;
    return h.GetHash();
}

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
        (tx.vExtraPayload.size() != AdEquivocationProof::WIRE_SIZE &&
         tx.vExtraPayload.size() != AdEquivocationProof::LEGACY_WIRE_SIZE)) return std::nullopt;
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
    if (!state || !state->ValidShape() || !state->IsActive() ||
        state->registration.Id(genesis) != proof.slot.node_id ||
        state->registration.role != static_cast<uint8_t>(AdNodeRole::VERIFIER) ||
        state->registered_height > proof.slot.anchor_height ||
        state->updated_height > proof.slot.anchor_height ||
        state->update_sequence != proof.slot.operator_sequence) return false;
    if (proof.version == 4) {
        const auto verify = [&](const AdVerifierDecision& vote) {
            if (vote.signature[0] < 31 || vote.signature[0] > 34) return false;
            CPubKey pub;
            return pub.RecoverCompact(AdPoADPrepareHash(genesis, proof.slot, proof.round, vote.commitment),
                std::vector<unsigned char>(vote.signature.begin(), vote.signature.end())) &&
                pub.IsFullyValid() && pub.IsCompressed() && pub.GetID() == state->current_operator_key;
        };
        return verify(proof.first) && verify(proof.second);
    }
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
        !state.HasLockedBond() || state.bond.IsNull() ||
        state.registration.Id(genesis) != proof.slot.node_id ||
        state.registration.role != static_cast<uint8_t>(AdNodeRole::VERIFIER))
        return false;
    const auto amount = AdNodeCollateral(state.registration.role);
    const auto& coin = view.AccessCoin(state.bond);
    return amount && *amount > 0 && !coin.IsSpent() && !coin.IsCoinBase() &&
        coin.nHeight == state.registered_height && coin.out.nValue == *amount &&
        coin.out.scriptPubKey == AdNodeBondScript(proof.slot.node_id);
}
// Policy is derived from consensus, not the slash payload. An absent policy
// or unresolved dispute must prevent the caller from authorizing this path.
// Burn the penalty in a provably unspendable output and return any remainder
// to the original owner. No part of the bond can become a miner fee.
struct AdSlashPolicy {
    CAmount penalty{0};
    uint32_t challenge_end{0};
};
template <typename AssignmentResolver>
[[nodiscard]] bool CheckAdNodeSlash(const uint256& genesis, const CTransaction& tx,
                                    const AdNodeState& state, uint32_t height,
                                    const std::optional<AdSlashPolicy>& policy,
                                    const CCoinsViewCache& view,
                                    AssignmentResolver&& resolve)
{
    const auto proof = DecodeAdNodeSlash(tx);
    if (!proof || !policy || height < state.updated_height ||
        !VerifyAdEquivocation(genesis, *proof, height, policy->challenge_end, resolve) ||
        !CheckAdSlashBond(genesis, *proof, state, view) ||
        tx.IsCoinBase() || tx.vin.empty() || tx.vout.empty() ||
        HasAdEscrowOutput(tx) || HasAdNodeBondOutput(tx)) return false;
    const auto amount = AdNodeCollateral(state.registration.role);
    if (!amount || policy->penalty <= 0 || policy->penalty > *amount) return false;
    const CAmount remainder = *amount - policy->penalty;
    const auto& owner = state.registration.owner_key;
    const CScript refund = CScript{} << OP_DUP << OP_HASH160
        << std::vector<unsigned char>(owner.begin(), owner.end()) << OP_EQUALVERIFY << OP_CHECKSIG;
    const auto evidence = proof->Id(genesis);
    const CScript burn = CScript{} << OP_RETURN
        << std::vector<unsigned char>(evidence.begin(), evidence.end());
    // Canonical first outputs: penalty, then optional owner refund.
    if (tx.vout[0] != CTxOut{policy->penalty, burn}) return false;
    size_t fixed = 1;
    if (remainder > 0) {
        if (tx.vout.size() < 2 || tx.vout[1] != CTxOut{remainder, refund}) return false;
        ++fixed;
    }
    std::set<COutPoint> seen;
    size_t bonds = 0;
    CAmount ordinary = 0;
    for (const auto& in : tx.vin) {
        if (in.prevout.IsNull() || !seen.insert(in.prevout).second) return false;
        const auto& coin = view.AccessCoin(in.prevout);
        if (coin.IsSpent() || !MoneyRange(coin.out.nValue)) return false;
        if (in.prevout == state.bond) {
            if (!in.scriptSig.empty()) return false;
            ++bonds;
        } else {
            if (AdNodeBondId(coin.out.scriptPubKey) || AdEscrowCampaign(coin.out.scriptPubKey) ||
                ordinary > MAX_MONEY - coin.out.nValue) return false;
            ordinary += coin.out.nValue;
        }
    }
    if (bonds != 1 || ordinary > MAX_MONEY - *amount) return false;
    CAmount change = 0;
    for (size_t i = fixed; i < tx.vout.size(); ++i) {
        const auto& out = tx.vout[i];
        if (!MoneyRange(out.nValue) || change > MAX_MONEY - out.nValue ||
            out.scriptPubKey == burn) return false;
        change += out.nValue;
    }
    return change <= ordinary;
}
}
#endif
