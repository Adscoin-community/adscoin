// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#ifndef ADSCOIN_AD_QUORUM_H
#define ADSCOIN_AD_QUORUM_H
#include <adscoin/ad_node_db.h>
#include <adscoin/ad_node_slash.h>
#include <algorithm>
#include <array>
#include <map>
#include <set>
#include <vector>

namespace adscoin {
inline constexpr size_t AD_QUORUM_SIZE = 5;
inline constexpr size_t AD_QUORUM_THRESHOLD = 3;

struct AdQuorumMember {
    uint256 id;
    uint160 operator_key;
    uint32_t sequence{0};
};

struct AdQuorum {
    uint256 anchor;
    uint256 assignment;
    uint32_t anchor_height{0};
    std::array<AdQuorumMember, AD_QUORUM_SIZE> members;
};

inline uint256 AdQuorumRank(const uint256& genesis, const uint256& anchor,
                            const uint256& assignment, const uint256& node)
{
    HashWriter h;
    h << std::string_view{"AdsCoin/AdVerifier/Rank/v1"} << genesis << anchor
      << assignment << node;
    return h.GetHash();
}

// The assignment must be derived from validated campaign/epoch state, not a
// freely chosen transaction nonce. The anchor is a candidate-parent ancestor.
// Eligibility age and history horizon are supplied by consensus parameters.
inline std::optional<AdQuorum> SelectAdQuorum(
    const uint256& genesis, const uint256& anchor, uint32_t height,
    const uint256& assignment, uint32_t min_age,
    const std::map<uint256, AdNodeState>& snapshot)
{
    if (genesis.IsNull() || anchor.IsNull() || assignment.IsNull() ||
        height == 0 || min_age == 0) return std::nullopt;
    using Ranked = std::pair<uint256, uint256>;
    std::vector<Ranked> ranked;
    for (const auto& [id, state] : snapshot) {
        if (id.IsNull() || !state.ValidShape() || state.registration.Id(genesis) != id ||
            state.registered_height > height || state.updated_height > height ||
            state.exited_height > height || state.slashed_height > height || state.retired_height > height)
            throw EvoDbInconsistencyError("Invalid advertising quorum snapshot");
        if (!state.IsActive() ||
            state.registration.role != static_cast<uint8_t>(AdNodeRole::VERIFIER) ||
            height - state.registered_height < min_age) continue;
        ranked.emplace_back(AdQuorumRank(genesis, anchor, assignment, id), id);
    }
    std::sort(ranked.begin(), ranked.end());
    AdQuorum result{anchor, assignment, height, {}};
    std::set<uint160> owners, operators;
    std::set<COutPoint> bonds;
    size_t count = 0;
    for (const auto& [rank, id] : ranked) {
        const auto& state = snapshot.at(id);
        // Reusing a known owner or operator key cannot multiply its vote.
        // This is not proof that independently generated keys have distinct owners.
        if (owners.count(state.registration.owner_key) ||
            operators.count(state.current_operator_key) ||
            bonds.count(state.bond)) continue;
        owners.insert(state.registration.owner_key);
        operators.insert(state.current_operator_key);
        bonds.insert(state.bond);
        result.members[count++] = {id, state.current_operator_key, state.update_sequence};
        if (count == AD_QUORUM_SIZE) return result;
    }
    return std::nullopt;
}

inline std::optional<AdQuorum> ResolveAdQuorum(
    const AdNodeDb& db, const uint256& genesis, const CBlockIndex& parent,
    uint32_t anchor_height, const uint256& expected_anchor,
    const uint256& assignment, uint32_t min_age, uint32_t max_depth)
{
    if (parent.nHeight < 0 || anchor_height == 0 ||
        anchor_height > static_cast<uint32_t>(parent.nHeight)) return std::nullopt;
    const auto* anchor = parent.GetAncestor(static_cast<int>(anchor_height));
    if (!anchor || anchor->GetBlockHash() != expected_anchor) return std::nullopt;
    const auto snapshot = db.ReadAt(parent, anchor_height, max_depth);
    if (!snapshot) return std::nullopt;
    return SelectAdQuorum(genesis, expected_anchor, anchor_height, assignment,
                         min_age, *snapshot);
}

struct AdQuorumSignature {
    uint8_t member_index{0};
    std::array<uint8_t, 65> signature{};
    SERIALIZE_METHODS(AdQuorumSignature, obj) {
        READWRITE(obj.member_index, obj.signature);
    }
};

struct AdQuorumCertificate {
    uint8_t version{1};
    uint256 commitment;
    std::array<AdQuorumSignature, AD_QUORUM_THRESHOLD> signatures{};
    SERIALIZE_METHODS(AdQuorumCertificate, obj) {
        READWRITE(obj.version, obj.commitment);
        for (auto& vote : obj.signatures) READWRITE(vote);
    }
};

// Exactly three signatures, strictly increasing member indices, all over
// the same decision. Use only a quorum reconstructed by ResolveAdQuorum.
inline bool VerifyAdQuorumCertificate(const uint256& genesis, const AdQuorum& quorum,
                                      const AdQuorumCertificate& cert)
{
    if (genesis.IsNull() || quorum.anchor.IsNull() || quorum.assignment.IsNull() ||
        quorum.anchor_height == 0 || cert.version != 1 || cert.commitment.IsNull())
        return false;
    std::set<uint256> ids;
    std::set<uint160> keys;
    for (const auto& member : quorum.members) {
        if (member.id.IsNull() || member.operator_key.IsNull() ||
            !ids.insert(member.id).second || !keys.insert(member.operator_key).second)
            return false;
    }
    int previous = -1;
    for (const auto& vote : cert.signatures) {
        if (vote.member_index >= AD_QUORUM_SIZE || vote.member_index <= previous)
            return false;
        previous = vote.member_index;
        const auto& member = quorum.members[vote.member_index];
        const AdVerifierSlot slot{quorum.anchor, quorum.assignment, member.id,
                                  quorum.anchor_height, member.sequence};
        if (!VerifyAdVerifierDecision(genesis, slot,
                AdVerifierDecision{cert.commitment, vote.signature}, member.operator_key))
            return false;
    }
    return true;
}
}
#endif
