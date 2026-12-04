// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#ifndef ADSCOIN_AD_POAD_ROUND_H
#define ADSCOIN_AD_POAD_ROUND_H

#include <adscoin/ad_quorum.h>
#include <limits>

namespace adscoin {
// A prepare certificate is not a settlement authorization. The existing
// final signature domain and its permanent non-equivocation rule remain
// unchanged until a separately activated consensus migration.
inline constexpr size_t AD_POAD_PREPARE_THRESHOLD = 4;
static_assert(2 * AD_POAD_PREPARE_THRESHOLD > AD_QUORUM_SIZE + 1);

struct AdPoADPrepare {
    uint8_t version{1};
    uint32_t round{0};
    uint256 commitment;
    AdQuorumSignature vote;
    SERIALIZE_METHODS(AdPoADPrepare, obj) {
        READWRITE(obj.version, obj.round, obj.commitment, obj.vote);
    }
};

struct AdPoADPrepareCertificate {
    uint8_t version{1};
    uint32_t round{0};
    uint256 commitment;
    std::array<AdQuorumSignature, AD_POAD_PREPARE_THRESHOLD> signatures{};
    SERIALIZE_METHODS(AdPoADPrepareCertificate, obj) {
        READWRITE(obj.version, obj.round, obj.commitment, obj.signatures);
    }
};

inline uint256 AdPoADPrepareHash(const uint256& genesis, const AdVerifierSlot& slot,
    uint32_t round, const uint256& commitment)
{
    HashWriter h;
    h << std::string_view{"AdsCoin/PoAD/Prepare/v1"} << genesis << slot << round << commitment;
    return h.GetHash();
}

inline bool VerifyAdPoADPrepare(const uint256& genesis, const AdQuorum& quorum,
    const AdPoADPrepare& prepare)
{
    if (genesis.IsNull() || prepare.version != 1 || prepare.commitment.IsNull() ||
        prepare.vote.member_index >= AD_QUORUM_SIZE ||
        prepare.vote.signature[0] < 31 || prepare.vote.signature[0] > 34) return false;
    const auto& member = quorum.members[prepare.vote.member_index];
    const AdVerifierSlot slot{quorum.anchor, quorum.assignment, member.id,
        quorum.anchor_height, member.sequence};
    if (!slot.ValidShape() || member.operator_key.IsNull()) return false;
    CPubKey pub;
    return pub.RecoverCompact(AdPoADPrepareHash(genesis, slot, prepare.round, prepare.commitment),
        std::vector<unsigned char>(prepare.vote.signature.begin(), prepare.vote.signature.end())) &&
        pub.IsFullyValid() && pub.IsCompressed() && pub.GetID() == member.operator_key;
}

inline bool VerifyAdPoADPrepareCertificate(const uint256& genesis, const AdQuorum& quorum,
    const AdPoADPrepareCertificate& certificate)
{
    if (certificate.version != 1 || certificate.commitment.IsNull()) return false;
    std::set<uint256> ids;
    std::set<uint160> keys;
    for (const auto& member : quorum.members) {
        if (member.id.IsNull() || member.operator_key.IsNull() ||
            !ids.insert(member.id).second || !keys.insert(member.operator_key).second) return false;
    }
    int previous = -1;
    for (const auto& vote : certificate.signatures) {
        if (vote.member_index <= previous ||
            !VerifyAdPoADPrepare(genesis, quorum,
                AdPoADPrepare{1, certificate.round, certificate.commitment, vote})) return false;
        previous = vote.member_index;
    }
    return true;
}

// Persist this complete value before releasing a prepare or final signature.
// A timeout can advance the round, but cannot clear a lock or final decision.
// This conservative state machine is deliberately not a complete view-change
// protocol: a locked value remains fixed, even across later rounds.
struct AdPoADRoundState {
    uint8_t version{1};
    uint32_t round{0};
    uint256 prepared;
    uint256 locked;
    uint32_t lock_round{0};
    uint256 finalized;
    SERIALIZE_METHODS(AdPoADRoundState, obj) {
        READWRITE(obj.version, obj.round, obj.prepared, obj.locked, obj.lock_round, obj.finalized);
    }
    [[nodiscard]] bool ValidShape() const {
        return version == 1 && lock_round <= round &&
            (!locked.IsNull() || lock_round == 0) &&
            (locked.IsNull() || prepared.IsNull() || prepared == locked) &&
            (finalized.IsNull() || finalized == locked);
    }
    [[nodiscard]] bool Advance(uint32_t next) {
        if (!ValidShape() || !finalized.IsNull() || next <= round) return false;
        round = next;
        prepared.SetNull();
        return true;
    }
    [[nodiscard]] bool Prepare(const uint256& commitment) {
        if (!ValidShape() || commitment.IsNull() ||
            (!finalized.IsNull() && finalized != commitment) ||
            (!locked.IsNull() && locked != commitment) ||
            (!prepared.IsNull() && prepared != commitment)) return false;
        prepared = commitment;
        return true;
    }
    [[nodiscard]] bool Lock(const uint256& genesis, const AdQuorum& quorum,
        const AdPoADPrepareCertificate& certificate) {
        if (!ValidShape() || certificate.round != round ||
            (!prepared.IsNull() && prepared != certificate.commitment) ||
            (!locked.IsNull() && locked != certificate.commitment) ||
            !VerifyAdPoADPrepareCertificate(genesis, quorum, certificate)) return false;
        locked = certificate.commitment;
        lock_round = round;
        return true;
    }
    [[nodiscard]] bool Finalize(const uint256& commitment) {
        if (!ValidShape() || commitment.IsNull() || locked != commitment ||
            (!finalized.IsNull() && finalized != commitment)) return false;
        finalized = commitment;
        return true;
    }
};
}
#endif
