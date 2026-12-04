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

// A view-change vote attests to the highest prepare certificate known
// to the signer. A signer without a lock reports a null commitment.
// Each distinct claimed lock certificate is included once in the aggregate.
struct AdPoADViewChange {
    uint8_t version{1};
    uint32_t next_round{0};
    uint32_t locked_round{0};
    uint256 locked;
    AdQuorumSignature vote;
    SERIALIZE_METHODS(AdPoADViewChange, obj) {
        READWRITE(obj.version, obj.next_round, obj.locked_round, obj.locked, obj.vote);
    }
};

inline uint256 AdPoADViewChangeHash(const uint256& genesis, const AdVerifierSlot& slot,
    const AdPoADViewChange& change)
{
    HashWriter h;
    h << std::string_view{"AdsCoin/PoAD/ViewChange/v1"} << genesis << slot
      << change.next_round << change.locked_round << change.locked;
    return h.GetHash();
}

inline bool VerifyAdPoADViewChange(const uint256& genesis, const AdQuorum& quorum,
    const AdPoADViewChange& change)
{
    if (genesis.IsNull() || change.version != 1 || !change.next_round ||
        change.locked_round >= change.next_round ||
        (change.locked.IsNull() && change.locked_round != 0) ||
        change.vote.member_index >= AD_QUORUM_SIZE ||
        change.vote.signature[0] < 31 || change.vote.signature[0] > 34) return false;
    const auto& member = quorum.members[change.vote.member_index];
    const AdVerifierSlot slot{quorum.anchor, quorum.assignment, member.id,
        quorum.anchor_height, member.sequence};
    if (!slot.ValidShape() || member.operator_key.IsNull()) return false;
    CPubKey pub;
    return pub.RecoverCompact(AdPoADViewChangeHash(genesis, slot, change),
        std::vector<unsigned char>(change.vote.signature.begin(), change.vote.signature.end())) &&
        pub.IsFullyValid() && pub.IsCompressed() && pub.GetID() == member.operator_key;
}

struct AdPoADViewCertificate {
    uint8_t version{1};
    uint32_t next_round{0};
    std::array<AdPoADViewChange, AD_POAD_PREPARE_THRESHOLD> changes{};
    // Each distinct non-null lock claim must have its own prepare proof.
    std::vector<AdPoADPrepareCertificate> locks;
    SERIALIZE_METHODS(AdPoADViewCertificate, obj) {
        READWRITE(obj.version, obj.next_round, obj.changes,
            LIMITED_VECTOR(obj.locks, AD_POAD_PREPARE_THRESHOLD));
    }
};

struct AdPoADViewChoice {
    uint32_t round{0};
    uint256 commitment;
};

inline std::optional<AdPoADViewChoice> VerifyAdPoADViewCertificate(const uint256& genesis,
    const AdQuorum& quorum, const AdPoADViewCertificate& certificate)
{
    if (certificate.version != 1 || !certificate.next_round ||
        certificate.locks.size() > AD_POAD_PREPARE_THRESHOLD) return std::nullopt;
    std::set<uint256> ids;
    std::set<uint160> keys;
    for (const auto& member : quorum.members)
        if (member.id.IsNull() || member.operator_key.IsNull() ||
            !ids.insert(member.id).second || !keys.insert(member.operator_key).second)
            return std::nullopt;
    using LockKey = std::pair<uint32_t, uint256>;
    std::set<LockKey> proofs, used;
    std::optional<LockKey> previous;
    for (const auto& lock : certificate.locks) {
        const LockKey key{lock.round, lock.commitment};
        if ((previous && !(*previous < key)) || lock.round >= certificate.next_round ||
            !VerifyAdPoADPrepareCertificate(genesis, quorum, lock)) return std::nullopt;
        proofs.insert(key);
        previous = key;
    }
    AdPoADViewChoice choice;
    int index = -1;
    for (const auto& change : certificate.changes) {
        if (change.next_round != certificate.next_round || change.vote.member_index <= index ||
            !VerifyAdPoADViewChange(genesis, quorum, change)) return std::nullopt;
        index = change.vote.member_index;
        if (change.locked.IsNull()) continue;
        const LockKey key{change.locked_round, change.locked};
        if (!proofs.count(key)) return std::nullopt;
        used.insert(key);
        // A conflicting authenticated lock at any height is not a license
        // to override an irreversible final signature. Fail closed.
        if (!choice.commitment.IsNull() && choice.commitment != change.locked)
            return std::nullopt;
        choice.commitment = change.locked;
        choice.round = std::max(choice.round, change.locked_round);
    }
    if (used != proofs) return std::nullopt;
    return choice;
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
    uint32_t view_target{0};
    uint256 view_lock;
    uint32_t view_lock_round{0};
    SERIALIZE_METHODS(AdPoADRoundState, obj) {
        READWRITE(obj.version, obj.round, obj.prepared, obj.locked, obj.lock_round, obj.finalized);
        if (obj.version == 2) READWRITE(obj.view_target, obj.view_lock, obj.view_lock_round);
    }
    [[nodiscard]] bool ValidShape() const {
        return (version == 1 || version == 2) && lock_round <= round &&
            (view_target == 0 ? (view_lock.IsNull() && view_lock_round == 0) :
                (version == 2 && view_target > round && view_lock_round < view_target &&
                 (!view_lock.IsNull() || view_lock_round == 0))) &&
            (!locked.IsNull() || lock_round == 0) &&
            (locked.IsNull() || prepared.IsNull() || prepared == locked) &&
            (finalized.IsNull() || finalized == locked);
    }
    [[nodiscard]] bool Advance(uint32_t next) {
        if (!ValidShape() || !finalized.IsNull() || next <= round) return false;
        round = next;
        prepared.SetNull();
        view_target = 0;
        view_lock.SetNull();
        view_lock_round = 0;
        return true;
    }
    // Advance only with a verified four-member view certificate. Never
    // clear a local lock, even when the remote certificate reports none.
    [[nodiscard]] bool AdvanceCertified(const uint256& genesis, const AdQuorum& quorum,
        const AdPoADViewCertificate& certificate) {
        const auto choice = VerifyAdPoADViewCertificate(genesis, quorum, certificate);
        if (!choice || !ValidShape() || certificate.next_round <= round || certificate.next_round < view_target ||
            !finalized.IsNull() ||
            (!locked.IsNull() && !choice->commitment.IsNull() && locked != choice->commitment))
            return false;
        if (!Advance(certificate.next_round)) return false;
        if (!choice->commitment.IsNull()) {
            locked = choice->commitment;
            lock_round = std::max(lock_round, choice->round);
        }
        return ValidShape();
    }
    [[nodiscard]] bool ReserveView(uint32_t next) {
        if (!ValidShape() || !finalized.IsNull() || round == std::numeric_limits<uint32_t>::max() ||
            next != round + 1) return false;
        if (view_target) return view_target == next;
        version = 2;
        view_target = next;
        view_lock = locked;
        view_lock_round = lock_round;
        return ValidShape();
    }
    [[nodiscard]] bool Prepare(const uint256& commitment) {
        if (!ValidShape() || view_target || commitment.IsNull() ||
            (!finalized.IsNull() && finalized != commitment) ||
            (!locked.IsNull() && locked != commitment) ||
            (!prepared.IsNull() && prepared != commitment)) return false;
        prepared = commitment;
        return true;
    }
    [[nodiscard]] bool Lock(const uint256& genesis, const AdQuorum& quorum,
        const AdPoADPrepareCertificate& certificate) {
        if (!ValidShape() || view_target || certificate.round != round ||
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
