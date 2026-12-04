// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#ifndef ADSCOIN_AD_DISPUTE_H
#define ADSCOIN_AD_DISPUTE_H
#include <adscoin/ad_reserved_budget.h>
#include <memory>

namespace adscoin {
enum class AdDisputeParty : uint8_t { ADVERTISER = 1, PUBLISHER = 2 };
enum class AdDisputeVerdict : uint8_t { PENDING = 0, UPHOLD_AWARD = 1, CANCEL_AWARD = 2, EXPIRED = 3 };

struct AdDispute {
    uint8_t version{1};
    uint256 award_id;
    uint256 award_commitment;
    uint256 evidence;
    uint8_t party{0};
    std::array<uint8_t, 65> signature{};
    static constexpr size_t WIRE_SIZE = 1 + 32 * 3 + 1 + 65;
    SERIALIZE_METHODS(AdDispute, obj) {
        READWRITE(obj.version, obj.award_id, obj.award_commitment, obj.evidence,
                  obj.party, obj.signature);
    }
    [[nodiscard]] bool ValidShape() const {
        return version == 1 && !award_id.IsNull() && !award_commitment.IsNull() &&
            !evidence.IsNull() && (party == 1 || party == 2);
    }
    [[nodiscard]] uint256 Commitment(const uint256& genesis) const {
        HashWriter h;
        h << std::string_view{"AdsCoin/Dispute/Open/v1"} << genesis << version
          << award_id << award_commitment << evidence << party;
        return h.GetHash();
    }
};
struct AdDisputeResolution {
    uint8_t version{1};
    uint256 award_id;
    uint256 dispute_commitment;
    uint256 findings;
    uint8_t verdict{0};
    AdQuorumCertificate certificate;
    static constexpr size_t WIRE_SIZE = 1 + 32 * 3 + 1 + 1 + 32 +
        AD_QUORUM_THRESHOLD * (1 + 65);
    SERIALIZE_METHODS(AdDisputeResolution, obj) {
        READWRITE(obj.version, obj.award_id, obj.dispute_commitment, obj.findings,
                  obj.verdict, obj.certificate);
    }
    [[nodiscard]] bool ValidShape() const {
        return version == 1 && !award_id.IsNull() && !dispute_commitment.IsNull() &&
            !findings.IsNull() && (verdict == 1 || verdict == 2);
    }
    [[nodiscard]] uint256 Commitment(const uint256& genesis) const {
        HashWriter h;
        h << std::string_view{"AdsCoin/Dispute/Resolution/v1"} << genesis
          << version << award_id << dispute_commitment << findings << verdict;
        return h.GetHash();
    }
};
// A separate encryption key is authorized by the historical operator.
 // This authorization is not a verifier decision and cannot be used as one.
struct AdDisputeEncryptionKey {
    uint8_t version{1};
    uint256 award;
    AdVerifierSlot slot;
    std::array<uint8_t, 32> encryption_key{}; // X25519 public key
    std::array<uint8_t, 65> signature{};
    static constexpr size_t WIRE_SIZE = 1 + 32 + 32 * 3 + 8 + 32 + 65;
    SERIALIZE_METHODS(AdDisputeEncryptionKey, obj) {
        READWRITE(obj.version, obj.award, obj.slot, obj.encryption_key, obj.signature);
    }
    [[nodiscard]] bool ValidShape() const {
        return version == 1 && !award.IsNull() && slot.ValidShape() &&
            std::any_of(encryption_key.begin(), encryption_key.end(), [](uint8_t b) { return b != 0; });
    }
    [[nodiscard]] uint256 Commitment(const uint256& genesis) const {
        HashWriter h;
        h << std::string_view{"AdsCoin/Dispute/EncryptionKey/v1"} << genesis
          << version << award << slot << encryption_key;
        return h.GetHash();
    }
    [[nodiscard]] bool Verify(const uint256& genesis, const AdQuorum& quorum) const {
        if (genesis.IsNull() || !ValidShape() || slot.anchor != quorum.anchor ||
            slot.assignment != quorum.assignment || slot.anchor_height != quorum.anchor_height)
            return false;
        for (const auto& member : quorum.members)
            if (member.id == slot.node_id && member.sequence == slot.operator_sequence)
                return VerifyAdAwardSignature(Commitment(genesis), member.operator_key, signature);
        return false;
    }
};

struct AdPrivateEvidenceNotice {
    uint8_t version{1};
    uint256 award, assignment, anchor, evidence, recipient, key_commitment, content;
    std::array<uint8_t, 65> signature{};
    static constexpr size_t WIRE_SIZE = 1 + 32 * 7 + 65;
    SERIALIZE_METHODS(AdPrivateEvidenceNotice, obj) {
        READWRITE(obj.version, obj.award, obj.assignment, obj.anchor, obj.evidence,
            obj.recipient, obj.key_commitment, obj.content, obj.signature);
    }
    [[nodiscard]] bool ValidShape() const {
        return version == 1 && !award.IsNull() && !assignment.IsNull() &&
            !anchor.IsNull() && !evidence.IsNull() && !recipient.IsNull() &&
            !key_commitment.IsNull() && !content.IsNull();
    }
    [[nodiscard]] uint256 Commitment(const uint256& genesis) const {
        HashWriter h;
        h << std::string_view{"AdsCoin/Dispute/EvidenceNotice/v1"} << genesis
          << version << award << assignment << anchor << evidence << recipient << key_commitment << content;
        return h.GetHash();
    }
};

struct AdDisputeVote {
    uint256 award;
    uint256 findings;
    uint8_t verdict{0};
    AdQuorumSignature vote;
    static constexpr size_t WIRE_SIZE = 32 + 32 + 1 + 1 + 65;
    SERIALIZE_METHODS(AdDisputeVote, obj) {
        READWRITE(obj.award, obj.findings, obj.verdict, obj.vote);
    }
    [[nodiscard]] bool ValidShape() const {
        return !award.IsNull() && !findings.IsNull() && (verdict == 1 || verdict == 2) &&
            vote.member_index < AD_QUORUM_SIZE;
    }
};

template <typename Payload>
inline std::optional<Payload> DecodeAdDisputePayload(const CTransaction& tx, uint16_t type)
{
    if (tx.nVersion != CTransaction::SPECIAL_VERSION || tx.nType != type ||
        tx.vExtraPayload.size() != Payload::WIRE_SIZE || tx.IsCoinBase() ||
        tx.vin.empty() || tx.vout.empty() || HasAdEscrowOutput(tx) ||
        HasAdNodeBondOutput(tx)) return std::nullopt;
    try {
        DataStream stream{Span<const uint8_t>{tx.vExtraPayload}};
        Payload p;
        stream >> p;
        if (!stream.empty() || !p.ValidShape()) return std::nullopt;
        return p;
    } catch (const std::ios_base::failure&) {
        return std::nullopt;
    }
}

struct AdDisputeState {
    AdDispute opening;
    uint256 campaign;
    uint32_t opened_height{0};
    uint32_t resolve_by{0};
    uint8_t verdict{0};
    uint256 resolution;
    uint32_t resolved_height{0};
    SERIALIZE_METHODS(AdDisputeState, obj) {
        READWRITE(obj.opening, obj.campaign, obj.opened_height, obj.resolve_by,
                  obj.verdict, obj.resolution, obj.resolved_height);
    }
    [[nodiscard]] bool Pending() const { return verdict == 0; }
    [[nodiscard]] bool ValidShape() const {
        if (!opening.ValidShape() || campaign.IsNull() || opened_height == 0 ||
            resolve_by <= opened_height || verdict > 3) return false;
        if (Pending()) return resolution.IsNull() && resolved_height == 0;
        return !resolution.IsNull() && resolved_height > opened_height &&
            (verdict == 3 ? resolved_height > resolve_by : resolved_height <= resolve_by);
    }
    [[nodiscard]] uint256 TimeoutCommitment(const uint256& genesis) const {
        HashWriter h;
        h << std::string_view{"AdsCoin/Dispute/Timeout/v1"} << genesis
          << opening.Commitment(genesis) << opened_height << resolve_by;
        return h.GetHash();
    }
    [[nodiscard]] uint256 Assignment(const uint256& genesis) const {
        HashWriter h;
        h << std::string_view{"AdsCoin/Dispute/Assignment/v1"} << genesis
          << opening.Commitment(genesis) << opened_height;
        return h.GetHash();
    }
};

// Pre-settlement disputes only. A paid award is not clawed back by this path.
// The deadline is supplied by consensus; it must leave time for resolution
// before reservation expiry. Ordinary transaction inputs must be verified
// separately, including rejection of protected escrow and bond spends.
inline std::optional<AdDisputeState> BuildAdDispute(
    const uint256& genesis, const CTransaction& tx, const AdAwardRecord& award,
    const AdCampaignState& campaign, const AdBudgetReservation& reservation,
    uint32_t height, uint32_t resolve_by)
{
    const auto p = DecodeAdDisputePayload<AdDispute>(tx, TRANSACTION_ADSCOIN_AD_DISPUTE);
    if (!p || genesis.IsNull() || !award.ValidShape() || !campaign.ValidShape() ||
        !campaign.IsOpen() || !reservation.ValidShape() || reservation.released ||
        reservation.consumed != 0 || reservation.Outstanding() <= 0 ||
        height <= award.recorded_height || resolve_by <= height ||
        resolve_by >= reservation.expires_height ||
        p->award_id != award.award.Id(genesis) ||
        p->award_commitment != award.award.Commitment(genesis) ||
        p->award_commitment != reservation.award_commitment ||
        award.award.campaign_id != campaign.campaign.Id(genesis) ||
        reservation.campaign != award.award.campaign_id) return std::nullopt;
    const auto& key = p->party == 1 ? campaign.campaign.advertiser_key : award.award.publisher_key;
    if (!VerifyAdAwardSignature(p->Commitment(genesis), key, p->signature)) return std::nullopt;
    AdDisputeState state{*p, reservation.campaign, height, resolve_by, 0, {}, 0};
    if (!state.ValidShape()) return std::nullopt;
    return state;
}

// Quorum must be reconstructed against the opening block on the candidate
// parent's chain. The distinct assignment domain prevents PoAD votes from
// authorizing dispute resolutions.
inline bool CheckAdDisputeResolution(const uint256& genesis, const CTransaction& tx,
    const AdDisputeState& state, const AdQuorum& quorum, uint32_t height)
{
    const auto p = DecodeAdDisputePayload<AdDisputeResolution>(tx, TRANSACTION_ADSCOIN_AD_RESOLUTION);
    return p && !genesis.IsNull() && state.ValidShape() && state.Pending() &&
        height > state.opened_height && height <= state.resolve_by &&
        p->award_id == state.opening.award_id &&
        p->dispute_commitment == state.opening.Commitment(genesis) &&
        quorum.anchor_height == state.opened_height &&
        quorum.assignment == state.Assignment(genesis) &&
        p->certificate.commitment == p->Commitment(genesis) &&
        VerifyAdQuorumCertificate(genesis, quorum, p->certificate);
}

class AdDisputeLedger {
    const uint256 genesis;
    AdCowMap<AdDisputeState> records;
    std::map<uint256, AdDisputeState> changes;
    uint256 parent_tip;
    friend class AdDisputeDb;
    AdCowMap<std::set<uint256>> pending_by_campaign;
    using Deadlines = std::multimap<uint32_t, uint256>;
    std::shared_ptr<Deadlines> deadlines{std::make_shared<Deadlines>()};
    void DetachDeadlines() {
        if (!deadlines.unique()) deadlines = std::make_shared<Deadlines>(*deadlines);
    }
    void IndexPending(const uint256& id, const AdDisputeState& state) {
        const auto* existing = pending_by_campaign.Find(state.campaign);
        auto ids = existing ? *existing : std::set<uint256>{};
        ids.insert(id);
        pending_by_campaign.Set(state.campaign, std::move(ids));
        DetachDeadlines();
        deadlines->emplace(state.resolve_by, id);
    }
    void RemovePending(const uint256& id, const AdDisputeState& state) {
        const auto* existing = pending_by_campaign.Find(state.campaign);
        if (!existing || !existing->count(id))
            throw EvoDbInconsistencyError("Missing pending dispute campaign index");
        auto ids = *existing;
        ids.erase(id);
        if (ids.empty()) pending_by_campaign.Erase(state.campaign);
        else pending_by_campaign.Set(state.campaign, std::move(ids));
        DetachDeadlines();
        auto [first, last] = deadlines->equal_range(state.resolve_by);
        for (auto d = first; d != last; ++d) {
            if (d->second == id) { deadlines->erase(d); return; }
        }
        throw EvoDbInconsistencyError("Missing pending dispute deadline");
    }
public:
    AdDisputeLedger(const uint256& chain_genesis, std::map<uint256, AdDisputeState> parent)
        : genesis(chain_genesis) {
        if (genesis.IsNull()) throw EvoDbInconsistencyError("Invalid dispute chain");
        for (const auto& [id, record] : parent) {
            if (!record.ValidShape() || id != record.opening.award_id)
                throw EvoDbInconsistencyError("Invalid dispute record");
            if (record.Pending()) IndexPending(id, record);
        }
        records = AdCowMap<AdDisputeState>(std::move(parent));
    }
    // The pending indexes come from the same confirmed snapshot as the
    // authenticated lazy record map. Historical resolved records stay unloaded.
    AdDisputeLedger(const uint256& chain_genesis, AdCowMap<AdDisputeState> parent,
        std::map<uint256, std::set<uint256>> campaigns,
        const std::map<uint32_t, std::set<uint256>>& pending_deadlines)
        : genesis(chain_genesis), records(std::move(parent)),
          pending_by_campaign(std::move(campaigns)) {
        if (genesis.IsNull()) throw EvoDbInconsistencyError("Invalid dispute chain");
        for (const auto& [height, ids] : pending_deadlines)
            for (const auto& id : ids) deadlines->emplace(height, id);
    }
    // Timeout does not establish fraud or authorize payment. The expired
    // award remains blocked; ordinary reservation expiry releases its funds.
    void Expire(uint32_t height) {
        while (!deadlines->empty() && deadlines->begin()->first < height) {
            const auto id = deadlines->begin()->second;
            const auto* found = records.Find(id);
            if (!found || !found->Pending() || found->resolve_by != deadlines->begin()->first)
                throw EvoDbInconsistencyError("Invalid dispute deadline index");
            auto state = *found;
            RemovePending(id, state);
            state.verdict = static_cast<uint8_t>(AdDisputeVerdict::EXPIRED);
            state.resolution = state.TimeoutCommitment(genesis);
            state.resolved_height = height;
            records.Set(id, state);
            changes.insert_or_assign(id, state);
        }
    }
    [[nodiscard]] bool BlocksSettlement(const uint256& id) const {
        const auto* state = records.Find(id);
        return state && state->verdict !=
            static_cast<uint8_t>(AdDisputeVerdict::UPHOLD_AWARD);
    }
    [[nodiscard]] bool PendingAward(const uint256& id) const {
        const auto* state = records.Find(id);
        return state && state->Pending();
    }
    [[nodiscard]] bool PendingCampaign(const uint256& campaign) const {
        return pending_by_campaign.Contains(campaign);
    }
    [[nodiscard]] bool Open(const CTransaction& tx, const AdAwardRecord& award,
        const AdCampaignState& campaign, const AdBudgetReservation& reservation,
        uint32_t height, uint32_t resolve_by) {
        const auto state = BuildAdDispute(genesis, tx, award, campaign, reservation, height, resolve_by);
        if (!state || records.Contains(state->opening.award_id)) return false;
        records.Set(state->opening.award_id, *state);
        changes.insert_or_assign(state->opening.award_id, *state);
        IndexPending(state->opening.award_id, *state);
        return true;
    }
    [[nodiscard]] bool Resolve(const CTransaction& tx, const AdQuorum& quorum, uint32_t height) {
        const auto p = DecodeAdDisputePayload<AdDisputeResolution>(tx, TRANSACTION_ADSCOIN_AD_RESOLUTION);
        if (!p) return false;
        const auto* found = records.Find(p->award_id);
        if (!found || !CheckAdDisputeResolution(genesis, tx, *found, quorum, height))
            return false;
        auto next = *found;
        next.verdict = p->verdict;
        next.resolution = p->Commitment(genesis);
        next.resolved_height = height;
        if (!next.ValidShape()) return false;
        RemovePending(p->award_id, *found);
        records.Set(p->award_id, next);
        changes.insert_or_assign(p->award_id, next);
        return true;
    }
    [[nodiscard]] std::optional<AdDisputeState> Read(const uint256& id) const {
        const auto* value = records.Find(id);
        return value ? std::optional<AdDisputeState>{*value} : std::nullopt;
    }
    [[nodiscard]] const std::map<uint256, AdDisputeState>& Changes() const { return changes; }
    [[nodiscard]] std::map<uint256, AdDisputeState> Records() const { return records.Materialize(); }
};
}
#endif
