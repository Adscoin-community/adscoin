// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#ifndef ADSCOIN_AD_AWARD_SIGNING_H
#define ADSCOIN_AD_AWARD_SIGNING_H

#include <adscoin/ad_peer_validation.h>
#include <map>
#include <variant>

namespace adscoin {
enum class AdAwardSignerRole : uint8_t { ADVERTISER = 1, EXCHANGE = 2 };

// Self-contained partial authorization, independent of gossip arrival order.
// The signatures authorize the existing consensus award commitment.
struct AdAwardSignatureMessage {
    uint8_t version{1};
    uint8_t role{0};
    AdAwardPayload proposal;
    std::array<uint8_t, 65> signature{};
    SERIALIZE_METHODS(AdAwardSignatureMessage, obj) {
        READWRITE(obj.version, obj.role, obj.proposal, obj.signature);
    }
    [[nodiscard]] bool ValidShape() const {
        const std::array<uint8_t, 65> empty{};
        return version == 1 && (role == 1 || role == 2) && proposal.ValidShape() &&
            proposal.award.advertiser_signature == empty &&
            proposal.award.exchange_signature == empty &&
            signature[0] >= 31 && signature[0] <= 34;
    }
    [[nodiscard]] bool Verify(const uint256& genesis, const AdPeerValidation& validator) const {
        if (!ValidShape()) return false;
        const auto signers = validator.ResolveAwardSigners(proposal);
        if (!signers) return false;
        const auto& key = role == 1 ? signers->advertiser : signers->exchange;
        return VerifyAdAwardSignature(proposal.award.Commitment(genesis), key, signature);
    }
};
inline constexpr size_t AD_PEER_SIGNATURE_LIMIT = AdAwardPayload::MAX_WIRE_BYTES + 67;
inline std::optional<AdAwardSignatureMessage> DecodeAdAwardSignature(DataStream& stream) {
    return DecodeAdPeerPayload<AdAwardSignatureMessage>(stream, AD_PEER_SIGNATURE_LIMIT);
}
inline uint256 AdPeerReplayKey(const uint256& genesis, const AdAwardSignatureMessage& message) {
    HashWriter h;
    h << std::string_view{"AdsCoin/Peer/AwardSignature/v1"} << genesis
      << message.proposal.award.Commitment(genesis) << message.role;
    return h.GetHash();
}

// Use a separate commitment to match the canonical bid book, without
// changing the existing consensus signature format.
inline uint256 AdSigningProposalId(const uint256& genesis, const AdAwardPayload& proposal) {
    HashWriter h;
    h << std::string_view{"AdsCoin/Peer/SigningProposal/v1"} << genesis
      << proposal.request.Commitment(genesis) << proposal.placement_nonce
      << proposal.award.Commitment(genesis);
    for (size_t i = 0; i < proposal.bids.size(); ++i)
        h << proposal.bids[i].Commitment(genesis) << proposal.terms[i].Commitment(genesis);
    return h.GetHash();
}

class AdAwardSigningPool {
    struct Pending {
        AdAwardPayload payload;
        uint256 proposal_id;
        bool advertiser{false};
        bool exchange{false};
    };
    std::map<uint256, Pending> pending;
    uint256 tip;
    static constexpr size_t MAX_PENDING = 256;
public:
    void ResetTip(const uint256& next) {
        if (next == tip) return;
        pending.clear();
        tip = next;
    }
    // Preserve authenticated partial signatures across ordinary block
    // connections. Revalidate both the proposal and each stored signature
    // against the new active-chain snapshot before publishing the new tip.
    void RevalidateTip(const uint256& genesis, const uint256& next,
        uint64_t now, uint64_t max_close_age, const AdPeerValidation& validator)
    {
        if (next.IsNull()) { ResetTip(next); return; }
        if (tip == next) { Prune(now, max_close_age); return; }
        auto updated = pending;
        for (auto it = updated.begin(); it != updated.end();) {
            const auto& p = it->second;
            const auto& r = p.payload.request;
            const auto signers = validator.ResolveAwardSigners(p.payload);
            if (now < r.closes_ms || now > r.delivery_end_ms ||
                now - r.closes_ms > max_close_age || !signers ||
                it->first != p.payload.award.Commitment(genesis) ||
                p.proposal_id != AdSigningProposalId(genesis, p.payload) ||
                (p.advertiser && !VerifyAdAwardSignature(it->first, signers->advertiser,
                    p.payload.award.advertiser_signature)) ||
                (p.exchange && !VerifyAdAwardSignature(it->first, signers->exchange,
                    p.payload.award.exchange_signature))) {
                it = updated.erase(it);
            } else ++it;
        }
        pending.swap(updated);
        tip = next;
    }

    // Role 3 is a local cursor tag for a complete award, not a wire role.
    using RelayCursor = std::pair<uint256, uint8_t>;
    using RelayPayload = std::variant<AdAwardSignatureMessage, AdAwardPayload>;
    [[nodiscard]] std::optional<std::pair<RelayCursor, RelayPayload>> Next(
        const uint256& genesis, const std::optional<RelayCursor>& after,
        const AdPeerValidation& validator) const
    {
        auto it = after ? pending.lower_bound(after->first) : pending.begin();
        for (; it != pending.end(); ++it) {
            const auto& [id, entry] = *it;
            const uint8_t previous = after && after->first == id ? after->second : 0;
            if (entry.advertiser && entry.exchange) {
                if (previous < 3 && validator.Verify(entry.payload))
                    return std::make_pair(RelayCursor{id, 3}, RelayPayload{entry.payload});
                continue;
            }
            auto proposal = entry.payload;
            proposal.award.advertiser_signature = {};
            proposal.award.exchange_signature = {};
            for (uint8_t role = 1; role <= 2; ++role) {
                if (role <= previous || !(role == 1 ? entry.advertiser : entry.exchange)) continue;
                AdAwardSignatureMessage message{1, role, proposal,
                    role == 1 ? entry.payload.award.advertiser_signature : entry.payload.award.exchange_signature};
                if (message.Verify(genesis, validator))
                    return std::make_pair(RelayCursor{id, role}, RelayPayload{std::move(message)});
            }
        }
        return std::nullopt;
    }

    [[nodiscard]] std::vector<AdAwardPayload> Completed() const {
        std::vector<AdAwardPayload> result;
        for (const auto& [id, entry] : pending)
            if (entry.advertiser && entry.exchange) result.push_back(entry.payload);
        return result;
    }
    [[nodiscard]] bool HasRole(const uint256& commitment, uint8_t role) const {
        const auto it = pending.find(commitment);
        return it != pending.end() && (role == 1 ? it->second.advertiser : it->second.exchange);
    }
    [[nodiscard]] std::vector<AdAwardPayload> UnsignedForRole(uint8_t role) const {
        std::vector<AdAwardPayload> result;
        for (const auto& [id, entry] : pending) {
            if (role == 1 ? entry.advertiser : entry.exchange) continue;
            auto proposal = entry.payload;
            proposal.award.advertiser_signature = {};
            proposal.award.exchange_signature = {};
            result.push_back(std::move(proposal));
        }
        return result;
    }

    [[nodiscard]] std::vector<AdAwardSignatureMessage> Save() const {
        std::vector<AdAwardSignatureMessage> result;
        for (const auto& [id, entry] : pending) {
            auto proposal = entry.payload;
            proposal.award.advertiser_signature = {};
            proposal.award.exchange_signature = {};
            if (entry.advertiser)
                result.push_back({1, 1, proposal, entry.payload.award.advertiser_signature});
            if (entry.exchange)
                result.push_back({1, 2, proposal, entry.payload.award.exchange_signature});
        }
        return result;
    }

    void Restore(const uint256& genesis, const uint256& next,
        uint64_t now, uint64_t max_close_age, const AdPeerValidation& validator,
        const std::vector<AdAwardSignatureMessage>& saved)
    {
        if (saved.size() > MAX_PENDING * 2 || next.IsNull()) return;
        AdAwardSigningPool trial;
        trial.tip = next;
        for (const auto& message : saved)
            if (message.Verify(genesis, validator))
                (void)trial.Accept(genesis, message, now, max_close_age);
        pending.swap(trial.pending);
        tip = next;
    }

    void Prune(uint64_t now, uint64_t max_close_age) {
        for (auto it = pending.begin(); it != pending.end();) {
            const auto& r = it->second.payload.request;
            if (now > r.delivery_end_ms ||
                (now >= r.closes_ms && now - r.closes_ms > max_close_age))
                it = pending.erase(it);
            else ++it;
        }
    }
    // Must be called after signature verification against this exact tip.
    // Different winners or bid books are not merged.
    [[nodiscard]] bool Accept(const uint256& genesis, const AdAwardSignatureMessage& message,
                              uint64_t now, uint64_t max_close_age) {
        Prune(now, max_close_age);
        const auto& r = message.proposal.request;
        if (tip.IsNull() || genesis.IsNull() || !message.ValidShape() ||
            now < r.closes_ms || now > r.delivery_end_ms ||
            now - r.closes_ms > max_close_age) return false;
        const auto id = message.proposal.award.Commitment(genesis);
        const auto proposal_id = AdSigningProposalId(genesis, message.proposal);
        auto it = pending.find(id);
        if (it == pending.end()) {
            if (pending.size() >= MAX_PENDING) return false;
            it = pending.emplace(id, Pending{message.proposal, proposal_id}).first;
        }
        auto& p = it->second;
        if (p.proposal_id != proposal_id) return false;
        if (message.role == 1) {
            if (p.advertiser) return false;
            p.payload.award.advertiser_signature = message.signature;
            p.advertiser = true;
        } else {
            if (p.exchange) return false;
            p.payload.award.exchange_signature = message.signature;
            p.exchange = true;
        }
        return true;
    }
    [[nodiscard]] std::optional<AdAwardPayload> Complete(const uint256& commitment,
        const AdPeerValidation& validator) const {
        const auto it = pending.find(commitment);
        if (it == pending.end() || !it->second.advertiser || !it->second.exchange ||
            !validator.Verify(it->second.payload)) return std::nullopt;
        return it->second.payload;
    }
};
}
#endif
