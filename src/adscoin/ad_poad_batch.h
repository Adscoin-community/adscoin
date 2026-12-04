// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#ifndef ADSCOIN_AD_POAD_BATCH_H
#define ADSCOIN_AD_POAD_BATCH_H
#include <adscoin/ad_poad.h>
#include <adscoin/ad_quorum.h>
#include <limits>

namespace adscoin {
// Domain-separated leaves and internal nodes. The batch commitment also
// commits to the count, removing ambiguity from odd-leaf duplication.
inline uint256 AdPoADLeaf(const uint256& genesis, const AdDeliveryEvent& event)
{
    HashWriter h;
    h << std::string_view{"AdsCoin/PoAD/Leaf/v1"} << genesis
      << event.ClaimKey(genesis) << event.Id(genesis);
    return h.GetHash();
}
inline uint256 AdPoADParent(const uint256& left, const uint256& right)
{
    HashWriter h;
    h << std::string_view{"AdsCoin/PoAD/Branch/v1"} << left << right;
    return h.GetHash();
}
inline std::optional<uint256> AdPoADRoot(std::vector<uint256> level)
{
    if (level.empty()) return std::nullopt;
    while (level.size() > 1) {
        std::vector<uint256> next;
        next.reserve(level.size() / 2 + level.size() % 2);
        for (size_t i = 0; i < level.size(); i += 2)
            next.push_back(AdPoADParent(level[i], level[std::min(i + 1, level.size() - 1)]));
        level = std::move(next);
    }
    return level.front();
}

struct AdPoADBatch {
    uint8_t version{2};
    uint256 campaign_id;
    uint256 anchor;
    uint32_t anchor_height{0};
    uint32_t epoch{0};
    uint32_t count{0};
    uint256 root;
    uint32_t sequence{0}; // campaign-global settlement sequence, starting at one
    SERIALIZE_METHODS(AdPoADBatch, obj) {
        READWRITE(obj.version, obj.campaign_id, obj.anchor, obj.anchor_height,
                  obj.epoch, obj.count, obj.root, obj.sequence);
    }
    [[nodiscard]] bool ValidShape() const {
        return version == 2 && sequence > 0 && !campaign_id.IsNull() && !anchor.IsNull() &&
            anchor_height > 0 && count > 0 && !root.IsNull();
    }
    [[nodiscard]] uint256 Assignment(const uint256& genesis) const {
        HashWriter h;
        h << std::string_view{"AdsCoin/PoAD/Assignment/v2"} << genesis << campaign_id << epoch << sequence;
        return h.GetHash();
    }
    [[nodiscard]] uint256 Commitment(const uint256& genesis) const {
        HashWriter h;
        h << std::string_view{"AdsCoin/PoAD/Batch/v2"} << genesis << *this;
        return h.GetHash();
    }
};

// Construct one canonical batch from already authenticated receipts.
// The caller must still resolve confirmed awards and check reservations.
inline std::optional<AdPoADBatch> BuildAdPoADBatch(const uint256& genesis,
    const uint256& campaign, const uint256& anchor, uint32_t anchor_height,
    uint32_t epoch, std::vector<AdDeliveryEvent>& events, uint32_t max_events,
    uint32_t sequence)
{
    if (genesis.IsNull() || campaign.IsNull() || anchor.IsNull() ||
        !anchor_height || !sequence || events.empty() || events.size() > max_events ||
        events.size() > std::numeric_limits<uint32_t>::max()) return std::nullopt;
    auto sorted = events;
    std::sort(sorted.begin(), sorted.end(), [&](const auto& a, const auto& b) {
        return a.ClaimKey(genesis) < b.ClaimKey(genesis);
    });
    std::vector<uint256> leaves;
    std::optional<uint256> previous;
    for (const auto& event : sorted) {
        if (!event.ValidShape() || event.campaign_id != campaign) return std::nullopt;
        const auto key = event.ClaimKey(genesis);
        if (previous && !(*previous < key)) return std::nullopt;
        previous = key;
        leaves.push_back(AdPoADLeaf(genesis, event));
    }
    const auto root = AdPoADRoot(std::move(leaves));
    if (!root) return std::nullopt;
    AdPoADBatch batch;
    batch.campaign_id = campaign;
    batch.anchor = anchor;
    batch.anchor_height = anchor_height;
    batch.epoch = epoch;
    batch.sequence = sequence;
    batch.count = static_cast<uint32_t>(sorted.size());
    batch.root = *root;
    events.swap(sorted);
    return batch;
}

// The caller supplies the anchor and epoch determined by consensus and
// a bounded event limit. Never accept an anchor chosen by the submitter.
// FactsResolver must authenticate the auction and delivery key.
template <typename FactsResolver, typename StrictVerifier, typename AlreadyClaimed>
[[nodiscard]] std::optional<AdClaimSet> VerifyAdPoADBatch(
    const uint256& genesis, const AdPoADBatch& batch,
    const std::vector<AdDeliveryEvent>& events, const AdQuorum& quorum,
    const AdQuorumCertificate& certificate, uint32_t max_events,
    FactsResolver&& resolve, StrictVerifier&& verify, AlreadyClaimed&& claimed)
{
    if (genesis.IsNull() || !batch.ValidShape() || max_events == 0 ||
        batch.count > max_events || events.size() != batch.count ||
        batch.anchor != quorum.anchor || batch.anchor_height != quorum.anchor_height ||
        batch.Assignment(genesis) != quorum.assignment ||
        batch.Commitment(genesis) != certificate.commitment ||
        !VerifyAdQuorumCertificate(genesis, quorum, certificate)) return std::nullopt;
    AdClaimSet claims;
    std::vector<uint256> leaves;
    leaves.reserve(events.size());
    std::optional<uint256> previous;
    for (const auto& event : events) {
        if (event.campaign_id != batch.campaign_id || !event.ValidShape()) return std::nullopt;
        const auto key = event.ClaimKey(genesis);
        if (previous && !(*previous < key)) return std::nullopt;
        previous = key;
        const auto facts = resolve(event);
        if (!facts || !VerifyAdDeliveryEvent(genesis, event, *facts, verify) ||
            !claims.Insert(genesis, event, claimed)) return std::nullopt;
        leaves.push_back(AdPoADLeaf(genesis, event));
    }
    const auto root = AdPoADRoot(std::move(leaves));
    if (!root || *root != batch.root) return std::nullopt;
    return claims;
}

// Verify an inclusion proof with exact length, index and canonical
// duplication at odd-width levels. No claim is authorized by inclusion alone.
inline bool VerifyAdPoADInclusion(const uint256& leaf, uint32_t index,
                                  uint32_t count, const std::vector<uint256>& siblings,
                                  const uint256& root)
{
    if (count == 0 || index >= count || siblings.size() > 32) return false;
    uint256 current = leaf;
    size_t depth = 0;
    while (count > 1) {
        if (depth >= siblings.size()) return false;
        const auto& sibling = siblings[depth++];
        if ((index & 1U) != 0) current = AdPoADParent(sibling, current);
        else {
            if (index == count - 1 && sibling != current) return false;
            current = AdPoADParent(current, sibling);
        }
        index /= 2;
        count = count / 2 + count % 2;
    }
    return depth == siblings.size() && current == root;
}
}
#endif
