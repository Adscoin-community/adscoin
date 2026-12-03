// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#ifndef ADSCOIN_TREASURY_QUORUM_H
#define ADSCOIN_TREASURY_QUORUM_H
#include <adscoin/treasury_crypto.h>
#include <chain.h>
#include <evo/evodb.h>
#include <llmq/blockprocessor.h>
#include <llmq/commitment.h>
#include <optional>

namespace adscoin {
// Draft policy: deterministic latest mined quorum as of authorization epoch,
// with a 60-block maximum authorization lifetime and 120-block base-age cap.
// A certificate may not nominate an arbitrary historical quorum.
inline constexpr uint32_t TREASURY_AUTH_MAX_LIFETIME = 60;
inline constexpr uint32_t TREASURY_QUORUM_MAX_BASE_AGE = 120;
inline constexpr auto TREASURY_QUORUM_TYPE = Consensus::LLMQType::ADSCOIN_TREASURY_25_76;

// Requires the processor belonging to the candidate parent's chainstate.
// Missing indexed state is a local-state failure, not an invalid signature.
inline std::optional<CBLSPublicKey> ResolveTreasuryQuorumKey(
    const llmq::CQuorumBlockProcessor& processor, const CBlockIndex& parent,
    const TreasuryAuthorization& auth, uint32_t spend_height)
{
    if (parent.nHeight < 0 ||
        uint64_t{static_cast<uint32_t>(parent.nHeight)} + 1 != spend_height ||
        !auth.ValidMetadata(spend_height) ||
        auth.expiry_height - auth.epoch_height > TREASURY_AUTH_MAX_LIFETIME) return std::nullopt;
    const auto* epoch = parent.GetAncestor(static_cast<int>(auth.epoch_height));
    if (!epoch) return std::nullopt;
    bool unreadable = false;
    const auto bases = processor.GetMinedCommitmentsUntilBlock(TREASURY_QUORUM_TYPE, epoch, 1, &unreadable);
    if (unreadable) throw EvoDbInconsistencyError("Unreadable treasury quorum index");
    if (bases.empty()) return std::nullopt;
    const auto* base = bases.front();
    if (!base || base->nHeight < 0 || base->nHeight > epoch->nHeight ||
        epoch->GetAncestor(base->nHeight) != base ||
        static_cast<uint32_t>(epoch->nHeight - base->nHeight) > TREASURY_QUORUM_MAX_BASE_AGE ||
        base->GetBlockHash() != auth.quorum_hash) return std::nullopt;
    const auto [commitment, mined_hash] = processor.GetMinedCommitment(TREASURY_QUORUM_TYPE, auth.quorum_hash);
    if (mined_hash.IsNull() || commitment.IsNull() ||
        commitment.llmqType != TREASURY_QUORUM_TYPE || commitment.quorumHash != auth.quorum_hash)
        throw EvoDbInconsistencyError("Missing or inconsistent treasury commitment");
    // The mining window is fixed by the reserved nonrotating profile.
    bool mined_on_epoch_branch = false;
    for (int offset = 25; offset <= 45; ++offset) {
        const int64_t h = int64_t{base->nHeight} + offset;
        if (h > epoch->nHeight) break;
        const auto* carrier = epoch->GetAncestor(static_cast<int>(h));
        if (carrier && carrier->GetBlockHash() == mined_hash) {
            mined_on_epoch_branch = true;
            break;
        }
    }
    if (!mined_on_epoch_branch) return std::nullopt;
    if (commitment.nVersion != llmq::CFinalCommitment::BASIC_BLS_NON_INDEXED_QUORUM_VERSION ||
        commitment.signers.size() != 25 || commitment.validMembers.size() != 25 ||
        commitment.CountSigners() < 22 || commitment.CountValidMembers() < 22 ||
        !commitment.quorumPublicKey.IsValid()) return std::nullopt;
    return commitment.quorumPublicKey;
}
}
#endif
