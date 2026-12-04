// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#ifndef ADSCOIN_TREASURY_AUTH_H
#define ADSCOIN_TREASURY_AUTH_H

#include <consensus/amount.h>
#include <hash.h>
#include <llmq/params.h>
#include <primitives/transaction.h>
#include <serialize.h>
#include <uint256.h>
#include <array>
#include <cstdint>
#include <set>
#include <string_view>

namespace adscoin {
// Wire-format reservation only: the transaction remains consensus-disabled.
struct TreasuryAuthorization {
    static constexpr uint8_t VERSION = 1;
    static constexpr size_t WIRE_SIZE = 1 + 32 + 4 + 4 + 32 + 8 + 96;
    uint8_t version{VERSION};
    uint256 proposal_id;
    uint32_t epoch_height{0};
    uint32_t expiry_height{0};
    uint256 quorum_hash;
    CAmount fee{0};
    std::array<uint8_t, 96> signature{};

    SERIALIZE_METHODS(TreasuryAuthorization, obj)
    {
        READWRITE(obj.version, obj.proposal_id, obj.epoch_height,
                  obj.expiry_height, obj.quorum_hash, obj.fee, obj.signature);
    }

    [[nodiscard]] bool ValidMetadata(uint32_t spend_height) const
    {
        return version == VERSION && !proposal_id.IsNull() && !quorum_hash.IsNull() &&
               epoch_height > 0 && epoch_height < spend_height &&
               spend_height <= expiry_height && MoneyRange(fee);
    }
};

// SHA256d of a domain-separated, canonical preimage. The explicit fee is
// additionally required to equal the UTXO-derived fee at validation time.
// No scriptSig is signed: the future treasury spend rule must require every
// input scriptSig to be empty. The signature is excluded, not zero-filled.
inline uint256 TreasuryAuthorizationHash(const uint256& genesis,
                                         const CTransaction& tx,
                                         const TreasuryAuthorization& auth)
{
    HashWriter h{};
    h << std::string_view{"AdsCoin/Treasury/Authorization/v1"};
    h << genesis << auth.version << auth.proposal_id << auth.epoch_height
      << auth.expiry_height << auth.quorum_hash << auth.fee;
    h << tx.nVersion << tx.nType;
    h << COMPACTSIZE(tx.vin.size());
    for (const auto& in : tx.vin) {
        h << in.prevout << in.nSequence;
    }
    h << tx.vout << tx.nLockTime;
    return h.GetHash();
}

// One request ID per proposal, epoch and quorum. Conflicting transaction
// bodies in the same session cannot receive another honest member vote.
// A new epoch permits a fresh certificate after the previous window expires.
inline uint256 TreasuryRequestId(const uint256& genesis, const TreasuryAuthorization& auth)
{
    HashWriter h;
    h << std::string_view{"AdsCoin/Treasury/Request/v1"} << genesis
      << auth.proposal_id << auth.epoch_height << auth.quorum_hash;
    return h.GetHash();
}

// Exactly the existing LLMQ SignHash wire preimage. Keep the treasury
// consensus helper independent of the node-only signature manager.
inline uint256 TreasuryQuorumSigningHash(const uint256& genesis,
                                          const CTransaction& tx,
                                          const TreasuryAuthorization& auth)
{
    HashWriter h;
    h << Consensus::LLMQType::ADSCOIN_TREASURY_25_76 << auth.quorum_hash
      << TreasuryRequestId(genesis, auth) << TreasuryAuthorizationHash(genesis, tx, auth);
    return h.GetHash();
}

inline bool ValidTreasuryInputsShape(const CTransaction& tx)
{
    if (!tx.IsSpecialTxVersion() || tx.nType != TRANSACTION_ADSCOIN_TREASURY_SPEND ||
        tx.vin.empty() || tx.vout.empty()) return false;
    std::set<COutPoint> seen;
    for (const auto& in : tx.vin) {
        if (in.prevout.IsNull() || !in.scriptSig.empty() || !seen.insert(in.prevout).second)
            return false;
    }
    return true;
}
}
#endif
