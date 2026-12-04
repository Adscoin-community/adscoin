// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#ifndef ADSCOIN_TREASURY_CRYPTO_H
#define ADSCOIN_TREASURY_CRYPTO_H
#include <adscoin/treasury_governance.h>
#include <bls/bls.h>
#include <span.h>

namespace adscoin {
// This helper authenticates a message against an already trusted key.
// The caller must independently establish snapshot membership, mined quorum
// commitment, candidate-parent ancestry, signing interval and proposal approval.
inline bool VerifyTreasurySignature(const CBLSPublicKey& trusted_key,
                                    const uint256& digest,
                                    const std::array<uint8_t, 96>& bytes)
{
    if (!trusted_key.IsValid()) return false;
    const CBLSSignature sig{Span<const uint8_t>{bytes}, BLSScheme::Basic};
    return sig.IsValid() && sig.ToBytes(BLSScheme::Basic) == bytes &&
           sig.VerifyInsecure(trusted_key, digest, BLSScheme::Basic);
}
inline bool VerifyTreasuryVoteSignature(const uint256& genesis, const TreasuryVote& vote,
                                        const CBLSPublicKey& snapshot_operator_key)
{
    return vote.ValidShape() &&
           VerifyTreasurySignature(snapshot_operator_key, vote.SigningHash(genesis), vote.signature);
}
inline bool VerifyTreasuryAuthorizationSignature(const uint256& genesis, const CTransaction& tx,
                                                  const TreasuryAuthorization& auth,
                                                  uint32_t spend_height,
                                                  const CBLSPublicKey& committed_quorum_key)
{
    return auth.ValidMetadata(spend_height) && ValidTreasuryInputsShape(tx) &&
           VerifyTreasurySignature(committed_quorum_key,
                                  TreasuryQuorumSigningHash(genesis, tx, auth), auth.signature);
}
}
#endif
