// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#include <adscoin/network_identity.h>
#include <adscoin/rinhash_header.h>
#include <stdexcept>
namespace adscoin {
const NetworkIdentity& GetNetworkIdentity(GenesisNetwork network)
{
    for (const auto& identity : NETWORK_IDENTITIES) {
        if (identity.network == network) return identity;
    }
    throw std::invalid_argument("Unknown AdsCoin network");
}
CBlock LoadFixedGenesis(GenesisNetwork network)
{
    const auto& identity = GetNetworkIdentity(network);
    auto block = MakeGenesisCandidate(network, identity.timestamp, identity.bits);
    block.nNonce = identity.nonce;
    const auto digest = ComputeRinHash(block);
    if (block.hashMerkleRoot.GetHex() != identity.merkle || !digest ||
        digest->GetHex() != identity.hash || !MeetsGenesisTarget(*digest, identity.bits)) {
        throw std::runtime_error("AdsCoin fixed genesis verification failed");
    }
    return block;
}
}
