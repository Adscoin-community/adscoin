// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#include <adscoin/rinhash_header.h>
#include <primitives/block.h>
#include <streams.h>
#include <rinhash.h>
#include <vector>

namespace adscoin {
std::optional<uint256> ComputeRinHash(const CBlockHeader& header)
{
    static_assert(RINHASH_INPUT_SIZE == 80);
    static_assert(RINHASH_HASH_SIZE == 32);
    static_assert(RINHASH_ALGORITHM_VERSION == 1);
    std::vector<unsigned char> bytes;
    VectorWriter writer{bytes, 0};
    writer << header;
    if (bytes.size() != RINHASH_INPUT_SIZE) return std::nullopt;
    uint256 result;
    if (rinhash_compute(bytes.data(), bytes.size(), result.begin()) != RINHASH_OK) {
        return std::nullopt;
    }
    return result;
}
} // namespace adscoin
