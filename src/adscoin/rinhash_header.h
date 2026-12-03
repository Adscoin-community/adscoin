// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#ifndef ADSCOIN_RINHASH_HEADER_H
#define ADSCOIN_RINHASH_HEADER_H
#include <uint256.h>
#include <optional>
class CBlockHeader;
namespace adscoin {
// Development-only hash adapter. Raw digest bytes go into uint256 storage
// in their original order (uint256 display reverses these bytes).
// Failure is explicit; callers must never substitute a zero hash.
[[nodiscard]] std::optional<uint256> ComputeRinHash(const CBlockHeader& header);
} // namespace adscoin
#endif
