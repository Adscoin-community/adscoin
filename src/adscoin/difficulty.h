// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#ifndef ADSCOIN_DIFFICULTY_H
#define ADSCOIN_DIFFICULTY_H
#include <arith_uint256.h>
#include <algorithm>
#include <cstdint>
namespace adscoin {
inline constexpr int DIFFICULTY_WINDOW = 24;
inline constexpr int64_t TARGET_SPACING = 60;
// Exact floor(target * numerator / denominator), saturating at limit.
// Decompose before multiplication to avoid overflow of 256-bit intermediates.
// All callers use positive denominator and bounded numerator/denominator.
inline arith_uint256 ScaleTarget(const arith_uint256& target, uint32_t numerator,
                                uint32_t denominator, const arith_uint256& limit)
{
    const arith_uint256 quotient = target / denominator;
    const arith_uint256 remainder = target - quotient * denominator;
    if (quotient > limit / numerator) return limit;
    const arith_uint256 base = quotient * numerator;
    const arith_uint256 tail = (remainder * numerator) / denominator;
    if (tail > limit - base) return limit;
    const arith_uint256 result = base + tail;
    return result == 0 ? arith_uint256{1} : result;
}
// A bounded window retarget, with exactly one time interval per target sample.
// Negative/reversed timestamps cannot yield a negative multiplier.
inline arith_uint256 Retarget(const arith_uint256& average, int64_t elapsed,
                             uint32_t expected, const arith_uint256& limit)
{
    const uint32_t bounded = static_cast<uint32_t>(std::clamp<int64_t>(
        elapsed, expected / 3, static_cast<int64_t>(expected) * 3));
    return ScaleTarget(average, bounded, expected, limit);
}
}
#endif
