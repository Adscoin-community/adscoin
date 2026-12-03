// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#include <adscoin/difficulty.h>
#include <limits>
#define CHECK(x) do { if (!(x)) return __LINE__; } while (0)
int main()
{
    using namespace adscoin;
    const arith_uint256 limit = arith_uint256().SetCompact(0x207fffff);
    const arith_uint256 target = arith_uint256().SetCompact(0x1e0ffff0);
    CHECK(Retarget(target, 1440, 1440, limit) == target);
    CHECK(Retarget(target, 720, 1440, limit) == target / 2);
    CHECK(Retarget(target, 2880, 1440, limit) == target * 2);
    CHECK(Retarget(target, -1, 1440, limit) == target / 3);
    CHECK(Retarget(target, std::numeric_limits<int64_t>::max(), 1440, limit) == target * 3);
    CHECK(Retarget(limit, 4320, 1440, limit) == limit);
    CHECK(Retarget(limit, 1440, 1440, limit) == limit);
    CHECK(Retarget(arith_uint256{1}, 480, 1440, limit) == 1);
    CHECK(ScaleTarget(arith_uint256{101}, 3, 2, limit) == 151);
    return 0;
}
