// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#include <adscoin/subsidy.h>
#include <limits>
#define CHECK(x) do { if (!(x)) return __LINE__; } while (0)
int main()
{
    using namespace adscoin;
    CHECK(BlockSubsidy(-1) == 0);
    CHECK(BlockSubsidy(0) == 0);
    CHECK(BlockSubsidy(1) == 250 * COIN);
    CHECK(BlockSubsidy(HALVING_INTERVAL) == 250 * COIN);
    CHECK(BlockSubsidy(HALVING_INTERVAL + 1) == 125 * COIN);
    CHECK(BlockSubsidy(2 * HALVING_INTERVAL + 1) == 625 * COIN / 10);
    CHECK(BlockSubsidy(std::numeric_limits<int64_t>::max()) == 0);
    CHECK(ScheduledSupply() == 99999999970000000LL);
    CHECK(MoneyRange(SUPPLY_CAP));
    CHECK(!MoneyRange(SUPPLY_CAP + 1));
    const auto first = SplitSubsidy(1);
    CHECK(first.miner == 150 * COIN && first.masternode == 75 * COIN && first.treasury == 25 * COIN);
    for (int64_t era = 0; era < 64; ++era) {
        const auto height = era * HALVING_INTERVAL + 1;
        const auto shares = SplitSubsidy(height);
        CHECK(shares.miner + shares.masternode + shares.treasury == BlockSubsidy(height));
        CHECK(shares.miner >= 0 && shares.masternode >= 0 && shares.treasury >= 0);
    }
    return 0;
}
