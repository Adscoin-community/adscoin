// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#ifndef ADSCOIN_GENESIS_H
#define ADSCOIN_GENESIS_H
#include <primitives/block.h>
#include <optional>
#include <string_view>
namespace adscoin {
enum class GenesisNetwork { Main, Test, Dev, Regtest };
// Offline candidate only; does not change active chain parameters.
CBlock MakeGenesisCandidate(GenesisNetwork network, uint32_t timestamp, uint32_t bits);
bool MeetsGenesisTarget(const uint256& hash, uint32_t bits);
// Bounded inclusive search. Invalid target, hash failure or exhaustion returns nullopt.
std::optional<CBlock> MineGenesis(CBlock candidate, uint32_t first, uint32_t last);
std::optional<GenesisNetwork> ParseGenesisNetwork(std::string_view name);
} // namespace adscoin
#endif
