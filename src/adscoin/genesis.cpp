// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#include <adscoin/genesis.h>
#include <adscoin/rinhash_header.h>
#include <arith_uint256.h>
#include <consensus/merkle.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <stdexcept>
#include <string>
#include <vector>

namespace adscoin {
namespace {
std::optional<arith_uint256> DecodeTarget(uint32_t bits)
{
    bool negative{false}, overflow{false};
    arith_uint256 target;
    target.SetCompact(bits, &negative, &overflow);
    if (negative || overflow || target == 0 || target.GetCompact() != bits) return std::nullopt;
    return target;
}
std::string_view NetworkName(GenesisNetwork network)
{
    switch (network) {
    case GenesisNetwork::Main: return "main";
    case GenesisNetwork::Test: return "test";
    case GenesisNetwork::Dev: return "dev";
    case GenesisNetwork::Regtest: return "regtest";
    }
    throw std::invalid_argument("invalid genesis network");
}
} // namespace

std::optional<GenesisNetwork> ParseGenesisNetwork(std::string_view name)
{
    if (name == "main") return GenesisNetwork::Main;
    if (name == "test") return GenesisNetwork::Test;
    if (name == "dev") return GenesisNetwork::Dev;
    if (name == "regtest") return GenesisNetwork::Regtest;
    return std::nullopt;
}

CBlock MakeGenesisCandidate(GenesisNetwork network, uint32_t timestamp, uint32_t bits)
{
    const std::string message = "AdsCoin genesis v1 / " + std::string{NetworkName(network)};
    CMutableTransaction tx;
    tx.nVersion = 1;
    tx.nType = TRANSACTION_NORMAL;
    tx.vin.resize(1);
    tx.vout.resize(1);
    tx.vin[0].scriptSig = CScript() << 486604799 << CScriptNum(4)
        << std::vector<unsigned char>(message.begin(), message.end());
    tx.vout[0].nValue = 0;
    tx.vout[0].scriptPubKey = CScript() << OP_RETURN;
    CBlock block;
    block.nVersion = 1;
    block.nTime = timestamp;
    block.nBits = bits;
    block.nNonce = 0;
    block.hashPrevBlock.SetNull();
    block.vtx.push_back(MakeTransactionRef(std::move(tx)));
    block.hashMerkleRoot = BlockMerkleRoot(block);
    return block;
}

bool MeetsGenesisTarget(const uint256& hash, uint32_t bits)
{
    const auto target = DecodeTarget(bits);
    return target && UintToArith256(hash) <= *target;
}

std::optional<CBlock> MineGenesis(CBlock candidate, uint32_t first, uint32_t last)
{
    const auto target = DecodeTarget(candidate.nBits);
    if (!target || first > last) return std::nullopt;
    for (uint64_t nonce = first; nonce <= last; ++nonce) {
        candidate.nNonce = static_cast<uint32_t>(nonce);
        const auto hash = ComputeRinHash(candidate);
        if (!hash) return std::nullopt;
        if (UintToArith256(*hash) <= *target) return candidate;
    }
    return std::nullopt;
}
} // namespace adscoin
