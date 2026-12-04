// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#include <adscoin/genesis.h>
#include <adscoin/network_identity.h>
#include <adscoin/rinhash_header.h>
#include <arith_uint256.h>
#include <limits>
#define CHECK(x) do { if (!(x)) return __LINE__; } while (0)
int main()
{
    using adscoin::GenesisNetwork;
    constexpr uint32_t bits = 0x207fffff;
    const auto main = adscoin::MakeGenesisCandidate(GenesisNetwork::Main, 1796299200, bits);
    const auto test = adscoin::MakeGenesisCandidate(GenesisNetwork::Test, 1796299200, bits);
    const auto dev = adscoin::MakeGenesisCandidate(GenesisNetwork::Dev, 1796299200, bits);
    const auto reg = adscoin::MakeGenesisCandidate(GenesisNetwork::Regtest, 1796299200, bits);
    CHECK(main.hashMerkleRoot != test.hashMerkleRoot);
    CHECK(main.hashMerkleRoot != dev.hashMerkleRoot);
    CHECK(main.hashMerkleRoot != reg.hashMerkleRoot);
    CHECK(test.hashMerkleRoot != dev.hashMerkleRoot);
    CHECK(test.hashMerkleRoot != reg.hashMerkleRoot);
    CHECK(dev.hashMerkleRoot != reg.hashMerkleRoot);
    CHECK(main.hashPrevBlock.IsNull() && main.vtx.size() == 1);
    CHECK(main.vtx[0]->vout[0].nValue == 0 && main.vtx[0]->vout[0].scriptPubKey.IsUnspendable());
    arith_uint256 target;
    target.SetCompact(bits);
    CHECK(adscoin::MeetsGenesisTarget(ArithToUint256(target), bits));
    CHECK(!adscoin::MeetsGenesisTarget(ArithToUint256(target + 1), bits));
    CHECK(!adscoin::MeetsGenesisTarget(uint256{}, 0));
    CHECK(!adscoin::MeetsGenesisTarget(uint256{}, 0x20800001));
    CHECK(!adscoin::MeetsGenesisTarget(uint256{}, 0x23000001));
    CHECK(!adscoin::MeetsGenesisTarget(uint256{}, 0x02000100)); // noncanonical
    CHECK(!adscoin::MineGenesis(main, 2, 1));
    const auto found = adscoin::MineGenesis(reg, 0, 127);
    CHECK(found);
    const auto hash = adscoin::ComputeRinHash(*found);
    CHECK(hash && adscoin::MeetsGenesisTarget(*hash, bits));
    const auto repeat = adscoin::MineGenesis(reg, found->nNonce, found->nNonce);
    CHECK(repeat && repeat->nNonce == found->nNonce);
    constexpr uint32_t max = std::numeric_limits<uint32_t>::max();
    const auto final = adscoin::MineGenesis(reg, max, max);
    if (final) CHECK(final->nNonce == max);
    CHECK(!adscoin::ParseGenesisNetwork("dash"));
    for (const auto& identity : adscoin::NETWORK_IDENTITIES) {
        const auto fixed = adscoin::LoadFixedGenesis(identity.network);
        CHECK(fixed.nNonce == identity.nonce);
        CHECK(fixed.nTime == identity.timestamp);
        CHECK(fixed.nBits == identity.bits);
        CHECK(fixed.hashMerkleRoot.GetHex() == identity.merkle);
    }
    return 0;
}
