// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#include <adscoin/genesis.h>
#include <adscoin/rinhash_header.h>
#include <charconv>
#include <iostream>
#include <string_view>
#include <system_error>

namespace {
bool ParseU32(std::string_view text, uint32_t& result, int base)
{
    if (base == 16 && text.starts_with("0x")) text.remove_prefix(2);
    if (text.empty()) return false;
    const auto [end, ec] = std::from_chars(text.data(), text.data() + text.size(), result, base);
    return ec == std::errc{} && end == text.data() + text.size();
}
}

int main(int argc, char** argv)
{
    if (argc != 6) {
        std::cerr << "Usage: adscoin-genesis <main|test|dev|regtest> <timestamp> <hex-bits> <first-nonce> <last-nonce>\n";
        return 2;
    }
    const auto network = adscoin::ParseGenesisNetwork(argv[1]);
    uint32_t timestamp{}, bits{}, first{}, last{};
    if (!network || !ParseU32(argv[2], timestamp, 10) || !ParseU32(argv[3], bits, 16) ||
        !ParseU32(argv[4], first, 10) || !ParseU32(argv[5], last, 10) || first > last) {
        std::cerr << "Invalid argument\n";
        return 2;
    }
    auto block = adscoin::MineGenesis(adscoin::MakeGenesisCandidate(*network, timestamp, bits), first, last);
    if (!block) {
        std::cerr << "No candidate: invalid target, hash error, or nonce range exhausted\n";
        return 1;
    }
    const auto hash = adscoin::ComputeRinHash(*block);
    if (!hash || !adscoin::MeetsGenesisTarget(*hash, bits)) return 1;
    std::cout << "network=" << argv[1] << "\ntime=" << timestamp
              << "\nbits=0x" << std::hex << bits << std::dec
              << "\nnonce=" << block->nNonce
              << "\nmerkle=" << block->hashMerkleRoot.GetHex()
              << "\nhash=" << hash->GetHex() << '\n';
    return 0;
}
