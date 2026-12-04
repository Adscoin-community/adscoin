// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#include <adscoin/rinhash_header.h>
#include <primitives/block.h>
#include <util/strencodings.h>
#include <algorithm>
#include <iostream>

int main()
{
    CBlockHeader header;
    const auto hash = adscoin::ComputeRinHash(header);
    const auto expected = ParseHex("94a91eed857dfa0e04e8fc01255f801194f139fe4ba3beada920d6e9d0bfc048");
    if (!hash || expected.size() != 32 ||
        !std::equal(expected.begin(), expected.end(), hash->begin())) {
        std::cerr << "RinHash zero-header vector mismatch\n";
        return 1;
    }
    header.nVersion = 1;
    const auto second = adscoin::ComputeRinHash(header);
    const auto expected_second = ParseHex("808a36f839f9c8172629bab03eaa69a45b80dd02c185dc41383397eacb11189c");
    if (!second || expected_second.size() != 32 ||
        !std::equal(expected_second.begin(), expected_second.end(), second->begin())) {
        std::cerr << "RinHash version-one vector mismatch\n";
        return 1;
    }
    return 0;
}
