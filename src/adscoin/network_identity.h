// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#ifndef ADSCOIN_NETWORK_IDENTITY_H
#define ADSCOIN_NETWORK_IDENTITY_H
#include <adscoin/genesis.h>
#include <array>
#include <cstdint>
#include <string_view>
namespace adscoin {
struct NetworkIdentity {
    GenesisNetwork network;
    uint32_t timestamp, bits, nonce;
    std::string_view merkle, hash;
    std::array<unsigned char, 4> magic;
    uint16_t p2p_port, rpc_port, tor_port;
    std::string_view dns_seed;
};
// Candidate network identities; activation requires coordinated chain migration.
inline constexpr std::array<NetworkIdentity, 4> NETWORK_IDENTITIES{{
    {GenesisNetwork::Main, 1796302787u, 0x1e0ffff0u, 1334870u,
     "e84d606eab3e952e2c5cce42737986d2edacb710d6f585a4cbc5c9599fe54c2a",
     "00000e33562b79b8c39cf3df0bbb3e597e452fb06b428ede1779205186269763",
     {0xa7, 0xd3, 0x91, 0xe5}, 28449, 28448, 28447, "seed.ads.rin.vc"},
    {GenesisNetwork::Test, 1796302787u, 0x1f00ffffu, 203864u,
     "14ed0ce203faef0fe61b8c613260c669d94f112810d2ecebb4a72064c29b4d2b",
     "0000368382e22b9b306909c6a1481ae95ad50fda3d48db396f24b1d0cef9c00d",
     {0xa8, 0xd3, 0x91, 0xe5}, 28459, 28458, 28457, ""},
    {GenesisNetwork::Dev, 1796302787u, 0x2000ffffu, 411u,
     "28f508aa9a576989a645055132043767c29efb6e466ac77b363cd4e047987a6f",
     "00f98172d7722dac233193d7af9e94898d44ff2c2c5de9ab05464cd0fae6937f",
     {0xa9, 0xd3, 0x91, 0xe5}, 28469, 28468, 28467, ""},
    {GenesisNetwork::Regtest, 1796302787u, 0x207fffffu, 1u,
     "eba8da12b7cd21569f18c3aa317fe0cabd70b52c521747c5741ad82995bf9640",
     "403c223ce7208047a703b2c380622529f1b6da97eaa39478dc55c69893d8dad0",
     {0xaa, 0xd3, 0x91, 0xe5}, 28479, 28478, 28477, ""}
}};
const NetworkIdentity& GetNetworkIdentity(GenesisNetwork network);
// Reconstruct and verify fixed Merkle root, RinHash and target; never mine at startup.
CBlock LoadFixedGenesis(GenesisNetwork network);
}
#endif
