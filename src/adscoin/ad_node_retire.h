// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#ifndef ADSCOIN_AD_NODE_RETIRE_H
#define ADSCOIN_AD_NODE_RETIRE_H
#include <adscoin/ad_node.h>
#include <coins.h>

namespace adscoin {
struct AdNodeRetire {
    uint8_t version{1};
    uint256 node_id;
    uint32_t expected_sequence{0};
    std::array<uint8_t, 65> signature{};
    static constexpr size_t WIRE_SIZE = 1 + 32 + 4 + 65;
    SERIALIZE_METHODS(AdNodeRetire, obj) {
        READWRITE(obj.version, obj.node_id, obj.expected_sequence, obj.signature);
    }
};
inline std::optional<AdNodeRetire> DecodeAdNodeRetire(const CTransaction& tx)
{
    if (tx.nVersion != CTransaction::SPECIAL_VERSION ||
        tx.nType != TRANSACTION_ADSCOIN_AD_NODE_RETIRE ||
        tx.vExtraPayload.size() != AdNodeRetire::WIRE_SIZE || tx.IsCoinBase() ||
        tx.vin.empty() || tx.vout.empty() || HasAdEscrowOutput(tx) ||
        HasAdNodeBondOutput(tx)) return std::nullopt;
    try {
        DataStream wire{Span<const uint8_t>{tx.vExtraPayload}};
        AdNodeRetire p;
        wire >> p;
        if (!wire.empty() || p.version != 1 || p.node_id.IsNull()) return std::nullopt;
        return p;
    } catch (const std::ios_base::failure&) {
        return std::nullopt;
    }
}
inline uint256 AdNodeRetireHash(const uint256& genesis, const CTransaction& tx,
                               const AdNodeRetire& p)
{
    HashWriter h;
    h << std::string_view{"AdsCoin/AdNode/Retire/v1"} << genesis
      << p.version << p.node_id << p.expected_sequence
      << tx.nVersion << tx.nType << COMPACTSIZE(tx.vin.size());
    for (const auto& in : tx.vin) h << in.prevout << in.nSequence;
    h << tx.vout << tx.nLockTime;
    return h.GetHash();
}
inline bool CheckAdNodeRetire(const uint256& genesis, const CTransaction& tx,
    const AdNodeState& state, uint32_t height, const CCoinsViewCache& view)
{
    const auto p = DecodeAdNodeRetire(tx);
    if (!p || genesis.IsNull() || !state.ValidShape() || !state.IsActive() ||
        height <= state.registered_height || height < state.updated_height ||
        p->node_id != state.registration.Id(genesis) ||
        p->expected_sequence != state.update_sequence) return false;
    std::set<COutPoint> seen;
    for (const auto& in : tx.vin) {
        if (in.prevout.IsNull() || !seen.insert(in.prevout).second) return false;
        const auto& coin = view.AccessCoin(in.prevout);
        if (coin.IsSpent() || AdEscrowCampaign(coin.out.scriptPubKey) ||
            AdNodeBondId(coin.out.scriptPubKey)) return false;
    }
    if (p->signature[0] < 31 || p->signature[0] > 34) return false;
    CPubKey pub;
    return pub.RecoverCompact(AdNodeRetireHash(genesis, tx, *p),
        std::vector<unsigned char>(p->signature.begin(), p->signature.end())) &&
        pub.IsFullyValid() && pub.IsCompressed() &&
        pub.GetID() == state.registration.owner_key;
}
}
#endif
