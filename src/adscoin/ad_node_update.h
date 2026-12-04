// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#ifndef ADSCOIN_AD_NODE_UPDATE_H
#define ADSCOIN_AD_NODE_UPDATE_H
#include <adscoin/ad_node.h>
#include <limits>

namespace adscoin {
struct AdNodeUpdate {
    uint8_t version{1};
    uint256 node_id;
    uint32_t sequence{0};
    uint160 operator_key;
    uint256 service_hash;
    std::array<uint8_t, 65> signature{};
    static constexpr size_t WIRE_SIZE = 1 + 32 + 4 + 20 + 32 + 65;
    SERIALIZE_METHODS(AdNodeUpdate, obj) {
        READWRITE(obj.version, obj.node_id, obj.sequence, obj.operator_key,
                  obj.service_hash, obj.signature);
    }
    [[nodiscard]] bool ValidShape() const {
        return version == 1 && !node_id.IsNull() && sequence > 0 &&
            !operator_key.IsNull() && !service_hash.IsNull();
    }
};

inline std::optional<AdNodeUpdate> DecodeAdNodeUpdate(const CTransaction& tx)
{
    if (tx.nVersion != CTransaction::SPECIAL_VERSION ||
        tx.nType != TRANSACTION_ADSCOIN_AD_NODE_UPDATE ||
        tx.vExtraPayload.size() != AdNodeUpdate::WIRE_SIZE) return std::nullopt;
    try {
        DataStream wire{Span<const uint8_t>{tx.vExtraPayload}};
        AdNodeUpdate p;
        wire >> p;
        if (!wire.empty() || !p.ValidShape()) return std::nullopt;
        return p;
    } catch (const std::ios_base::failure&) {
        return std::nullopt;
    }
}
inline uint256 AdNodeUpdateHash(const uint256& genesis, const CTransaction& tx,
                               const AdNodeUpdate& p)
{
    HashWriter h;
    h << std::string_view{"AdsCoin/AdNode/Update/v1"} << genesis
      << p.version << p.node_id << p.sequence << p.operator_key << p.service_hash
      << tx.nVersion << tx.nType << COMPACTSIZE(tx.vin.size());
    for (const auto& in : tx.vin) h << in.prevout << in.nSequence;
    h << tx.vout << tx.nLockTime;
    return h.GetHash();
}

// This checker is deliberately separate from ordinary UTXO validation.
// The sequence comes exclusively from candidate-local state. Callers must
// reject spends of all protected inputs before applying the update.
inline bool CheckAdNodeUpdate(const uint256& genesis, const CTransaction& tx,
                              const AdNodeState& state,
                              uint32_t height)
{
    const auto p = DecodeAdNodeUpdate(tx);
    if (!p || genesis.IsNull() || !state.ValidShape() || !state.IsActive() ||
        p->node_id != state.registration.Id(genesis) ||
        height < state.registered_height || height < state.updated_height ||
        state.update_sequence == std::numeric_limits<uint32_t>::max() ||
        p->sequence != state.update_sequence + 1 || tx.IsCoinBase() ||
        tx.vin.empty() || tx.vout.empty() || HasAdEscrowOutput(tx) ||
        HasAdNodeBondOutput(tx)) return false;
    std::set<COutPoint> seen;
    for (const auto& in : tx.vin)
        if (in.prevout.IsNull() || !seen.insert(in.prevout).second ||
            (!state.bond.IsNull() && in.prevout == state.bond)) return false;
    if (p->signature[0] < 31 || p->signature[0] > 34) return false;
    CPubKey pub;
    return pub.RecoverCompact(AdNodeUpdateHash(genesis, tx, *p),
        std::vector<unsigned char>(p->signature.begin(), p->signature.end())) &&
        pub.IsFullyValid() && pub.IsCompressed() &&
        pub.GetID() == state.registration.owner_key;
}
}
#endif
