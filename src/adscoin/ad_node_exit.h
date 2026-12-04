// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#ifndef ADSCOIN_AD_NODE_EXIT_H
#define ADSCOIN_AD_NODE_EXIT_H
#include <adscoin/ad_node.h>
#include <coins.h>

namespace adscoin {
struct AdNodeExit {
    uint8_t version{1};
    uint256 node_id;
    uint32_t expected_sequence{0};
    std::array<uint8_t, 65> signature{};
    static constexpr size_t WIRE_SIZE = 1 + 32 + 4 + 65;
    SERIALIZE_METHODS(AdNodeExit, obj) {
        READWRITE(obj.version, obj.node_id, obj.expected_sequence, obj.signature);
    }
};
inline std::optional<AdNodeExit> DecodeAdNodeExit(const CTransaction& tx)
{
    if (tx.nVersion != CTransaction::SPECIAL_VERSION ||
        tx.nType != TRANSACTION_ADSCOIN_AD_NODE_EXIT ||
        tx.vExtraPayload.size() != AdNodeExit::WIRE_SIZE) return std::nullopt;
    try {
        DataStream wire{Span<const uint8_t>{tx.vExtraPayload}};
        AdNodeExit p;
        wire >> p;
        if (!wire.empty() || p.version != 1 || p.node_id.IsNull()) return std::nullopt;
        return p;
    } catch (const std::ios_base::failure&) {
        return std::nullopt;
    }
}
inline uint256 AdNodeExitHash(const uint256& genesis, const CTransaction& tx,
                             const AdNodeExit& p)
{
    HashWriter h;
    h << std::string_view{"AdsCoin/AdNode/Exit/v1"} << genesis
      << p.version << p.node_id << p.expected_sequence
      << tx.nVersion << tx.nType << COMPACTSIZE(tx.vin.size());
    for (const auto& in : tx.vin) h << in.prevout << in.nSequence;
    h << tx.vout << tx.nLockTime;
    return h.GetHash();
}

// The caller must derive exit_not_before from consensus-defined outstanding
// obligations and challenge windows. An absent deadline fails closed.
// This helper never grants script bypass or activates the transaction type.
inline bool CheckAdNodeExit(const uint256& genesis, const CTransaction& tx,
                            const AdNodeState& state, uint32_t height,
                            std::optional<uint32_t> exit_not_before,
                            const CCoinsViewCache& view)
{
    const auto p = DecodeAdNodeExit(tx);
    if (!p || genesis.IsNull() || !state.ValidShape() || !state.HasLockedBond() || !state.IsRetiring() ||
        p->node_id != state.registration.Id(genesis) ||
        p->expected_sequence != state.update_sequence ||
        !exit_not_before || *exit_not_before == 0 || height < *exit_not_before ||
        height <= state.retired_height || height < state.updated_height ||
        tx.IsCoinBase() || tx.vin.empty() || tx.vout.empty() ||
        HasAdEscrowOutput(tx) || HasAdNodeBondOutput(tx)) return false;
    const auto amount = AdNodeCollateral(state.registration.role);
    if (!amount) return false;
    std::set<COutPoint> seen;
    size_t bond_inputs = 0;
    CAmount ordinary_inputs = 0;
    for (const auto& in : tx.vin) {
        if (in.prevout.IsNull() || !seen.insert(in.prevout).second) return false;
        const auto& coin = view.AccessCoin(in.prevout);
        if (coin.IsSpent() || !MoneyRange(coin.out.nValue)) return false;
        if (!state.bond.IsNull() && in.prevout == state.bond) {
            if (!in.scriptSig.empty() || coin.IsCoinBase() ||
                coin.nHeight != state.registered_height || coin.out.nValue != *amount ||
                coin.out.scriptPubKey != AdNodeBondScript(p->node_id)) return false;
            ++bond_inputs;
        } else {
            if (AdNodeBondId(coin.out.scriptPubKey) || AdEscrowCampaign(coin.out.scriptPubKey) ||
                ordinary_inputs > MAX_MONEY - coin.out.nValue) return false;
            ordinary_inputs += coin.out.nValue;
        }
    }
    if (bond_inputs != (*amount > 0 ? 1U : 0U)) return false;
    const auto& owner = state.registration.owner_key;
    const CScript destination = CScript{} << OP_DUP << OP_HASH160
        << std::vector<unsigned char>(owner.begin(), owner.end())
        << OP_EQUALVERIFY << OP_CHECKSIG;
    // Return the entire bond; fees must be funded by ordinary inputs.
    size_t refunds = 0;
    CAmount other_outputs = 0;
    for (const auto& out : tx.vout) {
        if (!MoneyRange(out.nValue)) return false;
        if (*amount > 0 && out.scriptPubKey == destination && out.nValue == *amount) {
            if (++refunds != 1) return false;
        } else {
            if (other_outputs > MAX_MONEY - out.nValue) return false;
            other_outputs += out.nValue;
        }
    }
    if (refunds != (*amount > 0 ? 1U : 0U) || other_outputs > ordinary_inputs)
        return false;
    if (p->signature[0] < 31 || p->signature[0] > 34) return false;
    CPubKey pub;
    return pub.RecoverCompact(AdNodeExitHash(genesis, tx, *p),
        std::vector<unsigned char>(p->signature.begin(), p->signature.end())) &&
        pub.IsFullyValid() && pub.IsCompressed() && pub.GetID() == owner;
}
}
#endif
