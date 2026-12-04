// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#ifndef ADSCOIN_AD_NODE_H
#define ADSCOIN_AD_NODE_H
#include <adscoin/ad_escrow.h>
#include <pubkey.h>
#include <streams.h>
#include <set>

namespace adscoin {
// Initial registered roles. Other service roles remain unregistered until
// their collateral and eligibility rules are specified.
enum class AdNodeRole : uint8_t { VERIFIER = 1, EXCHANGE = 2, DELIVERY = 3 };
inline std::optional<CAmount> AdNodeCollateral(uint8_t role)
{
    switch (static_cast<AdNodeRole>(role)) {
    case AdNodeRole::VERIFIER: return 10000 * COIN;
    case AdNodeRole::EXCHANGE: return 5000 * COIN;
    case AdNodeRole::DELIVERY: return 0;
    }
    return std::nullopt;
}

struct AdNodeRegistration {
    uint8_t version{1};
    uint8_t role{0};
    uint256 nonce;
    uint160 owner_key;
    uint160 operator_key;
    uint256 service_hash;
    std::array<uint8_t, 65> signature{};
    static constexpr size_t WIRE_SIZE = 1 + 1 + 32 + 20 + 20 + 32 + 65;
    SERIALIZE_METHODS(AdNodeRegistration, obj) {
        READWRITE(obj.version, obj.role, obj.nonce, obj.owner_key,
                  obj.operator_key, obj.service_hash, obj.signature);
    }
    [[nodiscard]] bool ValidShape() const {
        return version == 1 && AdNodeCollateral(role).has_value() &&
            !nonce.IsNull() && !owner_key.IsNull() &&
            !operator_key.IsNull() && !service_hash.IsNull();
    }
    [[nodiscard]] uint256 Id(const uint256& genesis) const {
        HashWriter h;
        h << std::string_view{"AdsCoin/AdNode/Identity/v1"} << genesis
          << role << owner_key << nonce;
        return h.GetHash();
    }
};

// Fail-closed marker: unlike campaign escrow, the script itself cannot
// succeed. A future explicitly authorized consensus path must handle exit
// and slashing. Until then no registration may be activated.
inline CScript AdNodeBondScript(const uint256& id)
{
    const std::vector<unsigned char> tag{'A','D','S','C','O','I','N','/','A','D','/','B','O','N','D','/','1'};
    return CScript{} << tag << std::vector<unsigned char>(id.begin(), id.end())
        << OP_2DROP << OP_FALSE;
}
inline std::optional<uint256> AdNodeBondId(const CScript& script)
{
    auto pc = script.begin();
    opcodetype op;
    std::vector<unsigned char> data;
    if (!script.GetOp(pc, op, data) || !script.GetOp(pc, op, data) ||
        data.size() != 32) return std::nullopt;
    uint256 id;
    std::copy(data.begin(), data.end(), id.begin());
    if (script != AdNodeBondScript(id)) return std::nullopt;
    return id;
}
inline bool HasAdNodeBondOutput(const CTransaction& tx)
{
    for (const auto& out : tx.vout)
        if (AdNodeBondId(out.scriptPubKey)) return true;
    return false;
}

inline std::optional<AdNodeRegistration> DecodeAdNodeRegistration(const CTransaction& tx)
{
    if (tx.nVersion != CTransaction::SPECIAL_VERSION ||
        tx.nType != TRANSACTION_ADSCOIN_AD_NODE_REGISTER ||
        tx.vExtraPayload.size() != AdNodeRegistration::WIRE_SIZE) return std::nullopt;
    try {
        DataStream wire{Span<const uint8_t>{tx.vExtraPayload}};
        AdNodeRegistration payload;
        wire >> payload;
        if (!wire.empty() || !payload.ValidShape()) return std::nullopt;
        return payload;
    } catch (const std::ios_base::failure&) {
        return std::nullopt;
    }
}
inline uint256 AdNodeRegistrationHash(const uint256& genesis, const CTransaction& tx,
                                     const AdNodeRegistration& p)
{
    HashWriter h;
    h << std::string_view{"AdsCoin/AdNode/Register/v1"} << genesis
      << p.version << p.role << p.nonce << p.owner_key << p.operator_key << p.service_hash
      << tx.nVersion << tx.nType << COMPACTSIZE(tx.vin.size());
    for (const auto& in : tx.vin) h << in.prevout << in.nSequence;
    h << tx.vout << tx.nLockTime;
    return h.GetHash();
}

struct AdNodeState {
    AdNodeRegistration registration;
    COutPoint bond;
    uint32_t registered_height{0};
    uint32_t update_sequence{0};
    uint32_t updated_height{0};
    uint160 current_operator_key;
    uint256 current_service_hash;
    uint256 exit_txid;
    uint32_t exited_height{0};
    [[nodiscard]] bool IsExited() const { return !exit_txid.IsNull(); }
    uint256 slash_txid;
    uint256 slash_evidence;
    uint32_t slashed_height{0};
    CAmount slashed_amount{0};
    [[nodiscard]] bool IsSlashed() const { return !slash_txid.IsNull(); }
    uint256 retire_txid;
    uint32_t retired_height{0};
    [[nodiscard]] bool IsRetiring() const { return !retire_txid.IsNull(); }
    [[nodiscard]] bool HasLockedBond() const { return !IsExited() && !IsSlashed(); }
    [[nodiscard]] bool IsActive() const { return HasLockedBond() && !IsRetiring(); }
    SERIALIZE_METHODS(AdNodeState, obj) {
        READWRITE(obj.registration, obj.bond, obj.registered_height, obj.update_sequence,
                  obj.updated_height, obj.current_operator_key, obj.current_service_hash,
                  obj.exit_txid, obj.exited_height, obj.slash_txid, obj.slash_evidence,
                  obj.slashed_height, obj.slashed_amount, obj.retire_txid, obj.retired_height);
    }
    [[nodiscard]] bool ValidShape() const {
        if (!registration.ValidShape() || registered_height == 0 ||
            current_operator_key.IsNull() || current_service_hash.IsNull()) return false;
        if (update_sequence == 0) {
            if (updated_height != 0 || current_operator_key != registration.operator_key ||
                current_service_hash != registration.service_hash) return false;
        } else if (updated_height < registered_height) return false;
        if (IsRetiring()) {
            if (retired_height <= registered_height || retired_height < updated_height) return false;
        } else if (retired_height != 0) return false;
        if (IsExited()) {
            if (!IsRetiring() || exited_height <= retired_height || exited_height < updated_height) return false;
        } else if (exited_height != 0) return false;
        const auto amount = AdNodeCollateral(registration.role);
        if (!amount) return false;
        if (IsSlashed()) {
            if (IsExited() || slash_evidence.IsNull() || slashed_height <= registered_height ||
                slashed_height < updated_height || slashed_height < retired_height || slashed_amount <= 0 ||
                slashed_amount > *amount || registration.role != static_cast<uint8_t>(AdNodeRole::VERIFIER))
                return false;
        } else if (!slash_evidence.IsNull() || slashed_height != 0 || slashed_amount != 0) return false;
        return (*amount == 0 ? bond.IsNull() :
            (!bond.hash.IsNull() && bond.n != COutPoint::NULL_INDEX));
    }
};

// Fresh bond outputs are unique UTXOs rather than references to existing
// masternode collateral. The caller must still validate ordinary inputs.
inline std::optional<AdNodeState> BuildAdNodeState(const uint256& genesis,
                                                  const CTransaction& tx, uint32_t height)
{
    const auto p = DecodeAdNodeRegistration(tx);
    if (!p || genesis.IsNull() || height == 0 || tx.IsCoinBase() ||
        tx.vin.empty() || tx.vout.empty() || HasAdEscrowOutput(tx)) return std::nullopt;
    const auto amount = AdNodeCollateral(p->role);
    const auto id = p->Id(genesis);
    if (!amount || id.IsNull()) return std::nullopt;
    std::set<COutPoint> seen;
    for (const auto& in : tx.vin)
        if (in.prevout.IsNull() || !seen.insert(in.prevout).second) return std::nullopt;
    COutPoint bond;
    for (size_t i = 0; i < tx.vout.size(); ++i) {
        const auto output_id = AdNodeBondId(tx.vout[i].scriptPubKey);
        if (!output_id) continue;
        if (*amount == 0 || !bond.IsNull() || *output_id != id ||
            tx.vout[i].nValue != *amount || i >= COutPoint::NULL_INDEX)
            return std::nullopt;
        bond = COutPoint{tx.GetHash().ToUint256(), static_cast<uint32_t>(i)};
    }
    if ((*amount == 0) != bond.IsNull()) return std::nullopt;
    if (p->signature[0] < 31 || p->signature[0] > 34) return std::nullopt;
    CPubKey pub;
    if (!pub.RecoverCompact(AdNodeRegistrationHash(genesis, tx, *p),
            std::vector<unsigned char>(p->signature.begin(), p->signature.end())) ||
        !pub.IsFullyValid() || !pub.IsCompressed() || pub.GetID() != p->owner_key)
        return std::nullopt;
    AdNodeState state{*p, bond, height, 0, 0, p->operator_key, p->service_hash, {}, 0, {}, {}, 0, 0, {}, 0};
    if (!state.ValidShape()) return std::nullopt;
    return state;
}
}
#endif
