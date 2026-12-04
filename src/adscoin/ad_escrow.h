// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#ifndef ADSCOIN_AD_ESCROW_H
#define ADSCOIN_AD_ESCROW_H
#include <consensus/amount.h>
#include <hash.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <serialize.h>
#include <algorithm>
#include <array>
#include <optional>
#include <string_view>

namespace adscoin {
// Versioned campaign terms. External creative and targeting data remain
// off-chain. No personally identifying impression data belongs in this payload.
struct AdCampaign {
    uint8_t version{1};
    uint256 nonce;
    uint256 terms_hash;
    uint256 verifier_policy_hash;
    uint160 advertiser_key;
    CAmount budget{0};
    uint32_t expiry_height{0};
    uint16_t protocol_fee_bps{500};
    SERIALIZE_METHODS(AdCampaign, obj) {
        READWRITE(obj.version, obj.nonce, obj.terms_hash, obj.verifier_policy_hash,
                  obj.advertiser_key, obj.budget, obj.expiry_height, obj.protocol_fee_bps);
    }
    bool ValidShape() const {
        return version == 1 && !nonce.IsNull() && !terms_hash.IsNull() &&
            !verifier_policy_hash.IsNull() && !advertiser_key.IsNull() &&
            budget > 0 && MoneyRange(budget) && expiry_height > 0 &&
            protocol_fee_bps == 500;
    }
    uint256 Id(const uint256& genesis) const {
        HashWriter h;
        h << std::string_view{"AdsCoin/AdCampaign/v1"} << genesis << *this;
        return h.GetHash();
    }
};

// A deliberately reserved, unspendable-until-authorized marker. The script
// evaluates true in isolation: consensus MUST reject all ordinary spends.
inline CScript AdEscrowScript(const uint256& campaign)
{
    const std::vector<unsigned char> tag{'A','D','S','C','O','I','N','/','A','D','/','E','S','C','R','O','W','/','1'};
    return CScript{} << tag << std::vector<unsigned char>(campaign.begin(), campaign.end()) << OP_2DROP << OP_TRUE;
}
inline std::optional<uint256> AdEscrowCampaign(const CScript& script)
{
    auto pc = script.begin();
    opcodetype op;
    std::vector<unsigned char> data;
    const std::vector<unsigned char> tag{'A','D','S','C','O','I','N','/','A','D','/','E','S','C','R','O','W','/','1'};
    if (!script.GetOp(pc, op, data) || data != tag ||
        !script.GetOp(pc, op, data) || data.size() != 32) return std::nullopt;
    uint256 id;
    std::copy(data.begin(), data.end(), id.begin());
    if (script != AdEscrowScript(id)) return std::nullopt;
    return id;
}
inline bool IsAdTransaction(const CTransaction& tx)
{
    return tx.nType >= TRANSACTION_ADSCOIN_AD_CAMPAIGN &&
           tx.nType <= TRANSACTION_ADSCOIN_AD_NODE_RETIRE;
}
inline bool HasAdEscrowOutput(const CTransaction& tx)
{
    for (const auto& out : tx.vout)
        if (AdEscrowCampaign(out.scriptPubKey)) return true;
    return false;
}
// Registration is atomic with the initial budget lock. Subsequent funding
// is reserved for a separate validated top-up transition.
inline bool ValidAdCampaignFunding(const uint256& genesis, const CTransaction& tx,
                                   const AdCampaign& campaign, uint32_t height)
{
    if (!campaign.ValidShape() || tx.nVersion != CTransaction::SPECIAL_VERSION ||
        tx.nType != TRANSACTION_ADSCOIN_AD_CAMPAIGN || tx.IsCoinBase() ||
        tx.vin.empty() || height == 0 || campaign.expiry_height <= height) return false;
    const auto id = campaign.Id(genesis);
    size_t count = 0;
    for (const auto& out : tx.vout) {
        const auto escrow = AdEscrowCampaign(out.scriptPubKey);
        if (!escrow) continue;
        if (++count != 1 || *escrow != id || out.nValue != campaign.budget) return false;
    }
    return count == 1;
}
}
#endif
