// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#ifndef ADSCOIN_TREASURY_VALUE_H
#define ADSCOIN_TREASURY_VALUE_H
#include <adscoin/treasury_governance.h>
#include <consensus/consensus.h>
#include <optional>

namespace adscoin {
// Minimal coin facts obtained from the candidate UTXO view, not the wire.
struct TreasuryCoinFacts {
    CTxOut output;
    uint32_t height;
    bool coinbase;
};

// Lookup must return nullopt for missing/spent inputs. No mutation is made.
// All monetary arithmetic is bounded before addition.
template<typename Lookup>
bool CheckTreasuryValue(const CTransaction& tx, const TreasuryAuthorization& auth,
                        uint32_t spend_height, Lookup&& lookup)
{
    if (!auth.ValidMetadata(spend_height) || !ValidTreasuryInputsShape(tx)) return false;
    CAmount in_total = 0, out_total = 0;
    for (const auto& in : tx.vin) {
        const auto coin = lookup(in.prevout);
        if (!coin || coin->height >= spend_height ||
            !IsTreasuryScript(coin->output.scriptPubKey) ||
            coin->output.nValue <= 0 || !MoneyRange(coin->output.nValue) ||
            coin->output.nValue > MAX_MONEY - in_total) return false;
        if (coin->coinbase && spend_height - coin->height < COINBASE_MATURITY) return false;
        in_total += coin->output.nValue;
    }
    size_t change_count = 0;
    for (const auto& out : tx.vout) {
        if (out.nValue <= 0 || !MoneyRange(out.nValue) ||
            out.nValue > MAX_MONEY - out_total || out.scriptPubKey.empty() ||
            out.scriptPubKey.IsUnspendable()) return false;
        if (IsTreasuryScript(out.scriptPubKey) && ++change_count > 1) return false;
        out_total += out.nValue;
    }
    return in_total >= out_total && in_total - out_total == auth.fee;
}
}
#endif
