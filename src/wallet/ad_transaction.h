// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#ifndef ADSCOIN_WALLET_AD_TRANSACTION_H
#define ADSCOIN_WALLET_AD_TRANSACTION_H

#include <adscoin/ad_pending.h>
#include <adscoin/ad_peer_validation.h>
#include <wallet/spend.h>
#include <wallet/coincontrol.h>
#include <wallet/wallet.h>
#include <streams.h>

namespace wallet {
template <typename Payload>
void SetAdWalletPayload(CMutableTransaction& tx, const Payload& payload)
{
    DataStream stream{};
    stream << payload;
    tx.vExtraPayload.assign(UCharCast(stream.data()), UCharCast(stream.data()) + stream.size());
}

// Build without publishing or committing a wallet transaction. The caller
// supplies the explicit output, which is never reduced to pay transaction fees.
inline bool FundAdWalletTransaction(CWallet& wallet, CMutableTransaction& tx,
                                    const CTxOut& output, CAmount& fee, bilingual_str& error)
{
    tx.vout = {output};
    CCoinControl control;
    control.m_min_depth = 1;
    control.m_include_unsafe_inputs = false;
    control.fAllowWatchOnly = false;
    int change_position = 1;
    if (!FundTransaction(wallet, tx, fee, change_position, error, false, {}, control))
        return false;
    if (tx.vin.empty() || tx.vout.empty() || tx.vout[0] != output) {
        error = Untranslated("Advertising funding changed the protected output");
        return false;
    }
    return true;
}

inline bool SignAdWalletAuthorization(const CWallet& wallet, const uint256& digest,
                                      const CKeyID& key, std::array<uint8_t, 65>& signature)
    EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet)
{
    std::vector<unsigned char> compact;
    if (!wallet.SignSpecialTxPayload(digest, key, compact) || compact.size() != signature.size())
        return false;
    std::copy(compact.begin(), compact.end(), signature.begin());
    return adscoin::VerifyAdAwardSignature(digest, key, signature);
}

} // namespace wallet
#endif
