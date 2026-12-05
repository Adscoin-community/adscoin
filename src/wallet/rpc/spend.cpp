// Copyright (c) 2011-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus/validation.h>
#include <core_io.h>
#include <interfaces/chain.h>
#include <key_io.h>
#include <policy/policy.h>
#include <rpc/rawtransaction_util.h>
#include <rpc/util.h>
#include <script/script.h>
#include <util/fees.h>
#include <util/translation.h>
#include <util/vector.h>
#include <wallet/coincontrol.h>
#include <wallet/fees.h>
#include <wallet/rpc/util.h>
#include <wallet/spend.h>
#include <wallet/ad_transaction.h>
#include <adscoin/ad_dispute_db.h>
#include <adscoin/ad_delivery_heartbeat.h>
#include <adscoin/ad_poad_proposal.h>
#include <wallet/context.h>
#include <node/context.h>
#include <node/transaction.h>
#include <net_processing.h>
#include <txmempool.h>
#include <rpc/server_util.h>
#include <evo/evochainstate.h>
#include <validation.h>
#include <chainparams.h>
#include <random.h>
#include <wallet/wallet.h>

#include <univalue.h>

#include <map>
#include <functional>

namespace wallet {
std::vector<CRecipient> CreateRecipients(interfaces::Chain& chain, const UniValue& address_amounts, const UniValue& subtract_fee_outputs)
{
    std::vector<CRecipient> recipients;
    // A Platform address and a base58 address can encode the same hash, so recipients
    // are deduplicated by the script they pay rather than by the decoded destination.
    std::set<CScript> scripts;
    int i = 0;
    for (const std::string& address: address_amounts.getKeys()) {
        std::string error_msg;
        const CTxDestination dest = DecodeDestination(address, error_msg);
        const bool is_platform = !IsValidDestination(dest);

        CScript script_pub_key;
        if (is_platform) {
            const PlatformDestination platform_dest = DecodePlatformDestination(address);
            if (!IsValidPlatformDestination(platform_dest)) {
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY,
                                   strprintf("Invalid Dash address: %s (%s)", address, error_msg));
            }
            if (!chain.isV24Active()) {
                throw JSONRPCError(RPC_INVALID_PARAMETER,
                                   strprintf("Invalid param for %s, paying a Platform address requires an asset lock "
                                             "transaction of version 2, which is only valid after v24 activation",
                                             address));
            }
            script_pub_key = GetScriptForPlatformDestination(platform_dest);
        } else {
            script_pub_key = GetScriptForDestination(dest);
        }

        if (!scripts.insert(script_pub_key).second) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, std::string("Invalid parameter, duplicated address: ") + address);
        }

        CAmount amount = AmountFromValue(address_amounts[i++]);

        bool subtract_fee = false;
        for (unsigned int idx = 0; idx < subtract_fee_outputs.size(); idx++) {
            const UniValue& addr = subtract_fee_outputs[idx];
            if (addr.get_str() == address) {
                subtract_fee = true;
            }
        }

        if (is_platform && subtract_fee) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "subtractfeefromamount is not supported for Platform addresses");
        }
        CRecipient recipient = {is_platform ? CTxDestination{CNoDestination{script_pub_key}} : dest, amount, subtract_fee, is_platform};
        recipients.push_back(recipient);
    }
    return recipients;
}

static void InterpretFeeEstimationInstructions(const UniValue& conf_target, const UniValue& estimate_mode, const UniValue& fee_rate, UniValue& options)
{
    if (options.exists("conf_target") || options.exists("estimate_mode")) {
        if (!conf_target.isNull() || !estimate_mode.isNull()) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Pass conf_target and estimate_mode either as arguments or in the options object, but not both");
        }
    } else {
        options.pushKV("conf_target", conf_target);
        options.pushKV("estimate_mode", estimate_mode);
    }
    if (options.exists("fee_rate")) {
        if (!fee_rate.isNull()) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Pass the fee_rate either as an argument, or in the options object, but not both");
        }
    } else {
        options.pushKV("fee_rate", fee_rate);
    }
    if (!options["conf_target"].isNull() && (options["estimate_mode"].isNull() || (options["estimate_mode"].get_str() == "unset"))) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Specify estimate_mode");
    }
}

static UniValue FinishTransaction(const std::shared_ptr<CWallet> pwallet, const UniValue& options, const CMutableTransaction& rawTx)
{
    // Make a blank psbt
    PartiallySignedTransaction psbtx(rawTx);

    // First fill transaction with our data without signing,
    // so external signers are not asked to sign more than once.
    bool complete;
    (void)pwallet->FillPSBT(psbtx, complete, SIGHASH_ALL, /*sign=*/false, /*bip32derivs=*/true);
    const TransactionError err{pwallet->FillPSBT(psbtx, complete, SIGHASH_ALL, /*sign=*/true, /*bip32derivs=*/false)};
    if (err != TransactionError::OK) {
        throw JSONRPCTransactionError(err);
    }

    CMutableTransaction mtx;
    complete = FinalizeAndExtractPSBT(psbtx, mtx);

    UniValue result(UniValue::VOBJ);

    const bool psbt_opt_in{options.exists("psbt") && options["psbt"].get_bool()};
    bool add_to_wallet{options.exists("add_to_wallet") ? options["add_to_wallet"].get_bool() : true};
    if (psbt_opt_in || !complete || !add_to_wallet) {
        // Serialize the PSBT
        DataStream ssTx{};
        ssTx << psbtx;
        result.pushKV("psbt", EncodeBase64(ssTx.str()));
    }

    if (complete) {
        std::string hex{EncodeHexTx(CTransaction(mtx))};
        CTransactionRef tx(MakeTransactionRef(std::move(mtx)));
        result.pushKV("txid", tx->GetHash().GetHex());
        if (add_to_wallet && !psbt_opt_in) {
            pwallet->CommitTransaction(tx, options["use_cj"].isTrue() ? mapValue_t{{"DS", "1"}} : mapValue_t{}, /*orderForm*/ {});
        } else {
            result.pushKV("hex", hex);
        }
    }
    result.pushKV("complete", complete);

    return result;
}

static void PreventOutdatedOptions(const UniValue& options)
{
    if (options.exists("feeRate")) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Use fee_rate (" + CURRENCY_ATOM + "/B) instead of feeRate");
    }
    if (options.exists("changeAddress")) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Use change_address instead of changeAddress");
    }
    if (options.exists("changePosition")) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Use change_position instead of changePosition");
    }
    if (options.exists("includeWatching")) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Use include_watching instead of includeWatching");
    }
    if (options.exists("lockUnspents")) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Use lock_unspents instead of lockUnspents");
    }
    if (options.exists("subtractFeeFromOutputs")) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Use subtract_fee_from_outputs instead of subtractFeeFromOutputs");
    }
}

UniValue SendMoney(CWallet& wallet, const CCoinControl &coin_control, std::vector<CRecipient> &recipients, mapValue_t map_value, bool verbose)
{
    EnsureWalletIsUnlocked(wallet);

    // This function is only used by sendtoaddress and sendmany.
    // This should always try to sign, if we don't have private keys, don't try to do anything here.
    if (wallet.IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS)) {
        throw JSONRPCError(RPC_WALLET_ERROR, "Error: Private keys are disabled for this wallet");
    }

    if (coin_control.IsUsingCoinJoin()) {
        map_value["DS"] = "1";
    }

    // Send
    auto res = CreateTransaction(wallet, recipients, RANDOM_CHANGE_POSITION, coin_control, /*sign=*/true);
    if (!res) {
        throw JSONRPCError(RPC_WALLET_INSUFFICIENT_FUNDS, util::ErrorString(res).original);
    }
    const CTransactionRef& tx = res->tx;
    wallet.CommitTransaction(tx, std::move(map_value), /*orderForm=*/{});
    if (verbose) {
        UniValue entry(UniValue::VOBJ);
        entry.pushKV("txid", tx->GetHash().GetHex());
        entry.pushKV("fee_reason", StringForFeeReason(res->fee_calc.reason));
        return entry;
    }
    return tx->GetHash().GetHex();
}

/**
 * Update coin control with fee estimation based on the given parameters
 *
 * @param[in]     wallet            Wallet reference
 * @param[in,out] cc                Coin control to be updated
 * @param[in]     conf_target       UniValue integer; confirmation target in blocks, values between 1 and 1008 are valid per policy/fees.h;
 * @param[in]     estimate_mode     UniValue string; fee estimation mode, valid values are "unset", "economical" or "conservative";
 * @param[in]     fee_rate          UniValue real; fee rate in sat/B;
 *                                      if present, both conf_target and estimate_mode must either be null, or no-op or "unset"
 * @param[in]     override_min_fee  bool; whether to set fOverrideFeeRate to true to disable minimum fee rate checks and instead
 *                                      verify only that fee_rate is greater than 0
 * @throws a JSONRPCError if conf_target, estimate_mode, or fee_rate contain invalid values or are in conflict
 */
static void SetFeeEstimateMode(const CWallet& wallet, CCoinControl& cc, const UniValue& conf_target, const UniValue& estimate_mode, const UniValue& fee_rate, bool override_min_fee)
{
    if (!fee_rate.isNull()) {
        if (!conf_target.isNull()) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Cannot specify both conf_target and fee_rate. Please provide either a confirmation target in blocks for automatic fee estimation, or an explicit fee rate.");
        }
        if (!estimate_mode.isNull() && estimate_mode.get_str() != "unset") {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Cannot specify both estimate_mode and fee_rate");
        }
        // Fee rates in sat/vB cannot represent more than 3 significant digits.
        cc.m_feerate = CFeeRate{AmountFromValue(fee_rate, /*decimals=*/3)};
        if (override_min_fee) cc.fOverrideFeeRate = true;
        return;
    }
    if (!estimate_mode.isNull() && !FeeModeFromString(estimate_mode.get_str(), cc.m_fee_mode)) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, InvalidEstimateModeErrorMessage());
    }
    if (!conf_target.isNull()) {
        cc.m_confirm_target = ParseConfirmTarget(conf_target, wallet.chain().estimateMaxBlocks());
    }
}

RPCHelpMan sendtoaddress()
{
    return RPCHelpMan{"sendtoaddress",
        "\nSend an amount to a given address." +
        HELP_REQUIRING_PASSPHRASE,
                {
                    {"address", RPCArg::Type::STR, RPCArg::Optional::NO, "The Dash address to send to.\n"
                                "A DIP-18 Dash Platform address makes this an asset lock transaction."},
                    {"amount", RPCArg::Type::AMOUNT, RPCArg::Optional::NO, "The amount in " + CURRENCY_UNIT + " to send. eg 0.1"},
                    {"comment", RPCArg::Type::STR, RPCArg::Optional::OMITTED, "A comment used to store what the transaction is for.\n"
                                         "This is not part of the transaction, just kept in your wallet."},
                    {"comment_to", RPCArg::Type::STR, RPCArg::Optional::OMITTED, "A comment to store the name of the person or organization\n"
                                         "to which you're sending the transaction. This is not part of the \n"
                                         "transaction, just kept in your wallet."},
                    {"subtractfeefromamount", RPCArg::Type::BOOL, RPCArg::Default{false}, "The fee will be deducted from the amount being sent.\n"
                                         "The recipient will receive less amount of Dash than you enter in the amount field."},
                    {"use_is", RPCArg::Type::BOOL, RPCArg::Default{false}, "Deprecated and ignored",
                     RPCArgOptions{.skip_type_check = true}},
                    {"use_cj", RPCArg::Type::BOOL, RPCArg::Default{false}, "Use CoinJoin funds only"},
                    {"conf_target", RPCArg::Type::NUM, RPCArg::DefaultHint{"wallet -txconfirmtarget"}, "Confirmation target in blocks"},
                    {"estimate_mode", RPCArg::Type::STR, RPCArg::Default{"unset"}, "The fee estimate mode, must be one of (case insensitive):\n"
                     "\"" + FeeModes("\"\n\"") + "\""},
                    {"avoid_reuse", RPCArg::Type::BOOL, RPCArg::Default{true}, "(only available if avoid_reuse wallet flag is set) Avoid spending from dirty addresses; addresses are considered\n"
                                         "dirty if they have previously been used in a transaction."},
                    {"fee_rate", RPCArg::Type::AMOUNT, RPCArg::DefaultHint{"not set, fall back to wallet fee estimation"}, "Specify a fee rate in " + CURRENCY_ATOM + "/B."},
                    {"verbose", RPCArg::Type::BOOL, RPCArg::Default{false}, "If true, return extra information about the transaction."},
                },
                {
                    RPCResult{"if verbose is not set or set to false",
                        RPCResult::Type::STR_HEX, "txid", "The transaction id."
                    },
                    RPCResult{"if verbose is set to true",
                        RPCResult::Type::OBJ, "", "",
                        {
                            {RPCResult::Type::STR_HEX, "txid", "The transaction id."},
                            {RPCResult::Type::STR, "fee_reason", "The transaction fee reason."}
                        },
                    },
                },
                RPCExamples{
                    "\nSend 0.1 Dash\n"
                    + HelpExampleCli("sendtoaddress", "\"" + EXAMPLE_ADDRESS[0] + "\" 0.1") +
                    "\nSend 0.1 Dash with a confirmation target of 6 blocks in economical fee estimate mode using positional arguments\n"
                    + HelpExampleCli("sendtoaddress", "\"" + EXAMPLE_ADDRESS[0] + "\" 0.1 \"donation\" \"sean's outpost\" false false false 6 economical") +
                    "\nSend 0.1 Dash with a fee rate of 1.1 " + CURRENCY_ATOM + "/B, subtract fee from amount, use CoinJoin funds only, using positional arguments\n"
                    + HelpExampleCli("sendtoaddress", "\"" + EXAMPLE_ADDRESS[0] + "\" 0.1 \"drinks\" \"room77\" true false true 0 \"\" 1.1") +
                    "\nSend 0.2 Dash with a confirmation target of 6 blocks in economical fee estimate mode using named arguments\n"
                    + HelpExampleCli("-named sendtoaddress", "address=\"" + EXAMPLE_ADDRESS[0] + "\" amount=0.2 conf_target=6 estimate_mode=\"economical\"") +
                    "\nSend 0.5 Dash with a fee rate of 25 " + CURRENCY_ATOM + "/B using named arguments\n"
                    + HelpExampleCli("-named sendtoaddress", "address=\"" + EXAMPLE_ADDRESS[0] + "\" amount=0.5 fee_rate=25")
                    + HelpExampleCli("-named sendtoaddress", "address=\"" + EXAMPLE_ADDRESS[0] + "\" amount=0.5 fee_rate=25 subtractfeefromamount=false avoid_reuse=true comment=\"2 pizzas\" comment_to=\"jeremy\" verbose=true")
                },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    std::shared_ptr<CWallet> const pwallet = GetWalletForJSONRPCRequest(request);
    if (!pwallet) return UniValue::VNULL;

    // Make sure the results are valid at least up to the most recent block
    // the user could have gotten from another RPC command prior to now
    pwallet->BlockUntilSyncedToCurrentChain();

    LOCK(pwallet->cs_wallet);

    // Wallet comments
    mapValue_t mapValue;
    if (!request.params[2].isNull() && !request.params[2].get_str().empty())
        mapValue["comment"] = request.params[2].get_str();
    if (!request.params[3].isNull() && !request.params[3].get_str().empty())
        mapValue["to"] = request.params[3].get_str();

    bool fSubtractFeeFromAmount = false;
    if (!request.params[4].isNull()) {
        fSubtractFeeFromAmount = request.params[4].get_bool();
    }

    CCoinControl coin_control;

    if (!request.params[6].isNull()) {
        coin_control.UseCoinJoin(request.params[6].get_bool());
    }

    coin_control.m_avoid_address_reuse = GetAvoidReuseFlag(*pwallet, request.params[9]);
    // We also enable partial spend avoidance if reuse avoidance is set.
    coin_control.m_avoid_partial_spends |= coin_control.m_avoid_address_reuse;

    SetFeeEstimateMode(*pwallet, coin_control, /*conf_target=*/request.params[7], /*estimate_mode=*/request.params[8], /*fee_rate=*/request.params[10], /*override_min_fee=*/false);

    EnsureWalletIsUnlocked(*pwallet);

    UniValue address_amounts(UniValue::VOBJ);
    const std::string address = request.params[0].get_str();
    address_amounts.pushKV(address, request.params[1]);
    UniValue subtractFeeFromAmount(UniValue::VARR);
    if (fSubtractFeeFromAmount) {
        subtractFeeFromAmount.push_back(address);
    }

    std::vector<CRecipient> recipients = CreateRecipients(pwallet->chain(), address_amounts, subtractFeeFromAmount);
    const bool verbose{request.params[11].isNull() ? false : request.params[11].get_bool()};

    return SendMoney(*pwallet, coin_control, recipients, mapValue, verbose);
},
    };
}

RPCHelpMan sendmany()
{
    return RPCHelpMan{"sendmany",
        "Send multiple times. Amounts are double-precision floating point numbers." +
        HELP_REQUIRING_PASSPHRASE,
                {
                    {"dummy", RPCArg::Type::STR, RPCArg::Default{"\"\""}, "Must be set to \"\" for backwards compatibility.",
                     RPCArgOptions{
                         .oneline_description = "\"\"",
                     }},
                    {"amounts", RPCArg::Type::OBJ_USER_KEYS, RPCArg::Optional::NO, "The addresses and amounts",
                        {
                            {"address", RPCArg::Type::AMOUNT, RPCArg::Optional::NO, "The Dash address is the key, the numeric amount (can be string) in " + CURRENCY_UNIT + " is the value.\n"
                                        "A DIP-18 Dash Platform address makes this an asset lock transaction"},
                        },
                    },
                    {"minconf", RPCArg::Type::NUM, RPCArg::Optional::OMITTED, "Ignored dummy value"},
                    {"addlocked", RPCArg::Type::BOOL, RPCArg::Optional::OMITTED, "Ignored dummy value"},
                    {"comment", RPCArg::Type::STR, RPCArg::Optional::OMITTED, "A comment"},
                    {"subtractfeefrom", RPCArg::Type::ARR, RPCArg::Optional::OMITTED, "The addresses.\n"
                                       "The fee will be equally deducted from the amount of each selected address.\n"
                                       "Those recipients will receive less Dash than you enter in their corresponding amount field.\n"
                                       "If no addresses are specified here, the sender pays the fee.",
                        {
                            {"address", RPCArg::Type::STR, RPCArg::Optional::OMITTED, "Subtract fee from this address"},
                        },
                    },
                    {"use_is", RPCArg::Type::BOOL, RPCArg::Default{false}, "Deprecated and ignored",
                     RPCArgOptions{.skip_type_check = true}},
                    {"use_cj", RPCArg::Type::BOOL, RPCArg::Default{false}, "Use CoinJoin funds only"},
                    {"conf_target", RPCArg::Type::NUM, RPCArg::DefaultHint{"wallet -txconfirmtarget"}, "Confirmation target in blocks"},
                    {"estimate_mode", RPCArg::Type::STR, RPCArg::Default{"unset"}, "The fee estimate mode, must be one of (case insensitive):\n"
                    "\"" + FeeModes("\"\n\"") + "\""},
                    {"fee_rate", RPCArg::Type::AMOUNT, RPCArg::DefaultHint{"not set, fall back to wallet fee estimation"}, "Specify a fee rate in " + CURRENCY_ATOM + "/B."},
                    {"verbose", RPCArg::Type::BOOL, RPCArg::Default{false}, "If true, return extra information about the transaction."},
                },
                {
                    RPCResult{"if verbose is not set or set to false",
                        RPCResult::Type::STR_HEX, "txid", "The transaction id for the send. Only 1 transaction is created regardless of\n"
                "the number of addresses."
                    },
                    RPCResult{"if verbose is set to true",
                        RPCResult::Type::OBJ, "", "",
                        {
                            {RPCResult::Type::STR_HEX, "txid", "The transaction id for the send. Only 1 transaction is created regardless of\n"
                "the number of addresses."},
                            {RPCResult::Type::STR, "fee_reason", "The transaction fee reason."}
                        },
                    },
                },
                RPCExamples{
            "\nSend two amounts to two different addresses:\n"
            + HelpExampleCli("sendmany", "\"\" \"{\\\"" + EXAMPLE_ADDRESS[0] + "\\\":0.01,\\\"" + EXAMPLE_ADDRESS[1] + "\\\":0.02}\"") +
            "\nSend two amounts to two different addresses setting the confirmation and comment:\n"
            + HelpExampleCli("sendmany", "\"\" \"{\\\"" + EXAMPLE_ADDRESS[0] + "\\\":0.01,\\\"" + EXAMPLE_ADDRESS[1] + "\\\":0.02}\" 6 false \"testing\"") +
            "\nAs a json rpc call\n"
            + HelpExampleRpc("sendmany", "\"\", \"{\\\"" + EXAMPLE_ADDRESS[0] + "\\\":0.01,\\\"" + EXAMPLE_ADDRESS[1] + "\\\":0.02}\", 6, false, \"testing\"")
                },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    std::shared_ptr<CWallet> const pwallet = GetWalletForJSONRPCRequest(request);
    if (!pwallet) return UniValue::VNULL;

    // Make sure the results are valid at least up to the most recent block
    // the user could have gotten from another RPC command prior to now
    pwallet->BlockUntilSyncedToCurrentChain();

    LOCK(pwallet->cs_wallet);

    if (!request.params[0].isNull() && !request.params[0].get_str().empty()) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Dummy value must be set to \"\"");
    }
    UniValue sendTo = request.params[1].get_obj();
    mapValue_t mapValue;
    if (!request.params[4].isNull() && !request.params[4].get_str().empty())
        mapValue["comment"] = request.params[4].get_str();

    UniValue subtractFeeFromAmount(UniValue::VARR);
    if (!request.params[5].isNull())
        subtractFeeFromAmount = request.params[5].get_array();

    // request.params[6] ("use_is") is deprecated and not used here

    CCoinControl coin_control;

    if (!request.params[7].isNull()) {
        coin_control.UseCoinJoin(request.params[7].get_bool());
    }

    SetFeeEstimateMode(*pwallet, coin_control, /*conf_target=*/request.params[8], /*estimate_mode=*/request.params[9], /*fee_rate=*/request.params[10], /*override_min_fee=*/false);

    std::vector<CRecipient> recipients = CreateRecipients(pwallet->chain(), sendTo, subtractFeeFromAmount);
    const bool verbose{request.params[11].isNull() ? false : request.params[11].get_bool()};

    return SendMoney(*pwallet, coin_control, recipients, std::move(mapValue), verbose);
},
    };
}

RPCHelpMan settxfee()
{
    return RPCHelpMan{"settxfee",
                "\nSet the transaction fee rate in " + CURRENCY_UNIT + "/kB for this wallet. Overrides the global -paytxfee command line parameter.\n"
                "Can be deactivated by passing 0 as the fee. In that case automatic fee selection will be used by default.\n",
                {
                    {"amount", RPCArg::Type::AMOUNT, RPCArg::Optional::NO, "The transaction fee rate in " + CURRENCY_UNIT + "/kB"},
                },
                RPCResult{
                    RPCResult::Type::BOOL, "", "Returns true if successful"
                },
                RPCExamples{
                    HelpExampleCli("settxfee", "0.00001")
            + HelpExampleRpc("settxfee", "0.00001")
                },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    std::shared_ptr<CWallet> const pwallet = GetWalletForJSONRPCRequest(request);
    if (!pwallet) return UniValue::VNULL;

    LOCK(pwallet->cs_wallet);

    CAmount nAmount = AmountFromValue(request.params[0]);
    CFeeRate tx_fee_rate(nAmount, 1000);
    CFeeRate max_tx_fee_rate(pwallet->m_default_max_tx_fee, 1000);
    if (tx_fee_rate == CFeeRate(0)) {
        // automatic selection
    } else if (tx_fee_rate < pwallet->chain().relayMinFee()) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("txfee cannot be less than min relay tx fee (%s)", pwallet->chain().relayMinFee().ToString()));
    } else if (tx_fee_rate < pwallet->m_min_fee) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("txfee cannot be less than wallet min fee (%s)", pwallet->m_min_fee.ToString()));
    } else if (tx_fee_rate > max_tx_fee_rate) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("txfee cannot be more than wallet max tx fee (%s)", max_tx_fee_rate.ToString()));
    }

    pwallet->m_pay_tx_fee = tx_fee_rate;
    return true;
},
    };
}

// Only includes key documentation where the key is snake_case in all RPC methods. MixedCase keys can be added later.
static std::vector<RPCArg> FundTxDoc(bool solving_data = true)
{
    std::vector<RPCArg> args = {
        {"conf_target", RPCArg::Type::NUM, RPCArg::DefaultHint{"wallet -txconfirmtarget"}, "Confirmation target in blocks", RPCArgOptions{.also_positional = true}},
        {"estimate_mode", RPCArg::Type::STR, RPCArg::Default{"unset"}, "The fee estimate mode, must be one of (case insensitive):\n"
                    "\"" + FeeModes("\"\n\"") + "\"", RPCArgOptions{.also_positional = true}},
    };
    if (solving_data) {
        args.push_back({"solving_data", RPCArg::Type::OBJ, RPCArg::Optional::OMITTED, "Keys and scripts needed for producing a final transaction with a dummy signature.\n"
        "Used for fee estimation during coin selection.",
            {
                {
                    "pubkeys", RPCArg::Type::ARR, RPCArg::Default{UniValue::VARR}, "Public keys involved in this transaction.",
                    {
                        {"pubkey", RPCArg::Type::STR_HEX, RPCArg::Optional::OMITTED, "A public key"},
                    }
                },
                {
                    "scripts", RPCArg::Type::ARR, RPCArg::Default{UniValue::VARR}, "Scripts involved in this transaction.",
                    {
                        {"script", RPCArg::Type::STR_HEX, RPCArg::Optional::OMITTED, "A script"},
                    }
                },
                {
                    "descriptors", RPCArg::Type::ARR, RPCArg::Default{UniValue::VARR}, "Descriptors that provide solving data for this transaction.",
                    {
                        {"descriptor", RPCArg::Type::STR, RPCArg::Optional::OMITTED, "A descriptor"},
                    }
                },
            }
        });
    }
    return args;
}

void FundTransaction(CWallet& wallet, CMutableTransaction& tx, CAmount& fee_out, int& change_position, const UniValue& options, CCoinControl& coinControl, bool override_min_fee)
{
    // Make sure the results are valid at least up to the most recent block
    // the user could have gotten from another RPC command prior to now
    wallet.BlockUntilSyncedToCurrentChain();

    change_position = -1;
    bool lockUnspents = false;
    UniValue subtractFeeFromOutputs;
    std::set<int> setSubtractFeeFromOutputs;

    if (!options.isNull()) {
      if (options.type() == UniValue::VBOOL) {
        // backward compatibility bool only fallback
        coinControl.fAllowWatchOnly = options.get_bool();
      }
      else {
        RPCTypeCheckObj(options,
            {
                {"add_inputs", UniValueType(UniValue::VBOOL)},
                {"include_unsafe", UniValueType(UniValue::VBOOL)},
                {"add_to_wallet", UniValueType(UniValue::VBOOL)},
                {"changeAddress", UniValueType(UniValue::VSTR)},
                {"change_address", UniValueType(UniValue::VSTR)},
                {"changePosition", UniValueType(UniValue::VNUM)},
                {"change_position", UniValueType(UniValue::VNUM)},
                {"includeWatching", UniValueType(UniValue::VBOOL)},
                {"include_watching", UniValueType(UniValue::VBOOL)},
                {"inputs", UniValueType(UniValue::VARR)},
                {"lockUnspents", UniValueType(UniValue::VBOOL)},
                {"lock_unspents", UniValueType(UniValue::VBOOL)},
                {"locktime", UniValueType(UniValue::VNUM)},
                {"fee_rate", UniValueType()}, // will be checked by AmountFromValue() in SetFeeEstimateMode()
                {"feeRate", UniValueType()}, // will be checked by AmountFromValue() below
                {"psbt", UniValueType(UniValue::VBOOL)},
                {"solving_data", UniValueType(UniValue::VOBJ)},
                {"subtractFeeFromOutputs", UniValueType(UniValue::VARR)},
                {"subtract_fee_from_outputs", UniValueType(UniValue::VARR)},
                {"conf_target", UniValueType(UniValue::VNUM)},
                {"estimate_mode", UniValueType(UniValue::VSTR)},
                {"minconf", UniValueType(UniValue::VNUM)},
                {"maxconf", UniValueType(UniValue::VNUM)},
                {"input_sizes", UniValueType(UniValue::VARR)},
                {"use_cj", UniValueType(UniValue::VBOOL)},
            },
            true, true);

        if (options.exists("add_inputs")) {
            coinControl.m_allow_other_inputs = options["add_inputs"].get_bool();
        }

        if (options.exists("changeAddress") || options.exists("change_address")) {
            const std::string change_address_str = (options.exists("change_address") ? options["change_address"] : options["changeAddress"]).get_str();
            CTxDestination dest = DecodeDestination(change_address_str);

            if (!IsValidDestination(dest)) {
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Change address must be a valid Dash address");
            }

            coinControl.destChange = dest;
        }

        if (options.exists("changePosition") || options.exists("change_position")) {
            change_position = (options.exists("change_position") ? options["change_position"] : options["changePosition"]).getInt<int>();
        }

        const UniValue include_watching_option = options.exists("include_watching") ? options["include_watching"] : options["includeWatching"];
        coinControl.fAllowWatchOnly = ParseIncludeWatchonly(include_watching_option, wallet);

        if (options.exists("lockUnspents") || options.exists("lock_unspents")) {
            lockUnspents = (options.exists("lock_unspents") ? options["lock_unspents"] : options["lockUnspents"]).get_bool();
        }

        if (options.exists("include_unsafe")) {
            coinControl.m_include_unsafe_inputs = options["include_unsafe"].get_bool();
        }

        if (options.exists("feeRate")) {
            if (options.exists("fee_rate")) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Cannot specify both fee_rate (" + CURRENCY_ATOM + "/B) and feeRate (" + CURRENCY_UNIT + "/kB)");
            }
            if (options.exists("conf_target")) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Cannot specify both conf_target and feeRate. Please provide either a confirmation target in blocks for automatic fee estimation, or an explicit fee rate.");
            }
            if (options.exists("estimate_mode")) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Cannot specify both estimate_mode and feeRate");
            }
            coinControl.m_feerate = CFeeRate(AmountFromValue(options["feeRate"]));
            coinControl.fOverrideFeeRate = true;
        }

        if (options.exists("subtractFeeFromOutputs") || options.exists("subtract_fee_from_outputs") )
            subtractFeeFromOutputs = (options.exists("subtract_fee_from_outputs") ? options["subtract_fee_from_outputs"] : options["subtractFeeFromOutputs"]).get_array();

        if (options.exists("use_cj")) {
            coinControl.UseCoinJoin(options["use_cj"].get_bool());
            if (coinControl.IsUsingCoinJoin()) {
                // Preset inputs stay in the transaction even though coin selection
                // ignores non-mixed ones, so reject them here instead
                for (const CTxIn& txin : tx.vin) {
                    if (!wallet.IsFullyMixed(txin.prevout)) {
                        throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("Input not available. UTXO (%s:%d) is not fully mixed.", txin.prevout.hash.ToString(), txin.prevout.n));
                    }
                }
            }
        }

        if (options.exists("minconf")) {
            coinControl.m_min_depth = options["minconf"].getInt<int>();

            if (coinControl.m_min_depth < 0) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Negative minconf");
            }
        }

        if (options.exists("maxconf")) {
            coinControl.m_max_depth = options["maxconf"].getInt<int>();

            if (coinControl.m_max_depth < coinControl.m_min_depth) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("maxconf can't be lower than minconf: %d < %d", coinControl.m_max_depth, coinControl.m_min_depth));
            }
        }
        SetFeeEstimateMode(wallet, coinControl, options["conf_target"], options["estimate_mode"], options["fee_rate"], override_min_fee);
      }
    } else {
        // if options is null and not a bool
        coinControl.fAllowWatchOnly = ParseIncludeWatchonly(NullUniValue, wallet);
    }

    if (options.exists("solving_data")) {
        const UniValue solving_data = options["solving_data"].get_obj();
        if (solving_data.exists("pubkeys")) {
            for (const UniValue& pk_univ : solving_data["pubkeys"].get_array().getValues()) {
                const CPubKey pubkey = HexToPubKey(pk_univ.get_str());
                coinControl.m_external_provider.pubkeys.emplace(pubkey.GetID(), pubkey);
                // Add script for pubkeys
                const CScript pk_script = GetScriptForDestination(PKHash(pubkey));
                coinControl.m_external_provider.scripts.emplace(CScriptID(pk_script), pk_script);
            }
        }

        if (solving_data.exists("scripts")) {
            for (const UniValue& script_univ : solving_data["scripts"].get_array().getValues()) {
                const std::string& script_str = script_univ.get_str();
                if (!IsHex(script_str)) {
                    throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, strprintf("'%s' is not hex", script_str));
                }
                std::vector<unsigned char> script_data(ParseHex(script_str));
                const CScript script(script_data.begin(), script_data.end());
                coinControl.m_external_provider.scripts.emplace(CScriptID(script), script);
            }
        }

        if (solving_data.exists("descriptors")) {
            for (const UniValue& desc_univ : solving_data["descriptors"].get_array().getValues()) {
                const std::string& desc_str  = desc_univ.get_str();
                FlatSigningProvider desc_out;
                std::string error;
                std::vector<CScript> scripts_temp;
                std::unique_ptr<Descriptor> desc = Parse(desc_str, desc_out, error, true);
                if (!desc) {
                    throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("Unable to parse descriptor '%s': %s", desc_str, error));
                }
                desc->Expand(0, desc_out, scripts_temp, desc_out);
                coinControl.m_external_provider.Merge(std::move(desc_out));
            }
        }
    }

    if (options.exists("input_sizes")) {
        for (const UniValue& input : options["input_sizes"].get_array().getValues()) {
            uint256 txid = ParseHashO(input, "txid");

            const UniValue& vout_v = input.find_value("vout");
            if (!vout_v.isNum()) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid parameter, missing vout key");
            }
            int vout = vout_v.getInt<int>();
            if (vout < 0) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid parameter, vout cannot be negative");
            }

            const UniValue& weight_v = input.find_value("size");
            if (!weight_v.isNum()) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid parameter, missing size key");
            }
            int64_t size = weight_v.getInt<int64_t>();
            const int64_t min_input_size = ::GetSerializeSize(CTxIn());
            CHECK_NONFATAL(min_input_size == 41);
            if (size < min_input_size) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid parameter, size cannot be less than 41 bytes (size of outpoint + sequence + empty scriptSig)");
            }
            if (size > MAX_STANDARD_TX_SIZE) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("Invalid parameter, size cannot be greater than the maximum standard tx size of %d", MAX_STANDARD_TX_SIZE));
            }

            coinControl.SetInputWeight(COutPoint(txid, vout), size);
        }
    }

    if (tx.vout.size() == 0)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "TX must have at least one output");

    if (change_position != -1 && (change_position < 0 || (unsigned int)change_position > tx.vout.size()))
        throw JSONRPCError(RPC_INVALID_PARAMETER, "changePosition out of bounds");

    for (unsigned int idx = 0; idx < subtractFeeFromOutputs.size(); idx++) {
        int pos = subtractFeeFromOutputs[idx].getInt<int>();
        if (setSubtractFeeFromOutputs.count(pos))
            throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("Invalid parameter, duplicated position: %d", pos));
        if (pos < 0)
            throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("Invalid parameter, negative position: %d", pos));
        if (pos >= int(tx.vout.size()))
            throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("Invalid parameter, position too large: %d", pos));
        setSubtractFeeFromOutputs.insert(pos);
    }

    bilingual_str error;

    if (!FundTransaction(wallet, tx, fee_out, change_position, error, lockUnspents, setSubtractFeeFromOutputs, coinControl)) {
        throw JSONRPCError(RPC_WALLET_ERROR, error.original);
    }
}

static void SetOptionsInputWeights(const UniValue& inputs, UniValue& options)
{
    if (options.exists("input_sizes")) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Input sizes should be specified in inputs rather than in options.");
    }
    if (inputs.size() == 0) {
        return;
    }
    UniValue sizes(UniValue::VARR);
    for (const UniValue& input : inputs.getValues()) {
        if (input.exists("size")) {
            sizes.push_back(input);
        }
    }
    options.pushKV("input_sizes", sizes);
}

// Funding may consult the chain interface. Do not hold cs_main while
// selecting coins or waiting for wallet synchronization.
static UniValue FinishAdvertisingTransaction(CWallet& wallet, CMutableTransaction& tx,
    const CTxOut& output, const node::NodeContext& node,
    const std::function<bool(CMutableTransaction&)>& authorize)
{
    if (!node.chainman) throw JSONRPCError(RPC_MISC_ERROR, "Chainstate unavailable");
    auto& chainman = *node.chainman;
    wallet.BlockUntilSyncedToCurrentChain();
    CAmount fee{0};
    bilingual_str error;
    if (!FundAdWalletTransaction(wallet, tx, output, fee, error))
        throw JSONRPCError(RPC_WALLET_ERROR, error.original);
    LOCK(cs_main);
    const auto* tip = chainman.ActiveChain().Tip();
    const auto& params = Params().GetConsensus();
    auto* evo = chainman.ActiveEvoIfLoaded();
    if (!tip || chainman.IsInitialBlockDownload() || !evo || !evo->evodb ||
        !adscoin::AdvertisingScheduledAt(int64_t{tip->nHeight}, params))
        throw JSONRPCError(RPC_MISC_ERROR, "Advertising chainstate unavailable");
    LOCK(wallet.cs_wallet);
    EnsureWalletIsUnlocked(wallet);
    if (!authorize(tx))
        throw JSONRPCError(RPC_WALLET_ERROR, "Advertising authorization failed");
    if (!wallet.SignTransaction(tx))
        throw JSONRPCError(RPC_WALLET_ERROR, "Unable to sign advertising funding inputs");
    const CTransaction signed_tx{tx};
    adscoin::AdPendingView pending(*evo->evodb, params, *tip, chainman.ActiveChainstate().CoinsTip());
    if (!pending.Ready() || !pending.Apply(signed_tx))
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Advertising transaction rejected by current confirmed state");
    UniValue result{UniValue::VOBJ};
    result.pushKV("hex", EncodeHexTx(signed_tx));
    result.pushKV("txid", signed_tx.GetHash().GetHex());
    result.pushKV("fee", ValueFromAmount(fee));
    return result;
}

RPCHelpMan createadvertisingcampaign()
{
    return RPCHelpMan{"createadvertisingcampaign",
        "Fund and sign an advertising campaign registration. Does not broadcast the transaction.",
        {
            {"advertiser", RPCArg::Type::STR, RPCArg::Optional::NO, "Advertiser wallet P2PKH address"},
            {"publisher", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Publisher identifier"},
            {"placement", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Placement identifier"},
            {"creative", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Creative content hash"},
            {"budget", RPCArg::Type::AMOUNT, RPCArg::Optional::NO, "Locked advertising budget"},
            {"expiry_height", RPCArg::Type::NUM, RPCArg::Optional::NO, "Campaign expiration block height"},
            {"max_impression", RPCArg::Type::AMOUNT, RPCArg::Optional::NO, "Maximum impression price"},
            {"max_click", RPCArg::Type::AMOUNT, RPCArg::Optional::NO, "Maximum click price"},
            {"max_conversion", RPCArg::Type::AMOUNT, RPCArg::Optional::NO, "Maximum conversion price"},
        },
        RPCResult{RPCResult::Type::OBJ, "", "", {
            {RPCResult::Type::STR_HEX, "hex", "Signed registration transaction"},
            {RPCResult::Type::STR_HEX, "txid", "Transaction identifier"},
            {RPCResult::Type::AMOUNT, "fee", "Transaction fee"},
            {RPCResult::Type::STR_HEX, "campaign", "Campaign identifier"},
            {RPCResult::Type::STR_HEX, "terms", "Campaign terms commitment"},
        }},
        RPCExamples{""},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            const auto wallet = GetWalletForJSONRPCRequest(request);
            if (!wallet) return UniValue::VNULL;
            const auto* node = EnsureWalletContext(request.context).node_context;
            if (!node) throw JSONRPCError(RPC_MISC_ERROR, "Node unavailable");
            const auto dest = DecodeDestination(request.params[0].get_str());
            const auto* pk = std::get_if<PKHash>(&dest);
            if (!pk) throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Expected advertiser P2PKH address");
            const auto key = ToKeyID(*pk);
            const auto& genesis = Params().GetConsensus().hashGenesisBlock;
            adscoin::AdCampaignTerms terms;
            terms.publisher_id = ParseHashV(request.params[1], "publisher");
            terms.placement_id = ParseHashV(request.params[2], "placement");
            terms.creative_hash = ParseHashV(request.params[3], "creative");
            terms.max_impression = AmountFromValue(request.params[6]);
            terms.max_click = AmountFromValue(request.params[7]);
            terms.max_conversion = AmountFromValue(request.params[8]);
            terms.event_mask = (terms.max_impression > 0 ? 1 : 0) |
                (terms.max_click > 0 ? 2 : 0) | (terms.max_conversion > 0 ? 4 : 0);
            if (!terms.ValidShape()) throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid campaign terms");
            adscoin::AdCampaignRegistration registration;
            auto& c = registration.campaign;
            c.nonce = GetRandHash();
            c.advertiser_key = key;
            c.terms_hash = terms.Commitment(genesis);
            c.verifier_policy_hash = adscoin::AdVerifierPolicyV1(genesis);
            c.budget = AmountFromValue(request.params[4]);
            const auto expiry = request.params[5].getInt<int64_t>();
            if (expiry <= 0 || expiry > std::numeric_limits<int>::max())
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid expiration height");
            c.expiry_height = static_cast<uint32_t>(expiry);
            if (!c.ValidShape()) throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid campaign");
            const auto id = c.Id(genesis);
            CMutableTransaction tx;
            tx.nVersion = CTransaction::SPECIAL_VERSION;
            tx.nType = TRANSACTION_ADSCOIN_AD_CAMPAIGN;
            SetAdWalletPayload(tx, registration);
            auto result = FinishAdvertisingTransaction(*wallet, tx,
                CTxOut{c.budget, adscoin::AdEscrowScript(id)}, *node,
                [&](CMutableTransaction& funded) {
                    if (!SignAdWalletAuthorization(*wallet,
                        adscoin::AdCampaignSigningHash(genesis, CTransaction{funded}, c),
                        key, registration.signature)) return false;
                    SetAdWalletPayload(funded, registration);
                    return true;
                });
            result.pushKV("campaign", id.GetHex());
            result.pushKV("terms", c.terms_hash.GetHex());
            return result;
        },
    };
}

RPCHelpMan createadvertisingdispute()
{
    return RPCHelpMan{"createadvertisingdispute",
        "Fund and sign a pre-settlement advertising dispute using confirmed award state and an explicit evidence commitment. Does not broadcast or cancel the award by itself.",
        {
            {"opportunity", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Confirmed opportunity ID"},
            {"evidence", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Commitment to actual dispute evidence"},
            {"party", RPCArg::Type::NUM, RPCArg::Optional::NO, "1 advertiser, 2 publisher"},
            {"amount", RPCArg::Type::AMOUNT, RPCArg::Optional::NO, "Ordinary output amount returned to the authorized party"},
        },
        RPCResult{RPCResult::Type::OBJ, "", "", {
            {RPCResult::Type::STR_HEX, "hex", "Signed dispute transaction"},
            {RPCResult::Type::STR_HEX, "txid", "Transaction identifier"},
            {RPCResult::Type::AMOUNT, "fee", "Transaction fee"},
            {RPCResult::Type::STR_HEX, "award", "Confirmed award ID"},
            {RPCResult::Type::STR_HEX, "dispute", "Signed dispute commitment"},
        }},
        RPCExamples{""},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            const auto wallet = GetWalletForJSONRPCRequest(request);
            if (!wallet) return UniValue::VNULL;
            const auto* node = EnsureWalletContext(request.context).node_context;
            if (!node || !node->chainman) throw JSONRPCError(RPC_MISC_ERROR, "Chainstate unavailable");
            const auto opportunity = ParseHashV(request.params[0], "opportunity");
            const auto evidence = ParseHashV(request.params[1], "evidence");
            const int party = request.params[2].getInt<int>();
            const auto amount = AmountFromValue(request.params[3]);
            if (opportunity.IsNull() || evidence.IsNull() || (party != 1 && party != 2) || amount <= 0)
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid opportunity, evidence, party or output");
            const auto& params = Params().GetConsensus();
            const auto genesis = params.hashGenesisBlock;
            adscoin::AdDispute dispute;
            dispute.evidence = evidence;
            dispute.party = static_cast<uint8_t>(party);
            uint160 signer;
            {
                LOCK(cs_main);
                const auto* tip = node->chainman->ActiveChain().Tip();
                auto* evo = node->chainman->ActiveEvoIfLoaded();
                if (!tip || !evo || !evo->evodb || node->chainman->IsInitialBlockDownload())
                    throw JSONRPCError(RPC_MISC_ERROR, "Advertising chainstate unavailable");
                const auto policy = adscoin::BuildAdConsensusPolicy(params, *tip);
                adscoin::AdAwardDb awards(*evo->evodb, genesis);
                adscoin::AdReservationDb reservations(*evo->evodb, genesis);
                adscoin::AdDisputeDb disputes(*evo->evodb, genesis);
                adscoin::AdCampaignDb campaigns(*evo->evodb, genesis);
                const auto block = tip->GetBlockHash();
                if (!policy || !awards.IsAtTip(block) || !reservations.IsAtTip(block) ||
                    !disputes.IsAtTip(block) || !campaigns.IsAtTip(block))
                    throw JSONRPCError(RPC_MISC_ERROR, "Advertising databases unavailable");
                const auto record = awards.ReadOpportunity(opportunity);
                if (!record) throw JSONRPCError(RPC_INVALID_PARAMETER, "No confirmed award");
                const auto& award = record->award;
                dispute.award_id = award.Id(genesis);
                dispute.award_commitment = award.Commitment(genesis);
                const auto reservation = reservations.ReadRecord(block, dispute.award_id);
                const auto campaign = campaigns.Read(award.campaign_id);
                const auto height = static_cast<uint32_t>(tip->nHeight) + 1;
                if (!reservation || !campaign || !campaign->IsOpen() ||
                    reservation->campaign != award.campaign_id ||
                    reservation->award_commitment != dispute.award_commitment ||
                    reservation->released || reservation->consumed || !reservation->Outstanding() ||
                    disputes.ReadRecord(block, dispute.award_id) ||
                    height <= record->recorded_height ||
                    !adscoin::AdDisputeDeadline(policy->epochs, height, reservation->expires_height))
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "Award is not eligible for a pre-settlement dispute");
                signer = party == 1 ? campaign->campaign.advertiser_key : award.publisher_key;
            }
            const CKeyID key{signer};
            CMutableTransaction tx;
            tx.nVersion = CTransaction::SPECIAL_VERSION;
            tx.nType = TRANSACTION_ADSCOIN_AD_DISPUTE;
            SetAdWalletPayload(tx, dispute);
            auto result = FinishAdvertisingTransaction(*wallet, tx,
                CTxOut{amount, GetScriptForDestination(PKHash(key))}, *node,
                [&](CMutableTransaction& funded) {
                    if (!SignAdWalletAuthorization(*wallet, dispute.Commitment(genesis), key, dispute.signature))
                        return false;
                    SetAdWalletPayload(funded, dispute);
                    return true;
                });
            result.pushKV("award", dispute.award_id.GetHex());
            result.pushKV("dispute", dispute.Commitment(genesis).GetHex());
            return result;
        },
    };
}

RPCHelpMan createadvertisingdelegationtx()
{
    return RPCHelpMan{"createadvertisingdelegationtx",
        "Fund a jointly authorized delivery delegation transaction. Returns signed transaction hex for sendrawtransaction.",
        {
            {"payload", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Complete delegation certificate"},
            {"address", RPCArg::Type::STR, RPCArg::Optional::NO, "Ordinary funding output address"},
            {"amount", RPCArg::Type::AMOUNT, RPCArg::Optional::NO, "Ordinary output amount"},
        },
        RPCResult{RPCResult::Type::OBJ, "", "", {
            {RPCResult::Type::STR_HEX, "hex", "Signed transaction"},
            {RPCResult::Type::STR_HEX, "txid", "Transaction ID"},
            {RPCResult::Type::STR_AMOUNT, "fee", "Funding fee"},
            {RPCResult::Type::STR_HEX, "delegation", "Delegation commitment"},
        }},
        RPCExamples{""},
        [&](const RPCHelpMan&, const JSONRPCRequest& request) -> UniValue {
            const auto wallet = GetWalletForJSONRPCRequest(request);
            if (!wallet) return UniValue::VNULL;
            auto* node = EnsureWalletContext(request.context).node_context;
            if (!node || !node->chainman) throw JSONRPCError(RPC_MISC_ERROR, "Chainstate unavailable");
            const auto hex = request.params[0].get_str();
            if (hex.size() != 2 * adscoin::AdDeliveryDelegation::WIRE_SIZE)
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid delegation length");
            const auto raw = TryParseHex<unsigned char>(hex);
            if (!raw) throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid delegation encoding");
            DataStream wire{Span<const uint8_t>{*raw}};
            adscoin::AdDeliveryDelegation delegation;
            wire >> delegation;
            if (!wire.empty() || !delegation.ValidShape())
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid delegation certificate");
            const auto dest = DecodeDestination(request.params[1].get_str());
            const auto amount = AmountFromValue(request.params[2]);
            if (!IsValidDestination(dest) || amount <= 0)
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid ordinary output");
            CMutableTransaction tx;
            tx.nVersion = CTransaction::SPECIAL_VERSION;
            tx.nType = TRANSACTION_ADSCOIN_AD_DELEGATION;
            SetAdWalletPayload(tx, delegation);
            // FinishAdvertisingTransaction validates the funded transaction
            // against the current pending consensus view before returning.
            auto result = FinishAdvertisingTransaction(*wallet, tx,
                CTxOut{amount, GetScriptForDestination(dest)}, *node,
                [](CMutableTransaction&) { return true; });
            result.pushKV("delegation", delegation.Commitment(Params().GetConsensus().hashGenesisBlock).GetHex());
            return result;
        },
    };
}

RPCHelpMan createadvertisingresolution()
{
    return RPCHelpMan{"createadvertisingresolution",
        "Fund a dispute resolution backed by a valid three-member verifier certificate. Does not broadcast.",
        {
            {"award", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Award ID with a confirmed pending dispute"},
            {"findings", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Commitment to reviewed findings"},
            {"verdict", RPCArg::Type::NUM, RPCArg::Optional::NO, "1 uphold award, 2 cancel award"},
            {"certificate", RPCArg::Type::STR, RPCArg::Optional::NO, "Serialized AdQuorumCertificate or auto to use the local collection pool"},
            {"address", RPCArg::Type::STR, RPCArg::Optional::NO, "Ordinary funding output address"},
            {"amount", RPCArg::Type::AMOUNT, RPCArg::Optional::NO, "Ordinary output amount"},
        },
        RPCResult{RPCResult::Type::OBJ, "", "", {
            {RPCResult::Type::STR_HEX, "hex", "Signed resolution transaction"},
            {RPCResult::Type::STR_HEX, "txid", "Transaction identifier"},
            {RPCResult::Type::AMOUNT, "fee", "Transaction fee"},
            {RPCResult::Type::STR_HEX, "resolution", "Certified resolution commitment"},
        }},
        RPCExamples{""},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            const auto wallet = GetWalletForJSONRPCRequest(request);
            if (!wallet) return UniValue::VNULL;
            const auto* node = EnsureWalletContext(request.context).node_context;
            if (!node || !node->chainman) throw JSONRPCError(RPC_MISC_ERROR, "Chainstate unavailable");
            adscoin::AdDisputeResolution resolution;
            resolution.award_id = ParseHashV(request.params[0], "award");
            resolution.findings = ParseHashV(request.params[1], "findings");
            const int verdict = request.params[2].getInt<int>();
            const auto& hex = request.params[3].get_str();
            constexpr size_t cert_size = 1 + 32 + adscoin::AD_QUORUM_THRESHOLD * (1 + 65);
            if (resolution.award_id.IsNull() || resolution.findings.IsNull() ||
                (verdict != 1 && verdict != 2) || (hex != "auto" && hex.size() != 2 * cert_size))
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid resolution or certificate size");
            resolution.verdict = static_cast<uint8_t>(verdict);
            std::optional<std::vector<uint8_t>> bytes;
            if (hex == "auto") {
                if (!node->peerman) throw JSONRPCError(RPC_MISC_ERROR, "Peer manager unavailable");
                bytes = node->peerman->GetAdvertisingDisputeCertificate(resolution.award_id, resolution.findings, resolution.verdict);
                if (!bytes) throw JSONRPCError(RPC_MISC_ERROR, "Resolution quorum certificate not available");
            } else {
                bytes = TryParseHex<unsigned char>(hex);
            }
            if (!bytes || bytes->size() != cert_size) throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid certificate encoding");
            DataStream input{Span<const uint8_t>{*bytes}};
            input >> resolution.certificate;
            if (!input.empty()) throw JSONRPCError(RPC_INVALID_PARAMETER, "Trailing certificate bytes");
            const auto dest = DecodeDestination(request.params[4].get_str());
            const auto amount = AmountFromValue(request.params[5]);
            if (!IsValidDestination(dest) || amount <= 0)
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid ordinary output");
            const auto& params = Params().GetConsensus();
            const auto genesis = params.hashGenesisBlock;
            {
                LOCK(cs_main);
                const auto* tip = node->chainman->ActiveChain().Tip();
                auto* evo = node->chainman->ActiveEvoIfLoaded();
                if (!tip || !evo || !evo->evodb || node->chainman->IsInitialBlockDownload())
                    throw JSONRPCError(RPC_MISC_ERROR, "Advertising chainstate unavailable");
                const auto policy = adscoin::BuildAdConsensusPolicy(params, *tip);
                adscoin::AdDisputeDb disputes(*evo->evodb, genesis);
                adscoin::AdNodeDb nodes(*evo->evodb, genesis);
                const auto block = tip->GetBlockHash();
                if (!policy || !disputes.IsAtTip(block) || !nodes.IsAtTip(block))
                    throw JSONRPCError(RPC_MISC_ERROR, "Dispute databases unavailable");
                const auto state = disputes.ReadRecord(block, resolution.award_id);
                const auto height = static_cast<uint32_t>(tip->nHeight) + 1;
                if (!state || !state->Pending() || height <= state->opened_height || height > state->resolve_by)
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "No pending dispute within resolution deadline");
                const auto* anchor = tip->GetAncestor(static_cast<int>(state->opened_height));
                if (!anchor) throw JSONRPCError(RPC_MISC_ERROR, "Dispute anchor unavailable");
                const auto quorum = adscoin::ResolveAdQuorum(nodes, genesis, *tip, state->opened_height,
                    anchor->GetBlockHash(), state->Assignment(genesis), policy->min_verifier_age,
                    policy->epochs.max_history_depth);
                resolution.dispute_commitment = state->opening.Commitment(genesis);
                if (!quorum || !resolution.ValidShape() ||
                    resolution.certificate.commitment != resolution.Commitment(genesis) ||
                    !adscoin::VerifyAdQuorumCertificate(genesis, *quorum, resolution.certificate))
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid dispute quorum certificate");
            }
            CMutableTransaction tx;
            tx.nVersion = CTransaction::SPECIAL_VERSION;
            tx.nType = TRANSACTION_ADSCOIN_AD_RESOLUTION;
            SetAdWalletPayload(tx, resolution);
            auto result = FinishAdvertisingTransaction(*wallet, tx,
                CTxOut{amount, GetScriptForDestination(dest)}, *node,
                [](CMutableTransaction&) { return true; });
            result.pushKV("resolution", resolution.Commitment(genesis).GetHex());
            return result;
        },
    };
}

RPCHelpMan createadvertisingawardtx()
{
    return RPCHelpMan{"createadvertisingawardtx",
        "Fund and sign a fully authorized advertising award transaction. Does not broadcast.",
        {
            {"payload", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Fully signed award payload"},
            {"address", RPCArg::Type::STR, RPCArg::Optional::NO, "Ordinary payment output address"},
            {"amount", RPCArg::Type::AMOUNT, RPCArg::Optional::NO, "Ordinary output amount (not advertising budget)"},
        },
        RPCResult{RPCResult::Type::OBJ, "", "", {
            {RPCResult::Type::STR_HEX, "hex", "Signed award transaction"},
            {RPCResult::Type::STR_HEX, "txid", "Transaction identifier"},
            {RPCResult::Type::AMOUNT, "fee", "Transaction fee"},
        }},
        RPCExamples{""},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            const auto wallet = GetWalletForJSONRPCRequest(request);
            if (!wallet) return UniValue::VNULL;
            const auto* node = EnsureWalletContext(request.context).node_context;
            if (!node) throw JSONRPCError(RPC_MISC_ERROR, "Node unavailable");
            const auto& hex = request.params[0].get_str();
            if (hex.empty() || hex.size() > 2 * adscoin::AD_PEER_AWARD_LIMIT || hex.size() % 2)
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid award payload length");
            const auto bytes = TryParseHex<unsigned char>(hex);
            if (!bytes) throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid award payload hex");
            DataStream input{Span<const uint8_t>{*bytes}};
            const auto award = adscoin::DecodeAdPeerAward(input);
            if (!award) throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid award payload");
            const auto dest = DecodeDestination(request.params[1].get_str());
            const auto amount = AmountFromValue(request.params[2]);
            if (!IsValidDestination(dest) || amount <= 0)
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid ordinary output");
            CMutableTransaction tx;
            tx.nVersion = CTransaction::SPECIAL_VERSION;
            tx.nType = TRANSACTION_ADSCOIN_AD_AWARD;
            SetAdWalletPayload(tx, *award);
            return FinishAdvertisingTransaction(*wallet, tx,
                CTxOut{amount, GetScriptForDestination(dest)}, *node,
                [](CMutableTransaction&) { return true; });
        },
    };
}

static CKeyID AdWalletKey(const UniValue& value)
{
    const auto dest = DecodeDestination(value.get_str());
    const auto* pk = std::get_if<PKHash>(&dest);
    if (!pk) throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Expected P2PKH address");
    return ToKeyID(*pk);
}

RPCHelpMan createadvertisingnode()
{
    return RPCHelpMan{"createadvertisingnode",
        "Fund and sign a node registration with consensus-defined collateral. Does not broadcast.",
        {
            {"owner", RPCArg::Type::STR, RPCArg::Optional::NO, "Owner wallet address"},
            {"operator", RPCArg::Type::STR, RPCArg::Optional::NO, "Operator address"},
            {"role", RPCArg::Type::NUM, RPCArg::Optional::NO, "1 verifier, 2 exchange, 3 delivery"},
            {"service_hash", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Service commitment"},
            {"fee_output", RPCArg::Type::AMOUNT, RPCArg::Optional::OMITTED, "Ordinary owner output for zero-bond delivery nodes"},
        },
        RPCResult{RPCResult::Type::OBJ, "", "", {
            {RPCResult::Type::STR_HEX, "hex", "Signed transaction"},
            {RPCResult::Type::STR_HEX, "txid", "Transaction identifier"},
            {RPCResult::Type::AMOUNT, "fee", "Transaction fee"},
            {RPCResult::Type::STR_HEX, "node", "Node identifier"},
            {RPCResult::Type::AMOUNT, "collateral", "Locked collateral"},
        }},
        RPCExamples{""},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            const auto wallet = GetWalletForJSONRPCRequest(request);
            if (!wallet) return UniValue::VNULL;
            const auto* node = EnsureWalletContext(request.context).node_context;
            if (!node) throw JSONRPCError(RPC_MISC_ERROR, "Node unavailable");
            const auto owner = AdWalletKey(request.params[0]);
            const auto role = request.params[2].getInt<int>();
            if (role < 1 || role > 3) throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid node role");
            adscoin::AdNodeRegistration p;
            p.role = static_cast<uint8_t>(role);
            p.owner_key = owner;
            p.operator_key = AdWalletKey(request.params[1]);
            p.nonce = GetRandHash();
            p.service_hash = ParseHashV(request.params[3], "service_hash");
            const auto& genesis = Params().GetConsensus().hashGenesisBlock;
            const auto collateral = adscoin::AdNodeCollateral(p.role);
            if (!collateral || !p.ValidShape()) throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid registration");
            const auto id = p.Id(genesis);
            CTxOut output;
            if (*collateral > 0) {
                if (!request.params[4].isNull()) throw JSONRPCError(RPC_INVALID_PARAMETER, "fee_output is only for delivery nodes");
                output = CTxOut{*collateral, adscoin::AdNodeBondScript(id)};
            } else {
                if (request.params[4].isNull()) throw JSONRPCError(RPC_INVALID_PARAMETER, "Delivery node requires an ordinary owner output");
                const auto amount = AmountFromValue(request.params[4]);
                if (amount <= 0) throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid owner output amount");
                output = CTxOut{amount, GetScriptForDestination(PKHash(owner))};
            }
            CMutableTransaction tx;
            tx.nVersion = CTransaction::SPECIAL_VERSION;
            tx.nType = TRANSACTION_ADSCOIN_AD_NODE_REGISTER;
            SetAdWalletPayload(tx, p);
            auto result = FinishAdvertisingTransaction(*wallet, tx, output, *node,
                [&](CMutableTransaction& funded) {
                    if (!SignAdWalletAuthorization(*wallet, adscoin::AdNodeRegistrationHash(genesis, CTransaction{funded}, p),
                        owner, p.signature)) return false;
                    SetAdWalletPayload(funded, p);
                    return true;
                });
            result.pushKV("node", id.GetHex());
            result.pushKV("collateral", ValueFromAmount(*collateral));
            return result;
        },
    };
}

static adscoin::AdNodeState ReadAdWalletNode(const node::NodeContext& node, const uint256& id)
{
    if (!node.chainman) throw JSONRPCError(RPC_MISC_ERROR, "Chainstate unavailable");
    LOCK(cs_main);
    auto& chainman = *node.chainman;
    const auto* tip = chainman.ActiveChain().Tip();
    auto* evo = chainman.ActiveEvoIfLoaded();
    if (!tip || !evo || !evo->evodb || chainman.IsInitialBlockDownload() ||
        !adscoin::AdvertisingScheduledAt(tip->nHeight, Params().GetConsensus()))
        throw JSONRPCError(RPC_MISC_ERROR, "Advertising state unavailable");
    const adscoin::AdNodeDb db(*evo->evodb, Params().GetConsensus().hashGenesisBlock);
    if (!db.IsAtTip(tip->GetBlockHash())) throw JSONRPCError(RPC_MISC_ERROR, "Advertising node database unavailable");
    const auto state = db.Read(id);
    if (!state || !state->ValidShape()) throw JSONRPCError(RPC_INVALID_PARAMETER, "Unknown advertising node");
    return *state;
}

RPCHelpMan updateadvertisingnode()
{
    return RPCHelpMan{"updateadvertisingnode",
        "Create a signed operator/service update for an active advertising node. Does not broadcast.",
        {
            {"node", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Node identifier"},
            {"operator", RPCArg::Type::STR, RPCArg::Optional::NO, "New operator address"},
            {"service_hash", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "New service commitment"},
            {"amount", RPCArg::Type::AMOUNT, RPCArg::Optional::NO, "Ordinary output returned to owner"},
        },
        RPCResult{RPCResult::Type::OBJ, "", "", {
            {RPCResult::Type::STR_HEX, "hex", "Signed transaction"},
            {RPCResult::Type::STR_HEX, "txid", "Transaction identifier"},
            {RPCResult::Type::AMOUNT, "fee", "Transaction fee"},
        }},
        RPCExamples{""},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            const auto wallet = GetWalletForJSONRPCRequest(request);
            if (!wallet) return UniValue::VNULL;
            const auto* node = EnsureWalletContext(request.context).node_context;
            if (!node) throw JSONRPCError(RPC_MISC_ERROR, "Node unavailable");
            adscoin::AdNodeUpdate p;
            p.node_id = ParseHashV(request.params[0], "node");
            const auto state = ReadAdWalletNode(*node, p.node_id);
            if (!state.IsActive() || state.update_sequence == std::numeric_limits<uint32_t>::max())
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Node cannot be updated");
            p.sequence = state.update_sequence + 1;
            p.operator_key = AdWalletKey(request.params[1]);
            p.service_hash = ParseHashV(request.params[2], "service_hash");
            const auto amount = AmountFromValue(request.params[3]);
            if (!p.ValidShape() || amount <= 0) throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid update");
            const CKeyID owner{state.registration.owner_key};
            const auto& genesis = Params().GetConsensus().hashGenesisBlock;
            CMutableTransaction tx;
            tx.nVersion = CTransaction::SPECIAL_VERSION;
            tx.nType = TRANSACTION_ADSCOIN_AD_NODE_UPDATE;
            SetAdWalletPayload(tx, p);
            return FinishAdvertisingTransaction(*wallet, tx, CTxOut{amount, GetScriptForDestination(PKHash(owner))}, *node,
                [&](CMutableTransaction& funded) {
                    if (!SignAdWalletAuthorization(*wallet, adscoin::AdNodeUpdateHash(genesis, CTransaction{funded}, p),
                        owner, p.signature)) return false;
                    SetAdWalletPayload(funded, p);
                    return true;
                });
        },
    };
}

RPCHelpMan rotateadvertisingdeliverykey()
{
    return RPCHelpMan{"rotateadvertisingdeliverykey",
        "Create an owner-authorized delivery service key update, preserving the registered operator. "
        "Optionally broadcast with an explicit maximum fee. Keep the old secret for outstanding awards.",
        {
            {"node", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Delivery node identifier"},
            {"public_key", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "New Ed25519 public key"},
            {"amount", RPCArg::Type::AMOUNT, RPCArg::Optional::NO, "Ordinary output returned to owner"},
            {"max_fee", RPCArg::Type::AMOUNT, RPCArg::Optional::OMITTED, "Explicit fee cap; if supplied, broadcast"},
        },
        RPCResult{RPCResult::Type::OBJ, "", "", {
            {RPCResult::Type::STR_HEX, "hex", "Signed transaction"},
            {RPCResult::Type::STR_HEX, "txid", "Transaction identifier"},
            {RPCResult::Type::AMOUNT, "fee", "Transaction fee"},
            {RPCResult::Type::STR_HEX, "service_hash", "New delivery service commitment"},
            {RPCResult::Type::BOOL, "broadcast", "Broadcast requested and accepted"},
        }},
        RPCExamples{""},
        [&](const RPCHelpMan&, const JSONRPCRequest& request) -> UniValue {
            const auto wallet = GetWalletForJSONRPCRequest(request);
            if (!wallet) return UniValue::VNULL;
            auto* node = EnsureWalletContext(request.context).node_context;
            if (!node) throw JSONRPCError(RPC_MISC_ERROR, "Node unavailable");
            adscoin::AdNodeUpdate p;
            p.node_id = ParseHashV(request.params[0], "node");
            const auto bytes = ParseHexV(request.params[1], "public_key");
            adscoin::AdDeliveryKey public_key{};
            if (bytes.size() != public_key.size() ||
                std::all_of(bytes.begin(), bytes.end(), [](uint8_t b) { return b == 0; }))
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid delivery public key");
            std::copy(bytes.begin(), bytes.end(), public_key.begin());
            const auto state = ReadAdWalletNode(*node, p.node_id);
            if (!state.IsActive() || state.update_sequence == std::numeric_limits<uint32_t>::max())
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Node cannot be updated");
            p.sequence = state.update_sequence + 1;
            p.operator_key = state.current_operator_key;
            p.service_hash = adscoin::AdDeliveryKeyCommitment(public_key);
            if (p.service_hash == state.current_service_hash)
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Delivery key commitment is already registered");
            const auto amount = AmountFromValue(request.params[2]);
            const bool broadcast = !request.params[3].isNull();
            const CAmount max_fee = broadcast ? AmountFromValue(request.params[3]) : 0;
            if (!p.ValidShape() || amount <= 0 || (broadcast && max_fee <= 0))
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid rotation amount or fee cap");
            const CKeyID owner{state.registration.owner_key};
            const auto& genesis = Params().GetConsensus().hashGenesisBlock;
            CMutableTransaction tx;
            tx.nVersion = CTransaction::SPECIAL_VERSION;
            tx.nType = TRANSACTION_ADSCOIN_AD_NODE_UPDATE;
            SetAdWalletPayload(tx, p);
            auto result = FinishAdvertisingTransaction(*wallet, tx,
                CTxOut{amount, GetScriptForDestination(PKHash(owner))}, *node,
                [&](CMutableTransaction& funded) {
                    if (!SignAdWalletAuthorization(*wallet,
                        adscoin::AdNodeUpdateHash(genesis, CTransaction{funded}, p), owner, p.signature)) return false;
                    SetAdWalletPayload(funded, p);
                    return true;
                });
            if (broadcast) {
                const auto fee = AmountFromValue(result["fee"]);
                if (fee <= 0 || fee > max_fee)
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "Rotation fee exceeds authorization");
                bilingual_str error;
                const auto status = node::BroadcastTransaction(*node, MakeTransactionRef(tx),
                    error, max_fee, true, false);
                if (status != TransactionError::OK)
                    throw JSONRPCError(RPC_MISC_ERROR, error.original);
            }
            result.pushKV("service_hash", p.service_hash.GetHex());
            result.pushKV("broadcast", broadcast);
            return result;
        },
    };
}

RPCHelpMan retireadvertisingnode()
{
    return RPCHelpMan{"retireadvertisingnode",
        "Create a signed retirement transaction. Collateral remains locked until the challenge period ends.",
        {
            {"node", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Node identifier"},
            {"amount", RPCArg::Type::AMOUNT, RPCArg::Optional::NO, "Ordinary output returned to owner"},
        },
        RPCResult{RPCResult::Type::OBJ, "", "", {
            {RPCResult::Type::STR_HEX, "hex", "Signed transaction"},
            {RPCResult::Type::STR_HEX, "txid", "Transaction identifier"},
            {RPCResult::Type::AMOUNT, "fee", "Transaction fee"},
        }},
        RPCExamples{""},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            const auto wallet = GetWalletForJSONRPCRequest(request);
            if (!wallet) return UniValue::VNULL;
            const auto* node = EnsureWalletContext(request.context).node_context;
            if (!node) throw JSONRPCError(RPC_MISC_ERROR, "Node unavailable");
            adscoin::AdNodeRetire p;
            p.node_id = ParseHashV(request.params[0], "node");
            const auto state = ReadAdWalletNode(*node, p.node_id);
            const auto amount = AmountFromValue(request.params[1]);
            if (!state.IsActive() || amount <= 0) throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid retirement");
            p.expected_sequence = state.update_sequence;
            const CKeyID owner{state.registration.owner_key};
            const auto& genesis = Params().GetConsensus().hashGenesisBlock;
            CMutableTransaction tx;
            tx.nVersion = CTransaction::SPECIAL_VERSION;
            tx.nType = TRANSACTION_ADSCOIN_AD_NODE_RETIRE;
            SetAdWalletPayload(tx, p);
            return FinishAdvertisingTransaction(*wallet, tx, CTxOut{amount, GetScriptForDestination(PKHash(owner))}, *node,
                [&](CMutableTransaction& funded) {
                    if (!SignAdWalletAuthorization(*wallet, adscoin::AdNodeRetireHash(genesis, CTransaction{funded}, p),
                        owner, p.signature)) return false;
                    SetAdWalletPayload(funded, p);
                    return true;
                });
        },
    };
}

RPCHelpMan refundadvertisingcampaign()
{
    return RPCHelpMan{"refundadvertisingcampaign",
        "Return the remaining expired campaign escrow to its registered advertiser, less the explicitly specified fee. Does not broadcast.",
        {
            {"campaign", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Campaign identifier"},
            {"fee", RPCArg::Type::AMOUNT, RPCArg::Optional::NO, "Transaction fee deducted from remaining escrow"},
        },
        RPCResult{RPCResult::Type::OBJ, "", "", {
            {RPCResult::Type::STR_HEX, "hex", "Authorized refund transaction"},
            {RPCResult::Type::STR_HEX, "txid", "Transaction identifier"},
            {RPCResult::Type::AMOUNT, "fee", "Transaction fee"},
            {RPCResult::Type::AMOUNT, "refund", "Amount returned to advertiser"},
        }},
        RPCExamples{""},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            const auto wallet = GetWalletForJSONRPCRequest(request);
            if (!wallet) return UniValue::VNULL;
            const auto* node = EnsureWalletContext(request.context).node_context;
            if (!node || !node->chainman) throw JSONRPCError(RPC_MISC_ERROR, "Chainstate unavailable");
            const auto id = ParseHashV(request.params[0], "campaign");
            const auto fee = AmountFromValue(request.params[1]);
            auto& chainman = *node->chainman;
            LOCK(cs_main);
            const auto* tip = chainman.ActiveChain().Tip();
            const auto& params = Params().GetConsensus();
            auto* evo = chainman.ActiveEvoIfLoaded();
            if (!tip || !evo || !evo->evodb || chainman.IsInitialBlockDownload() ||
                !adscoin::AdvertisingScheduledAt(tip->nHeight, params))
                throw JSONRPCError(RPC_MISC_ERROR, "Advertising state unavailable");
            const adscoin::AdCampaignDb db(*evo->evodb, params.hashGenesisBlock);
            if (!db.IsAtTip(tip->GetBlockHash())) throw JSONRPCError(RPC_MISC_ERROR, "Campaign database unavailable");
            const auto state = db.Read(id);
            if (!state || !state->ValidShape() || !state->IsOpen() ||
                int64_t{tip->nHeight} + 1 < state->campaign.expiry_height ||
                fee <= 0 || fee >= state->remaining)
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Campaign not refundable or invalid fee");
            CMutableTransaction tx;
            tx.nVersion = CTransaction::SPECIAL_VERSION;
            tx.nType = TRANSACTION_ADSCOIN_AD_REFUND;
            tx.vin.emplace_back(state->escrow);
            const CKeyID owner{state->campaign.advertiser_key};
            const CAmount returned = state->remaining - fee;
            tx.vout.emplace_back(returned, GetScriptForDestination(PKHash(owner)));
            adscoin::AdRefund p;
            p.campaign_id = id;
            SetAdWalletPayload(tx, p);
            LOCK(wallet->cs_wallet);
            EnsureWalletIsUnlocked(*wallet);
            if (IsDust(tx.vout.front(), wallet->chain().relayDustFee()) ||
                fee < GetRequiredFee(*wallet, GetSerializeSize(CTransaction{tx})))
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Refund output is dust or fee is too low");
            if (!SignAdWalletAuthorization(*wallet, adscoin::AdRefundSigningHash(params.hashGenesisBlock,
                    CTransaction{tx}, p), owner, p.signature))
                throw JSONRPCError(RPC_WALLET_ERROR, "Advertiser authorization failed");
            SetAdWalletPayload(tx, p);
            const CTransaction signed_tx{tx};
            adscoin::AdPendingView pending(*evo->evodb, params, *tip, chainman.ActiveChainstate().CoinsTip());
            if (!pending.Ready() || !pending.Apply(signed_tx))
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Refund rejected by confirmed advertising state");
            UniValue result{UniValue::VOBJ};
            result.pushKV("hex", EncodeHexTx(signed_tx));
            result.pushKV("txid", signed_tx.GetHash().GetHex());
            result.pushKV("fee", ValueFromAmount(fee));
            result.pushKV("refund", ValueFromAmount(returned));
            return result;
        },
    };
}

RPCHelpMan exitadvertisingnode()
{
    return RPCHelpMan{"exitadvertisingnode",
        "Return a retired advertising node's entire collateral after its challenge window. "
        "A separate confirmed wallet input pays the fee. Does not broadcast.",
        {
            {"node", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Retired node identifier"},
            {"fee_txid", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Confirmed wallet fee input transaction"},
            {"fee_vout", RPCArg::Type::NUM, RPCArg::Optional::NO, "Confirmed wallet fee input output index"},
            {"fee", RPCArg::Type::AMOUNT, RPCArg::Optional::NO, "Fee paid from ordinary input"},
        },
        RPCResult{RPCResult::Type::OBJ, "", "", {
            {RPCResult::Type::STR_HEX, "hex", "Authorized exit transaction"},
            {RPCResult::Type::STR_HEX, "txid", "Transaction identifier"},
            {RPCResult::Type::AMOUNT, "fee", "Transaction fee"},
            {RPCResult::Type::AMOUNT, "collateral", "Returned collateral"},
        }},
        RPCExamples{""},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            const auto wallet = GetWalletForJSONRPCRequest(request);
            if (!wallet) return UniValue::VNULL;
            const auto* node = EnsureWalletContext(request.context).node_context;
            if (!node || !node->chainman) throw JSONRPCError(RPC_MISC_ERROR, "Chainstate unavailable");
            adscoin::AdNodeExit p;
            p.node_id = ParseHashV(request.params[0], "node");
            const auto fee_txid = ParseHashV(request.params[1], "fee_txid");
            const auto index = request.params[2].getInt<int64_t>();
            const auto fee = AmountFromValue(request.params[3]);
            if (index < 0 || index >= COutPoint::NULL_INDEX || fee <= 0)
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid fee input or amount");
            const COutPoint fee_input{fee_txid, static_cast<uint32_t>(index)};
            auto& chainman = *node->chainman;
            wallet->BlockUntilSyncedToCurrentChain();
            LOCK(cs_main);
            const auto* tip = chainman.ActiveChain().Tip();
            const auto& params = Params().GetConsensus();
            auto* evo = chainman.ActiveEvoIfLoaded();
            if (!tip || !evo || !evo->evodb || chainman.IsInitialBlockDownload() ||
                !adscoin::AdvertisingScheduledAt(tip->nHeight, params))
                throw JSONRPCError(RPC_MISC_ERROR, "Advertising state unavailable");
            const auto policy = adscoin::BuildAdConsensusPolicy(params, *tip);
            const adscoin::AdNodeDb db(*evo->evodb, params.hashGenesisBlock);
            if (!policy || !db.IsAtTip(tip->GetBlockHash()))
                throw JSONRPCError(RPC_MISC_ERROR, "Advertising node state unavailable");
            const auto state = db.Read(p.node_id);
            if (!state || !state->ValidShape() || !state->IsRetiring() || !state->HasLockedBond())
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Node not eligible for exit");
            const auto release = adscoin::AdBondReleaseHeight(policy->epochs, policy->liability, state->retired_height);
            const auto collateral = adscoin::AdNodeCollateral(state->registration.role);
            if (!release || !collateral || int64_t{tip->nHeight} + 1 < *release)
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Node challenge window has not ended");
            auto& view = chainman.ActiveChainstate().CoinsTip();
            const auto& coin = view.AccessCoin(fee_input);
            if (coin.IsSpent() || coin.out.nValue <= fee ||
                adscoin::AdNodeBondId(coin.out.scriptPubKey) || adscoin::AdEscrowCampaign(coin.out.scriptPubKey))
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid ordinary fee input");
            LOCK(wallet->cs_wallet);
            EnsureWalletIsUnlocked(*wallet);
            if (!wallet->IsMine(fee_input))
                throw JSONRPCError(RPC_WALLET_ERROR, "Fee input does not belong to wallet");
            p.expected_sequence = state->update_sequence;
            const CKeyID owner{state->registration.owner_key};
            const auto destination = GetScriptForDestination(PKHash(owner));
            CMutableTransaction tx;
            tx.nVersion = CTransaction::SPECIAL_VERSION;
            tx.nType = TRANSACTION_ADSCOIN_AD_NODE_EXIT;
            if (*collateral > 0) {
                tx.vin.emplace_back(state->bond);
                tx.vout.emplace_back(*collateral, destination);
            }
            const int ordinary_index = static_cast<int>(tx.vin.size());
            tx.vin.emplace_back(fee_input);
            tx.vout.emplace_back(coin.out.nValue - fee, destination);
            if (IsDust(tx.vout.back(), wallet->chain().relayDustFee()))
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Fee input change would be dust");
            if (*collateral > 0 && tx.vout.back().nValue == *collateral)
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Choose a fee input that does not duplicate the collateral output");
            SetAdWalletPayload(tx, p);
            if (!SignAdWalletAuthorization(*wallet, adscoin::AdNodeExitHash(params.hashGenesisBlock,
                    CTransaction{tx}, p), owner, p.signature))
                throw JSONRPCError(RPC_WALLET_ERROR, "Node owner authorization failed");
            SetAdWalletPayload(tx, p);
            // Sign the full transaction, with the real ordinary prevout. The
            // protected input is deliberately absent from the signing map.
            // Its empty scriptSig is authorized only by advertising consensus.
            std::map<COutPoint, Coin> coins{{fee_input, coin}};
            std::map<int, bilingual_str> errors;
            const bool complete = wallet->SignTransaction(tx, coins, SIGHASH_ALL, errors);
            if ((!complete && (ordinary_index == 0 || errors.size() != 1 || !errors.count(0))) ||
                tx.vin[ordinary_index].scriptSig.empty() ||
                (ordinary_index != 0 && !tx.vin[0].scriptSig.empty()))
                throw JSONRPCError(RPC_WALLET_ERROR, "Ordinary fee input signing failed");
            const CTransaction signed_tx{tx};
            if (fee < GetRequiredFee(*wallet, GetSerializeSize(signed_tx)))
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Fee is too low");
            adscoin::AdPendingView pending(*evo->evodb, params, *tip, view);
            if (!pending.Ready() || !pending.Apply(signed_tx))
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Exit rejected by confirmed advertising state");
            UniValue result{UniValue::VOBJ};
            result.pushKV("hex", EncodeHexTx(signed_tx));
            result.pushKV("txid", signed_tx.GetHash().GetHex());
            result.pushKV("fee", ValueFromAmount(fee));
            result.pushKV("collateral", ValueFromAmount(*collateral));
            return result;
        },
    };
}

// Shared by RPC and the scheduled settlement worker. The worker must never
// wait for validation callbacks serviced by its own scheduler.
static UniValue BuildAdvertisingSettlement(const std::shared_ptr<CWallet>& wallet,
    node::NodeContext* node, const std::string& hex, COutPoint fee_input,
    bool automatic, bool estimate_fee, CAmount fee, bool broadcast, bool wait_callback,
    std::optional<CAmount> auto_fee_cap = std::nullopt,
    const std::function<bool(const CTransaction&, CAmount)>& reserve_fee = {})
{
    if (!node || !node->chainman) throw JSONRPCError(RPC_MISC_ERROR, "Chainstate unavailable");
    constexpr size_t limit = adscoin::AdSettlement::MAX_WIRE_BYTES;
    if (hex.empty() || hex.size() > 2 * limit || hex.size() % 2)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid settlement payload length");
    const auto bytes = TryParseHex<unsigned char>(hex);
    if (!bytes) throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid settlement hex");
    CMutableTransaction tx;
    tx.nVersion = CTransaction::SPECIAL_VERSION;
    tx.nType = TRANSACTION_ADSCOIN_AD_SETTLEMENT;
    tx.vExtraPayload = *bytes;
    const auto settlement = adscoin::DecodeAdSettlement(CTransaction{tx});
    if (!settlement) throw JSONRPCError(RPC_INVALID_PARAMETER, "Malformed certified settlement");
    auto& chainman = *node->chainman;
    if (wait_callback) wallet->BlockUntilSyncedToCurrentChain();
    UniValue result{UniValue::VOBJ};
    {
    LOCK(cs_main);
    const auto* tip = chainman.ActiveChain().Tip();
    const auto& params = Params().GetConsensus();
    auto* evo = chainman.ActiveEvoIfLoaded();
    if (!tip || !evo || !evo->evodb || chainman.IsInitialBlockDownload() ||
        !adscoin::AdvertisingScheduledAt(tip->nHeight, params))
        throw JSONRPCError(RPC_MISC_ERROR, "Advertising state unavailable");
    const auto policy = adscoin::BuildAdConsensusPolicy(params, *tip);
    adscoin::AdChainState state(*evo->evodb, params.hashGenesisBlock);
    if (!policy || !state.IsAtTip(tip->GetBlockHash()))
        throw JSONRPCError(RPC_MISC_ERROR, "Advertising policy or database unavailable");
    auto candidate = state.Begin(*tip);
    adscoin::AdPoADProposal proposal;
    proposal.batch = settlement->batch;
    proposal.events = settlement->events;
    const auto validated = adscoin::ValidateAdPoADProposal(params.hashGenesisBlock, *candidate, *policy, proposal);
    if (!validated || settlement->certificate.commitment != proposal.batch.Commitment(params.hashGenesisBlock) ||
        !adscoin::VerifyAdSettlementCertificate(params.hashGenesisBlock, validated->quorum, *settlement))
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid PoAD certificate or receipts");
    const auto campaign = candidate->Market().ReadCampaign(proposal.batch.campaign_id);
    if (!campaign || !campaign->IsOpen() || fee_input == campaign->escrow)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid campaign escrow");
    if (!node->mempool || !node->peerman)
        throw JSONRPCError(RPC_MISC_ERROR, "Settlement mempool unavailable");
    if (node->mempool->isSpent(campaign->escrow))
        throw JSONRPCError(RPC_MISC_ERROR, "Campaign escrow already spent by a pending transaction");
    auto& view = chainman.ActiveChainstate().CoinsTip();
    LOCK(wallet->cs_wallet);
    EnsureWalletIsUnlocked(*wallet);
    if (auto_fee_cap && (!wallet->GetBroadcastTransactions() ||
        wallet->GetLastBlockHash() != tip->GetBlockHash() ||
        !(wallet->IsMine(CTxDestination{PKHash(CKeyID{campaign->campaign.advertiser_key})}) & ISMINE_SPENDABLE)))
        throw JSONRPCError(RPC_WALLET_ERROR, "Automatic settlement wallet not ready or not campaign owner");
    if (fee > wallet->m_default_max_tx_fee)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Miner fee exceeds wallet maximum");
    const auto& amounts = validated->amounts;
    tx.vin.emplace_back(campaign->escrow);
    for (const auto& [script, value] : amounts.payouts)
        tx.vout.emplace_back(value, script);
    if (amounts.remaining > 0)
        tx.vout.emplace_back(amounts.remaining, adscoin::AdEscrowScript(proposal.batch.campaign_id));
    const auto estimate = [&](const COutPoint& input, const CTxOut& output) -> std::optional<CAmount> {
        const int input_size = CalculateMaximumSignedInputSize(output, wallet.get(), nullptr);
        if (input_size <= 0) return std::nullopt;
        CMutableTransaction trial{tx};
        trial.vin.emplace_back(input);
        trial.vout.emplace_back(output);
        // The unsigned fee input already contributes its empty-input bytes.
        // Adding the full signed-input estimate is conservative and also
        // covers compact-size boundary changes.
        const auto size = GetSerializeSize(CTransaction{trial}) + input_size;
        CCoinControl control;
        FeeCalculation calculation;
        const auto rate = GetMinimumFeeRate(*wallet, control, &calculation);
        if (rate == CFeeRate(0) ||
            (calculation.reason == FeeReason::FALLBACK && !wallet->m_allow_fallback_fee))
            return std::nullopt;
        const auto required = std::max(rate, wallet->chain().mempoolMinFee()).GetFee(size);
        if (required <= 0 || required > wallet->m_default_max_tx_fee ||
            required > output.nValue || (auto_fee_cap && required > *auto_fee_cap)) return std::nullopt;
        return required;
    };
    if (automatic) {
        CCoinControl control;
        control.m_min_depth = 1;
        CoinFilterParams filter;
        filter.min_amount = estimate_fee ? 1 : fee;
        CAmount best{MAX_MONEY};
        for (const auto& output : AvailableCoins(*wallet, &control, std::nullopt, filter).All()) {
            if (!output.spendable || !output.safe || output.outpoint == campaign->escrow ||
                adscoin::AdEscrowCampaign(output.txout.scriptPubKey) ||
                adscoin::AdNodeBondId(output.txout.scriptPubKey)) continue;
            const auto& confirmed = view.AccessCoin(output.outpoint);
            if (confirmed.IsSpent() || node->mempool->isSpent(output.outpoint) || !MoneyRange(confirmed.out.nValue) ||
                confirmed.out.nValue > best) continue;
            const auto candidate_fee = estimate_fee ? estimate(output.outpoint, confirmed.out)
                : std::optional<CAmount>{fee};
            if (!candidate_fee || confirmed.out.nValue < *candidate_fee) continue;
            if (confirmed.out.nValue > *candidate_fee &&
                IsDust(CTxOut{confirmed.out.nValue - *candidate_fee, confirmed.out.scriptPubKey},
                       wallet->chain().relayDustFee())) continue;
            best = confirmed.out.nValue;
            fee_input = output.outpoint;
            fee = *candidate_fee;
        }
        if (fee_input.IsNull())
            throw JSONRPCError(RPC_WALLET_INSUFFICIENT_FUNDS, "No confirmed spendable fee input");
    }
    const auto coin = view.AccessCoin(fee_input);
    if (coin.IsSpent() || node->mempool->isSpent(fee_input) || !MoneyRange(coin.out.nValue) || coin.out.nValue < fee ||
        adscoin::AdEscrowCampaign(coin.out.scriptPubKey) || adscoin::AdNodeBondId(coin.out.scriptPubKey))
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid ordinary fee input");
    if (wallet->IsSpent(fee_input) || !wallet->IsMine(fee_input))
        throw JSONRPCError(RPC_WALLET_ERROR, "Fee input does not belong to wallet");
    if (estimate_fee && !automatic) {
        const auto estimated = estimate(fee_input, coin.out);
        if (!estimated) throw JSONRPCError(RPC_WALLET_ERROR, "Cannot estimate an affordable settlement fee");
        fee = *estimated;
    }
    tx.vin.emplace_back(fee_input);
    if (coin.out.nValue > fee) {
        tx.vout.emplace_back(coin.out.nValue - fee, coin.out.scriptPubKey);
        if (IsDust(tx.vout.back(), wallet->chain().relayDustFee()))
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Fee change would be dust");
    }
    std::map<COutPoint, Coin> coins{{fee_input, coin}};
    std::map<int, bilingual_str> errors;
    const bool complete = wallet->SignTransaction(tx, coins, SIGHASH_ALL, errors);
    if ((!complete && (errors.size() != 1 || !errors.count(0))) ||
        tx.vin[1].scriptSig.empty() || !tx.vin[0].scriptSig.empty())
        throw JSONRPCError(RPC_WALLET_ERROR, "Ordinary input signing failed");
    const CTransaction signed_tx{tx};
    const auto signed_size = GetSerializeSize(signed_tx);
    if (estimate_fee && fee < wallet->chain().mempoolMinFee().GetFee(signed_size))
        throw JSONRPCError(RPC_WALLET_ERROR, "Estimated fee below current mempool minimum");
    if (fee < GetRequiredFee(*wallet, signed_size))
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Miner fee too low");
    adscoin::AdPendingView pending(*evo->evodb, params, *tip, view);
    if (!pending.Ready() || !pending.Apply(signed_tx))
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Settlement rejected by confirmed advertising state");
    result.pushKV("hex", EncodeHexTx(signed_tx));
    result.pushKV("txid", signed_tx.GetHash().GetHex());
    result.pushKV("fee", ValueFromAmount(fee));
    result.pushKV("gross", ValueFromAmount(amounts.gross));
    result.pushKV("protocol_fee", ValueFromAmount(amounts.protocol_fee));
    result.pushKV("remaining", ValueFromAmount(amounts.remaining));
    } // release chain and wallet locks before mempool admission
    if (broadcast) {
        bilingual_str error;
        auto& broadcast_node = *node;
        const auto signed_ref = MakeTransactionRef(std::move(tx));
        const auto err = auto_fee_cap
            ? node::BroadcastTransactionWithAdmission(broadcast_node, signed_ref, error,
                fee, /*relay=*/true, wait_callback, [&](CAmount actual_fee) {
                    return actual_fee == fee && actual_fee <= *auto_fee_cap &&
                        reserve_fee && reserve_fee(*signed_ref, actual_fee);
                })
            : BroadcastTransaction(broadcast_node, signed_ref, error, fee, /*relay=*/true, wait_callback);
        if (err != TransactionError::OK)
            throw JSONRPCTransactionError(err, error.original);
    }
    result.pushKV("broadcast", broadcast);
    return result;
}

// Called by the wallet scheduler. Never wait on validation callbacks here.
std::optional<uint256> TryAutomaticAdvertisingSettlement(const std::shared_ptr<CWallet>& wallet,
    node::NodeContext& node, const std::vector<uint8_t>& payload, CAmount max_fee,
    const std::function<bool(const CTransaction&, CAmount)>& reserve_fee)
{
    if (!node.peerman || !node.chainman || !node.mempool || max_fee <= 0 ||
        !wallet->GetBroadcastTransactions() || wallet->IsLocked() ||
        wallet->IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS)) return std::nullopt;
    try {
        const auto result = BuildAdvertisingSettlement(wallet, &node, HexStr(payload),
            COutPoint{}, true, true, 0, true, false, max_fee, reserve_fee);
        LogPrint(BCLog::NET, "Automatic advertising settlement submitted: %s\n",
            result["txid"].get_str());
        return ParseHashV(result["txid"], "txid");
    } catch (const UniValue& error) {
        LogPrint(BCLog::NET, "Automatic advertising settlement deferred: %s\n", error.write());
    } catch (const EvoDbInconsistencyError& e) {
        LogPrint(BCLog::NET, "Automatic advertising settlement database unavailable: %s\n", e.what());
    } catch (const std::exception& e) {
        LogPrint(BCLog::NET, "Automatic advertising settlement failed: %s\n", e.what());
    }
    return std::nullopt;
}

static UniValue BuildAdvertisingPenalty(const std::shared_ptr<CWallet>& wallet,
    node::NodeContext* node, const std::string& hex, COutPoint fee_input,
    bool estimate_fee, CAmount fee, bool broadcast, bool wait_callback,
    std::optional<CAmount> auto_fee_cap = std::nullopt,
    const std::function<bool(const CTransaction&, CAmount)>& reserve_fee = {})
{
    if (!node || !node->chainman || !node->mempool || !node->peerman)
        throw JSONRPCError(RPC_MISC_ERROR, "Chainstate or mempool unavailable");
    if (hex.size() != 2 * adscoin::AdEquivocationProof::WIRE_SIZE &&
        hex.size() != 2 * adscoin::AdEquivocationProof::LEGACY_WIRE_SIZE)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid proof size");
    const auto bytes = TryParseHex<unsigned char>(hex);
    if (!bytes) throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid proof hex");
    CMutableTransaction tx;
    tx.nVersion = CTransaction::SPECIAL_VERSION;
    tx.nType = TRANSACTION_ADSCOIN_AD_NODE_SLASH;
    tx.vExtraPayload = *bytes;
    const auto proof = adscoin::DecodeAdNodeSlash(CTransaction{tx});
    if (!proof) throw JSONRPCError(RPC_INVALID_PARAMETER, "Malformed proof");
    if (wait_callback) wallet->BlockUntilSyncedToCurrentChain();
    UniValue result{UniValue::VOBJ};
    {
        LOCK(cs_main);
        auto& chainman = *node->chainman;
        const auto* tip = chainman.ActiveChain().Tip();
        const auto& params = Params().GetConsensus();
        auto* evo = chainman.ActiveEvoIfLoaded();
        if (!tip || !evo || !evo->evodb || chainman.IsInitialBlockDownload() ||
            !adscoin::AdvertisingScheduledAt(tip->nHeight, params))
            throw JSONRPCError(RPC_MISC_ERROR, "Advertising state unavailable");
        const auto policy = adscoin::BuildAdConsensusPolicy(params, *tip);
        adscoin::AdChainState state(*evo->evodb, params.hashGenesisBlock);
        if (!policy || !state.IsAtTip(tip->GetBlockHash()))
            throw JSONRPCError(RPC_MISC_ERROR, "Advertising policy or database unavailable");
        auto candidate = state.Begin(*tip);
        const auto current = candidate->Nodes().Read(proof->slot.node_id);
        const auto penalty = adscoin::DeriveAdSlashPolicy(policy->epochs, policy->liability, *proof);
        if (!current || !penalty || fee_input == current->bond ||
            !adscoin::VerifyAdEquivocation(params.hashGenesisBlock, *proof,
                candidate->Height(), penalty->challenge_end, [&](const adscoin::AdVerifierSlot& slot) {
                    return adscoin::ResolveAdSlashAssignment(*candidate, params.hashGenesisBlock,
                        policy->epochs, policy->min_verifier_age, slot, proof->context);
                }))
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid or expired equivocation proof");
        auto& view = chainman.ActiveChainstate().CoinsTip();
        if (!adscoin::CheckAdSlashBond(params.hashGenesisBlock, *proof, *current, view) ||
            node->mempool->isSpent(current->bond) || (!fee_input.IsNull() && node->mempool->isSpent(fee_input)))
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Bond or fee input unavailable");
        const auto bond = view.AccessCoin(current->bond).out.nValue;
        if (penalty->penalty > bond) throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid penalty");
        const auto refund = bond - penalty->penalty;
        const auto evidence = proof->Id(params.hashGenesisBlock);
        tx.vin.emplace_back(current->bond);
        tx.vout.emplace_back(penalty->penalty, CScript{} << OP_RETURN <<
            std::vector<unsigned char>(evidence.begin(), evidence.end()));
        if (refund > 0) {
            const auto& owner = current->registration.owner_key;
            tx.vout.emplace_back(refund, CScript{} << OP_DUP << OP_HASH160 <<
                std::vector<unsigned char>(owner.begin(), owner.end()) << OP_EQUALVERIFY << OP_CHECKSIG);
        }
        LOCK(wallet->cs_wallet);
        EnsureWalletIsUnlocked(*wallet);
        if (auto_fee_cap && (!wallet->GetBroadcastTransactions() || wallet->GetLastBlockHash() != tip->GetBlockHash()))
            throw JSONRPCError(RPC_WALLET_ERROR, "Automatic penalty wallet not ready");
        if (fee > wallet->m_default_max_tx_fee)
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Miner fee exceeds wallet maximum");
        const auto estimate = [&](const COutPoint& input, const CTxOut& output) -> std::optional<CAmount> {
            const int input_size = CalculateMaximumSignedInputSize(output, wallet.get(), nullptr);
            if (input_size <= 0) return std::nullopt;
            CMutableTransaction trial{tx};
            trial.vin.emplace_back(input);
            trial.vout.emplace_back(output);
            const auto size = GetSerializeSize(CTransaction{trial}) + input_size;
            CCoinControl control;
            FeeCalculation calculation;
            const auto rate = GetMinimumFeeRate(*wallet, control, &calculation);
            if (rate == CFeeRate(0) ||
                (calculation.reason == FeeReason::FALLBACK && !wallet->m_allow_fallback_fee))
                return std::nullopt;
            const auto required = std::max(rate, wallet->chain().mempoolMinFee()).GetFee(size);
            if (required <= 0 || required > wallet->m_default_max_tx_fee || required > output.nValue || (auto_fee_cap && required > *auto_fee_cap))
                return std::nullopt;
            return required;
        };
        if (fee_input.IsNull()) {
            CCoinControl control;
            control.m_min_depth = 1;
            CoinFilterParams filter;
            filter.min_amount = estimate_fee ? 1 : fee;
            CAmount best{MAX_MONEY};
            for (const auto& output : AvailableCoins(*wallet, &control, std::nullopt, filter).All()) {
                if (!output.spendable || !output.safe || output.outpoint == current->bond ||
                    adscoin::AdEscrowCampaign(output.txout.scriptPubKey) ||
                    adscoin::AdNodeBondId(output.txout.scriptPubKey)) continue;
                const auto& coin = view.AccessCoin(output.outpoint);
                if (coin.IsSpent() || node->mempool->isSpent(output.outpoint) ||
                    !MoneyRange(coin.out.nValue) || coin.out.nValue > best) continue;
                const auto required = estimate_fee ? estimate(output.outpoint, coin.out)
                    : std::optional<CAmount>{fee};
                if (!required || coin.out.nValue < *required) continue;
                if (coin.out.nValue > *required &&
                    IsDust(CTxOut{coin.out.nValue - *required, coin.out.scriptPubKey},
                           wallet->chain().relayDustFee())) continue;
                best = coin.out.nValue;
                fee_input = output.outpoint;
                fee = *required;
            }
            if (fee_input.IsNull())
                throw JSONRPCError(RPC_WALLET_INSUFFICIENT_FUNDS, "No confirmed spendable penalty fee input");
        } else if (estimate_fee) {
            const auto& coin = view.AccessCoin(fee_input);
            if (coin.IsSpent()) throw JSONRPCError(RPC_INVALID_PARAMETER, "Fee input unavailable");
            const auto required = estimate(fee_input, coin.out);
            if (!required) throw JSONRPCError(RPC_WALLET_ERROR, "Cannot estimate penalty fee");
            fee = *required;
        }
        const auto coin = view.AccessCoin(fee_input);
        if (coin.IsSpent() || !MoneyRange(coin.out.nValue) || coin.out.nValue < fee ||
            adscoin::AdEscrowCampaign(coin.out.scriptPubKey) || adscoin::AdNodeBondId(coin.out.scriptPubKey) ||
            wallet->IsSpent(fee_input) || !wallet->IsMine(fee_input))
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid ordinary wallet fee input");
        tx.vin.emplace_back(fee_input);
        if (coin.out.nValue > fee) {
            tx.vout.emplace_back(coin.out.nValue - fee, coin.out.scriptPubKey);
            if (IsDust(tx.vout.back(), wallet->chain().relayDustFee()))
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Fee change would be dust");
        }
        std::map<COutPoint, Coin> coins{{fee_input, coin}};
        std::map<int, bilingual_str> errors;
        const bool complete = wallet->SignTransaction(tx, coins, SIGHASH_ALL, errors);
        if ((!complete && (errors.size() != 1 || !errors.count(0))) ||
            tx.vin[1].scriptSig.empty() || !tx.vin[0].scriptSig.empty())
            throw JSONRPCError(RPC_WALLET_ERROR, "Ordinary input signing failed");
        const CTransaction signed_tx{tx};
        const auto size = GetSerializeSize(signed_tx);
        if (fee < GetRequiredFee(*wallet, size) || fee < wallet->chain().mempoolMinFee().GetFee(size))
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Miner fee too low");
        adscoin::AdPendingView pending(*evo->evodb, params, *tip, view);
        if (!pending.Ready() || !pending.Apply(signed_tx))
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Penalty rejected by confirmed advertising state");
        result.pushKV("hex", EncodeHexTx(signed_tx));
        result.pushKV("txid", signed_tx.GetHash().GetHex());
        result.pushKV("penalty", ValueFromAmount(penalty->penalty));
        result.pushKV("refund", ValueFromAmount(refund));
        result.pushKV("fee", ValueFromAmount(fee));
    }
    if (broadcast) {
        bilingual_str error;
        const auto signed_ref = MakeTransactionRef(std::move(tx));
        const auto err = auto_fee_cap
            ? node::BroadcastTransactionWithAdmission(*node, signed_ref, error,
                fee, /*relay=*/true, wait_callback, [&](CAmount actual_fee) {
                    return actual_fee == fee && actual_fee <= *auto_fee_cap &&
                        reserve_fee && reserve_fee(*signed_ref, actual_fee);
                })
            : BroadcastTransaction(*node, signed_ref, error, fee, /*relay=*/true, wait_callback);
        if (err != TransactionError::OK) throw JSONRPCTransactionError(err, error.original);
    }
    result.pushKV("broadcast", broadcast);
    return result;
}

std::optional<uint256> TryAutomaticAdvertisingPenalty(const std::shared_ptr<CWallet>& wallet,
    node::NodeContext& node, const std::vector<uint8_t>& payload, CAmount max_fee,
    const std::function<bool(const CTransaction&, CAmount)>& reserve_fee)
{
    if (!node.peerman || !node.chainman || !node.mempool || max_fee <= 0 ||
        !wallet->GetBroadcastTransactions() || wallet->IsLocked() ||
        wallet->IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS)) return std::nullopt;
    try {
        const auto result = BuildAdvertisingPenalty(wallet, &node, HexStr(payload),
            COutPoint{}, true, 0, true, false, max_fee, reserve_fee);
        LogPrint(BCLog::NET, "Automatic advertising penalty submitted: %s\n", result["txid"].get_str());
        return ParseHashV(result["txid"], "txid");
    } catch (const UniValue& error) {
        LogPrint(BCLog::NET, "Automatic advertising penalty deferred: %s\n", error.write());
    } catch (const std::exception& e) {
        LogPrint(BCLog::NET, "Automatic advertising penalty deferred: %s\n", e.what());
    }
    return std::nullopt;
}

RPCHelpMan slashadvertisingverifier()
{
    return RPCHelpMan{"slashadvertisingverifier",
        "Construct a penalty transaction from independently verified equivocation evidence. "
        "The verifier bond funds only the prescribed burn and owner refund; an ordinary wallet input funds the miner fee.",
        {
            {"payload", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Serialized equivocation proof"},
            {"fee_txid", RPCArg::Type::STR_HEX, RPCArg::Optional::OMITTED, "Confirmed ordinary wallet input transaction; omit with fee_vout for automatic selection"},
            {"fee_vout", RPCArg::Type::NUM, RPCArg::Optional::OMITTED, "Fee input output index"},
            {"fee", RPCArg::Type::AMOUNT, RPCArg::Optional::OMITTED, "Miner fee; omit to estimate"},
            {"broadcast", RPCArg::Type::BOOL, RPCArg::Default{false}, "Submit signed penalty transaction"},
        },
        RPCResult{RPCResult::Type::OBJ, "", "", {
            {RPCResult::Type::STR_HEX, "hex", "Signed transaction"},
            {RPCResult::Type::STR_HEX, "txid", "Transaction identifier"},
            {RPCResult::Type::AMOUNT, "penalty", "Bond amount burned"},
            {RPCResult::Type::AMOUNT, "refund", "Bond amount returned to owner"},
            {RPCResult::Type::AMOUNT, "fee", "Ordinary wallet miner fee"},
            {RPCResult::Type::BOOL, "broadcast", "Whether submitted"},
        }},
        RPCExamples{""},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            const auto wallet = GetWalletForJSONRPCRequest(request);
            if (!wallet) return UniValue::VNULL;
            auto* node = EnsureWalletContext(request.context).node_context;
            const auto& hex = request.params[0].get_str();
            if (request.params[1].isNull() != request.params[2].isNull())
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Specify both fee input fields or neither");
            COutPoint fee_input;
            if (!request.params[1].isNull()) {
                const auto index = request.params[2].getInt<int64_t>();
                if (index < 0 || index >= COutPoint::NULL_INDEX)
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid fee input index");
                fee_input = COutPoint{ParseHashV(request.params[1], "fee_txid"), static_cast<uint32_t>(index)};
            }
            const bool estimate_fee = request.params[3].isNull();
            CAmount fee = estimate_fee ? 0 : AmountFromValue(request.params[3]);
            if (!estimate_fee && fee <= 0) throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid miner fee");
            const bool broadcast = !request.params[4].isNull() && request.params[4].get_bool();
            return BuildAdvertisingPenalty(wallet, node, hex, fee_input, estimate_fee, fee, broadcast, true);
        },
    };
}

RPCHelpMan settleadvertising()
{
    return RPCHelpMan{"settleadvertising",
        "Construct an advertising settlement from a certified PoAD payload. "
        "Payouts and escrow rollover are derived from confirmed state; a separate wallet input funds fees. "
        "A local certified commitment may replace the payload, and the wallet can select a confirmed fee input. "
        "Broadcast is explicit.",
        {
            {"payload", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Certified settlement payload or local 32-byte PoAD commitment"},
            {"fee_txid", RPCArg::Type::STR_HEX, RPCArg::Optional::OMITTED, "Confirmed ordinary wallet input; omit with fee_vout for automatic selection"},
            {"fee_vout", RPCArg::Type::NUM, RPCArg::Optional::OMITTED, "Fee input output index"},
            {"fee", RPCArg::Type::AMOUNT, RPCArg::Optional::OMITTED, "Miner fee; omit to estimate using wallet fee policy"},
            {"broadcast", RPCArg::Type::BOOL, RPCArg::Default{false}, "Submit signed transaction to the mempool and relay"},
        },
        RPCResult{RPCResult::Type::OBJ, "", "", {
            {RPCResult::Type::STR_HEX, "hex", "Signed settlement transaction"},
            {RPCResult::Type::STR_HEX, "txid", "Transaction identifier"},
            {RPCResult::Type::AMOUNT, "fee", "Miner fee"},
            {RPCResult::Type::AMOUNT, "gross", "Advertising charges"},
            {RPCResult::Type::AMOUNT, "protocol_fee", "Advertising protocol fee"},
            {RPCResult::Type::AMOUNT, "remaining", "Escrow rollover"},
            {RPCResult::Type::BOOL, "broadcast", "Whether the transaction was submitted"},
        }},
        RPCExamples{""},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            const auto wallet = GetWalletForJSONRPCRequest(request);
            if (!wallet) return UniValue::VNULL;
            auto* node = EnsureWalletContext(request.context).node_context;
            if (!node || !node->chainman) throw JSONRPCError(RPC_MISC_ERROR, "Chainstate unavailable");
            std::string hex = request.params[0].get_str();
            if (hex.size() == 64) {
                const auto commitment = ParseHashV(request.params[0], "payload");
                const auto payload = EnsurePeerman(*node).GetAdvertisingPoAD(commitment);
                if (!payload) throw JSONRPCError(RPC_INVALID_PARAMETER, "No valid local PoAD certificate");
                hex = HexStr(*payload);
            }
            const bool automatic = request.params[1].isNull() && request.params[2].isNull();
            if (request.params[1].isNull() != request.params[2].isNull())
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Specify both fee input fields or neither");
            const bool estimate_fee = request.params[3].isNull();
            CAmount fee = estimate_fee ? 0 : AmountFromValue(request.params[3]);
            if (!estimate_fee && fee <= 0) throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid miner fee");
            const bool broadcast = !request.params[4].isNull() && request.params[4].get_bool();
            COutPoint fee_input;
            if (!automatic) {
                const auto index = request.params[2].getInt<int64_t>();
                if (index < 0 || index >= COutPoint::NULL_INDEX)
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid fee input index");
                fee_input = COutPoint{ParseHashV(request.params[1], "fee_txid"), static_cast<uint32_t>(index)};
            }
            return BuildAdvertisingSettlement(wallet, node, hex, fee_input,
                automatic, estimate_fee, fee, broadcast, true);
        },
    };
}

RPCHelpMan fundrawtransaction()
{
    return RPCHelpMan{"fundrawtransaction",
                "\nIf the transaction has no inputs, they will be automatically selected to meet its out value.\n"
                "It will add at most one change output to the outputs.\n"
                "No existing outputs will be modified unless \"subtractFeeFromOutputs\" is specified.\n"
                "Note that inputs which were signed may need to be resigned after completion since in/outputs have been added.\n"
                "The inputs added will not be signed, use signrawtransactionwithkey\n"
                "or signrawtransactionwithwallet for that.\n"
                "All existing inputs must either have their previous output transaction be in the wallet\n"
                "or be in the UTXO set. Solving data must be provided for non-wallet inputs.\n"
                "Note that all inputs selected must be of standard form and P2SH scripts must be\n"
                "in the wallet using importaddress or addmultisigaddress (to calculate fees).\n"
                "You can see whether this is the case by checking the \"solvable\" field in the listunspent output.\n"
                "Only pay-to-pubkey, multisig, and P2SH versions thereof are currently supported for watch-only\n",
                {
                    {"hexstring", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The hex string of the raw transaction"},
                    {"options", RPCArg::Type::OBJ_NAMED_PARAMS, RPCArg::Optional::OMITTED, "For backward compatibility: passing in a true instead of an object will result in {\"includeWatching\":true}",
                        Cat<std::vector<RPCArg>>(
                        {
                            {"add_inputs", RPCArg::Type::BOOL, RPCArg::Default{true}, "For a transaction with existing inputs, automatically include more if they are not enough."},
                            {"include_unsafe", RPCArg::Type::BOOL, RPCArg::Default{false}, "Include inputs that are not safe to spend (unconfirmed transactions from outside keys and unconfirmed replacement transactions).\n"
                                                          "Warning: the resulting transaction may become invalid if one of the unsafe inputs disappears.\n"
                                                          "If that happens, you will need to fund the transaction with different inputs and republish it."},
                            {"minconf", RPCArg::Type::NUM, RPCArg::Default{0}, "If add_inputs is specified, require inputs with at least this many confirmations."},
                            {"maxconf", RPCArg::Type::NUM, RPCArg::Optional::OMITTED, "If add_inputs is specified, require inputs with at most this many confirmations."},
                            {"changeAddress", RPCArg::Type::STR, RPCArg::DefaultHint{"automatic"}, "The Dash address to receive the change"},
                            {"changePosition", RPCArg::Type::NUM, RPCArg::DefaultHint{"random"}, "The index of the change output"},
                            {"includeWatching", RPCArg::Type::BOOL, RPCArg::DefaultHint{"true for watch-only wallets, otherwise false"}, "Also select inputs which are watch only.\n"
                                                          "Only solvable inputs can be used. Watch-only destinations are solvable if the public key and/or output script was imported,\n"
                                                          "e.g. with 'importpubkey' or 'importmulti' with the 'pubkeys' or 'desc' field."},
                            {"lockUnspents", RPCArg::Type::BOOL, RPCArg::Default{false}, "Lock selected unspent outputs"},
                            {"fee_rate", RPCArg::Type::AMOUNT, RPCArg::DefaultHint{"not set, fall back to wallet fee estimation"}, "Specify a fee rate in " + CURRENCY_ATOM + "/B."},
                            {"feeRate", RPCArg::Type::AMOUNT, RPCArg::DefaultHint{"not set, fall back to wallet fee estimation"}, "Specify a fee rate in " + CURRENCY_UNIT + "/kB."},
                            {"subtractFeeFromOutputs", RPCArg::Type::ARR, RPCArg::Default{UniValue::VARR}, "The integers.\n"
                                                          "The fee will be equally deducted from the amount of each specified output.\n"
                                                          "Those recipients will receive less Dash than you enter in their corresponding amount field.\n"
                                                          "If no outputs are specified here, the sender pays the fee.",
                                {
                                    {"vout_index", RPCArg::Type::NUM, RPCArg::Optional::OMITTED, "The zero-based output index, before a change output is added."},
                                },
                            },
                            {"input_sizes", RPCArg::Type::ARR, RPCArg::Optional::OMITTED, "Inputs and their corresponding sizes",
                                {
                                    {"", RPCArg::Type::OBJ, RPCArg::Optional::OMITTED, "",
                                        {
                                            {"txid", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The transaction id"},
                                            {"vout", RPCArg::Type::NUM, RPCArg::Optional::NO, "The output index"},
                                            {"size", RPCArg::Type::NUM, RPCArg::Optional::NO, "The maximum size for this input, "
                                                "including the size of the outpoint and sequence number. "
                                                "Note that serialized signature sizes are not guaranteed to be consistent, "
                                                "so the maximum DER signatures size of 73 bytes should be used when considering ECDSA signatures."},
                                        },
                                    },
                                },
                             },
                            {"use_cj", RPCArg::Type::BOOL, RPCArg::Default{false}, "Use CoinJoin funds only"},
                        },
                        FundTxDoc()),
                        RPCArgOptions{
                            .skip_type_check = true,
                            .oneline_description = "options",
                        }},
                },
                RPCResult{
                    RPCResult::Type::OBJ, "", "",
                    {
                        {RPCResult::Type::STR_HEX, "hex", "The resulting raw transaction (hex-encoded string)"},
                        {RPCResult::Type::STR_AMOUNT, "fee", "Fee in " + CURRENCY_UNIT + " the resulting transaction pays"},
                        {RPCResult::Type::NUM, "changepos", "The position of the added change output, or -1"},
                    }
                                },
                                RPCExamples{
                            "\nCreate a transaction with no inputs\n"
                            + HelpExampleCli("createrawtransaction", "\"[]\" \"{\\\"myaddress\\\":0.01}\"") +
                            "\nAdd sufficient unsigned inputs to meet the output value\n"
                            + HelpExampleCli("fundrawtransaction", "\"rawtransactionhex\"") +
                            "\nSign the transaction\n"
                            + HelpExampleCli("signrawtransaction", "\"fundedtransactionhex\"") +
                            "\nSend the transaction\n"
                            + HelpExampleCli("sendrawtransaction", "\"signedtransactionhex\"")
                                },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    std::shared_ptr<CWallet> const pwallet = GetWalletForJSONRPCRequest(request);
    if (!pwallet) return UniValue::VNULL;

    // parse hex string from parameter
    CMutableTransaction tx;
    if (!DecodeHexTx(tx, request.params[0].get_str())) {
        throw JSONRPCError(RPC_DESERIALIZATION_ERROR, "TX decode failed");
    }

    CAmount fee;
    int change_position;
    CCoinControl coin_control;
    // Automatically select (additional) coins. Can be overridden by options.add_inputs.
    coin_control.m_allow_other_inputs = true;
    FundTransaction(*pwallet, tx, fee, change_position, request.params[1], coin_control, /*override_min_fee=*/true);

    UniValue result(UniValue::VOBJ);
    result.pushKV("hex", EncodeHexTx(CTransaction(tx)));
    result.pushKV("fee", ValueFromAmount(fee));
    result.pushKV("changepos", change_position);

    return result;
},
    };
}

RPCHelpMan signrawtransactionwithwallet()
{
    return RPCHelpMan{"signrawtransactionwithwallet",
                "\nSign inputs for raw transaction (serialized, hex-encoded).\n"
                "The second optional argument (may be null) is an array of previous transaction outputs that\n"
                "this transaction depends on but may not yet be in the block chain." +
        HELP_REQUIRING_PASSPHRASE,
                {
                    {"hexstring", RPCArg::Type::STR, RPCArg::Optional::NO, "The transaction hex string"},
                    {"prevtxs", RPCArg::Type::ARR, RPCArg::Optional::OMITTED, "The previous dependent transaction outputs",
                        {
                            {"", RPCArg::Type::OBJ, RPCArg::Optional::OMITTED, "",
                                {
                                    {"txid", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The transaction id"},
                                    {"vout", RPCArg::Type::NUM, RPCArg::Optional::NO, "The output number"},
                                    {"scriptPubKey", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The output script"},
                                    {"redeemScript", RPCArg::Type::STR_HEX, RPCArg::Optional::OMITTED, "(required for P2SH or P2WSH)"},
                                    {"amount", RPCArg::Type::AMOUNT, RPCArg::Optional::NO, "The amount spent"},
                                },
                            },
                        },
                    },
                    {"sighashtype", RPCArg::Type::STR, RPCArg::Default{"ALL"}, "The signature hash type. Must be one of\n"
            "       \"ALL\"\n"
            "       \"NONE\"\n"
            "       \"SINGLE\"\n"
            "       \"ALL|ANYONECANPAY\"\n"
            "       \"NONE|ANYONECANPAY\"\n"
            "       \"SINGLE|ANYONECANPAY\""},
                },
                RPCResult{
                    RPCResult::Type::OBJ, "", "",
                    {
                        {RPCResult::Type::STR_HEX, "hex", "The hex-encoded raw transaction with signature(s)"},
                        {RPCResult::Type::BOOL, "complete", "If the transaction has a complete set of signatures"},
                        {RPCResult::Type::ARR, "errors", /*optional=*/true, "Script verification errors (if there are any)",
                        {
                            {RPCResult::Type::OBJ, "", "",
                            {
                                {RPCResult::Type::STR_HEX, "txid", "The hash of the referenced, previous transaction"},
                                {RPCResult::Type::NUM, "vout", "The index of the output to spent and used as input"},
                                {RPCResult::Type::STR_HEX, "scriptSig", "The hex-encoded signature script"},
                                {RPCResult::Type::NUM, "sequence", "Script sequence number"},
                                {RPCResult::Type::STR, "error", "Verification or signing error related to the input"},
                            }},
                        }},
                    }
                },
                RPCExamples{
                    HelpExampleCli("signrawtransactionwithwallet", "\"myhex\"")
            + HelpExampleRpc("signrawtransactionwithwallet", "\"myhex\"")
                },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    const std::shared_ptr<const CWallet> pwallet = GetWalletForJSONRPCRequest(request);
    if (!pwallet) return UniValue::VNULL;

    CMutableTransaction mtx;
    if (!DecodeHexTx(mtx, request.params[0].get_str())) {
        throw JSONRPCError(RPC_DESERIALIZATION_ERROR, "TX decode failed. Make sure the tx has at least one input.");
    }

    // Sign the transaction
    LOCK(pwallet->cs_wallet);
    EnsureWalletIsUnlocked(*pwallet);

    // Fetch previous transactions (inputs):
    std::map<COutPoint, Coin> coins;
    for (const CTxIn& txin : mtx.vin) {
        coins[txin.prevout]; // Create empty map entry keyed by prevout.
    }
    pwallet->chain().findCoins(coins);

    // Parse the prevtxs array
    ParsePrevouts(request.params[1], nullptr, coins);

    int nHashType = ParseSighashString(request.params[2]);

    // Script verification errors
    std::map<int, bilingual_str> input_errors;

    bool complete = pwallet->SignTransaction(mtx, coins, nHashType, input_errors);
    UniValue result(UniValue::VOBJ);
    SignTransactionResultToJSON(mtx, complete, coins, input_errors, result);
    return result;
},
    };
}

// Definition of allowed formats of specifying transaction outputs in
// `send` and `walletcreatefundedpsbt` RPCs.
static std::vector<RPCArg> OutputsDoc()
{
    return
    {
        {"", RPCArg::Type::OBJ_USER_KEYS, RPCArg::Optional::OMITTED, "",
            {
                {"address", RPCArg::Type::AMOUNT, RPCArg::Optional::NO, "A key-value pair. The key (string) is the Dash address,\n"
                         "the value (float or string) is the amount in " + CURRENCY_UNIT + ""},
            },
        },
        {"", RPCArg::Type::OBJ, RPCArg::Optional::OMITTED, "",
            {
                {"data", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "A key-value pair. The key must be \"data\", the value is hex-encoded data"},
            },
        },
    };
}

RPCHelpMan send()
{
    return RPCHelpMan{"send",
        "\nEXPERIMENTAL warning: this call may be changed in future releases.\n"
        "\nSend a transaction.\n",
        {
            {"outputs", RPCArg::Type::ARR, RPCArg::Optional::NO, "The outputs specified as key-value pairs.\n"
                    "Each key may only appear once, i.e. there can only be one 'data' output, and no address may be duplicated.\n"
                    "At least one output of either type must be specified.\n"
                    "For convenience, a dictionary, which holds the key-value pairs directly, is also accepted.",
                OutputsDoc(),
                RPCArgOptions{.skip_type_check = true}},
            {"conf_target", RPCArg::Type::NUM, RPCArg::DefaultHint{"wallet -txconfirmtarget"}, "Confirmation target in blocks"},
            {"estimate_mode", RPCArg::Type::STR, RPCArg::Default{"unset"}, "The fee estimate mode, must be one of (case insensitive):\n"
                              "\"" + FeeModes("\"\n\"") + "\""},
            {"fee_rate", RPCArg::Type::AMOUNT, RPCArg::DefaultHint{"not set, fall back to wallet fee estimation"}, "Specify a fee rate in " + CURRENCY_ATOM + "/B."},
            {"options", RPCArg::Type::OBJ_NAMED_PARAMS, RPCArg::Optional::OMITTED, "",
                Cat<std::vector<RPCArg>>(
                {
                    {"add_inputs", RPCArg::Type::BOOL, RPCArg::DefaultHint{"false when \"inputs\" are specified, true otherwise"},"Automatically include coins from the wallet to cover the target amount.\n"},
                    {"include_unsafe", RPCArg::Type::BOOL, RPCArg::Default{false}, "Include inputs that are not safe to spend (unconfirmed transactions from outside keys and unconfirmed replacement transactions).\n"
                                                          "Warning: the resulting transaction may become invalid if one of the unsafe inputs disappears.\n"
                                                          "If that happens, you will need to fund the transaction with different inputs and republish it."},
                    {"minconf", RPCArg::Type::NUM, RPCArg::Default{0}, "If add_inputs is specified, require inputs with at least this many confirmations."},
                    {"maxconf", RPCArg::Type::NUM, RPCArg::Optional::OMITTED, "If add_inputs is specified, require inputs with at most this many confirmations."},
                    {"add_to_wallet", RPCArg::Type::BOOL, RPCArg::Default{true}, "When false, returns a serialized transaction which will not be added to the wallet or broadcast"},
                    {"change_address", RPCArg::Type::STR, RPCArg::DefaultHint{"automatic"}, "The Dash address to receive the change"},
                    {"change_position", RPCArg::Type::NUM, RPCArg::DefaultHint{"random"}, "The index of the change output"},
                    {"fee_rate", RPCArg::Type::AMOUNT, RPCArg::DefaultHint{"not set, fall back to wallet fee estimation"}, "Specify a fee rate in " + CURRENCY_ATOM + "/B.", RPCArgOptions{.also_positional = true}},
                    {"include_watching", RPCArg::Type::BOOL, RPCArg::DefaultHint{"true for watch-only wallets, otherwise false"}, "Also select inputs which are watch only.\n"
                                          "Only solvable inputs can be used. Watch-only destinations are solvable if the public key and/or output script was imported,\n"
                                          "e.g. with 'importpubkey' or 'importmulti' with the 'pubkeys' or 'desc' field."},
                    {"inputs", RPCArg::Type::ARR, RPCArg::Default{UniValue::VARR}, "Specify inputs instead of adding them automatically. A JSON array of JSON objects",
                        {
                            {"txid", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The transaction id"},
                            {"vout", RPCArg::Type::NUM, RPCArg::Optional::NO, "The output number"},
                            {"sequence", RPCArg::Type::NUM, RPCArg::Optional::NO, "The sequence number"},
                            {"size", RPCArg::Type::NUM, RPCArg::DefaultHint{"Calculated from wallet and solving data"}, "The maximum size for this input, "
                                        "including the size of the outpoint and sequence number. "
                                        "Note that signature sizes are not guaranteed to be consistent, "
                                        "so the maximum DER signatures size of 73 bytes should be used when considering ECDSA signatures."},
                        },
                    },
                    {"locktime", RPCArg::Type::NUM, RPCArg::Default{0}, "Raw locktime. Non-0 value also locktime-activates inputs"},
                    {"lock_unspents", RPCArg::Type::BOOL, RPCArg::Default{false}, "Lock selected unspent outputs"},
                    {"psbt", RPCArg::Type::BOOL,  RPCArg::DefaultHint{"automatic"}, "Always return a PSBT, implies add_to_wallet=false."},
                    {"subtract_fee_from_outputs", RPCArg::Type::ARR, RPCArg::Default{UniValue::VARR}, "Outputs to subtract the fee from, specified as integer indices.\n"
                    "The fee will be equally deducted from the amount of each specified output.\n"
                    "Those recipients will receive less funds than you enter in their corresponding amount field.\n"
                    "If no outputs are specified here, the sender pays the fee.",
                        {
                            {"vout_index", RPCArg::Type::NUM, RPCArg::Optional::OMITTED, "The zero-based output index, before a change output is added."},
                        },
                    },
                    {"use_cj", RPCArg::Type::BOOL, RPCArg::Default{false}, "Use CoinJoin funds only"},
                },
                FundTxDoc()),
                RPCArgOptions{.oneline_description="options"}},
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "",
                {
                    {RPCResult::Type::BOOL, "complete", "If the transaction has a complete set of signatures"},
                    {RPCResult::Type::STR_HEX, "txid", /*optional=*/true, "The transaction id for the send. Only 1 transaction is created regardless of the number of addresses."},
                    {RPCResult::Type::STR_HEX, "hex", /*optional=*/true, "If add_to_wallet is false, the hex-encoded raw transaction with signature(s)"},
                    {RPCResult::Type::STR, "psbt", /*optional=*/true, "If more signatures are needed, or if add_to_wallet is false, the base64-encoded (partially) signed transaction"}
                }
        },
        RPCExamples{""
        "\nSend 0.1 Dash with a confirmation target of 6 blocks in economical fee estimate mode\n"
        + HelpExampleCli("send", "'{\"" + EXAMPLE_ADDRESS[0] + "\": 0.1}' 6 economical\n") +
        "Send 0.2 Dash with a fee rate of 1.1 " + CURRENCY_ATOM + "/B using positional arguments\n"
        + HelpExampleCli("send", "'{\"" + EXAMPLE_ADDRESS[0] + "\": 0.2}' null \"unset\" 1.1\n") +
        "Send 0.2 Dash with a fee rate of 1 " + CURRENCY_ATOM + "/B using the options argument\n"
        + HelpExampleCli("send", "'{\"" + EXAMPLE_ADDRESS[0] + "\": 0.2}' null \"unset\" null '{\"fee_rate\": 1}'\n") +
        "Send 0.3 Dash with a fee rate of 25 " + CURRENCY_ATOM + "/B using named arguments\n"
        + HelpExampleCli("-named send", "outputs='{\"" + EXAMPLE_ADDRESS[0] + "\": 0.3}' fee_rate=25\n") +
        "Create a transaction that should confirm the next block, with a specific input, and return result without adding to wallet or broadcasting to the network\n"
        + HelpExampleCli("send", "'{\"" + EXAMPLE_ADDRESS[0] + "\": 0.1}' 1 economical '{\"add_to_wallet\": false, \"inputs\": [{\"txid\":\"a08e6907dbbd3d809776dbfc5d82e371b764ed838b5655e72f463568df1aadf0\", \"vout\":1}]}'")
        },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
        {
            std::shared_ptr<CWallet> const pwallet = GetWalletForJSONRPCRequest(request);
            if (!pwallet) return UniValue::VNULL;

            UniValue options{request.params[4].isNull() ? UniValue::VOBJ : request.params[4]};
            InterpretFeeEstimationInstructions(/*conf_target=*/request.params[1], /*estimate_mode=*/request.params[2], /*fee_rate=*/request.params[3], options);
            PreventOutdatedOptions(options);


            CAmount fee;
            int change_position;
            CMutableTransaction rawTx = ConstructTransaction(options["inputs"], request.params[0], options["locktime"]);
            CCoinControl coin_control;
            // Automatically select coins, unless at least one is manually selected. Can
            // be overridden by options.add_inputs.
            coin_control.m_allow_other_inputs = rawTx.vin.size() == 0;
            SetOptionsInputWeights(options["inputs"], options);
            FundTransaction(*pwallet, rawTx, fee, change_position, options, coin_control, /* override_min_fee */ false);

            return FinishTransaction(pwallet, options, rawTx);
        }
    };
}

RPCHelpMan sendall()
{
    return RPCHelpMan{"sendall",
        "EXPERIMENTAL warning: this call may be changed in future releases.\n"
        "\nSpend the value of all (or specific) confirmed UTXOs and unconfirmed change in the wallet to one or more recipients.\n"
        "Unconfirmed inbound UTXOs and locked UTXOs will not be spent. Sendall will respect the avoid_reuse wallet flag.\n"
        "If your wallet contains many small inputs, either because it received tiny payments or as a result of accumulating change, consider using `send_max` to exclude inputs that are worth less than the fees needed to spend them.\n",
        {
            {"recipients", RPCArg::Type::ARR, RPCArg::Optional::NO, "The sendall destinations. Each address may only appear once.\n"
                "Optionally some recipients can be specified with an amount to perform payments, but at least one address must appear without a specified amount.\n",
                {
                    {"address", RPCArg::Type::STR, RPCArg::Optional::NO, "A Dash address which receives an equal share of the unspecified amount."},
                    {"", RPCArg::Type::OBJ_USER_KEYS, RPCArg::Optional::OMITTED, "",
                        {
                            {"address", RPCArg::Type::AMOUNT, RPCArg::Optional::NO, "A key-value pair. The key (string) is the Dash address, the value (float or string) is the amount in " + CURRENCY_UNIT + ""},
                        },
                    },
                },
            },
            {"conf_target", RPCArg::Type::NUM, RPCArg::DefaultHint{"wallet -txconfirmtarget"}, "Confirmation target in blocks"},
            {"estimate_mode", RPCArg::Type::STR, RPCArg::Default{"unset"}, "The fee estimate mode, must be one of (case insensitive):\n"
             "\"" + FeeModes("\"\n\"") + "\""},
            {"fee_rate", RPCArg::Type::AMOUNT, RPCArg::DefaultHint{"not set, fall back to wallet fee estimation"}, "Specify a fee rate in " + CURRENCY_ATOM + "/B."},
            {
                "options", RPCArg::Type::OBJ_NAMED_PARAMS, RPCArg::Optional::OMITTED, "",
                Cat<std::vector<RPCArg>>(
                    {
                        {"add_to_wallet", RPCArg::Type::BOOL, RPCArg::Default{true}, "When false, returns the serialized transaction without broadcasting or adding it to the wallet"},
                        {"fee_rate", RPCArg::Type::AMOUNT, RPCArg::DefaultHint{"not set, fall back to wallet fee estimation"}, "Specify a fee rate in " + CURRENCY_ATOM + "/B.", RPCArgOptions{.also_positional = true}},
                        {"include_watching", RPCArg::Type::BOOL, RPCArg::DefaultHint{"true for watch-only wallets, otherwise false"}, "Also select inputs which are watch-only.\n"
                                              "Only solvable inputs can be used. Watch-only destinations are solvable if the public key and/or output script was imported,\n"
                                              "e.g. with 'importpubkey' or 'importmulti' with the 'pubkeys' or 'desc' field."},
                        {"inputs", RPCArg::Type::ARR, RPCArg::Default{UniValue::VARR}, "Use exactly the specified inputs to build the transaction. Specifying inputs is incompatible with the send_max, minconf, and maxconf options.",
                            {
                                {"", RPCArg::Type::OBJ, RPCArg::Optional::OMITTED, "",
                                    {
                                        {"txid", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The transaction id"},
                                        {"vout", RPCArg::Type::NUM, RPCArg::Optional::NO, "The output number"},
                                        {"sequence", RPCArg::Type::NUM, RPCArg::DefaultHint{"depends on the value of the 'locktime' argument"}, "The sequence number"},
                                    },
                                },
                            },
                        },
                        {"locktime", RPCArg::Type::NUM, RPCArg::Default{0}, "Raw locktime. Non-0 value also locktime-activates inputs"},
                        {"lock_unspents", RPCArg::Type::BOOL, RPCArg::Default{false}, "Lock selected unspent outputs"},
                        {"psbt", RPCArg::Type::BOOL,  RPCArg::DefaultHint{"automatic"}, "Always return a PSBT, implies add_to_wallet=false."},
                        {"send_max", RPCArg::Type::BOOL, RPCArg::Default{false}, "When true, only use UTXOs that can pay for their own fees to maximize the output amount. When 'false' (default), no UTXO is left behind. send_max is incompatible with providing specific inputs."},
                        {"use_cj", RPCArg::Type::BOOL, RPCArg::Default{false}, "Use CoinJoin funds only"},
                        {"minconf", RPCArg::Type::NUM, RPCArg::Default{0}, "Require inputs with at least this many confirmations."},
                        {"maxconf", RPCArg::Type::NUM, RPCArg::Optional::OMITTED, "Require inputs with at most this many confirmations."},
                    },
                    FundTxDoc()
                ),
                RPCArgOptions{.oneline_description="options"}
            },
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "",
                {
                    {RPCResult::Type::BOOL, "complete", "If the transaction has a complete set of signatures"},
                    {RPCResult::Type::STR_HEX, "txid", /*optional=*/true, "The transaction id for the send. Only 1 transaction is created regardless of the number of addresses."},
                    {RPCResult::Type::STR_HEX, "hex", /*optional=*/true, "If add_to_wallet is false, the hex-encoded raw transaction with signature(s)"},
                    {RPCResult::Type::STR, "psbt", /*optional=*/true, "If more signatures are needed, or if add_to_wallet is false, the base64-encoded (partially) signed transaction"}
                }
        },
        RPCExamples{""
        "\nSpend all UTXOs from the wallet with a fee rate of 1 " + CURRENCY_ATOM + "/B using named arguments\n"
        + HelpExampleCli("-named sendall", "recipients='[\"" + EXAMPLE_ADDRESS[0] + "\"]' fee_rate=1\n") +
        "Spend all UTXOs with a fee rate of 1.1 " + CURRENCY_ATOM + "/B using positional arguments\n"
        + HelpExampleCli("sendall", "'[\"" + EXAMPLE_ADDRESS[0] + "\"]' null \"unset\" 1.1\n") +
        "Spend all UTXOs split into equal amounts to two addresses with a fee rate of 1.5 " + CURRENCY_ATOM + "/B using the options argument\n"
        + HelpExampleCli("sendall", "'[\"" + EXAMPLE_ADDRESS[0] + "\", \"" + EXAMPLE_ADDRESS[1] + "\"]' null \"unset\" null '{\"fee_rate\": 1.5}'\n") +
        "Leave dust UTXOs in wallet, spend only UTXOs with positive effective value with a fee rate of 10 " + CURRENCY_ATOM + "/B using the options argument\n"
        + HelpExampleCli("sendall", "'[\"" + EXAMPLE_ADDRESS[0] + "\"]' null \"unset\" null '{\"fee_rate\": 10, \"send_max\": true}'\n") +
        "Spend all UTXOs with a fee rate of 1.3 " + CURRENCY_ATOM + "/B using named arguments and sending a 0.25 " + CURRENCY_UNIT + " to another recipient\n"
        + HelpExampleCli("-named sendall", "recipients='[{\"" + EXAMPLE_ADDRESS[1] + "\": 0.25}, \""+ EXAMPLE_ADDRESS[0] + "\"]' fee_rate=1.3\n")
        },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
        {
            std::shared_ptr<CWallet> const pwallet{GetWalletForJSONRPCRequest(request)};
            if (!pwallet) return UniValue::VNULL;
            // Make sure the results are valid at least up to the most recent block
            // the user could have gotten from another RPC command prior to now
            pwallet->BlockUntilSyncedToCurrentChain();

            UniValue options{request.params[4].isNull() ? UniValue::VOBJ : request.params[4]};
            InterpretFeeEstimationInstructions(/*conf_target=*/request.params[1], /*estimate_mode=*/request.params[2], /*fee_rate=*/request.params[3], options);
            PreventOutdatedOptions(options);


            std::set<std::string> addresses_without_amount;
            UniValue recipient_key_value_pairs(UniValue::VARR);
            const UniValue& recipients{request.params[0]};
            for (unsigned int i = 0; i < recipients.size(); ++i) {
                const UniValue& recipient{recipients[i]};
                if (recipient.isStr()) {
                    UniValue rkvp(UniValue::VOBJ);
                    rkvp.pushKV(recipient.get_str(), 0);
                    recipient_key_value_pairs.push_back(rkvp);
                    addresses_without_amount.insert(recipient.get_str());
                } else {
                    recipient_key_value_pairs.push_back(recipient);
                }
            }

            if (addresses_without_amount.size() == 0) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Must provide at least one address without a specified amount");
            }

            CCoinControl coin_control;

            SetFeeEstimateMode(*pwallet, coin_control, options["conf_target"], options["estimate_mode"], options["fee_rate"], /*override_min_fee=*/false);

            coin_control.fAllowWatchOnly = ParseIncludeWatchonly(options["include_watching"], *pwallet);

            if (options.exists("use_cj")) {
                coin_control.UseCoinJoin(options["use_cj"].get_bool());
            }
            if (options.exists("minconf")) {
                if (options["minconf"].getInt<int>() < 0)
                {
                    throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("Invalid minconf (minconf cannot be negative): %s", options["minconf"].getInt<int>()));
                }

                coin_control.m_min_depth = options["minconf"].getInt<int>();
            }

            if (options.exists("maxconf")) {
                coin_control.m_max_depth = options["maxconf"].getInt<int>();

                if (coin_control.m_max_depth < coin_control.m_min_depth) {
                    throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("maxconf can't be lower than minconf: %d < %d", coin_control.m_max_depth, coin_control.m_min_depth));
                }
            }

            FeeCalculation fee_calc_out;
            CFeeRate fee_rate{GetMinimumFeeRate(*pwallet, coin_control, &fee_calc_out)};
            // Do not, ever, assume that it's fine to change the fee rate if the user has explicitly
            // provided one
            if (coin_control.m_feerate && fee_rate > *coin_control.m_feerate) {
               throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("Fee rate (%s) is lower than the minimum fee rate setting (%s)", coin_control.m_feerate->ToString(FeeEstimateMode::DUFF_B), fee_rate.ToString(FeeEstimateMode::DUFF_B)));
            }
            if (fee_calc_out.reason == FeeReason::FALLBACK && !pwallet->m_allow_fallback_fee) {
                // eventually allow a fallback fee
                throw JSONRPCError(RPC_WALLET_ERROR, "Fee estimation failed. Fallbackfee is disabled. Wait a few blocks or enable -fallbackfee.");
            }

            CMutableTransaction rawTx{ConstructTransaction(options["inputs"], recipient_key_value_pairs, options["locktime"])};
            LOCK(pwallet->cs_wallet);

            CAmount total_input_value(0);
            bool send_max{options.exists("send_max") ? options["send_max"].get_bool() : false};
            if (options.exists("inputs") && options.exists("send_max")) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Cannot combine send_max with specific inputs.");
            } else if (options.exists("inputs") && (options.exists("minconf") || options.exists("maxconf"))) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Cannot combine minconf or maxconf with specific inputs.");
            } else if (options.exists("inputs")) {
                for (const CTxIn& input : rawTx.vin) {
                    if (pwallet->IsSpent(input.prevout)) {
                        throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("Input not available. UTXO (%s:%d) was already spent.", input.prevout.hash.ToString(), input.prevout.n));
                    }
                    const CWalletTx* tx{pwallet->GetWalletTx(input.prevout.hash)};
                    if (!tx || input.prevout.n >= tx->tx->vout.size() || !(pwallet->IsMine(tx->tx->vout[input.prevout.n]) & (coin_control.fAllowWatchOnly ? ISMINE_ALL : ISMINE_SPENDABLE))) {
                        throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("Input not found. UTXO (%s:%d) is not part of wallet.", input.prevout.hash.ToString(), input.prevout.n));
                    }
                    if (coin_control.IsUsingCoinJoin() && !pwallet->IsFullyMixed(input.prevout)) {
                        throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("Input not available. UTXO (%s:%d) is not fully mixed.", input.prevout.hash.ToString(), input.prevout.n));
                    }
                    total_input_value += tx->tx->vout[input.prevout.n].nValue;
                }
            } else {
                CoinFilterParams coins_params;
                coins_params.min_amount = 0;
                for (const COutput& output : AvailableCoins(*pwallet, &coin_control, fee_rate, coins_params).All()) {
                    CHECK_NONFATAL(output.input_bytes > 0);
                    if (send_max && fee_rate.GetFee(output.input_bytes) > output.txout.nValue) {
                        continue;
                    }
                    CTxIn input(output.outpoint.hash, output.outpoint.n, CScript(), CTxIn::SEQUENCE_FINAL);
                    rawTx.vin.push_back(input);
                    total_input_value += output.txout.nValue;
                }
            }

            // estimate final size of tx
            const int64_t tx_size{CalculateMaximumSignedTxSize(CTransaction(rawTx), pwallet.get())};
            const CAmount fee_from_size{fee_rate.GetFee(tx_size)};
            const CAmount effective_value{total_input_value - fee_from_size};

            if (fee_from_size > pwallet->m_default_max_tx_fee) {
                throw JSONRPCError(RPC_WALLET_ERROR, TransactionErrorString(TransactionError::MAX_FEE_EXCEEDED).original);
            }

            if (effective_value <= 0) {
                if (send_max) {
                    throw JSONRPCError(RPC_WALLET_INSUFFICIENT_FUNDS, "Total value of UTXO pool too low to pay for transaction, try using lower feerate.");
                } else {
                    throw JSONRPCError(RPC_WALLET_INSUFFICIENT_FUNDS, "Total value of UTXO pool too low to pay for transaction. Try using lower feerate or excluding uneconomic UTXOs with 'send_max' option.");
                }
            }

            // If this transaction is too large, e.g. because the wallet has many UTXOs, it will be rejected by the node's mempool.
            if (tx_size > MAX_STANDARD_TX_SIZE) {
                throw JSONRPCError(RPC_WALLET_ERROR, "Transaction too large.");
            }

            CAmount output_amounts_claimed{0};
            for (const CTxOut& out : rawTx.vout) {
                output_amounts_claimed += out.nValue;
            }

            if (output_amounts_claimed > total_input_value) {
                throw JSONRPCError(RPC_WALLET_INSUFFICIENT_FUNDS, "Assigned more value to outputs than available funds.");
            }

            const CAmount remainder{effective_value - output_amounts_claimed};
            if (remainder < 0) {
                throw JSONRPCError(RPC_WALLET_INSUFFICIENT_FUNDS, "Insufficient funds for fees after creating specified outputs.");
            }

            const CAmount per_output_without_amount{remainder / (long)addresses_without_amount.size()};

            bool gave_remaining_to_first{false};
            for (CTxOut& out : rawTx.vout) {
                CTxDestination dest;
                ExtractDestination(out.scriptPubKey, dest);
                std::string addr{EncodeDestination(dest)};
                if (addresses_without_amount.count(addr) > 0) {
                    out.nValue = per_output_without_amount;
                    if (!gave_remaining_to_first) {
                        out.nValue += remainder % addresses_without_amount.size();
                        gave_remaining_to_first = true;
                    }
                    if (IsDust(out, pwallet->chain().relayDustFee())) {
                        // Dynamically generated output amount is dust
                        throw JSONRPCError(RPC_WALLET_INSUFFICIENT_FUNDS, "Dynamically assigned remainder results in dust output.");
                    }
                } else {
                    if (IsDust(out, pwallet->chain().relayDustFee())) {
                        // Specified output amount is dust
                        throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("Specified output amount to %s is below dust threshold.", addr));
                    }
                }
            }

            const bool lock_unspents{options.exists("lock_unspents") ? options["lock_unspents"].get_bool() : false};
            if (lock_unspents) {
                for (const CTxIn& txin : rawTx.vin) {
                    pwallet->LockCoin(txin.prevout);
                }
            }

            return FinishTransaction(pwallet, options, rawTx);
        }
    };
}

RPCHelpMan walletprocesspsbt()
{
    return RPCHelpMan{"walletprocesspsbt",
                "\nUpdate a PSBT with input information from our wallet and then sign inputs\n"
                "that we can sign for." +
        HELP_REQUIRING_PASSPHRASE,
                {
                    {"psbt", RPCArg::Type::STR, RPCArg::Optional::NO, "The transaction base64 string"},
                    {"sign", RPCArg::Type::BOOL, RPCArg::Default{true}, "Also sign the transaction when updating (requires wallet to be unlocked)"},
                    {"sighashtype", RPCArg::Type::STR, RPCArg::Default{"ALL"}, "The signature hash type to sign with if not specified by the PSBT. Must be one of\n"
            "       \"ALL\"\n"
            "       \"NONE\"\n"
            "       \"SINGLE\"\n"
            "       \"ALL|ANYONECANPAY\"\n"
            "       \"NONE|ANYONECANPAY\"\n"
            "       \"SINGLE|ANYONECANPAY\""},
                    {"bip32derivs", RPCArg::Type::BOOL, RPCArg::Default{true}, "Include BIP 32 derivation paths for public keys if we know them"},
                    {"finalize", RPCArg::Type::BOOL, RPCArg::Default{true}, "Also finalize inputs if possible"},
                },
                RPCResult{
                    RPCResult::Type::OBJ, "", "",
                    {
                        {RPCResult::Type::STR, "psbt", "The base64-encoded partially signed transaction"},
                        {RPCResult::Type::BOOL, "complete", "If the transaction has a complete set of signatures"},
                        {RPCResult::Type::STR_HEX, "hex", /*optional=*/true, "The hex-encoded network transaction if complete"},
                    }
                },
                RPCExamples{
                    HelpExampleCli("walletprocesspsbt", "\"psbt\"")
                },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    const std::shared_ptr<const CWallet> pwallet = GetWalletForJSONRPCRequest(request);
    if (!pwallet) return UniValue::VNULL;

    const CWallet& wallet{*pwallet};
    // Make sure the results are valid at least up to the most recent block
    // the user could have gotten from another RPC command prior to now
    wallet.BlockUntilSyncedToCurrentChain();

    // Unserialize the transaction
    PartiallySignedTransaction psbtx;
    std::string error;
    if (!DecodeBase64PSBT(psbtx, request.params[0].get_str(), error)) {
        throw JSONRPCError(RPC_DESERIALIZATION_ERROR, strprintf("TX decode failed %s", error));
    }

    // Get the sighash type
    int nHashType = ParseSighashString(request.params[2]);

    // Use CTransaction for the constant parts of the
    // transaction to avoid rehashing.
    const CTransaction txConst(*psbtx.tx);

    // Fill transaction with our data and also sign
    bool sign = request.params[1].isNull() ? true : request.params[1].get_bool();
    bool bip32derivs = request.params[3].isNull() ? true : request.params[3].get_bool();
    bool finalize = request.params[4].isNull() ? true : request.params[4].get_bool();
    bool complete = true;

    if (sign) EnsureWalletIsUnlocked(*pwallet);

    const TransactionError err{wallet.FillPSBT(psbtx, complete, nHashType, sign, bip32derivs, nullptr, finalize)};
    if (err != TransactionError::OK) {
        throw JSONRPCTransactionError(err);
    }

    UniValue result(UniValue::VOBJ);
    DataStream ssTx{};
    ssTx << psbtx;
    result.pushKV("psbt", EncodeBase64(ssTx.str()));
    result.pushKV("complete", complete);
    if (complete) {
        CMutableTransaction mtx;
        // Returns true if complete, which we already think it is.
        CHECK_NONFATAL(FinalizeAndExtractPSBT(psbtx, mtx));
        DataStream ssTx_final;
        ssTx_final << TX_NO_WITNESS(mtx);
        result.pushKV("hex", HexStr(ssTx_final));
    }

    return result;
},
    };
}

RPCHelpMan walletcreatefundedpsbt()
{
    return RPCHelpMan{"walletcreatefundedpsbt",
                "\nCreates and funds a transaction in the Partially Signed Transaction format.\n"
                "Implements the Creator and Updater roles.\n"
                "All existing inputs must either have their previous output transaction be in the wallet\n"
                "or be in the UTXO set. Solving data must be provided for non-wallet inputs.\n",
                {
                    {"inputs", RPCArg::Type::ARR, RPCArg::Optional::OMITTED, "Leave empty to add inputs automatically. See add_inputs option.",
                        {
                            {"", RPCArg::Type::OBJ, RPCArg::Optional::OMITTED, "",
                                {
                                    {"txid", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The transaction id"},
                                    {"vout", RPCArg::Type::NUM, RPCArg::Optional::NO, "The output number"},
                                    {"sequence", RPCArg::Type::NUM, RPCArg::DefaultHint{"depends on the value of the 'locktime' argument"}, "The sequence number"},
                                    {"size", RPCArg::Type::NUM, RPCArg::DefaultHint{"Calculated from wallet and solving data"}, "The maximum size for this input, "
                                        "including the size of the outpoint and sequence number. "
                                        "Note that signature sizes are not guaranteed to be consistent, "
                                        "so the maximum DER signatures size of 73 bytes should be used when considering ECDSA signatures."},
                                },
                            },
                        },
                        },
                    {"outputs", RPCArg::Type::ARR, RPCArg::Optional::NO, "The outputs (key-value pairs), where none of the keys are duplicated.\n"
                            "That is, each address can only appear once and there can only be one 'data' object.\n"
                            "For compatibility reasons, a dictionary, which holds the key-value pairs directly, is also\n"
                            "accepted as second parameter.",
                        OutputsDoc(),
                        RPCArgOptions{.skip_type_check = true}},
                    {"locktime", RPCArg::Type::NUM, RPCArg::Default{0}, "Raw locktime. Non-0 value also locktime-activates inputs"},
                    {"options", RPCArg::Type::OBJ_NAMED_PARAMS, RPCArg::Optional::OMITTED, "",
                        Cat<std::vector<RPCArg>>(
                        {
                            {"add_inputs", RPCArg::Type::BOOL, RPCArg::DefaultHint{"false when \"inputs\" are specified, true otherwise"}, "Automatically include coins from the wallet to cover the target amount.\n"},
                            {"include_unsafe", RPCArg::Type::BOOL, RPCArg::Default{false}, "Include inputs that are not safe to spend (unconfirmed transactions from outside keys and unconfirmed replacement transactions).\n"
                                                          "Warning: the resulting transaction may become invalid if one of the unsafe inputs disappears.\n"
                                                          "If that happens, you will need to fund the transaction with different inputs and republish it."},
                            {"minconf", RPCArg::Type::NUM, RPCArg::Default{0}, "If add_inputs is specified, require inputs with at least this many confirmations."},
                            {"maxconf", RPCArg::Type::NUM, RPCArg::Optional::OMITTED, "If add_inputs is specified, require inputs with at most this many confirmations."},
                            {"changeAddress", RPCArg::Type::STR, RPCArg::DefaultHint{"automatic"}, "The Dash address to receive the change"},
                            {"changePosition", RPCArg::Type::NUM, RPCArg::DefaultHint{"random"}, "The index of the change output"},
                            {"includeWatching", RPCArg::Type::BOOL, RPCArg::DefaultHint{"true for watch-only wallets, otherwise false"}, "Also select inputs which are watch only"},
                            {"lockUnspents", RPCArg::Type::BOOL, RPCArg::Default{false}, "Lock selected unspent outputs"},
                            {"fee_rate", RPCArg::Type::AMOUNT, RPCArg::DefaultHint{"not set, fall back to wallet fee estimation"}, "Specify a fee rate in " + CURRENCY_ATOM + "/B."},
                            {"feeRate", RPCArg::Type::AMOUNT, RPCArg::DefaultHint{"not set: makes wallet determine the fee"}, "Set a specific fee rate in " + CURRENCY_UNIT + "/kB"},
                            {"subtractFeeFromOutputs", RPCArg::Type::ARR, RPCArg::Default{UniValue::VARR}, "The outputs to subtract the fee from.\n"
                                                          "The fee will be equally deducted from the amount of each specified output.\n"
                                                          "Those recipients will receive less Dash than you enter in their corresponding amount field.\n"
                                                          "If no outputs are specified here, the sender pays the fee.",
                                {
                                    {"vout_index", RPCArg::Type::NUM, RPCArg::Optional::OMITTED, "The zero-based output index, before a change output is added."},
                                },
                            },
                            {"use_cj", RPCArg::Type::BOOL, RPCArg::Default{false}, "Use CoinJoin funds only"},
                        },
                        FundTxDoc()),
                        RPCArgOptions{.oneline_description="options"}},
                    {"bip32derivs", RPCArg::Type::BOOL, RPCArg::Default{true}, "Include BIP 32 derivation paths for public keys if we know them"},
                },
                RPCResult{
                    RPCResult::Type::OBJ, "", "",
                    {
                        {RPCResult::Type::STR, "psbt", "The resulting raw transaction (base64-encoded string)"},
                        {RPCResult::Type::STR_AMOUNT, "fee", "Fee in " + CURRENCY_UNIT + " the resulting transaction pays"},
                        {RPCResult::Type::NUM, "changepos", "The position of the added change output, or -1"},
                    }
                                },
                                RPCExamples{
                            "\nCreate a transaction with no inputs\n"
                            + HelpExampleCli("walletcreatefundedpsbt", "\"[{\\\"txid\\\":\\\"myid\\\",\\\"vout\\\":0}]\" \"[{\\\"data\\\":\\\"00010203\\\"}]\"")
                                },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    std::shared_ptr<CWallet> const pwallet = GetWalletForJSONRPCRequest(request);
    if (!pwallet) return UniValue::VNULL;

    CWallet& wallet{*pwallet};
    // Make sure the results are valid at least up to the most recent block
    // the user could have gotten from another RPC command prior to now
    wallet.BlockUntilSyncedToCurrentChain();

    UniValue options{request.params[3].isNull() ? UniValue::VOBJ : request.params[3]};

    CAmount fee;
    int change_position;
    CMutableTransaction rawTx = ConstructTransaction(request.params[0], request.params[1], request.params[2]);
    CCoinControl coin_control;
    // Automatically select coins, unless at least one is manually selected. Can
    // be overridden by options.add_inputs.
    coin_control.m_allow_other_inputs = rawTx.vin.size() == 0;
    SetOptionsInputWeights(request.params[0], options);
    FundTransaction(*pwallet, rawTx, fee, change_position, options, coin_control, /*override_min_fee=*/true);

    // Make a blank psbt
    PartiallySignedTransaction psbtx{rawTx};

    // Fill transaction with out data but don't sign
    bool bip32derivs = request.params[4].isNull() ? true : request.params[4].get_bool();
    bool complete = true;
    const TransactionError err{wallet.FillPSBT(psbtx, complete, 1, /*sign=*/false, /*bip32derivs=*/bip32derivs)};
    if (err != TransactionError::OK) {
        throw JSONRPCTransactionError(err);
    }

    // Serialize the PSBT
    DataStream ssTx{};
    ssTx << psbtx;

    UniValue result(UniValue::VOBJ);
    result.pushKV("psbt", EncodeBase64(ssTx.str()));
    result.pushKV("fee", ValueFromAmount(fee));
    result.pushKV("changepos", change_position);
    return result;
},
    };
}
} // namespace wallet
