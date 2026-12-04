// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <common/args.h>
#include <wallet/load.h>
#include <node/context.h>
#include <net_processing.h>
#include <util/moneystr.h>
#include <map>
#include <optional>

#include <coinjoin/client.h>
#include <coinjoin/options.h>
#include <net.h>
#include <interfaces/chain.h>
#include <interfaces/coinjoin.h>
#include <scheduler.h>
#include <util/check.h>
#include <util/fs.h>
#include <util/string.h>
#include <util/translation.h>
#include <wallet/context.h>
#include <wallet/spend.h>
#include <wallet/wallet.h>
#include <wallet/walletdb.h>

#include <univalue.h>

#include <system_error>

namespace wallet {
bool TryAutomaticAdvertisingSettlement(const std::shared_ptr<CWallet>& wallet,
    node::NodeContext& node, const uint256& commitment, CAmount max_fee);

namespace {
struct AdvertisingSettlementWorker {
    using Clock = std::chrono::steady_clock;
    std::optional<uint256> cursor;
    struct Retry {
        Clock::time_point next;
        unsigned failures{0};
    };
    std::map<uint256, Retry> retry;

    void Tick(WalletContext& context, const std::string& name, CAmount max_fee)
    {
        auto* node = context.node_context;
        if (!node || !node->peerman || !node->chainman || !node->mempool) return;
        std::shared_ptr<CWallet> selected;
        for (const auto& wallet : GetWallets(context)) {
            if (wallet->GetName() == name) { selected = wallet; break; }
        }
        if (!selected || selected->IsLocked() || !selected->GetBroadcastTransactions()) return;
        const auto ids = node->peerman->ListAdvertisingPoAD(std::nullopt, 256);
        if (!ids) return;
        const auto now = Clock::now();
        for (auto it = retry.begin(); it != retry.end();) {
            if (std::find(ids->begin(), ids->end(), it->first) == ids->end()) it = retry.erase(it);
            else ++it;
        }
        if (ids->empty()) { cursor.reset(); return; }
        auto it = cursor ? std::upper_bound(ids->begin(), ids->end(), *cursor) : ids->begin();
        if (it == ids->end()) it = ids->begin();
        for (size_t scanned = 0; scanned < ids->size(); ++scanned) {
            const auto commitment = *it;
            cursor = commitment;
            if (++it == ids->end()) it = ids->begin();
            auto& state = retry[commitment];
            if (now < state.next) continue;
            const bool submitted = TryAutomaticAdvertisingSettlement(selected, *node, commitment, max_fee);
            if (submitted) {
                state.failures = 0;
                state.next = now + std::chrono::minutes{10};
            } else {
                state.failures = std::min(state.failures + 1, 6U);
                state.next = now + std::chrono::seconds{30 * (1U << state.failures)};
            }
            // One attempted transaction per scheduler tick.
            return;
        }
    }
};
} // namespace

bool VerifyWallets(WalletContext& context)
{
    interfaces::Chain& chain = *context.chain;
    ArgsManager& args = *Assert(context.args);

    if (args.IsArgSet("-walletdir")) {
        const fs::path wallet_dir{args.GetPathArg("-walletdir")};
        std::error_code error;
        // The canonical path cleans the path, preventing >1 Berkeley environment instances for the same directory
        // It also lets the fs::exists and fs::is_directory checks below pass on windows, since they return false
        // if a path has trailing slashes, and it strips trailing slashes.
        fs::path canonical_wallet_dir = fs::canonical(wallet_dir, error);
        if (error || !fs::exists(canonical_wallet_dir)) {
            chain.initError(strprintf(_("Specified -walletdir \"%s\" does not exist"), fs::PathToString(wallet_dir)));
            return false;
        } else if (!fs::is_directory(canonical_wallet_dir)) {
            chain.initError(strprintf(_("Specified -walletdir \"%s\" is not a directory"), fs::PathToString(wallet_dir)));
            return false;
        // The canonical path transforms relative paths into absolute ones, so we check the non-canonical version
        } else if (!wallet_dir.is_absolute()) {
            chain.initError(strprintf(_("Specified -walletdir \"%s\" is a relative path"), fs::PathToString(wallet_dir)));
            return false;
        }
        args.ForceSetArg("-walletdir", fs::PathToString(canonical_wallet_dir));
    }

    LogPrintf("Using wallet directory %s\n", fs::PathToString(GetWalletDir()));

    chain.initMessage(_("Verifying wallet(s)…").translated);

    // For backwards compatibility if an unnamed top level wallet exists in the
    // wallets directory, include it in the default list of wallets to load.
    if (!args.IsArgSet("wallet")) {
        DatabaseOptions options;
        DatabaseStatus status;
        ReadDatabaseArgs(args, options);
        bilingual_str error_string;
        options.require_existing = true;
        options.verify = false;
        if (MakeWalletDatabase("", options, status, error_string)) {
            common::SettingsValue wallets(common::SettingsValue::VARR);
            wallets.push_back(""); // Default wallet name is ""
            // Pass write=false because no need to write file and probably
            // better not to. If unnamed wallet needs to be added next startup
            // and the setting is empty, this code will just run again.
            chain.overwriteRwSetting("wallet", wallets, /*write=*/false);
        }
    }

    // Keep track of each wallet absolute path to detect duplicates.
    std::set<fs::path> wallet_paths;

    for (const auto& wallet : chain.getSettingsList("wallet")) {
        const auto& wallet_file = wallet.get_str();
        const fs::path path = fsbridge::AbsPathJoin(GetWalletDir(), fs::PathFromString(wallet_file));

        if (!wallet_paths.insert(path).second) {
            chain.initWarning(strprintf(_("Ignoring duplicate -wallet %s."), wallet_file));
            continue;
        }

        DatabaseOptions options;
        DatabaseStatus status;
        ReadDatabaseArgs(args, options);
        options.require_existing = true;
        options.verify = true;
        bilingual_str error_string;
        if (!MakeWalletDatabase(wallet_file, options, status, error_string)) {
            if (status == DatabaseStatus::FAILED_NOT_FOUND) {
                chain.initWarning(Untranslated(strprintf("Skipping -wallet path that doesn't exist. %s", error_string.original)));
            } else {
                chain.initError(error_string);
                return false;
            }
        }
    }

    return true;
}

bool LoadWallets(WalletContext& context)
{
    interfaces::Chain& chain = *context.chain;
    try {
        std::set<fs::path> wallet_paths;
        for (const auto& wallet : chain.getSettingsList("wallet")) {
            const auto& name = wallet.get_str();
            if (!wallet_paths.insert(fs::PathFromString(name)).second) {
                continue;
            }
            DatabaseOptions options;
            DatabaseStatus status;
            ReadDatabaseArgs(*context.args, options);
            options.require_existing = true;
            options.verify = false; // No need to verify, assuming verified earlier in VerifyWallets()
            bilingual_str error_string;
            std::vector<bilingual_str> warnings;
            std::unique_ptr<WalletDatabase> database = MakeWalletDatabase(name, options, status, error_string);
            if (!database && status == DatabaseStatus::FAILED_NOT_FOUND) {
                continue;
            }
            chain.initMessage(_("Loading wallet…").translated);
            const std::shared_ptr<CWallet> pwallet = database ? CWallet::Create(context, name, std::move(database), options.create_flags, error_string, warnings) : nullptr;
            if (!warnings.empty()) chain.initWarning(Join(warnings, Untranslated("\n")));
            if (!pwallet) {
                chain.initError(error_string);
                return false;
            }

            AddWallet(context, pwallet);
            NotifyWalletLoaded(context, pwallet);
        }
        return true;
    } catch (const std::runtime_error& e) {
        chain.initError(Untranslated(e.what()));
        return false;
    }
}

void StartWallets(WalletContext& context)
{
    for (const std::shared_ptr<CWallet>& pwallet : GetWallets(context)) {
        pwallet->postInitProcess();
    }

    // Schedule periodic wallet flushes and tx rebroadcasts
    if (context.args->GetBoolArg("-flushwallet", DEFAULT_FLUSHWALLET)) {
        context.scheduler->scheduleEvery([&context] { MaybeCompactWalletDB(context); }, 500ms);
    }
    context.scheduler->scheduleEvery([&context] { MaybeResendWalletTxs(context); }, 1min);
    if (context.args->IsArgSet("-adsettlementwallet") &&
        context.args->IsArgSet("-adsettlementmaxfee")) {
        const auto max_fee = ParseMoney(context.args->GetArg("-adsettlementmaxfee", ""));
        if (max_fee && MoneyRange(*max_fee) && *max_fee > 0) {
            const auto name = context.args->GetArg("-adsettlementwallet", "");
            auto worker = std::make_shared<AdvertisingSettlementWorker>();
            context.scheduler->scheduleEvery([&context, name, max_fee, worker] {
                worker->Tick(context, name, *max_fee);
            }, 30s);
        } else {
            LogPrintf("Automatic advertising settlement disabled: invalid fee cap\n");
        }
    }
}

void FlushWallets(WalletContext& context)
{
    for (const std::shared_ptr<CWallet>& pwallet : GetWallets(context)) {
        if (CCoinJoinClientOptions::IsEnabled()) {
            // Stop CoinJoin, release keys
            Assert(pwallet->chain().coinJoinLoader())->FlushWallet(pwallet->GetName());
        }
        pwallet->Flush();
    }
}

void UnloadWallets(WalletContext& context)
{
    auto wallets = GetWallets(context);
    while (!wallets.empty()) {
        auto wallet = wallets.back();
        wallets.pop_back();
        std::vector<bilingual_str> warnings;
        RemoveWallet(context, wallet, /*load_on_start=*/std::nullopt, warnings);
        WaitForDeleteWallet(std::move(wallet));
    }
}
} // namespace wallet
