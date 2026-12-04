// Copyright (c) 2014-2025 The Dash Core developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <masternode/payments.h>
#include <adscoin/subsidy.h>

#include <evo/deterministicmns.h>

#include <addresstype.h>
#include <chain.h>
#include <consensus/amount.h>
#include <consensus/params.h>
#include <key_io.h>
#include <logging.h>
#include <util/std23.h>

#include <algorithm>
#include <cassert>
#include <ranges>

int FindUnmatchedMasternodePayment(const std::vector<CTxOut>& expected,
                                   const std::vector<CTxOut>& actual,
                                   bool strict_multiplicity)
{
    if (!strict_multiplicity) {
        for (size_t i = 0; i < expected.size(); ++i) {
            const auto& txout = expected[i];
            if (!std::ranges::any_of(actual, [&txout](const auto& txout2) { return txout == txout2; })) {
                return static_cast<int>(i);
            }
        }
        return -1;
    }

    std::vector<bool> consumed(actual.size(), false);
    for (size_t i = 0; i < expected.size(); ++i) {
        const auto& txout = expected[i];
        bool found = false;
        for (size_t j = 0; j < actual.size(); ++j) {
            if (!consumed[j] && actual[j] == txout) {
                consumed[j] = true;
                found = true;
                break;
            }
        }
        if (!found) return static_cast<int>(i);
    }
    return -1;
}

CAmount PlatformShare(const CAmount reward)
{
    // Platform issuance is not part of AdsCoin tokenomics.
    (void)reward;
    return 0;
}

CAmount GetMasternodePayment(int nHeight, CAmount blockValue, const Consensus::Params& consensus_params, MnRewardEra era)
{
    (void)blockValue;
    (void)consensus_params;
    (void)era;
    return adscoin::SplitSubsidy(nHeight).masternode;
}

bool IsSuperblockHeight(const int nBlockHeight, const Consensus::Params& consensus_params)
{
    // SUPERBLOCKS CAN HAPPEN ONLY after hardfork and only ONCE PER CYCLE
    return nBlockHeight >= consensus_params.nSuperblockStartBlock &&
           ((nBlockHeight % consensus_params.nSuperblockCycle) == 0);
}

bool IsSuperblockValid(const SuperblockStatus& superblock, const CTransaction& txNew, CAmount blockReward, bool is_v24, CAmount nPaymentsLimit)
{
    const std::vector<CTxOut>& payments{superblock.payments};

    // CONFIGURE SUPERBLOCK OUTPUTS

    int nOutputs = txNew.vout.size();
    int nPayments = payments.size();
    int nMinerAndMasternodePayments = nOutputs - nPayments;

    LogPrint(BCLog::GOBJECT, "%s -- nOutputs = %d, nPayments = %d\n", __func__, nOutputs, nPayments);

    // We require an exact match (including order) between the expected
    // superblock payments and the payments actually in the block.

    if (nMinerAndMasternodePayments < 0) {
        // This means the block cannot have all the superblock payments
        // so it is not valid.
        // TODO: could that be that we just hit coinbase size limit?
        LogPrintf("%s -- ERROR: Block invalid, too few superblock payments\n", __func__);
        return false;
    }

    // payments should not exceed limit
    CAmount nPaymentsTotalAmount = std23::ranges::fold_left(payments, CAmount{0}, [](CAmount s, const auto& p) { return s + p.nValue; });
    if (nPaymentsTotalAmount > nPaymentsLimit) {
        LogPrintf("%s -- ERROR: Block invalid, payments limit exceeded: payments %lld, limit %lld\n", __func__, nPaymentsTotalAmount, nPaymentsLimit);
        return false;
    }

    // miner and masternodes should not get more than they would usually get
    CAmount nBlockValue = txNew.GetValueOut();
    if (nBlockValue > blockReward + nPaymentsTotalAmount) {
        LogPrintf("%s -- ERROR: Block invalid, block value limit exceeded: block %lld, limit %lld\n", __func__, nBlockValue, blockReward + nPaymentsTotalAmount);
        return false;
    }

    int nVoutIndex = -1;
    for (int i = 0; i < nPayments; i++) {
        const CTxOut& payment = payments[i];
        bool fPaymentMatch = false;

        // From V24 on, start past the previously matched output so each expected
        // payment consumes a distinct vout (two adjacent payments with the same
        // script and amount must match two separate outputs, not the same one
        // twice). Before V24 the scan restarted at the previously matched index
        // (inclusive), which is kept for backwards compatibility.
        // TODO: After V24 is hardened/finalized so historical duplicate-output
        // blocks cannot be encountered, simplify this path to the V24 scan only.
        const int nVoutStart = is_v24 ? nVoutIndex + 1 : std::max(nVoutIndex, 0);
        for (int j = nVoutStart; j < nOutputs; j++) {
            // Find superblock payment
            fPaymentMatch = ((payment.scriptPubKey == txNew.vout[j].scriptPubKey) &&
                             (payment.nValue == txNew.vout[j].nValue));

            if (fPaymentMatch) {
                nVoutIndex = j;
                break;
            }
        }

        if (!fPaymentMatch) {
            // Superblock payment not found!

            CTxDestination dest;
            ExtractDestination(payment.scriptPubKey, dest);
            LogPrintf("%s -- ERROR: Block invalid: %d payment %d to %s not found\n", __func__, i, payment.nValue, EncodeDestination(dest));

            return false;
        }
    }

    return true;
}

bool GetMasternodePayments(const CDeterministicMNList& mn_list, const CBlockIndex* pindexPrev,
                           const CDeterministicMNCPtr& dmnPayee, const CAmount blockSubsidy, const CAmount feeReward,
                           MnRewardEra era,
                           const Consensus::Params& consensus_params,
                           std::vector<CTxOut>& voutMasternodePaymentsRet)
{
    voutMasternodePaymentsRet.clear();

    const int nBlockHeight = pindexPrev  == nullptr ? 0 : pindexPrev->nHeight + 1;

    (void)blockSubsidy;
    (void)feeReward;
    (void)era;
    (void)consensus_params;
    (void)mn_list;
    CAmount masternodeReward = adscoin::SplitSubsidy(nBlockHeight).masternode;
    // No eligible payee: leave the share unissued, not paid to the miner.
    if (!dmnPayee || masternodeReward == 0) return true;

    CAmount operatorReward = 0;

    if (dmnPayee->nOperatorReward != 0 && dmnPayee->pdmnState->scriptOperatorPayout != CScript()) {
        // This calculation might eventually turn out to result in 0 even if an operator reward percentage is given.
        // This will however only happen in a few years when the block rewards drops very low.
        operatorReward = (masternodeReward * dmnPayee->nOperatorReward) / 10000;
        masternodeReward -= operatorReward;
    }

    if (dmnPayee->pdmnState->IsShared()) {
        // Shared masternodes split the owner reward by recorded collateral contribution, paying
        // each share's reward script (or its refund script when no reward script is set)
        const auto& shares = dmnPayee->pdmnState->shares;
        const auto amounts = SplitAmountByShares(masternodeReward, shares);
        for (size_t i = 0; i < shares.size(); ++i) {
            if (amounts[i] > 0) {
                voutMasternodePaymentsRet.emplace_back(amounts[i], shares[i].RewardScript());
            }
        }
    } else {
        const auto owner_payouts = GetOwnerPayouts(*dmnPayee->pdmnState);
        CAmount paid_owner_reward{0};
        for (size_t i = 0; i < owner_payouts.size(); ++i) {
            const bool last = i + 1 == owner_payouts.size();
            const CAmount payout_amount = last ? masternodeReward - paid_owner_reward
                                               : (masternodeReward * owner_payouts[i].reward) / MasternodePayoutShare::MAX_REWARD;
            paid_owner_reward += payout_amount;
            if (payout_amount > 0) {
                voutMasternodePaymentsRet.emplace_back(payout_amount, owner_payouts[i].scriptPayout);
            }
        }
    }
    if (operatorReward > 0) {
        voutMasternodePaymentsRet.emplace_back(operatorReward, dmnPayee->pdmnState->scriptOperatorPayout);
    }

    return true;
}
