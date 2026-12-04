// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pow.h>

#include <arith_uint256.h>
#include <chain.h>
#include <primitives/block.h>
#include <uint256.h>

#include <adscoin/difficulty.h>
#include <cassert>
#include <stdexcept>

unsigned int GetNextWorkRequired(const CBlockIndex* last, const CBlockHeader* block, const Consensus::Params& params)
{
    assert(last && block);
    const auto limit = UintToArith256(params.powLimit);
    if (params.fPowNoRetargeting) return last->nBits;
    if (params.fPowAllowMinDifficultyBlocks &&
        block->GetBlockTime() > last->GetBlockTime() + 2 * adscoin::TARGET_SPACING) {
        return limit.GetCompact();
    }
    // Bootstrap with the initial target until a full window is available.
    constexpr uint32_t count = adscoin::DIFFICULTY_WINDOW;
    if (last->nHeight < static_cast<int>(count)) {
        const auto* anchor = last;
        while (anchor->pprev) anchor = anchor->pprev;
        return anchor->nBits;
    }
    // Average exactly, without overflowing a 256-bit sum.
    arith_uint256 average;
    uint32_t remainders = 0;
    const CBlockIndex* cursor = last;
    for (uint32_t i = 0; i < count; ++i) {
        if (!cursor || !cursor->pprev) throw std::runtime_error("Incomplete AdsCoin difficulty history");
        arith_uint256 target;
        target.SetCompact(cursor->nBits);
        const arith_uint256 quotient = target / count;
        average += quotient;
        const arith_uint256 remainder = target - quotient * count;
        remainders += static_cast<uint32_t>(remainder.GetLow64());
        cursor = cursor->pprev;
    }
    average += remainders / count;
    const auto elapsed = last->GetBlockTime() - cursor->GetBlockTime();
    return adscoin::Retarget(average, elapsed, count * adscoin::TARGET_SPACING, limit).GetCompact();
}

// Legacy public helper retained for callers/tests, using overflow-safe scaling.
unsigned int CalculateNextWorkRequired(const CBlockIndex* last, int64_t first_time, const Consensus::Params& params)
{
    if (params.fPowNoRetargeting) return last->nBits;
    const auto limit = UintToArith256(params.powLimit);
    const auto target = arith_uint256().SetCompact(last->nBits);
    return adscoin::Retarget(target, last->GetBlockTime() - first_time,
                             static_cast<uint32_t>(params.nPowTargetTimespan), limit).GetCompact();
}

bool CheckProofOfWork(uint256 hash, unsigned int nBits, const Consensus::Params& params)
{
    bool fNegative;
    bool fOverflow;
    arith_uint256 bnTarget;

    bnTarget.SetCompact(nBits, &fNegative, &fOverflow);

    // Check range
    if (fNegative || bnTarget == 0 || fOverflow || bnTarget.GetCompact() != nBits || bnTarget > UintToArith256(params.powLimit))
        return false;

    // Check proof of work matches claimed amount
    if (UintToArith256(hash) > bnTarget)
        return false;

    return true;
}
