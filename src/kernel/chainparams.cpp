// Copyright (c) 2010 Satoshi Nakamoto
// Copyright (c) 2009-2021 The Bitcoin Core developers
// Copyright (c) 2014-2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <kernel/chainparams.h>
#include <adscoin/network_identity.h>
#include <stdexcept>

#include <llmq/params.h>
#include <util/std23.h>

#include <arith_uint256.h>
#include <chainparamsseeds.h>
#include <consensus/amount.h>
#include <consensus/merkle.h>
#include <consensus/params.h>
#include <deploymentinfo.h>
#include <kernel/messagestartchars.h>
#include <logging.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <uint256.h>
#include <util/chaintype.h>
#include <util/strencodings.h>
#include <versionbits.h>

#include <algorithm>
#include <cassert>
#include <cstdint>
#include <cstring>
#include <ranges>
#include <type_traits>

static CBlock CreateDevNetGenesisBlock(const uint256 &prevBlockHash, const std::string& devNetName, uint32_t nTime, uint32_t nNonce, uint32_t nBits, const CAmount& genesisReward)
{
    assert(!devNetName.empty());

    CMutableTransaction txNew;
    txNew.nVersion = 1;
    txNew.vin.resize(1);
    txNew.vout.resize(1);
    // put height (BIP34) and devnet name into coinbase
    txNew.vin[0].scriptSig = CScript() << 1 << std::vector<unsigned char>(devNetName.begin(), devNetName.end());
    txNew.vout[0].nValue = genesisReward;
    txNew.vout[0].scriptPubKey = CScript() << OP_RETURN;

    CBlock genesis;
    genesis.nTime    = nTime;
    genesis.nBits    = nBits;
    genesis.nNonce   = nNonce;
    genesis.nVersion = 4;
    genesis.vtx.push_back(MakeTransactionRef(std::move(txNew)));
    genesis.hashPrevBlock = prevBlockHash;
    genesis.hashMerkleRoot = BlockMerkleRoot(genesis);
    return genesis;
}

static CBlock FindDevNetGenesisBlock(const CBlock &prevBlock, const std::string& devNetName, const CAmount& reward)
{
    assert(!devNetName.empty());

    CBlock block = CreateDevNetGenesisBlock(prevBlock.GetHash(), devNetName, prevBlock.nTime + 1, 0, prevBlock.nBits, reward);

    arith_uint256 bnTarget;
    bnTarget.SetCompact(block.nBits);

    for (uint32_t nNonce = 0; nNonce < UINT32_MAX; nNonce++) {
        block.nNonce = nNonce;

        uint256 hash = block.GetHash();
        if (UintToArith256(hash) <= bnTarget)
            return block;
    }

    // This is very unlikely to happen as we start the devnet with a very low difficulty. In many cases even the first
    // iteration of the above loop will give a result already
    LogError("FindDevNetGenesisBlock: could not find devnet genesis block for %s\n", devNetName);
    throw std::runtime_error("Unable to find named devnet genesis");
}

bool CChainParams::IsValidMNActivation(int nBit, int64_t timePast) const
{
    if (nBit < 0 || nBit >= VERSIONBITS_NUM_BITS) return false;

    for (int index = 0; index < Consensus::MAX_VERSION_BITS_DEPLOYMENTS; ++index) {
        if (consensus.vDeployments[index].bit == nBit) {
            auto& deployment = consensus.vDeployments[index];
            if (timePast > deployment.nTimeout || timePast < deployment.nStartTime) {
                LogPrintf("%s: activation by bit=%d deployment='%s' is out of time range start=%lld timeout=%lld\n", __func__, nBit, VersionBitsDeploymentInfo[Consensus::DeploymentPos(index)].name, deployment.nStartTime, deployment.nTimeout);
                continue;
            }
            if (!deployment.useEHF) {
                LogPrintf("%s: trying to set MnEHF for non-masternode activation fork bit=%d\n", __func__, nBit);
                return false;
            }
            LogPrintf("%s: set MnEHF for bit=%d is valid\n", __func__, nBit);
            return true;
        }
    }
    LogPrintf("%s: WARNING: unknown MnEHF fork bit=%d\n", __func__, nBit);
    return true;
}

void CChainParams::AddLLMQ(Consensus::LLMQType llmqType)
{
    assert(!GetLLMQ(llmqType).has_value());
    for (const auto& llmq_param : Consensus::available_llmqs) {
        if (llmq_param.type == llmqType) {
            consensus.llmqs.push_back(llmq_param);
            return;
        }
    }
    LogError("CChainParams::%s: unknown LLMQ type %d\n", __func__, static_cast<uint8_t>(llmqType));
    assert(false);
}

std::optional<Consensus::LLMQParams> CChainParams::GetLLMQ(Consensus::LLMQType llmqType) const
{
    for (const auto& llmq_param : consensus.llmqs) {
        if (llmq_param.type == llmqType) {
            return std::make_optional(llmq_param);
        }
    }
    return std::nullopt;
}

/**
 * Main network on which people trade goods and services.
 */
class CMainParams : public CChainParams {
public:
    CMainParams() {
        m_chain_type = ChainType::MAIN;
        consensus.nSubsidyHalvingInterval = 2000000;
        consensus.nMasternodePaymentsStartBlock = 1;
        consensus.nMasternodePaymentsIncreaseBlock = 158000; // actual historical value
        consensus.nMasternodePaymentsIncreasePeriod = 576*30; // 17280 - actual historical value
        consensus.nInstantSendConfirmationsRequired = 6;
        consensus.nInstantSendKeepLock = 24;
        consensus.nBudgetPaymentsStartBlock = 328008; // actual historical value
        consensus.nBudgetPaymentsCycleBlocks = 16616; // ~(60*24*30)/2.6, actual number of blocks per month is 200700 / 12 = 16725
        consensus.nBudgetPaymentsWindowBlocks = 100;
        consensus.nSuperblockStartBlock = 614820; // The block at which 12.1 goes live (end of final 12.0 budget cycle)
        consensus.nSuperblockStartHash = uint256{};
        consensus.nSuperblockCycle = 16616; // ~(60*24*30)/2.6, actual number of blocks per month is 200700 / 12 = 16725
        consensus.nSuperblockMaturityWindow = 1662; // ~(60*24*3)/2.6, ~3 days before actual Superblock is emitted
        consensus.nGovernanceMinQuorum = 10;
        consensus.nGovernanceFilterElements = 20000;
        consensus.nMasternodeMinimumConfirmations = 60; // One hour at target spacing.
        consensus.BIP34Height = 1; // Active from first post-genesis block.
        consensus.BIP34Hash = uint256{};
        consensus.BIP65Height = 1; // Active from first post-genesis block.
        consensus.BIP66Height = 1; // Active from first post-genesis block.
        consensus.BIP147Height = 1; // Active from first post-genesis block.
        consensus.CSVHeight = 1; // Active from first post-genesis block.
        consensus.DIP0001Height = 1; // Active from first post-genesis block.
        consensus.DIP0003Height = 1;
        consensus.DIP0003EnforcementHeight = 1;
        consensus.DIP0003EnforcementHash = uint256{};
        consensus.DIP0008Height = 1; // AdsCoin initial protocol.
        consensus.BRRHeight = std::numeric_limits<int>::max(); // Unscheduled legacy deployment.
        consensus.DIP0020Height = 1; // AdsCoin initial protocol.
        consensus.DIP0024Height = std::numeric_limits<int>::max(); // Unscheduled legacy deployment.
        consensus.DIP0024QuorumsHeight = std::numeric_limits<int>::max(); // Unscheduled legacy deployment.
        consensus.V19Height = 1; // AdsCoin initial protocol.
        consensus.V20Height = std::numeric_limits<int>::max(); // Unscheduled legacy deployment.
        consensus.MN_RRHeight = std::numeric_limits<int>::max(); // Unscheduled legacy deployment.
        consensus.WithdrawalsHeight = std::numeric_limits<int>::max(); // Unscheduled legacy deployment.
        consensus.IPv4OptionalHeight = std::numeric_limits<int>::max(); // Not scheduled
        consensus.MinBIP9WarningHeight = 2016;
        consensus.powLimit = uint256S("00000fffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
        consensus.nPowTargetTimespan = 24 * 60 * 60; // Dash: 1 day
        consensus.nPowTargetSpacing = 60;
        consensus.fPowAllowMinDifficultyBlocks = false;
        consensus.fPowNoRetargeting = false;
        consensus.nPowKGWHeight = 0; // Legacy switch unused by AdsCoin.
        consensus.nPowDGWHeight = 0; // Legacy switch unused by AdsCoin.
        consensus.nRuleChangeActivationThreshold = 1815; // 90% of 2016
        consensus.nMinerConfirmationWindow = 2016; // nPowTargetTimespan / nPowTargetSpacing
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].bit = 28;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].nStartTime = Consensus::BIP9Deployment::NEVER_ACTIVE;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].nTimeout = Consensus::BIP9Deployment::NO_TIMEOUT;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].min_activation_height = 0; // No activation delay

        consensus.vDeployments[Consensus::DEPLOYMENT_V24].bit = 13;
        consensus.vDeployments[Consensus::DEPLOYMENT_V24].nStartTime = Consensus::BIP9Deployment::NEVER_ACTIVE;
        consensus.vDeployments[Consensus::DEPLOYMENT_V24].nTimeout = Consensus::BIP9Deployment::NO_TIMEOUT;
        consensus.vDeployments[Consensus::DEPLOYMENT_V24].nWindowSize = 4032;
        consensus.vDeployments[Consensus::DEPLOYMENT_V24].nThresholdStart = 3226;     // 80% of 4032
        consensus.vDeployments[Consensus::DEPLOYMENT_V24].nThresholdMin = 2420;       // 60% of 4032
        consensus.vDeployments[Consensus::DEPLOYMENT_V24].nFalloffCoeff = 5;          // this corresponds to 10 periods
        consensus.vDeployments[Consensus::DEPLOYMENT_V24].useEHF = false;

        consensus.vDeployments[Consensus::DEPLOYMENT_EVO_SHARES].bit = 14;
        consensus.vDeployments[Consensus::DEPLOYMENT_EVO_SHARES].nStartTime = Consensus::BIP9Deployment::NEVER_ACTIVE;
        consensus.vDeployments[Consensus::DEPLOYMENT_EVO_SHARES].nTimeout = Consensus::BIP9Deployment::NO_TIMEOUT;
        consensus.vDeployments[Consensus::DEPLOYMENT_EVO_SHARES].nWindowSize = 4032;
        consensus.vDeployments[Consensus::DEPLOYMENT_EVO_SHARES].nThresholdStart = 3226;     // 80% of 4032
        consensus.vDeployments[Consensus::DEPLOYMENT_EVO_SHARES].nThresholdMin = 2420;       // 60% of 4032
        consensus.vDeployments[Consensus::DEPLOYMENT_EVO_SHARES].nFalloffCoeff = 5;          // this corresponds to 10 periods
        consensus.vDeployments[Consensus::DEPLOYMENT_EVO_SHARES].useEHF = false;

        consensus.nMinimumChainWork = uint256{};
        consensus.defaultAssumeValid = uint256{};

        /**
         * The message start string is designed to be unlikely to occur in normal data.
         * The characters are rarely used upper ASCII, not valid as UTF-8, and produce
         * a large 32-bit integer with any alignment.
         */
        const auto& identity = adscoin::GetNetworkIdentity(adscoin::GenesisNetwork::Main);
        std::copy(identity.magic.begin(), identity.magic.end(), pchMessageStart.begin());
        nDefaultPort = identity.p2p_port;
        nDefaultPlatformP2PPort = 26656;
        nDefaultPlatformHTTPPort = 443;
        nPruneAfterHeight = 100000;
        m_min_blocks_to_keep = 2304; // four days
        m_assumed_blockchain_size = 0;
        m_assumed_chain_state_size = 0;

        genesis = adscoin::LoadFixedGenesis(adscoin::GenesisNetwork::Main);
        consensus.hashGenesisBlock = genesis.GetHash();

        // Note that of those which support the service bits prefix, most only support a subset of
        // possible options.
        // This is fine at runtime as we'll fall back to using them as an addrfetch if they don't support the
        // service bits we want, but we should get them updated to support all service bits wanted by any
        // release ASAP to avoid it where possible.
        vSeeds.emplace_back(identity.dns_seed);

        // Dash addresses start with 'X'
        base58Prefixes[PUBKEY_ADDRESS] = std::vector<unsigned char>(1,23);
        // Dash script addresses start with '7'
        base58Prefixes[SCRIPT_ADDRESS] = std::vector<unsigned char>(1,50);
        // Dash private keys start with '7' or 'X'
        base58Prefixes[SECRET_KEY] = std::vector<unsigned char>(1,151);
        // Dash BIP32 pubkeys start with 'xpub' (Bitcoin defaults)
        base58Prefixes[EXT_PUBLIC_KEY] = {0x04, 0xAD, 0x50, 0x10};
        // Dash BIP32 prvkeys start with 'xprv' (Bitcoin defaults)
        base58Prefixes[EXT_SECRET_KEY] = {0x04, 0xAD, 0x51, 0x10};

        // DIP-18 Dash Platform address HRP (bech32m)
        bech32_platform_hrp = "ads";

        // Dash BIP44 coin type is '5'
        nExtCoinType = 5;

        vFixedSeeds.clear();

        // long living quorum params
        AddLLMQ(Consensus::LLMQType::ADSCOIN_10_70);
        AddLLMQ(Consensus::LLMQType::ADSCOIN_IS_10_70);
        AddLLMQ(Consensus::LLMQType::ADSCOIN_TREASURY_25_76);
        AddLLMQ(Consensus::LLMQType::ADSCOIN_25_76);
        AddLLMQ(Consensus::LLMQType::ADSCOIN_50_76);
        AddLLMQ(Consensus::LLMQType::ADSCOIN_100_75);
        AddLLMQ(Consensus::LLMQType::LLMQ_50_60);
        AddLLMQ(Consensus::LLMQType::LLMQ_60_75);
        AddLLMQ(Consensus::LLMQType::LLMQ_400_60);
        AddLLMQ(Consensus::LLMQType::LLMQ_400_85);
        AddLLMQ(Consensus::LLMQType::LLMQ_100_67);
        consensus.llmqTypeChainLocks = Consensus::LLMQType::ADSCOIN_10_70;
        consensus.llmqTypeDIP0024InstantSend = Consensus::LLMQType::ADSCOIN_IS_10_70;
        consensus.llmqTypePlatform = Consensus::LLMQType::LLMQ_100_67;
        consensus.llmqTypeMnhf = Consensus::LLMQType::LLMQ_400_85;

        fDefaultConsistencyChecks = false;
        fRequireRoutableExternalIP = true;
        fAllowMultipleAddressesFromGroup = false;
        nLLMQConnectionRetryTimeout = 60;
        m_is_mockable_chain = false;

        nPoolMinParticipants = 3;
        nPoolMaxParticipants = 20;
        nFulfilledRequestExpireTime = 60*60; // fulfilled requests expire in 1 hour

        strSporkAddress.clear(); // No inherited signing authority.

        nCreditPoolPeriodBlocks = 576;

        checkpointData = CCheckpointData{{{0, consensus.hashGenesisBlock}}};

        m_assumeutxo_data.clear();

        // getchaintxstats 17280 000000000000000346a1804da4832b0b69dd9a7f96b14c7cb54585a9ac6ae98f
        chainTxData = ChainTxData{0, 0, 0};
    }
};

/**
 * Testnet (v3): public test network which is reset from time to time.
 */
class CTestNetParams : public CChainParams {
public:
    CTestNetParams() {
        m_chain_type = ChainType::TESTNET;
        consensus.nSubsidyHalvingInterval = 2000000;
        consensus.nMasternodePaymentsStartBlock = 1;
        consensus.nMasternodePaymentsIncreaseBlock = 4030;
        consensus.nMasternodePaymentsIncreasePeriod = 10;
        consensus.nInstantSendConfirmationsRequired = 2;
        consensus.nInstantSendKeepLock = 6;
        consensus.nBudgetPaymentsStartBlock = 4100;
        consensus.nBudgetPaymentsCycleBlocks = 50;
        consensus.nBudgetPaymentsWindowBlocks = 10;
        consensus.nSuperblockStartBlock = 4200; // NOTE: Should satisfy nSuperblockStartBlock > nBudgetPeymentsStartBlock
        consensus.nSuperblockStartHash = uint256(); // do not check this on testnet
        consensus.nSuperblockCycle = 24; // Superblocks can be issued hourly on testnet
        consensus.nSuperblockMaturityWindow = 8;
        consensus.nGovernanceMinQuorum = 1;
        consensus.nGovernanceFilterElements = 500;
        consensus.nMasternodeMinimumConfirmations = 1;
        consensus.BIP34Height = 1; // Active from first post-genesis block.
        consensus.BIP34Hash = uint256{};
        consensus.BIP65Height = 1; // Active from first post-genesis block.
        consensus.BIP66Height = 1; // Active from first post-genesis block.
        consensus.BIP147Height = 1; // Active from first post-genesis block.
        consensus.CSVHeight = 1; // Active from first post-genesis block.
        consensus.DIP0001Height = 1; // Active from first post-genesis block.
        consensus.DIP0003Height = 1;
        consensus.DIP0003EnforcementHeight = 1;
        consensus.DIP0003EnforcementHash = uint256{};
        consensus.DIP0008Height = 1; // AdsCoin initial protocol.
        consensus.BRRHeight = std::numeric_limits<int>::max(); // Unscheduled legacy deployment.
        consensus.DIP0020Height = 1; // AdsCoin initial protocol.
        consensus.DIP0024Height = std::numeric_limits<int>::max(); // Unscheduled legacy deployment.
        consensus.DIP0024QuorumsHeight = std::numeric_limits<int>::max(); // Unscheduled legacy deployment.
        consensus.V19Height = 1; // AdsCoin initial protocol.
        consensus.V20Height = std::numeric_limits<int>::max(); // Unscheduled legacy deployment.
        consensus.MN_RRHeight = std::numeric_limits<int>::max(); // Unscheduled legacy deployment.
        consensus.WithdrawalsHeight = std::numeric_limits<int>::max(); // Unscheduled legacy deployment.
        consensus.IPv4OptionalHeight = 0; // Version 3 ProTxs without IPv4 primary addresses are already mined
        consensus.MinBIP9WarningHeight = 2016;
        consensus.powLimit = uint256S("0000ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
        consensus.nPowTargetTimespan = 24 * 60 * 60; // Dash: 1 day
        consensus.nPowTargetSpacing = 60;
        consensus.fPowAllowMinDifficultyBlocks = true;
        consensus.fPowNoRetargeting = false;
        consensus.nPowKGWHeight = 0; // Legacy switch unused by AdsCoin.
        consensus.nPowDGWHeight = 0; // Legacy switch unused by AdsCoin.
        consensus.nRuleChangeActivationThreshold = 1512; // 75% for testchains
        consensus.nMinerConfirmationWindow = 2016; // nPowTargetTimespan / nPowTargetSpacing
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].bit = 28;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].nStartTime = Consensus::BIP9Deployment::NEVER_ACTIVE;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].nTimeout = Consensus::BIP9Deployment::NO_TIMEOUT;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].min_activation_height = 0; // No activation delay

        consensus.vDeployments[Consensus::DEPLOYMENT_V24].bit = 13;
        consensus.vDeployments[Consensus::DEPLOYMENT_V24].nStartTime = Consensus::BIP9Deployment::NEVER_ACTIVE;
        consensus.vDeployments[Consensus::DEPLOYMENT_V24].nTimeout = Consensus::BIP9Deployment::NO_TIMEOUT;
        consensus.vDeployments[Consensus::DEPLOYMENT_V24].nWindowSize = 100;
        consensus.vDeployments[Consensus::DEPLOYMENT_V24].nThresholdStart = 80;       // 80% of 100
        consensus.vDeployments[Consensus::DEPLOYMENT_V24].nThresholdMin = 60;         // 60% of 100
        consensus.vDeployments[Consensus::DEPLOYMENT_V24].nFalloffCoeff = 5;          // this corresponds to 10 periods
        consensus.vDeployments[Consensus::DEPLOYMENT_V24].useEHF = false;

        consensus.vDeployments[Consensus::DEPLOYMENT_EVO_SHARES].bit = 14;
        consensus.vDeployments[Consensus::DEPLOYMENT_EVO_SHARES].nStartTime = Consensus::BIP9Deployment::NEVER_ACTIVE;
        consensus.vDeployments[Consensus::DEPLOYMENT_EVO_SHARES].nTimeout = Consensus::BIP9Deployment::NO_TIMEOUT;
        consensus.vDeployments[Consensus::DEPLOYMENT_EVO_SHARES].nWindowSize = 100;
        consensus.vDeployments[Consensus::DEPLOYMENT_EVO_SHARES].nThresholdStart = 80;       // 80% of 100
        consensus.vDeployments[Consensus::DEPLOYMENT_EVO_SHARES].nThresholdMin = 60;         // 60% of 100
        consensus.vDeployments[Consensus::DEPLOYMENT_EVO_SHARES].nFalloffCoeff = 5;          // this corresponds to 10 periods
        consensus.vDeployments[Consensus::DEPLOYMENT_EVO_SHARES].useEHF = false;

        consensus.nMinimumChainWork = uint256{};
        consensus.defaultAssumeValid = uint256{};

        const auto& identity = adscoin::GetNetworkIdentity(adscoin::GenesisNetwork::Test);
        std::copy(identity.magic.begin(), identity.magic.end(), pchMessageStart.begin());
        nDefaultPort = identity.p2p_port;
        nDefaultPlatformP2PPort = 22000;
        nDefaultPlatformHTTPPort = 22001;
        nPruneAfterHeight = 3000;
        m_min_blocks_to_keep = 2304; // four days
        m_assumed_blockchain_size = 0;
        m_assumed_chain_state_size = 0;

        genesis = adscoin::LoadFixedGenesis(adscoin::GenesisNetwork::Test);
        consensus.hashGenesisBlock = genesis.GetHash();

        vFixedSeeds.clear();
        vFixedSeeds.clear();

        vSeeds.clear();
        // nodes with support for servicebits filtering should be at the top
        vSeeds.clear();

        // Testnet Dash addresses start with 'y'
        base58Prefixes[PUBKEY_ADDRESS] = std::vector<unsigned char>(1,65);
        // Testnet Dash script addresses start with '8' or '9'
        base58Prefixes[SCRIPT_ADDRESS] = std::vector<unsigned char>(1,127);
        // Testnet private keys start with '9' or 'c' (Bitcoin defaults)
        base58Prefixes[SECRET_KEY] = std::vector<unsigned char>(1,193);
        // Testnet Dash BIP32 pubkeys start with 'tpub' (Bitcoin defaults)
        base58Prefixes[EXT_PUBLIC_KEY] = {0x04, 0xAD, 0x50, 0x11};
        // Testnet Dash BIP32 prvkeys start with 'tprv' (Bitcoin defaults)
        base58Prefixes[EXT_SECRET_KEY] = {0x04, 0xAD, 0x51, 0x11};

        // DIP-18 Dash Platform address HRP (bech32m)
        bech32_platform_hrp = "tads";

        // Testnet Dash BIP44 coin type is '1' (All coin's testnet default)
        nExtCoinType = 1;

        // long living quorum params
        AddLLMQ(Consensus::LLMQType::ADSCOIN_10_70);
        AddLLMQ(Consensus::LLMQType::ADSCOIN_IS_10_70);
        AddLLMQ(Consensus::LLMQType::ADSCOIN_TREASURY_25_76);
        AddLLMQ(Consensus::LLMQType::ADSCOIN_25_76);
        AddLLMQ(Consensus::LLMQType::ADSCOIN_50_76);
        AddLLMQ(Consensus::LLMQType::ADSCOIN_100_75);
        AddLLMQ(Consensus::LLMQType::LLMQ_50_60);
        AddLLMQ(Consensus::LLMQType::LLMQ_60_75);
        AddLLMQ(Consensus::LLMQType::LLMQ_400_60);
        AddLLMQ(Consensus::LLMQType::LLMQ_400_85);
        AddLLMQ(Consensus::LLMQType::LLMQ_100_67);
        AddLLMQ(Consensus::LLMQType::LLMQ_25_67);
        consensus.llmqTypeChainLocks = Consensus::LLMQType::ADSCOIN_10_70;
        consensus.llmqTypeDIP0024InstantSend = Consensus::LLMQType::ADSCOIN_IS_10_70;
        consensus.llmqTypePlatform = Consensus::LLMQType::LLMQ_25_67;
        consensus.llmqTypeMnhf = Consensus::LLMQType::LLMQ_50_60;

        fDefaultConsistencyChecks = false;
        fRequireRoutableExternalIP = true;
        fAllowMultipleAddressesFromGroup = false;
        nLLMQConnectionRetryTimeout = 60;
        m_is_mockable_chain = false;

        nPoolMinParticipants = 2;
        nPoolMaxParticipants = 20;
        nFulfilledRequestExpireTime = 5*60; // fulfilled requests expire in 5 minutes

        strSporkAddress.clear(); // No inherited signing authority.

        nCreditPoolPeriodBlocks = 576;

        checkpointData = CCheckpointData{{{0, consensus.hashGenesisBlock}}};

        m_assumeutxo_data.clear();

        // getchaintxstats 17280 000000116cd3c11d44c88cbc0a26804bd277a5d790f684ec3a8aaa820690318c
        chainTxData = ChainTxData{0, 0, 0};
    }
};

/**
 * Devnet: The Development network intended for developers use.
 */
class CDevNetParams : public CChainParams {
public:
    explicit CDevNetParams(const DevNetOptions& opts) {
        m_chain_type = ChainType::DEVNET;
        consensus.nSubsidyHalvingInterval = 2000000;
        consensus.nMasternodePaymentsStartBlock = 1;
        consensus.nMasternodePaymentsIncreaseBlock = 4030;
        consensus.nMasternodePaymentsIncreasePeriod = 10;
        consensus.nInstantSendConfirmationsRequired = 2;
        consensus.nInstantSendKeepLock = 6;
        consensus.nBudgetPaymentsStartBlock = 4100;
        consensus.nBudgetPaymentsCycleBlocks = 50;
        consensus.nBudgetPaymentsWindowBlocks = 10;
        consensus.nSuperblockStartBlock = 4200; // NOTE: Should satisfy nSuperblockStartBlock > nBudgetPeymentsStartBlock
        consensus.nSuperblockStartHash = uint256(); // do not check this on devnet
        consensus.nSuperblockCycle = 24; // Superblocks can be issued hourly on devnet
        consensus.nSuperblockMaturityWindow = 8;
        consensus.nGovernanceMinQuorum = 1;
        consensus.nGovernanceFilterElements = 500;
        consensus.nMasternodeMinimumConfirmations = 1;
        consensus.BIP34Height = 1;   // BIP34 activated immediately on devnet
        consensus.BIP65Height = 1;   // BIP65 activated immediately on devnet
        consensus.BIP66Height = 1;   // BIP66 activated immediately on devnet
        consensus.BIP147Height = 1;  // BIP147 activated immediately on devnet
        consensus.CSVHeight = 1;     // BIP68 activated immediately on devnet
        consensus.DIP0001Height = 2; // DIP0001 activated immediately on devnet
        consensus.DIP0003Height = 2; // DIP0003 activated immediately on devnet
        consensus.DIP0003EnforcementHeight = 2; // DIP0003 activated immediately on devnet
        consensus.DIP0003EnforcementHash = uint256();
        consensus.DIP0008Height = 2; // DIP0008 activated immediately on devnet
        consensus.BRRHeight = 2;     // BRR (realloc) activated immediately on devnet
        consensus.DIP0020Height = 2; // DIP0020 activated immediately on devnet
        consensus.DIP0024Height = 2; // DIP0024 activated immediately on devnet
        consensus.DIP0024QuorumsHeight = 2; // DIP0024 activated immediately on devnet
        consensus.V19Height = 2;     // V19 activated immediately on devnet
        consensus.V20Height = 2;     // V20 activated immediately on devnet
        consensus.MN_RRHeight = 2;   // MN_RR activated immediately on devnet
        consensus.WithdrawalsHeight = 2;   // withdrawals activated immediately on devnet
        consensus.IPv4OptionalHeight = 0;  // same as testnet
        consensus.MinBIP9WarningHeight = 2 + 2016; // withdrawals activation height + miner confirmation window
        consensus.powLimit = uint256S("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
        consensus.nPowTargetTimespan = 24 * 60 * 60; // Dash: 1 day
        consensus.nPowTargetSpacing = 60;
        consensus.fPowAllowMinDifficultyBlocks = true;
        consensus.fPowNoRetargeting = false;
        consensus.nPowKGWHeight = 0; // Legacy switch unused by AdsCoin.
        consensus.nPowDGWHeight = 0; // Legacy switch unused by AdsCoin.
        consensus.nRuleChangeActivationThreshold = 1512; // 75% for testchains
        consensus.nMinerConfirmationWindow = 2016; // nPowTargetTimespan / nPowTargetSpacing
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].bit = 28;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].nStartTime = Consensus::BIP9Deployment::NEVER_ACTIVE;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].nTimeout = Consensus::BIP9Deployment::NO_TIMEOUT;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].min_activation_height = 0; // No activation delay

        consensus.vDeployments[Consensus::DEPLOYMENT_V24].bit = 13;
        consensus.vDeployments[Consensus::DEPLOYMENT_V24].nStartTime = 1751328000;    // July 1, 2025
        consensus.vDeployments[Consensus::DEPLOYMENT_V24].nTimeout = Consensus::BIP9Deployment::NO_TIMEOUT;
        consensus.vDeployments[Consensus::DEPLOYMENT_V24].nWindowSize = 120;
        consensus.vDeployments[Consensus::DEPLOYMENT_V24].nThresholdStart = 96;       // 80% of 120
        consensus.vDeployments[Consensus::DEPLOYMENT_V24].nThresholdMin = 72;         // 60% of 120
        consensus.vDeployments[Consensus::DEPLOYMENT_V24].nFalloffCoeff = 5;          // this corresponds to 10 periods
        consensus.vDeployments[Consensus::DEPLOYMENT_V24].useEHF = true;

        consensus.vDeployments[Consensus::DEPLOYMENT_EVO_SHARES].bit = 14;
        consensus.vDeployments[Consensus::DEPLOYMENT_EVO_SHARES].nStartTime = 1751328000;    // July 1, 2025
        consensus.vDeployments[Consensus::DEPLOYMENT_EVO_SHARES].nTimeout = Consensus::BIP9Deployment::NO_TIMEOUT;
        consensus.vDeployments[Consensus::DEPLOYMENT_EVO_SHARES].nWindowSize = 120;
        consensus.vDeployments[Consensus::DEPLOYMENT_EVO_SHARES].nThresholdStart = 96;       // 80% of 120
        consensus.vDeployments[Consensus::DEPLOYMENT_EVO_SHARES].nThresholdMin = 72;         // 60% of 120
        consensus.vDeployments[Consensus::DEPLOYMENT_EVO_SHARES].nFalloffCoeff = 5;          // this corresponds to 10 periods
        consensus.vDeployments[Consensus::DEPLOYMENT_EVO_SHARES].useEHF = true;

        consensus.nMinimumChainWork = uint256{};
        consensus.defaultAssumeValid = uint256{};

        const auto& identity = adscoin::GetNetworkIdentity(adscoin::GenesisNetwork::Dev);
        std::copy(identity.magic.begin(), identity.magic.end(), pchMessageStart.begin());
        nDefaultPort = identity.p2p_port;
        nDefaultPlatformP2PPort = 22100;
        nDefaultPlatformHTTPPort = 22101;
        nPruneAfterHeight = 3000;
        m_min_blocks_to_keep = 2304; // four days
        m_assumed_blockchain_size = 0;
        m_assumed_chain_state_size = 0;

        UpdateDevnetSubsidyAndDiffParameters(opts);
        genesis = adscoin::LoadFixedGenesis(adscoin::GenesisNetwork::Dev);
        consensus.hashGenesisBlock = genesis.GetHash();

        devnetGenesis = FindDevNetGenesisBlock(genesis, opts.name, 0);
        consensus.hashDevnetGenesisBlock = devnetGenesis.GetHash();

        vFixedSeeds.clear();
        vSeeds.clear();

        // Testnet Dash addresses start with 'y'
        base58Prefixes[PUBKEY_ADDRESS] = std::vector<unsigned char>(1,66);
        // Testnet Dash script addresses start with '8' or '9'
        base58Prefixes[SCRIPT_ADDRESS] = std::vector<unsigned char>(1,128);
        // Testnet private keys start with '9' or 'c' (Bitcoin defaults)
        base58Prefixes[SECRET_KEY] = std::vector<unsigned char>(1,194);
        // Testnet Dash BIP32 pubkeys start with 'tpub' (Bitcoin defaults)
        base58Prefixes[EXT_PUBLIC_KEY] = {0x04, 0xAD, 0x50, 0x12};
        // Testnet Dash BIP32 prvkeys start with 'tprv' (Bitcoin defaults)
        base58Prefixes[EXT_SECRET_KEY] = {0x04, 0xAD, 0x51, 0x12};

        // DIP-18 Dash Platform address HRP (bech32m)
        bech32_platform_hrp = "dads";

        // Testnet Dash BIP44 coin type is '1' (All coin's testnet default)
        nExtCoinType = 1;

        // long living quorum params
        AddLLMQ(Consensus::LLMQType::LLMQ_50_60);
        AddLLMQ(Consensus::LLMQType::LLMQ_60_75);
        AddLLMQ(Consensus::LLMQType::LLMQ_400_60);
        AddLLMQ(Consensus::LLMQType::LLMQ_400_85);
        AddLLMQ(Consensus::LLMQType::LLMQ_100_67);
        AddLLMQ(Consensus::LLMQType::LLMQ_DEVNET);
        AddLLMQ(Consensus::LLMQType::LLMQ_DEVNET_DIP0024);
        AddLLMQ(Consensus::LLMQType::LLMQ_DEVNET_PLATFORM);
        consensus.llmqTypeChainLocks = Consensus::LLMQType::LLMQ_DEVNET;
        consensus.llmqTypeDIP0024InstantSend = Consensus::LLMQType::LLMQ_DEVNET_DIP0024;
        consensus.llmqTypePlatform = Consensus::LLMQType::LLMQ_DEVNET_PLATFORM;
        consensus.llmqTypeMnhf = Consensus::LLMQType::LLMQ_DEVNET;

        UpdateDevnetLLMQChainLocks(opts);
        UpdateDevnetLLMQDIP0024InstantSend(opts);
        UpdateDevnetLLMQPlatform(opts);
        UpdateDevnetLLMQMnhf(opts);
        UpdateLLMQDevnetParameters(opts);
        UpdateDevnetPowTargetSpacing(opts);

        fDefaultConsistencyChecks = false;
        fRequireRoutableExternalIP = true;
        fAllowMultipleAddressesFromGroup = true;
        nLLMQConnectionRetryTimeout = 60;
        m_is_mockable_chain = false;

        nPoolMinParticipants = 2;
        nPoolMaxParticipants = 20;
        nFulfilledRequestExpireTime = 5*60; // fulfilled requests expire in 5 minutes

        strSporkAddress.clear(); // No inherited signing authority.

        nCreditPoolPeriodBlocks = 576;

        checkpointData = CCheckpointData{{{0, consensus.hashGenesisBlock}, {1, consensus.hashDevnetGenesisBlock}}};

        chainTxData = ChainTxData{0, 0, 0};
    }

private:
    /**
     * Allows modifying the subsidy and difficulty devnet parameters.
     */
    void UpdateDevnetSubsidyAndDiffParameters(const DevNetOptions& opts)
    {
        if (opts.minimum_difficulty_blocks) consensus.nMinimumDifficultyBlocks = *opts.minimum_difficulty_blocks;
        if (opts.high_subsidy_blocks) consensus.nHighSubsidyBlocks = *opts.high_subsidy_blocks;
        if (opts.high_subsidy_factor) consensus.nHighSubsidyFactor = *opts.high_subsidy_factor;
    }

    /**
     * Allows modifying the LLMQ type for ChainLocks.
     */
    void UpdateDevnetLLMQChainLocks(const DevNetOptions& opts)
    {
        if (!opts.llmq_chainlocks) return;

        Consensus::LLMQType llmqType = Consensus::LLMQType::LLMQ_NONE;
        for (const auto& params : consensus.llmqs) {
            if (params.name == *opts.llmq_chainlocks) {
                if (params.useRotation) {
                    throw std::runtime_error("LLMQ type specified for -llmqchainlocks must NOT use rotation");
                }
                llmqType = params.type;
            }
        }
        if (llmqType == Consensus::LLMQType::LLMQ_NONE) {
            throw std::runtime_error("Invalid LLMQ type specified for -llmqchainlocks.");
        }
        LogPrintf("Setting llmqchainlocks to size=%ld\n", static_cast<uint8_t>(llmqType));
        consensus.llmqTypeChainLocks = llmqType;
    }

    /**
     * Allows modifying the LLMQ type for InstantSend (DIP0024).
     */
    void UpdateDevnetLLMQDIP0024InstantSend(const DevNetOptions& opts)
    {
        if (!opts.llmq_dip0024_instantsend) return;

        Consensus::LLMQType llmqType = Consensus::LLMQType::LLMQ_NONE;
        for (const auto& params : consensus.llmqs) {
            if (params.name == *opts.llmq_dip0024_instantsend) {
                if (!params.useRotation) {
                    throw std::runtime_error("LLMQ type specified for -llmqinstantsenddip0024 must use rotation");
                }
                llmqType = params.type;
            }
        }
        if (llmqType == Consensus::LLMQType::LLMQ_NONE) {
            throw std::runtime_error("Invalid LLMQ type specified for -llmqinstantsenddip0024.");
        }
        LogPrintf("Setting llmqinstantsenddip0024 to size=%ld\n", static_cast<uint8_t>(llmqType));
        consensus.llmqTypeDIP0024InstantSend = llmqType;
    }

    /**
     * Allows modifying the LLMQ type for Platform.
     */
    void UpdateDevnetLLMQPlatform(const DevNetOptions& opts)
    {
        if (!opts.llmq_platform) return;

        Consensus::LLMQType llmqType = Consensus::LLMQType::LLMQ_NONE;
        for (const auto& params : consensus.llmqs) {
            if (params.name == *opts.llmq_platform) {
                llmqType = params.type;
            }
        }
        if (llmqType == Consensus::LLMQType::LLMQ_NONE) {
            throw std::runtime_error("Invalid LLMQ type specified for -llmqplatform.");
        }
        LogPrintf("Setting llmqplatform to size=%ld\n", static_cast<uint8_t>(llmqType));
        consensus.llmqTypePlatform = llmqType;
    }

    /**
     * Allows modifying the LLMQ type for Mnhf.
     */
    void UpdateDevnetLLMQMnhf(const DevNetOptions& opts)
    {
        if (!opts.llmq_mnhf) return;

        Consensus::LLMQType llmqType = Consensus::LLMQType::LLMQ_NONE;
        for (const auto& params : consensus.llmqs) {
            if (params.name == *opts.llmq_mnhf) {
                llmqType = params.type;
            }
        }
        if (llmqType == Consensus::LLMQType::LLMQ_NONE) {
            throw std::runtime_error("Invalid LLMQ type specified for -llmqmnhf.");
        }
        LogPrintf("Setting llmqmnhf to size=%ld\n", static_cast<uint8_t>(llmqType));
        consensus.llmqTypeMnhf = llmqType;
    }

    /**
     * Allows modifying PowTargetSpacing
     */
    void UpdateDevnetPowTargetSpacing(const DevNetOptions& opts)
    {
        if (!opts.pow_target_spacing) return;

        consensus.nPowTargetSpacing = *opts.pow_target_spacing;
    }

    /**
     * Allows modifying parameters of the devnet LLMQ
     */
    void UpdateLLMQDevnetParameters(const DevNetOptions& opts)
    {
        if (!opts.llmq_devnet_parameters) return;

        auto params = std::ranges::find_if(consensus.llmqs, [](const auto& llmq){ return llmq.type == Consensus::LLMQType::LLMQ_DEVNET;});
        assert(params != consensus.llmqs.end());
        params->size = opts.llmq_devnet_parameters->size;
        params->minSize = opts.llmq_devnet_parameters->threshold;
        params->threshold = opts.llmq_devnet_parameters->threshold;
        params->dkgBadVotesThreshold = opts.llmq_devnet_parameters->threshold;
    }
};

/**
 * Regression test: intended for private networks only. Has minimal difficulty to ensure that
 * blocks can be found instantly.
 */
class CRegTestParams : public CChainParams {
public:
    explicit CRegTestParams(const RegTestOptions& opts) {
        m_chain_type = ChainType::REGTEST;
        consensus.nSubsidyHalvingInterval = 2000000;
        consensus.nMasternodePaymentsStartBlock = 240;
        consensus.nMasternodePaymentsIncreaseBlock = 350;
        consensus.nMasternodePaymentsIncreasePeriod = 10;
        consensus.nInstantSendConfirmationsRequired = 2;
        consensus.nInstantSendKeepLock = 6;
        consensus.nBudgetPaymentsStartBlock = 1000;
        consensus.nBudgetPaymentsCycleBlocks = 50;
        consensus.nBudgetPaymentsWindowBlocks = 10;
        consensus.nSuperblockStartBlock = 1500;
        consensus.nSuperblockStartHash = uint256(); // do not check this on regtest
        consensus.nSuperblockCycle = 20;
        consensus.nSuperblockMaturityWindow = 10;
        consensus.nGovernanceMinQuorum = 1;
        consensus.nGovernanceFilterElements = 100;
        consensus.nMasternodeMinimumConfirmations = 1;
        consensus.BIP34Height = 1;   // Always active unless overridden
        consensus.BIP34Hash = uint256();
        consensus.BIP65Height = 1;   // Always active unless overridden
        consensus.BIP66Height = 1;   // Always active unless overridden
        consensus.BIP147Height = 0;  // Always active unless overridden
        consensus.CSVHeight = 1;     // Always active unless overridden
        consensus.DIP0001Height = 1; // Always active unless overridden
        consensus.DIP0003Height = 432; // Always active for DashTestFramework in functional tests (see dip3params)
                                       // For unit tests and for BitcoinTestFramework is disabled due to missing quorum commitment for blocks created by helpers such as create_blocks
        consensus.DIP0003EnforcementHeight = 500;
        consensus.DIP0003EnforcementHash = uint256();
        consensus.DIP0008Height = 1; // Always active unless overridden
        consensus.BRRHeight = std::numeric_limits<int>::max();
        consensus.DIP0020Height = 1; // Always active unless overridden
        consensus.DIP0024Height = std::numeric_limits<int>::max();
        consensus.DIP0024QuorumsHeight = std::numeric_limits<int>::max();
        consensus.V19Height = 1; // Always active unless overridden
        consensus.V20Height = std::numeric_limits<int>::max(); // Platform credit pool disabled by default.
        consensus.MN_RRHeight = consensus.V20Height; // MN_RR does not really have effect before v20 activation
        consensus.WithdrawalsHeight = std::numeric_limits<int>::max();
        consensus.IPv4OptionalHeight = std::numeric_limits<int>::max(); // see -testactivationheight
        consensus.MinBIP9WarningHeight = 0;
        consensus.powLimit = uint256S("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
        consensus.nPowTargetTimespan = 24 * 60 * 60; // Dash: 1 day
        consensus.nPowTargetSpacing = 60;
        consensus.fPowAllowMinDifficultyBlocks = true;
        consensus.fPowNoRetargeting = true;
        consensus.nPowKGWHeight = 0; // Legacy switch unused by AdsCoin.
        consensus.nPowDGWHeight = 0; // Legacy switch unused by AdsCoin.
        consensus.nRuleChangeActivationThreshold = 108; // 75% for testchains
        consensus.nMinerConfirmationWindow = 144; // Faster than normal for regtest (144 instead of 2016)

        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].bit = 28;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].nStartTime = 0;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].nTimeout = Consensus::BIP9Deployment::NO_TIMEOUT;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].min_activation_height = 0; // No activation delay

        consensus.vDeployments[Consensus::DEPLOYMENT_V24].bit = 13;
        consensus.vDeployments[Consensus::DEPLOYMENT_V24].nStartTime = Consensus::BIP9Deployment::NEVER_ACTIVE;
        consensus.vDeployments[Consensus::DEPLOYMENT_V24].nTimeout = Consensus::BIP9Deployment::NO_TIMEOUT;
        consensus.vDeployments[Consensus::DEPLOYMENT_V24].nWindowSize = 250;
        consensus.vDeployments[Consensus::DEPLOYMENT_V24].nThresholdStart = 250 / 5 * 4;     // 80% of window size
        consensus.vDeployments[Consensus::DEPLOYMENT_V24].nThresholdMin = 250 / 5 * 3;       // 60% of window size
        consensus.vDeployments[Consensus::DEPLOYMENT_V24].nFalloffCoeff = 5;                 // this corresponds to 10 periods
        consensus.vDeployments[Consensus::DEPLOYMENT_V24].useEHF = false;

        consensus.vDeployments[Consensus::DEPLOYMENT_EVO_SHARES].bit = 14;
        consensus.vDeployments[Consensus::DEPLOYMENT_EVO_SHARES].nStartTime = Consensus::BIP9Deployment::NEVER_ACTIVE;
        consensus.vDeployments[Consensus::DEPLOYMENT_EVO_SHARES].nTimeout = Consensus::BIP9Deployment::NO_TIMEOUT;
        consensus.vDeployments[Consensus::DEPLOYMENT_EVO_SHARES].nWindowSize = 250;
        consensus.vDeployments[Consensus::DEPLOYMENT_EVO_SHARES].nThresholdStart = 250 / 5 * 4;     // 80% of window size
        consensus.vDeployments[Consensus::DEPLOYMENT_EVO_SHARES].nThresholdMin = 250 / 5 * 3;       // 60% of window size
        consensus.vDeployments[Consensus::DEPLOYMENT_EVO_SHARES].nFalloffCoeff = 5;                 // this corresponds to 10 periods
        consensus.vDeployments[Consensus::DEPLOYMENT_EVO_SHARES].useEHF = false;

        consensus.nMinimumChainWork = uint256{};
        consensus.defaultAssumeValid = uint256{};

        const auto& identity = adscoin::GetNetworkIdentity(adscoin::GenesisNetwork::Regtest);
        std::copy(identity.magic.begin(), identity.magic.end(), pchMessageStart.begin());
        nDefaultPort = identity.p2p_port;
        nDefaultPlatformP2PPort = 22200;
        nDefaultPlatformHTTPPort = 22201;
        nPruneAfterHeight = opts.fastprune ? 100 : 1000;
        m_min_blocks_to_keep = 288;
        m_assumed_blockchain_size = 0;
        m_assumed_chain_state_size = 0;

        UpdateActivationParameters(opts);
        UpdateDIP3Parameters(opts);
        UpdateBudgetParameters(opts);
        if (opts.treasury_activation) {
            const auto [governance, spending] = *opts.treasury_activation;
            if (governance <= 0 || governance < consensus.DIP0003Height ||
                governance < consensus.V19Height || spending <= governance ||
                spending == std::numeric_limits<int>::max()) {
                throw std::runtime_error("Treasury activation requires DIP3 and Basic BLS (V19), followed by a later spending height");
            }
            consensus.adscoinTreasuryHeight = governance;
            consensus.adscoinTreasurySpendHeight = spending;
        }

        genesis = adscoin::LoadFixedGenesis(adscoin::GenesisNetwork::Regtest);
        consensus.hashGenesisBlock = genesis.GetHash();

        vFixedSeeds.clear(); //!< Regtest mode doesn't have any fixed seeds.
        vSeeds.clear();

        fDefaultConsistencyChecks = true;
        fRequireRoutableExternalIP = false;
        fAllowMultipleAddressesFromGroup = true;
        nLLMQConnectionRetryTimeout = 1; // must be lower then the LLMQ signing session timeout so that tests have control over failing behavior
        m_is_mockable_chain = true;

        nFulfilledRequestExpireTime = 5*60; // fulfilled requests expire in 5 minutes
        nPoolMinParticipants = 2;
        nPoolMaxParticipants = 20;

        strSporkAddress.clear(); // No inherited signing authority.

        nCreditPoolPeriodBlocks = 100;

        checkpointData = CCheckpointData{{{0, consensus.hashGenesisBlock}}};

        m_assumeutxo_data.clear();

        chainTxData = ChainTxData{0, 0, 0};

        // Regtest Dash addresses start with 'y'
        base58Prefixes[PUBKEY_ADDRESS] = std::vector<unsigned char>(1,67);
        // Regtest Dash script addresses start with '8' or '9'
        base58Prefixes[SCRIPT_ADDRESS] = std::vector<unsigned char>(1,129);
        // Regtest private keys start with '9' or 'c' (Bitcoin defaults)
        base58Prefixes[SECRET_KEY] = std::vector<unsigned char>(1,195);
        // Regtest Dash BIP32 pubkeys start with 'tpub' (Bitcoin defaults)
        base58Prefixes[EXT_PUBLIC_KEY] = {0x04, 0xAD, 0x50, 0x13};
        // Regtest Dash BIP32 prvkeys start with 'tprv' (Bitcoin defaults)
        base58Prefixes[EXT_SECRET_KEY] = {0x04, 0xAD, 0x51, 0x13};

        // DIP-18 Dash Platform address HRP (bech32m)
        bech32_platform_hrp = "rads";

        // Regtest Dash BIP44 coin type is '1' (All coin's testnet default)
        nExtCoinType = 1;

        // long living quorum params
        AddLLMQ(Consensus::LLMQType::LLMQ_TEST);
        AddLLMQ(Consensus::LLMQType::LLMQ_TEST_INSTANTSEND);
        AddLLMQ(Consensus::LLMQType::LLMQ_TEST_V17);
        AddLLMQ(Consensus::LLMQType::LLMQ_TEST_DIP0024);
        AddLLMQ(Consensus::LLMQType::LLMQ_TEST_PLATFORM);
        AddLLMQ(Consensus::LLMQType::ADSCOIN_TREASURY_25_76);
        AddLLMQ(Consensus::LLMQType::ADSCOIN_10_70);
        AddLLMQ(Consensus::LLMQType::ADSCOIN_IS_10_70);
        consensus.llmqTypeChainLocks = Consensus::LLMQType::ADSCOIN_10_70;
        consensus.llmqTypeDIP0024InstantSend = Consensus::LLMQType::ADSCOIN_IS_10_70;
        consensus.llmqTypePlatform = Consensus::LLMQType::LLMQ_TEST_PLATFORM;
        consensus.llmqTypeMnhf = Consensus::LLMQType::LLMQ_TEST;

        UpdateLLMQTestParameters(opts, Consensus::LLMQType::LLMQ_TEST);
        UpdateLLMQTestParameters(opts, Consensus::LLMQType::LLMQ_TEST_INSTANTSEND);
        UpdateLLMQTestParameters(opts, Consensus::LLMQType::LLMQ_TEST_PLATFORM);
        UpdateLLMQInstantSendDIP0024(opts);
        // V20 features for CbTx (credit pool, CL) have no meaning without masternodes
        assert(consensus.V20Height >= consensus.DIP0003Height);
        // MN_RR reallocate part of reward to CreditPool which exits since V20
        assert(consensus.MN_RRHeight >= consensus.V20Height);
        // Coinbase chainlocks (V20) are verified once and reused by the next block, so the BLS
        // scheme must not change after V20 activation
        assert(consensus.V20Height >= consensus.V19Height);
    }

private:
    /**
     * Allows modifying the buried activation heights and the Version Bits regtest parameters.
     */
    void UpdateActivationParameters(const RegTestOptions& opts)
    {
        for (const auto& [dep, height] : opts.activation_heights) {
            switch (dep) {
            case Consensus::BuriedDeployment::DEPLOYMENT_HEIGHTINCB:
                consensus.BIP34Height = int{height};
                break;
            case Consensus::BuriedDeployment::DEPLOYMENT_DERSIG:
                consensus.BIP66Height = int{height};
                break;
            case Consensus::BuriedDeployment::DEPLOYMENT_CLTV:
                consensus.BIP65Height = int{height};
                break;
            case Consensus::BuriedDeployment::DEPLOYMENT_BIP147:
                consensus.BIP147Height = int{height};
                break;
            case Consensus::BuriedDeployment::DEPLOYMENT_CSV:
                consensus.CSVHeight = int{height};
                break;
            case Consensus::BuriedDeployment::DEPLOYMENT_DIP0001:
                consensus.DIP0001Height = int{height};
                break;
            case Consensus::BuriedDeployment::DEPLOYMENT_DIP0003:
                consensus.DIP0003Height = int{height};
                break;
            case Consensus::BuriedDeployment::DEPLOYMENT_DIP0008:
                consensus.DIP0008Height = int{height};
                break;
            case Consensus::BuriedDeployment::DEPLOYMENT_DIP0020:
                consensus.DIP0020Height = int{height};
                break;
            case Consensus::BuriedDeployment::DEPLOYMENT_DIP0024:
                consensus.DIP0024Height = int{height};
                consensus.DIP0024QuorumsHeight = int{height};
                break;
            case Consensus::BuriedDeployment::DEPLOYMENT_BRR:
                consensus.BRRHeight = int{height};
                break;
            case Consensus::BuriedDeployment::DEPLOYMENT_V19:
                consensus.V19Height = int{height};
                break;
            case Consensus::BuriedDeployment::DEPLOYMENT_V20:
                consensus.V20Height = int{height};
                break;
            case Consensus::BuriedDeployment::DEPLOYMENT_MN_RR:
                consensus.MN_RRHeight = int{height};
                break;
            case Consensus::BuriedDeployment::DEPLOYMENT_WITHDRAWALS:
                consensus.WithdrawalsHeight = int{height};
                break;
            case Consensus::BuriedDeployment::DEPLOYMENT_IPV4_OPTIONAL:
                consensus.IPv4OptionalHeight = int{height};
                break;
            } // no default case, so the compiler can warn about missing cases
        }

        for (const auto& [deployment_pos, version_bits_params] : opts.version_bits_parameters) {
            consensus.vDeployments[deployment_pos].nStartTime = version_bits_params.start_time;
            consensus.vDeployments[deployment_pos].nTimeout = version_bits_params.timeout;
            consensus.vDeployments[deployment_pos].min_activation_height = version_bits_params.min_activation_height;
            if (version_bits_params.window_size != -1) {
                consensus.vDeployments[deployment_pos].nWindowSize = version_bits_params.window_size;
            }
            if (version_bits_params.threshold_start != -1) {
                consensus.vDeployments[deployment_pos].nThresholdStart = version_bits_params.threshold_start;
            }
            if (version_bits_params.threshold_min != -1) {
                consensus.vDeployments[deployment_pos].nThresholdMin = version_bits_params.threshold_min;
            }
            if (version_bits_params.falloff_coeff != -1) {
                consensus.vDeployments[deployment_pos].nFalloffCoeff = version_bits_params.falloff_coeff;
            }
            if (version_bits_params.use_ehf != -1) {
                consensus.vDeployments[deployment_pos].useEHF = version_bits_params.use_ehf > 0;
            }
        }
    }

    /**
     * Allows modifying the DIP3 activation and enforcement height
     */
    void UpdateDIP3Parameters(const RegTestOptions& opts)
    {
        if (!opts.dip3_parameters) return;

        consensus.DIP0003Height = opts.dip3_parameters->activation_height;
        consensus.DIP0003EnforcementHeight = opts.dip3_parameters->enforcement_height;
    }

    /**
     * Allows modifying the budget regtest parameters.
     */
    void UpdateBudgetParameters(const RegTestOptions& opts)
    {
        if (!opts.budget_parameters) return;

        consensus.nMasternodePaymentsStartBlock = opts.budget_parameters->masternode_payments_start_block;
        consensus.nBudgetPaymentsStartBlock = opts.budget_parameters->budget_payments_start_block;
        consensus.nSuperblockStartBlock = opts.budget_parameters->superblock_start_block;
    }

    /**
     * Allows modifying parameters of the test LLMQ
     */
    void UpdateLLMQTestParameters(const RegTestOptions& opts, const Consensus::LLMQType llmqType)
    {
        assert(llmqType == Consensus::LLMQType::LLMQ_TEST || llmqType == Consensus::LLMQType::LLMQ_TEST_INSTANTSEND || llmqType == Consensus::LLMQType::LLMQ_TEST_PLATFORM);

        const auto it = opts.llmq_test_parameters.find(llmqType);
        if (it == opts.llmq_test_parameters.end()) return;

        auto params = std::ranges::find_if(consensus.llmqs, [llmqType](const auto& llmq){ return llmq.type == llmqType;});
        assert(params != consensus.llmqs.end());
        params->size = it->second.size;
        params->minSize = it->second.threshold;
        params->threshold = it->second.threshold;
        params->dkgBadVotesThreshold = it->second.threshold;
    }

    /**
     * Allows modifying the LLMQ type for InstantSend (DIP0024).
     */
    void UpdateLLMQInstantSendDIP0024(const RegTestOptions& opts)
    {
        if (!opts.llmq_dip0024_instantsend) return;

        Consensus::LLMQType llmqType = Consensus::LLMQType::LLMQ_NONE;
        for (const auto& params : consensus.llmqs) {
            if (params.name == *opts.llmq_dip0024_instantsend) {
                llmqType = params.type;
            }
        }
        if (llmqType == Consensus::LLMQType::LLMQ_NONE) {
            throw std::runtime_error("Invalid LLMQ type specified for -llmqtestinstantsenddip0024.");
        }
        LogPrintf("Setting llmqtestinstantsenddip0024 to %ld\n", std23::to_underlying(llmqType));
        consensus.llmqTypeDIP0024InstantSend = llmqType;
    }
};

std::unique_ptr<const CChainParams> CChainParams::RegTest(const RegTestOptions& options)
{
    return std::make_unique<const CRegTestParams>(options);
}

std::unique_ptr<const CChainParams> CChainParams::DevNet(const DevNetOptions& options)
{
    return std::make_unique<const CDevNetParams>(options);
}

std::unique_ptr<const CChainParams> CChainParams::Main()
{
    return std::make_unique<const CMainParams>();
}

std::unique_ptr<const CChainParams> CChainParams::TestNet()
{
    return std::make_unique<const CTestNetParams>();
}
