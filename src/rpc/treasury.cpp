// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#include <adscoin/treasury_db.h>
#include <adscoin/treasury_spend.h>
#include <active/context.h>
#include <active/masternode.h>
#include <adscoin/treasury_electorate.h>
#include <algorithm>
#include <atomic>
#include <txdb.h>
#include <consensus/consensus.h>
#include <llmq/context.h>
#include <llmq/signing.h>
#include <llmq/signing_shares.h>
#include <node/context.h>
#include <netmessagemaker.h>
#include <llmq/quorumsman.h>
#include <llmq/quorums.h>
#include <evo/evochainstate.h>
#include <adscoin/treasury_payload.h>
#include <chainparams.h>
#include <core_io.h>
#include <evo/specialtxman.h>
#include <rpc/server.h>
#include <rpc/server_util.h>
#include <rpc/util.h>
#include <streams.h>
#include <util/strencodings.h>
#include <validation.h>

namespace {
RPCHelpMan treasurygetproposal()
{
    return RPCHelpMan{"treasurygetproposal", "Read a confirmed treasury proposal at the active tip.",
        {{"proposalid", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Proposal identifier"}},
        RPCResult{RPCResult::Type::OBJ_DYN, "", "Proposal state", {{RPCResult::Type::ANY, "", "State field"}}},
        RPCExamples{""},
        [](const RPCHelpMan&, const JSONRPCRequest& request) -> UniValue {
            const auto id = ParseHashV(request.params[0], "proposalid");
            auto& chainman = EnsureAnyChainman(request.context);
            LOCK(cs_main);
            auto& chainstate = chainman.ActiveChainstate();
            const auto* tip = chainstate.m_chain.Tip();
            adscoin::TreasuryDb db{chainstate.m_special_tx.TreasuryDatabase()};
            if (!tip || !db.IsAtTip(tip->GetBlockHash()))
                throw JSONRPCError(RPC_MISC_ERROR, "Treasury state unavailable at active tip");
            adscoin::TreasuryProposalState record;
            if (!db.Read(id, record)) throw JSONRPCError(RPC_INVALID_PARAMETER, "Unknown proposal");
            if (record.proposal.Id(chainman.GetConsensus().hashGenesisBlock) != id)
                throw JSONRPCError(RPC_INTERNAL_ERROR, "Treasury proposal identity mismatch");
            UniValue result(UniValue::VOBJ);
            result.pushKV("proposalid", id.GetHex());
            result.pushKV("snapshot", record.snapshot_hash.GetHex());
            result.pushKV("snapshotheight", record.proposal.snapshot_height);
            result.pushKV("voteendheight", record.proposal.vote_end_height);
            result.pushKV("expiryheight", record.proposal.expiry_height);
            result.pushKV("eligible", record.eligible);
            uint32_t yes{0}, no{0};
            for (const auto& [voter, vote] : record.votes) {
                if (vote == 1) ++yes;
                else if (vote == 0) ++no;
            }
            result.pushKV("yes", yes);
            result.pushKV("no", no);
            result.pushKV("executedheight", record.executed_height);
            result.pushKV("approvedfornextblock", record.Approved(static_cast<uint32_t>(tip->nHeight) + 1));
            DataStream wire;
            wire << record.proposal;
            result.pushKV("payload", HexStr(wire));
            return result;
        }};
}
RPCHelpMan treasuryprepare()
{
    return RPCHelpMan{"treasuryprepare",
        "Attach an existing canonical treasury payload to a raw unsigned transaction. "
        "Returns the proposal ID or signing digest. Does not fund, sign, authorize or broadcast.",
        {{"tx", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Raw transaction with inputs and outputs"},
         {"type", RPCArg::Type::STR, RPCArg::Optional::NO, "proposal, vote or spend"},
         {"payload", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Canonical treasury payload hex"}},
        RPCResult{RPCResult::Type::OBJ_DYN, "", "Prepared transaction", {{RPCResult::Type::ANY, "", "Result field"}}},
        RPCExamples{""},
        [](const RPCHelpMan&, const JSONRPCRequest& request) -> UniValue {
            CMutableTransaction tx;
            if (!DecodeHexTx(tx, request.params[0].get_str()) || tx.nType != TRANSACTION_NORMAL ||
                !tx.vExtraPayload.empty())
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Expected ordinary raw transaction");
            for (const auto& in : tx.vin)
                if (!in.scriptSig.empty()) throw JSONRPCError(RPC_INVALID_PARAMETER, "Inputs must be unsigned");
            const auto type = request.params[1].get_str();
            if (type == "proposal") tx.nType = TRANSACTION_ADSCOIN_TREASURY_PROPOSAL;
            else if (type == "vote") tx.nType = TRANSACTION_ADSCOIN_TREASURY_VOTE;
            else if (type == "spend") tx.nType = TRANSACTION_ADSCOIN_TREASURY_SPEND;
            else throw JSONRPCError(RPC_INVALID_PARAMETER, "Unknown treasury type");
            tx.nVersion = CTransaction::SPECIAL_VERSION;
            tx.vExtraPayload = ParseHexV(request.params[2], "payload");
            const CTransaction prepared{tx};
            const auto& genesis = Params().GetConsensus().hashGenesisBlock;
            if (prepared.IsCoinBase() || prepared.vin.empty() || prepared.vout.empty())
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid transaction shape");
            UniValue result(UniValue::VOBJ);
            if (const auto p = adscoin::DecodeTreasuryProposal(prepared)) {
                result.pushKV("proposalid", p->Id(genesis).GetHex());
            } else if (const auto v = adscoin::DecodeTreasuryVote(prepared)) {
                result.pushKV("proposalid", v->proposal_id.GetHex());
                result.pushKV("signinghash", v->SigningHash(genesis).GetHex());
            } else if (const auto a = adscoin::DecodeTreasuryAuthorization(prepared)) {
                if (!adscoin::ValidTreasuryInputsShape(prepared))
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid treasury spend inputs");
                result.pushKV("proposalid", a->proposal_id.GetHex());
                result.pushKV("requestid", adscoin::TreasuryRequestId(genesis, *a).GetHex());
                result.pushKV("messagehash", adscoin::TreasuryAuthorizationHash(genesis, prepared, *a).GetHex());
                result.pushKV("signinghash", adscoin::TreasuryQuorumSigningHash(genesis, prepared, *a).GetHex());
            } else {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid treasury payload");
            }
            result.pushKV("hex", EncodeHexTx(prepared));
            return result;
        }};
}
RPCHelpMan treasuryauthorize()
{
    return RPCHelpMan{"treasuryauthorize",
        "Validate a complete treasury spend candidate against the active chain and submit a local quorum signature share, or retrieve its recovered certificate. Every participating masternode must independently validate the same candidate.",
        {{"tx", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Prepared treasury spend transaction"},
         {"submit", RPCArg::Type::BOOL, RPCArg::Optional::NO, "True to submit a local share; false to retrieve a recovered certificate"}},
        RPCResult{RPCResult::Type::OBJ_DYN, "", "Authorization status", {{RPCResult::Type::ANY, "", "Result field"}}},
        RPCExamples{""},
        [](const RPCHelpMan&, const JSONRPCRequest& request) -> UniValue {
            CMutableTransaction raw;
            if (!DecodeHexTx(raw, request.params[0].get_str()))
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid raw transaction");
            const CTransaction tx{raw};
            const auto auth = adscoin::DecodeTreasuryAuthorization(tx);
            if (!auth) throw JSONRPCError(RPC_INVALID_PARAMETER, "Expected treasury spend payload");
            auto& node = EnsureAnyNodeContext(request.context);
            auto& chainman = EnsureChainman(node);
            const bool submit = request.params[1].get_bool();
            LOCK(cs_main);
            auto& chainstate = chainman.ActiveChainstate();
            const auto* tip = chainstate.m_chain.Tip();
            const auto& consensus = chainman.GetConsensus();
            if (!tip || !adscoin::TreasurySpendActiveAt(int64_t{tip->nHeight} + 1, consensus) ||
                !llmq::CSigSharesManager::IsQuorumSigningAllowed(chainman))
                throw JSONRPCError(RPC_MISC_ERROR, "Treasury authorization unavailable at active tip");
            adscoin::TreasuryDb db{chainstate.m_special_tx.TreasuryDatabase()};
            adscoin::TreasuryProposalState record;
            if (!db.IsAtTip(tip->GetBlockHash()) || !db.Read(auth->proposal_id, record))
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Confirmed treasury proposal unavailable");
            const auto key = adscoin::CheckTreasurySigningCandidate(consensus.hashGenesisBlock, tx, record,
                *tip, chainstate.m_special_tx.QuorumBlockProcessor(), chainstate.CoinsTip());
            if (!key) throw JSONRPCError(RPC_INVALID_PARAMETER, "Candidate violates treasury authorization rules");
            const auto id = adscoin::TreasuryRequestId(consensus.hashGenesisBlock, *auth);
            const auto msg = adscoin::TreasuryAuthorizationHash(consensus.hashGenesisBlock, tx, *auth);
            UniValue result(UniValue::VOBJ);
            result.pushKV("requestid", id.GetHex());
            result.pushKV("messagehash", msg.GetHex());
            result.pushKV("quorumhash", auth->quorum_hash.GetHex());
            llmq::CRecoveredSig recovered;
            auto& signing = *EnsureLLMQContext(node).sigman;
            if (signing.GetRecoveredSig(adscoin::TREASURY_QUORUM_TYPE, id, msg, recovered)) {
                if (recovered.getQuorumHash() != auth->quorum_hash)
                    throw JSONRPCError(RPC_INTERNAL_ERROR, "Recovered signature quorum mismatch");
                auto signed_auth = *auth;
                signed_auth.signature = recovered.sig.Get().ToBytes(BLSScheme::Basic);
                if (!adscoin::VerifyTreasuryAuthorizationSignature(consensus.hashGenesisBlock, tx,
                        signed_auth, static_cast<uint32_t>(tip->nHeight) + 1, *key))
                    throw JSONRPCError(RPC_INTERNAL_ERROR, "Invalid recovered treasury signature");
                DataStream payload;
                payload << signed_auth;
                raw.vExtraPayload.clear();
                for (auto b : payload) raw.vExtraPayload.push_back(static_cast<uint8_t>(b));
                result.pushKV("complete", true);
                result.pushKV("hex", EncodeHexTx(CTransaction{raw}));
                return result;
            }
            result.pushKV("complete", false);
            if (submit) {
                if (!node.active_ctx) throw JSONRPCError(RPC_MISC_ERROR, "Masternode mode required");
                if (GetSerializeSize(tx) > 100000 || chainman.IsInitialBlockDownload())
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "Treasury request exceeds limit or node is syncing");
                const auto quorum = EnsureActiveEvo(node).qman->GetQuorum(adscoin::TREASURY_QUORUM_TYPE, auth->quorum_hash);
                if (!quorum || !node.connman)
                    throw JSONRPCError(RPC_MISC_ERROR, "Treasury quorum or networking unavailable");
                result.pushKV("submitted", node.active_ctx->shareman->SubmitTreasuryCandidate(tx));
                unsigned int sent{0};
                node.connman->ForEachNode([&](CNode* peer) {
                    const auto member = peer->GetVerifiedProRegTxHash();
                    if (member.IsNull() || !quorum->IsValidMember(member)) return;
                    node.connman->PushMessage(peer, NetMsg::Make(NetMsgType::TREASURYREQ, tx));
                    ++sent;
                });
                result.pushKV("relayed_peers", sent);
            }
            return result;
        }};
}
RPCHelpMan treasurycreateproposal()
{
    return RPCHelpMan{"treasurycreateproposal",
        "Encode a treasury proposal from JSON fields. Does not register or fund it.",
        {{"nonce", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Unique 32-byte nonce"},
         {"descriptionhash", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Hash of proposal description"},
         {"snapshotheight", RPCArg::Type::NUM, RPCArg::Optional::NO, "Electorate snapshot height"},
         {"voteendheight", RPCArg::Type::NUM, RPCArg::Optional::NO, "Last voting height"},
         {"expiryheight", RPCArg::Type::NUM, RPCArg::Optional::NO, "Last execution height"},
         {"maxfee", RPCArg::Type::AMOUNT, RPCArg::Optional::NO, "Maximum execution fee in ADS"},
         {"payouts", RPCArg::Type::ARR, RPCArg::Optional::NO, "Ordered payout list",
            {{"payout", RPCArg::Type::OBJ, RPCArg::Optional::OMITTED, "Payout",
                {{"script", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Output script hex"},
                 {"amount", RPCArg::Type::AMOUNT, RPCArg::Optional::NO, "Amount in ADS"}}}}}},
        RPCResult{RPCResult::Type::OBJ_DYN, "", "Proposal payload", {{RPCResult::Type::ANY, "", "Result field"}}},
        RPCExamples{""},
        [](const RPCHelpMan&, const JSONRPCRequest& request) -> UniValue {
            adscoin::TreasuryProposal proposal;
            proposal.nonce = ParseHashV(request.params[0], "nonce");
            proposal.description_hash = ParseHashV(request.params[1], "descriptionhash");
            proposal.snapshot_height = request.params[2].getInt<uint32_t>();
            proposal.vote_end_height = request.params[3].getInt<uint32_t>();
            proposal.expiry_height = request.params[4].getInt<uint32_t>();
            proposal.max_fee = AmountFromValue(request.params[5]);
            const auto& payouts = request.params[6].get_array();
            if (payouts.size() > adscoin::TreasuryProposal::MAX_PAYOUTS)
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Too many payouts");
            for (size_t i = 0; i < payouts.size(); ++i) {
                const auto& payout = payouts[i].get_obj();
                const auto bytes = ParseHexV(payout["script"], "script");
                proposal.payouts.emplace_back(AmountFromValue(payout["amount"]),
                    CScript(bytes.begin(), bytes.end()));
            }
            if (!proposal.ValidShape())
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid treasury proposal");
            DataStream payload;
            payload << proposal;
            if (payload.size() > 32768)
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Proposal payload too large");
            UniValue result(UniValue::VOBJ);
            result.pushKV("proposalid", proposal.Id(Params().GetConsensus().hashGenesisBlock).GetHex());
            result.pushKV("payload", HexStr(payload));
            return result;
        }};
}
RPCHelpMan treasurycreatevote()
{
    return RPCHelpMan{"treasurycreatevote",
        "Sign a vote using this masternode's local operator key and the confirmed proposal snapshot. Does not broadcast or spend wallet funds.",
        {{"proposalid", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Confirmed proposal identifier"},
         {"approve", RPCArg::Type::BOOL, RPCArg::Optional::NO, "True for yes, false for no"}},
        RPCResult{RPCResult::Type::OBJ_DYN, "", "Signed vote payload", {{RPCResult::Type::ANY, "", "Result field"}}},
        RPCExamples{""},
        [](const RPCHelpMan&, const JSONRPCRequest& request) -> UniValue {
            auto& node = EnsureAnyNodeContext(request.context);
            auto& chainman = EnsureChainman(node);
            if (!node.active_ctx) throw JSONRPCError(RPC_MISC_ERROR, "Masternode mode required");
            LOCK(cs_main);
            auto& chainstate = chainman.ActiveChainstate();
            const auto* tip = chainstate.m_chain.Tip();
            const auto& params = chainman.GetConsensus();
            if (!tip || !adscoin::TreasuryScheduledAt(int64_t{tip->nHeight} + 1, params) ||
                !llmq::CSigSharesManager::IsQuorumSigningAllowed(chainman))
                throw JSONRPCError(RPC_MISC_ERROR, "Treasury voting unavailable");
            adscoin::TreasuryVote vote;
            vote.proposal_id = ParseHashV(request.params[0], "proposalid");
            vote.voter_protx_hash = node.active_ctx->nodeman->GetProTxHash();
            vote.approve = request.params[1].get_bool() ? 1 : 0;
            adscoin::TreasuryDb db{chainstate.m_special_tx.TreasuryDatabase()};
            adscoin::TreasuryProposalState record;
            if (!db.IsAtTip(tip->GetBlockHash()) || !db.Read(vote.proposal_id, record) ||
                record.proposal.Id(params.hashGenesisBlock) != vote.proposal_id)
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Confirmed proposal unavailable");
            vote.snapshot_hash = record.snapshot_hash;
            const auto electorate = adscoin::ResolveTreasuryElectorate(
                chainstate.m_special_tx.DeterministicMNManager(), *tip, record.proposal.snapshot_height);
            if (!electorate || !vote.ValidShape())
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid electorate or local voter");
            const auto member = electorate->operators.find(vote.voter_protx_hash);
            if (member == electorate->operators.end() || member->second != node.active_ctx->nodeman->GetPubKey())
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Local operator key is not eligible at snapshot");
            const auto bytes = node.active_ctx->nodeman->SignBasic(vote.SigningHash(params.hashGenesisBlock));
            if (bytes.size() != vote.signature.size())
                throw JSONRPCError(RPC_INTERNAL_ERROR, "Invalid operator signature size");
            std::copy(bytes.begin(), bytes.end(), vote.signature.begin());
            adscoin::TreasuryState candidate;
            candidate.Undo(adscoin::TreasuryUndo{vote.proposal_id, record});
            if (!candidate.Vote(params.hashGenesisBlock, vote, *electorate,
                    static_cast<uint32_t>(tip->nHeight) + 1))
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Vote rejected by treasury state rules");
            DataStream payload;
            payload << vote;
            UniValue result(UniValue::VOBJ);
            result.pushKV("proposalid", vote.proposal_id.GetHex());
            result.pushKV("voter", vote.voter_protx_hash.GetHex());
            result.pushKV("payload", HexStr(payload));
            return result;
        }};
}
RPCHelpMan treasurycreatespend()
{
    return RPCHelpMan{"treasurycreatespend",
        "Construct an unsigned treasury spend from a confirmed approved proposal and explicitly selected confirmed treasury outpoints. Selects the latest eligible mined quorum at the current tip and returns change to treasury. Does not reserve coins, sign or broadcast.",
        {{"proposalid", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Approved proposal identifier"},
         {"inputs", RPCArg::Type::ARR, RPCArg::Optional::NO, "Confirmed treasury outpoints",
            {{"input", RPCArg::Type::OBJ, RPCArg::Optional::OMITTED, "Outpoint",
                {{"txid", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Transaction ID"},
                 {"vout", RPCArg::Type::NUM, RPCArg::Optional::NO, "Output index"}}}}},
         {"fee", RPCArg::Type::AMOUNT, RPCArg::Optional::NO, "Exact fee in ADS"}},
        RPCResult{RPCResult::Type::OBJ_DYN, "", "Unsigned spend candidate", {{RPCResult::Type::ANY, "", "Result field"}}},
        RPCExamples{""},
        [](const RPCHelpMan&, const JSONRPCRequest& request) -> UniValue {
            const auto id = ParseHashV(request.params[0], "proposalid");
            const auto& inputs = request.params[1].get_array();
            const auto fee = AmountFromValue(request.params[2]);
            if (inputs.empty() || inputs.size() > 1000 || !MoneyRange(fee))
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Expected 1 to 1000 inputs and a valid fee");
            auto& chainman = EnsureAnyChainman(request.context);
            LOCK(cs_main);
            auto& chainstate = chainman.ActiveChainstate();
            const auto* tip = chainstate.m_chain.Tip();
            const auto& params = chainman.GetConsensus();
            if (!tip || tip->nHeight <= 0 ||
                !adscoin::TreasurySpendActiveAt(int64_t{tip->nHeight} + 1, params))
                throw JSONRPCError(RPC_MISC_ERROR, "Treasury spending unavailable");
            const auto height = static_cast<uint32_t>(tip->nHeight) + 1;
            adscoin::TreasuryDb db{chainstate.m_special_tx.TreasuryDatabase()};
            adscoin::TreasuryProposalState record;
            if (!db.IsAtTip(tip->GetBlockHash()) || !db.Read(id, record) ||
                !record.proposal.ValidShape() || record.proposal.Id(params.hashGenesisBlock) != id ||
                !record.Approved(height) || fee > record.proposal.max_fee)
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Proposal not approved or fee exceeds limit");
            auto& processor = chainstate.m_special_tx.QuorumBlockProcessor();
            bool unreadable = false;
            const auto bases = processor.GetMinedCommitmentsUntilBlock(adscoin::TREASURY_QUORUM_TYPE, tip, 1, &unreadable);
            if (unreadable || bases.empty() || !bases.front())
                throw JSONRPCError(RPC_MISC_ERROR, "Eligible treasury quorum unavailable");
            adscoin::TreasuryAuthorization auth;
            auth.proposal_id = id;
            auth.epoch_height = static_cast<uint32_t>(tip->nHeight);
            auth.expiry_height = std::min(record.proposal.expiry_height,
                auth.epoch_height + adscoin::TREASURY_AUTH_MAX_LIFETIME);
            auth.quorum_hash = bases.front()->GetBlockHash();
            auth.fee = fee;
            CMutableTransaction raw;
            raw.nVersion = CTransaction::SPECIAL_VERSION;
            raw.nType = TRANSACTION_ADSCOIN_TREASURY_SPEND;
            raw.vout = record.proposal.payouts;
            CAmount required = fee, total = 0;
            for (const auto& out : raw.vout) {
                if (out.nValue > MAX_MONEY - required)
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "Payout total overflow");
                required += out.nValue;
            }
            std::set<COutPoint> seen;
            for (size_t i = 0; i < inputs.size(); ++i) {
                const auto& input = inputs[i].get_obj();
                const COutPoint outpoint{ParseHashV(input["txid"], "txid"), input["vout"].getInt<uint32_t>()};
                const auto& coin = chainstate.CoinsTip().AccessCoin(outpoint);
                if (!seen.insert(outpoint).second || coin.IsSpent() ||
                    !adscoin::IsTreasuryScript(coin.out.scriptPubKey) ||
                    coin.nHeight >= height || (coin.IsCoinBase() && height - coin.nHeight < COINBASE_MATURITY) ||
                    coin.out.nValue <= 0 || !MoneyRange(coin.out.nValue) || coin.out.nValue > MAX_MONEY - total)
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid, immature, duplicate or spent treasury input");
                total += coin.out.nValue;
                raw.vin.emplace_back(outpoint);
            }
            if (total < required) throw JSONRPCError(RPC_INVALID_PARAMETER, "Insufficient selected treasury inputs");
            if (total > required) raw.vout.emplace_back(total - required, adscoin::TreasuryScript());
            DataStream payload;
            payload << auth;
            for (auto b : payload) raw.vExtraPayload.push_back(static_cast<uint8_t>(b));
            const CTransaction tx{raw};
            if (!adscoin::CheckTreasurySigningCandidate(params.hashGenesisBlock, tx, record, *tip,
                    processor, chainstate.CoinsTip()))
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Constructed spend fails treasury authorization rules");
            UniValue result(UniValue::VOBJ);
            result.pushKV("proposalid", id.GetHex());
            result.pushKV("quorumhash", auth.quorum_hash.GetHex());
            result.pushKV("epochheight", auth.epoch_height);
            result.pushKV("expiryheight", auth.expiry_height);
            result.pushKV("requestid", adscoin::TreasuryRequestId(params.hashGenesisBlock, auth).GetHex());
            result.pushKV("messagehash", adscoin::TreasuryAuthorizationHash(params.hashGenesisBlock, tx, auth).GetHex());
            result.pushKV("hex", EncodeHexTx(tx));
            return result;
        }};
}
RPCHelpMan treasurylistunspent()
{
    return RPCHelpMan{"treasurylistunspent",
        "Scan a consistent confirmed UTXO snapshot for the exact treasury script. "
        "Returns total, mature and immature balances and up to limit matching outputs. "
        "Mempool reservations are not included; revalidate selected inputs before signing.",
        {{"limit", RPCArg::Type::NUM, RPCArg::Optional::NO, "Maximum returned outputs (0 for balances only, maximum 10000)"}},
        RPCResult{RPCResult::Type::OBJ_DYN, "", "Treasury UTXO snapshot", {{RPCResult::Type::ANY, "", "Result field"}}},
        RPCExamples{""},
        [](const RPCHelpMan&, const JSONRPCRequest& request) -> UniValue {
            const auto limit = request.params[0].getInt<uint32_t>();
            if (limit > 10000) throw JSONRPCError(RPC_INVALID_PARAMETER, "Limit exceeds 10000");
            static std::atomic_bool scanning{false};
            if (scanning.exchange(true))
                throw JSONRPCError(RPC_MISC_ERROR, "Treasury scan already in progress");
            struct ResetScan {
                std::atomic_bool& flag;
                ~ResetScan() { flag.store(false); }
            } reset{scanning};

            auto& node = EnsureAnyNodeContext(request.context);
            auto& chainman = EnsureChainman(node);
            std::unique_ptr<CCoinsViewCursor> cursor;
            uint256 bestblock;
            int height;
            {
                LOCK(cs_main);
                auto& chainstate = chainman.ActiveChainstate();
                chainstate.ForceFlushStateToDisk();
                const auto* tip = chainstate.m_chain.Tip();
                if (!tip) throw JSONRPCError(RPC_MISC_ERROR, "Chain tip unavailable");
                cursor = chainstate.CoinsDB().Cursor();
                bestblock = tip->GetBlockHash();
                height = tip->nHeight;
                if (!cursor || cursor->GetBestBlock() != bestblock)
                    throw JSONRPCError(RPC_INTERNAL_ERROR, "Treasury scan snapshot mismatch");
            }
            const auto script = adscoin::TreasuryScript();
            CAmount mature{0}, immature{0};
            uint64_t scanned{0}, count{0}, mature_count{0};
            UniValue outputs(UniValue::VARR);
            while (cursor->Valid()) {
                if (++scanned % 8192 == 0) node.rpc_interruption_point();
                COutPoint outpoint;
                Coin coin;
                if (!cursor->GetKey(outpoint) || !cursor->GetValue(coin))
                    throw JSONRPCError(RPC_INTERNAL_ERROR, "Unable to read treasury scan snapshot");
                cursor->Next();
                if (coin.IsSpent() || coin.out.scriptPubKey != script) continue;
                if (coin.nHeight > static_cast<uint32_t>(height) ||
                    coin.out.nValue <= 0 || !MoneyRange(coin.out.nValue) ||
                    coin.out.nValue > MAX_MONEY - mature - immature)
                    throw JSONRPCError(RPC_INTERNAL_ERROR, "Invalid treasury coin in snapshot");
                const bool spendable = !coin.IsCoinBase() ||
                    int64_t{height} + 1 - coin.nHeight >= COINBASE_MATURITY;
                if (spendable) {
                    mature += coin.out.nValue;
                    ++mature_count;
                } else {
                    immature += coin.out.nValue;
                }
                ++count;
                if (outputs.size() < limit) {
                    UniValue item(UniValue::VOBJ);
                    item.pushKV("txid", outpoint.hash.GetHex());
                    item.pushKV("vout", outpoint.n);
                    item.pushKV("amount", ValueFromAmount(coin.out.nValue));
                    item.pushKV("height", coin.nHeight);
                    item.pushKV("coinbase", coin.IsCoinBase());
                    item.pushKV("mature", spendable);
                    outputs.push_back(item);
                }
            }
            UniValue result(UniValue::VOBJ);
            result.pushKV("bestblock", bestblock.GetHex());
            result.pushKV("height", height);
            result.pushKV("total_amount", ValueFromAmount(mature + immature));
            result.pushKV("mature_amount", ValueFromAmount(mature));
            result.pushKV("immature_amount", ValueFromAmount(immature));
            result.pushKV("count", count);
            result.pushKV("mature_count", mature_count);
            result.pushKV("truncated", count > outputs.size());
            result.pushKV("unspents", outputs);
            return result;
        }};
}
}
void RegisterTreasuryRPCCommands(CRPCTable& t)
{
    static const CRPCCommand commands[]{
        {"treasury", &treasurygetproposal},
        {"treasury", &treasuryprepare},
        {"treasury", &treasuryauthorize},
        {"treasury", &treasurycreateproposal},
        {"treasury", &treasurycreatevote},
        {"treasury", &treasurycreatespend},
        {"treasury", &treasurylistunspent},
    };
    for (const auto& c : commands) t.appendCommand(c.name, &c);
}
