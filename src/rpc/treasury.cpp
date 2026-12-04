// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#include <adscoin/treasury_db.h>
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
                result.pushKV("signinghash", adscoin::TreasuryAuthorizationHash(genesis, prepared, *a).GetHex());
            } else {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid treasury payload");
            }
            result.pushKV("hex", EncodeHexTx(prepared));
            return result;
        }};
}
}
void RegisterTreasuryRPCCommands(CRPCTable& t)
{
    static const CRPCCommand commands[]{
        {"treasury", &treasurygetproposal},
        {"treasury", &treasuryprepare},
    };
    for (const auto& c : commands) t.appendCommand(c.name, &c);
}
