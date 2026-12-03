// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#ifndef ADSCOIN_TREASURY_BLOCK_H
#define ADSCOIN_TREASURY_BLOCK_H
#include <adscoin/treasury_overlay.h>
#include <adscoin/treasury_db.h>
#include <adscoin/treasury_electorate.h>
#include <adscoin/treasury_spend.h>

namespace adscoin {
// Integration adapter only. The owner must bind the database and UTXO view
// to the same candidate parent, run ordinary transaction validation, and
// discard this object on any failure. No consensus activation here.
class TreasuryBlockContext {
    TreasuryDb& db;
    const CBlockIndex& parent;
    const uint256 genesis;
    CDeterministicMNManager& manager;
    const llmq::CQuorumBlockProcessor& processor;
    TreasuryOverlay overlay;
    bool failed{false};
    bool staged{false};

public:
    TreasuryBlockContext(TreasuryDb& database, const CBlockIndex& candidate_parent,
                         const uint256& genesis_hash, CDeterministicMNManager& mn_manager,
                         const llmq::CQuorumBlockProcessor& quorum_processor)
        : db(database), parent(candidate_parent), genesis(genesis_hash),
          manager(mn_manager), processor(quorum_processor),
          overlay([&database](const uint256& id) -> std::optional<TreasuryProposalState> {
              TreasuryProposalState value;
              if (!database.Read(id, value)) return std::nullopt;
              return value;
          }) {}
    TreasuryBlockContext(const TreasuryBlockContext&) = delete;
    TreasuryBlockContext& operator=(const TreasuryBlockContext&) = delete;

    // Called in block transaction order, before spending this tx's inputs.
    // view must include preceding validated transactions from this block.
    [[nodiscard]] bool Process(const CTransaction& tx, const CCoinsViewCache& view)
    {
        if (failed || staged || parent.nHeight < 0) return false;
        if (!db.IsAtTip(parent.GetBlockHash())) {
            failed = true;
            throw EvoDbInconsistencyError("Treasury database does not match candidate parent");
        }
        const auto height = static_cast<uint32_t>(parent.nHeight) + 1;
        bool ok = false;
        switch (tx.nType) {
        case TRANSACTION_ADSCOIN_TREASURY_PROPOSAL: {
            const auto proposal = DecodeTreasuryProposal(tx);
            if (!proposal || tx.IsCoinBase() || HasTreasuryOutput(tx)) break;
            const auto electorate = ResolveTreasuryElectorate(manager, parent, proposal->snapshot_height);
            ok = electorate && overlay.Register(genesis, *proposal, *electorate, height);
            break;
        }
        case TRANSACTION_ADSCOIN_TREASURY_VOTE: {
            const auto vote = DecodeTreasuryVote(tx);
            if (!vote || tx.IsCoinBase() || HasTreasuryOutput(tx)) break;
            const auto proposal = overlay.Read(vote->proposal_id);
            if (!proposal) break;
            const auto electorate = ResolveTreasuryElectorate(manager, parent, proposal->proposal.snapshot_height);
            ok = electorate && overlay.Vote(genesis, *vote, *electorate, height);
            break;
        }
        case TRANSACTION_ADSCOIN_TREASURY_SPEND: {
            const auto auth = DecodeTreasuryAuthorization(tx);
            if (!auth) break;
            ok = overlay.Execute(genesis, *auth, tx, height,
                [&](const TreasuryProposalState& state, const CTransaction& spend) {
                    return CheckTreasurySpend(genesis, spend, state, parent, processor, view);
                });
            break;
        }
        default:
            // Ordinary transactions are checked by existing consensus rules.
            return true;
        }
        if (!ok) failed = true;
        return ok;
    }

    // Only after all block, script, reward and UTXO validation has passed.
    // The caller owns the surrounding EvoDB commit/rollback.
    [[nodiscard]] bool Stage(const uint256& block_hash)
    {
        if (failed || staged) return false;
        staged = db.Connect(parent.GetBlockHash(), block_hash, overlay.Changes());
        if (!staged) {
            failed = true;
            throw EvoDbInconsistencyError("Unable to stage treasury block state");
        }
        return staged;
    }
};
}
#endif
