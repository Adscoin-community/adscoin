// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#ifndef ADSCOIN_AD_CHAIN_STATE_H
#define ADSCOIN_AD_CHAIN_STATE_H
#include <adscoin/ad_market_block.h>
#include <adscoin/ad_node_db.h>
#include <chain.h>
#include <memory>

namespace adscoin {
// All six stores share one EvoDB and its block transaction. The chainstate
// owner must derive activation from consensus and roll back on any failure.
class AdChainState {
    CEvoDB& db;
    const uint256 genesis;
    AdCampaignDb campaigns;
    AdNodeDb nodes;
    AdAwardDb awards;
    AdClaimDb claims;
    AdReservationDb reservations;
    AdDisputeDb disputes;
    AdDelegationDb delegations;
public:
    AdChainState(CEvoDB& database, const uint256& chain_genesis)
        : db(database), genesis(chain_genesis), campaigns(db, genesis),
          nodes(db, genesis), awards(db, genesis), claims(db),
          reservations(db, genesis), disputes(db, genesis), delegations(db, genesis) {}
    [[nodiscard]] bool IsAtTip(const uint256& tip) const {
        return campaigns.IsAtTip(tip) && nodes.IsAtTip(tip) &&
            awards.IsAtTip(tip) && claims.IsAtTip(tip) &&
            reservations.IsAtTip(tip) && disputes.IsAtTip(tip) && delegations.IsAtTip(tip);
    }
    // Invoke only at the first activated block, not as recovery from a
    // missing database at an arbitrary height.
    [[nodiscard]] bool Initialize(const CBlockIndex& parent) {
        if (!db.HasActiveTransaction() || genesis.IsNull() || parent.nHeight < 0)
            return false;
        const auto tip = parent.GetBlockHash();
        return campaigns.Initialize(tip) && nodes.Initialize(tip) &&
            awards.Initialize(tip) && claims.Initialize(tip) &&
            reservations.Initialize(tip) && disputes.Initialize(tip) && delegations.Initialize(tip);
    }

    class Candidate {
        AdChainState& owner;
        const CBlockIndex& parent;
        const uint32_t height;
        AdMarketBlock market;
        AdNodeOverlay node_overlay;
        bool speculative{false};
        bool finished{false};
        bool failed{false};
        friend class AdChainState;
        Candidate(AdChainState& state, const CBlockIndex& p)
            : owner(state), parent(p), height(static_cast<uint32_t>(p.nHeight) + 1),
              market(state.genesis, p.GetBlockHash(), height, state.campaigns,
                  state.awards, state.claims, state.reservations, state.disputes, &state.delegations),
              node_overlay(state.genesis, [&state](const uint256& id) {
                  return state.nodes.Read(id);
              }) {}
        Candidate(const Candidate& source)
            : owner(source.owner), parent(source.parent), height(source.height),
              market(source.market), node_overlay(source.node_overlay),
              speculative(true), finished(source.finished), failed(source.failed) {}
    public:
        // The owner must outlive every fork. Speculative forks cannot stage.
        [[nodiscard]] std::unique_ptr<Candidate> Fork() const {
            if (finished || failed) return nullptr;
            return std::unique_ptr<Candidate>(new Candidate(*this));
        }
        Candidate& operator=(const Candidate&) = delete;
        // The owner processes transactions in block order against a UTXO
        // view containing preceding transactions but not the current spend.
        [[nodiscard]] AdMarketBlock& Market() { return market; }
        [[nodiscard]] AdNodeOverlay& Nodes() { return node_overlay; }
        [[nodiscard]] uint32_t Height() const { return height; }
        [[nodiscard]] const CBlockIndex& Parent() const { return parent; }
        [[nodiscard]] std::optional<AdQuorum> Quorum(uint32_t anchor_height,
            const uint256& anchor, const uint256& assignment,
            uint32_t min_age, uint32_t max_depth) const {
            if (finished || failed) return std::nullopt;
            return ResolveAdQuorum(owner.nodes, owner.genesis, parent, anchor_height,
                                   anchor, assignment, min_age, max_depth);
        }
        [[nodiscard]] std::optional<std::map<uint256, AdNodeState>> Snapshot(
            uint32_t anchor_height, const uint256& anchor, uint32_t max_depth) const {
            if (finished || failed || anchor_height == 0 ||
                anchor_height > static_cast<uint32_t>(parent.nHeight)) return std::nullopt;
            const auto* ancestor = parent.GetAncestor(static_cast<int>(anchor_height));
            if (!ancestor || ancestor->GetBlockHash() != anchor) return std::nullopt;
            return owner.nodes.ReadAt(parent, anchor_height, max_depth);
        }
        // Staging is not commit. The chainstate owner commits only after
        // ordinary inputs, scripts and every other block rule succeed.
        [[nodiscard]] bool Stage(const CBlockIndex& block) {
            if (speculative || finished || failed || !owner.db.HasActiveTransaction() ||
                block.pprev != &parent || block.nHeight < 0 ||
                static_cast<uint32_t>(block.nHeight) != height ||
                !owner.IsAtTip(parent.GetBlockHash())) return false;
            failed = true;
            const auto hash = block.GetBlockHash();
            if (!market.Stage(hash) ||
                !owner.nodes.Connect(parent.GetBlockHash(), hash, node_overlay.Changes()))
                return false;
            finished = true;
            failed = false;
            return true;
        }
    };
    [[nodiscard]] std::unique_ptr<Candidate> Begin(const CBlockIndex& parent) {
        if (parent.nHeight < 0 || !IsAtTip(parent.GetBlockHash()))
            throw EvoDbInconsistencyError("Advertising chainstate parent mismatch");
        return std::unique_ptr<Candidate>(new Candidate(*this, parent));
    }
    [[nodiscard]] bool Disconnect(const CBlockIndex& block, bool first_block) {
        if (!db.HasActiveTransaction() || !block.pprev || block.nHeight <= 0 ||
            !IsAtTip(block.GetBlockHash())) return false;
        const auto hash = block.GetBlockHash();
        const auto parent = block.pprev->GetBlockHash();
        const auto height = static_cast<uint32_t>(block.nHeight);
        // Reverse staging order; failure requires enclosing rollback.
        return nodes.Disconnect(hash, parent, first_block) &&
            delegations.Disconnect(hash, parent, height, first_block) &&
            disputes.Disconnect(hash, parent, height, first_block) &&
            reservations.Disconnect(hash, parent, height, first_block) &&
            claims.Disconnect(hash, parent, height, first_block) &&
            awards.Disconnect(hash, parent, height, first_block) &&
            campaigns.Disconnect(hash, parent, first_block);
    }
};
}
#endif
