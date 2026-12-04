// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#ifndef ADSCOIN_AD_AUCTION_DB_H
#define ADSCOIN_AD_AUCTION_DB_H
#include <adscoin/ad_rtb.h>
#include <evo/evodb.h>

namespace adscoin {
struct AdAwardRecord {
    AdAuctionAward award;
    uint32_t recorded_height{0};
    SERIALIZE_METHODS(AdAwardRecord, obj) {
        READWRITE(obj.award, obj.recorded_height);
    }
    [[nodiscard]] bool ValidShape() const {
        return award.ValidShape() && recorded_height > award.anchor_height;
    }
};
struct AdAwardUndo {
    uint256 parent;
    uint32_t height{0};
    std::vector<uint256> ids;
    SERIALIZE_METHODS(AdAwardUndo, obj) { READWRITE(obj.parent, obj.height, obj.ids); }
};

class AdAwardDb {
    CEvoDB& db;
    const uint256 genesis;
    static auto Key(const uint256& id) {
        return std::make_pair(std::string{"ads_ad_award_v1"}, id);
    }
    static auto OpportunityKey(const uint256& id) {
        return std::make_pair(std::string{"ads_ad_opportunity_v1"}, id);
    }
    static auto UndoKey(const uint256& block) {
        return std::make_pair(std::string{"ads_ad_award_undo_v1"}, block);
    }
    static std::string TipKey() { return "ads_ad_award_tip_v1"; }
public:
    AdAwardDb(CEvoDB& database, const uint256& chain_genesis)
        : db(database), genesis(chain_genesis) {}
    [[nodiscard]] bool IsAtTip(const uint256& parent) const {
        uint256 tip;
        return !parent.IsNull() && db.Read(TipKey(), tip) && tip == parent;
    }
    [[nodiscard]] std::optional<AdAwardRecord> Read(const uint256& id) const {
        AdAwardRecord record;
        if (!db.Read(Key(id), record)) {
            if (db.Exists(Key(id))) throw EvoDbInconsistencyError("Unreadable advertising award");
            return std::nullopt;
        }
        uint256 indexed;
        if (!record.ValidShape() || record.award.Id(genesis) != id ||
            !db.Read(OpportunityKey(record.award.opportunity), indexed) || indexed != id)
            throw EvoDbInconsistencyError("Invalid advertising award index");
        return record;
    }
    // Read the existing per-block award index, including after restart.
    // This is a read-only local discovery API, not a new consensus index.
    [[nodiscard]] std::vector<uint256> AwardsInBlock(const uint256& block, uint32_t height) const {
        AdAwardUndo undo;
        if (!db.Read(UndoKey(block), undo) || undo.height != height)
            throw EvoDbInconsistencyError("Unreadable advertising award block index");
        return undo.ids;
    }
    [[nodiscard]] std::optional<AdAwardRecord> ReadOpportunity(const uint256& opportunity) const {
        uint256 id;
        const auto key = OpportunityKey(opportunity);
        if (!db.Read(key, id)) {
            if (db.Exists(key)) throw EvoDbInconsistencyError("Unreadable advertising opportunity");
            return std::nullopt;
        }
        const auto record = Read(id);
        if (!record || record->award.opportunity != opportunity)
            throw EvoDbInconsistencyError("Invalid advertising opportunity index");
        return record;
    }
    [[nodiscard]] bool OpportunityUsed(const uint256& opportunity) const {
        return ReadOpportunity(opportunity).has_value();
    }
    [[nodiscard]] bool Initialize(const uint256& parent) {
        if (genesis.IsNull() || parent.IsNull() || !db.HasActiveTransaction() ||
            db.Exists(TipKey())) return false;
        db.Write(TipKey(), parent);
        return true;
    }
    // Records must already have passed RTB and award authentication.
    // Caller owns the enclosing EvoDB transaction and chain lock.
    [[nodiscard]] bool Connect(const uint256& parent, const uint256& block,
        uint32_t height, const std::map<uint256, AdAwardRecord>& changes) {
        if (!db.HasActiveTransaction() || !IsAtTip(parent) || block.IsNull() ||
            block == parent || height == 0 || db.Exists(UndoKey(block))) return false;
        AdAwardUndo undo{parent, height, {}};
        std::set<uint256> opportunities;
        for (const auto& [id, record] : changes) {
            if (id.IsNull() || !record.ValidShape() || record.recorded_height != height ||
                record.award.Id(genesis) != id || Read(id) ||
                OpportunityUsed(record.award.opportunity) ||
                !opportunities.insert(record.award.opportunity).second) return false;
            undo.ids.push_back(id);
        }
        for (const auto& [id, record] : changes) {
            db.Write(Key(id), record);
            db.Write(OpportunityKey(record.award.opportunity), id);
        }
        db.Write(UndoKey(block), undo);
        db.Write(TipKey(), block);
        return true;
    }
    [[nodiscard]] bool Disconnect(const uint256& block, const uint256& parent,
        uint32_t height, bool first_block = false) {
        AdAwardUndo undo;
        if (!db.HasActiveTransaction() || !IsAtTip(block) || parent.IsNull() ||
            block == parent || height == 0 || !db.Read(UndoKey(block), undo) ||
            undo.parent != parent || undo.height != height) return false;
        std::map<uint256, AdAwardRecord> records;
        for (const auto& id : undo.ids) {
            const auto record = Read(id);
            if (id.IsNull() || !record || record->recorded_height != height ||
                !records.emplace(id, *record).second) return false;
        }
        for (const auto& [id, record] : records) {
            db.Erase(OpportunityKey(record.award.opportunity));
            db.Erase(Key(id));
        }
        db.Erase(UndoKey(block));
        if (first_block) db.Erase(TipKey());
        else db.Write(TipKey(), parent);
        return true;
    }
};

class AdAwardOverlay {
    const AdAwardDb& db;
    const uint256 genesis, parent;
    std::map<uint256, AdAwardRecord> pending;
    std::set<uint256> opportunities;
    void CheckParent() const {
        if (!db.IsAtTip(parent)) throw EvoDbInconsistencyError("Advertising award parent mismatch");
    }
public:
    AdAwardOverlay(const AdAwardDb& database, const uint256& chain_genesis,
        const uint256& candidate_parent) : db(database), genesis(chain_genesis), parent(candidate_parent) {}
    [[nodiscard]] std::optional<AdAwardRecord> Read(const uint256& id) const {
        CheckParent();
        const auto it = pending.find(id);
        return it == pending.end() ? db.Read(id) : std::optional<AdAwardRecord>{it->second};
    }
    template <typename CampaignReader, typename OpportunityPolicy, typename BidPolicy, typename AwardPolicy>
    [[nodiscard]] bool Stage(const AdOpportunity& request, const std::vector<AdBid>& bids,
        const AdAuctionAward& award, const AdAwardContext& context,
        const std::map<uint256, AdNodeState>& snapshot, uint32_t height, uint32_t max_bids,
        CampaignReader&& read_campaign, OpportunityPolicy&& allow_request,
        BidPolicy&& allow_bid, AwardPolicy&& allow_award) {
        CheckParent();
        if (genesis.IsNull() || height <= award.anchor_height) return false;
        const auto winner = SelectAdWinningBid(genesis, request, bids, max_bids,
            read_campaign, allow_request, allow_bid);
        if (!winner || !MatchAdWinningAward(genesis, request, *winner, award)) return false;
        const auto campaign = read_campaign(winner->campaign_id);
        if (!campaign || !VerifyAdAuctionAward(genesis, award, *campaign, context,
            snapshot, allow_award)) return false;
        const auto id = award.Id(genesis);
        if (id.IsNull() || Read(id) || opportunities.count(award.opportunity) ||
            db.OpportunityUsed(award.opportunity)) return false;
        pending.emplace(id, AdAwardRecord{award, height});
        opportunities.insert(award.opportunity);
        return true;
    }
    [[nodiscard]] const std::map<uint256, AdAwardRecord>& Changes() const { return pending; }
};
}
#endif
