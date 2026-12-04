// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#include <adscoin/treasury_payload.h>
#include <adscoin/treasury_crypto.h>
#include <adscoin/treasury_state.h>
#include <adscoin/treasury_overlay.h>
#include <adscoin/treasury_value.h>
#include <streams.h>
#include <util/translation.h>

#include <algorithm>
#include <functional>
#include <string>

// Standalone executables linking bitcoin_util must define the translation
// function referenced by clientversion.cpp (same pattern as bitcoin-util.cpp).
const std::function<std::string(const char*)> G_TRANSLATION_FUN = nullptr;

#define CHECK(x) do { if (!(x)) return __LINE__; } while (0)
int main()
{
    using namespace adscoin;
    const uint256 genesis{1}, other_genesis{2};
    TreasuryProposal p;
    p.nonce = uint256{3};
    p.description_hash = uint256{4};
    p.snapshot_height = 60;
    p.vote_end_height = 120;
    p.expiry_height = 240;
    p.max_fee = 1000;
    p.payouts.emplace_back(COIN, CScript{} << OP_TRUE);
    CHECK(p.ValidShape());
    CHECK(p.Id(genesis) != p.Id(other_genesis));
    // Compare the bounded format against ordinary vector serialization.
    DataStream bounded, original;
    bounded << p;
    original << p.version << p.nonce << p.description_hash << p.snapshot_height
             << p.vote_end_height << p.expiry_height << p.max_fee << p.payouts;
    CHECK(std::ranges::equal(bounded, original));
    const auto decode_proposal = [&](size_t count, bool truncate, bool trailing) {
        CMutableTransaction candidate;
        candidate.nVersion = CTransaction::SPECIAL_VERSION;
        candidate.nType = TRANSACTION_ADSCOIN_TREASURY_PROPOSAL;
        DataStream wire;
        wire << p.version << p.nonce << p.description_hash << p.snapshot_height
             << p.vote_end_height << p.expiry_height << p.max_fee;
        WriteCompactSize(wire, count);
        if (!truncate && count <= TreasuryProposal::MAX_PAYOUTS) {
            for (size_t i = 0; i < count; ++i) wire << p.payouts.front();
        }
        if (trailing) wire << uint8_t{0};
        for (auto b : wire) candidate.vExtraPayload.push_back(static_cast<uint8_t>(b));
        return DecodeTreasuryProposal(CTransaction{candidate});
    };
    CHECK(decode_proposal(1, false, false).has_value());
    CHECK(decode_proposal(128, false, false).has_value());
    CHECK(!decode_proposal(0, false, false));
    CHECK(!decode_proposal(129, false, false));
    CHECK(!decode_proposal(1000000, true, false));
    CHECK(!decode_proposal(1, true, false));
    CHECK(!decode_proposal(1, false, true));
    TreasuryAuthorization a;
    a.proposal_id = p.Id(genesis);
    a.epoch_height = 120;
    a.expiry_height = 180;
    a.quorum_hash = uint256{5};
    a.fee = 100;
    DataStream stream;
    stream << a;
    CHECK(stream.size() == TreasuryAuthorization::WIRE_SIZE);
    TreasuryAuthorization decoded;
    stream >> decoded;
    CHECK(stream.empty() && decoded.proposal_id == a.proposal_id && decoded.fee == a.fee);
    CHECK(!a.ValidMetadata(120) && a.ValidMetadata(121) && a.ValidMetadata(180) && !a.ValidMetadata(181));
    CMutableTransaction m;
    m.nVersion = CTransaction::SPECIAL_VERSION;
    m.nType = TRANSACTION_ADSCOIN_TREASURY_SPEND;
    m.vin.emplace_back(COutPoint{uint256{6}, 0});
    m.vout = p.payouts;
    CHECK(MatchesTreasuryProposal(genesis, p, a, CTransaction{m}, 121));
    const auto digest = TreasuryAuthorizationHash(genesis, CTransaction{m}, a);
    CHECK(digest != TreasuryAuthorizationHash(other_genesis, CTransaction{m}, a));
    auto changed = a;
    changed.signature[0] = 1;
    CHECK(digest == TreasuryAuthorizationHash(genesis, CTransaction{m}, changed));
    changed.fee++;
    CHECK(digest != TreasuryAuthorizationHash(genesis, CTransaction{m}, changed));
    m.vout[0].nValue++;
    CHECK(digest != TreasuryAuthorizationHash(genesis, CTransaction{m}, a));
    CHECK(!MatchesTreasuryProposal(genesis, p, a, CTransaction{m}, 121));
    m.vout = p.payouts;
    m.vout.emplace_back(COIN, TreasuryScript());
    CHECK(MatchesTreasuryProposal(genesis, p, a, CTransaction{m}, 121));
    m.vin.push_back(m.vin.front());
    CHECK(!ValidTreasuryInputsShape(CTransaction{m}));
    CHECK(!TreasuryApproved(24, 24, 0));
    CHECK(!TreasuryApproved(25, 16, 0));
    CHECK(TreasuryApproved(25, 17, 8));
    CHECK(!TreasuryApproved(25, 17, 9));
    TreasuryVote v;
    v.proposal_id = a.proposal_id;
    v.voter_protx_hash = uint256{7};
    v.snapshot_hash = uint256{8};
    CHECK(v.ValidShape());
    const auto vote_hash = v.SigningHash(genesis);
    v.approve = 1;
    CHECK(vote_hash != v.SigningHash(genesis));
    v.approve = 2;
    CHECK(!v.ValidShape());
    v.approve = 1;
    std::array<uint8_t, 32> secret{};
    secret.back() = 1;
    const CBLSSecretKey key{Span<const uint8_t>{secret}};
    CHECK(key.IsValid());
    const auto pub = key.GetPublicKey();
    v.signature = key.Sign(v.SigningHash(genesis)).ToBytes(BLSScheme::Basic);
    CHECK(VerifyTreasuryVoteSignature(genesis, v, pub));
    CHECK(!VerifyTreasuryVoteSignature(other_genesis, v, pub));
    v.approve = 0;
    CHECK(!VerifyTreasuryVoteSignature(genesis, v, pub));
    v.approve = 1;
    m.vin.resize(1);
    m.vout = p.payouts;
    a.signature = key.Sign(TreasuryQuorumSigningHash(genesis, CTransaction{m}, a)).ToBytes(BLSScheme::Basic);
    CHECK(VerifyTreasuryAuthorizationSignature(genesis, CTransaction{m}, a, 121, pub));
    CHECK(!VerifyTreasuryAuthorizationSignature(genesis, CTransaction{m}, a, 181, pub));
    m.vout[0].nValue++;
    CHECK(!VerifyTreasuryAuthorizationSignature(genesis, CTransaction{m}, a, 121, pub));
    DataStream vote_stream;
    vote_stream << v;
    m.nType = TRANSACTION_ADSCOIN_TREASURY_VOTE;
    m.vExtraPayload.clear();
    for (auto b : vote_stream) m.vExtraPayload.push_back(static_cast<uint8_t>(b));
    CHECK(DecodeTreasuryVote(CTransaction{m}).has_value());
    CHECK(!DecodeTreasuryAuthorization(CTransaction{m}).has_value());
    m.vExtraPayload.push_back(0);
    CHECK(!DecodeTreasuryVote(CTransaction{m}).has_value());
    m.vExtraPayload.resize(1);
    CHECK(!DecodeTreasuryVote(CTransaction{m}).has_value());
    TreasuryState governance;
    TreasuryElectorate electorate;
    electorate.height = p.snapshot_height;
    electorate.block_hash = v.snapshot_hash;
    // Synthetic distinct voter IDs; this tests state transitions, not
    // production key uniqueness or the on-chain electorate resolver.
    for (uint8_t i = 1; i <= 25; ++i) electorate.operators.emplace(uint256{i}, pub);
    CHECK(!governance.Register(genesis, p, electorate, 60));
    const auto registration = governance.Register(genesis, p, electorate, 61);
    CHECK(registration);
    CHECK(!governance.Register(genesis, p, electorate, 62));
    std::vector<TreasuryUndo> vote_undos;
    for (uint8_t i = 1; i <= 17; ++i) {
        v.voter_protx_hash = uint256{i};
        v.approve = 1;
        v.signature = key.Sign(v.SigningHash(genesis)).ToBytes(BLSScheme::Basic);
        CHECK(!governance.Vote(genesis, v, electorate, 121));
        auto vote_undo = governance.Vote(genesis, v, electorate, 100);
        CHECK(vote_undo);
        vote_undos.push_back(*vote_undo);
        CHECK(!governance.Vote(genesis, v, electorate, 101));
    }
    CHECK(governance.Find(a.proposal_id));
    CHECK(!governance.Find(a.proposal_id)->Approved(120));
    CHECK(governance.Find(a.proposal_id)->Approved(121));
    governance.Undo(vote_undos.back());
    CHECK(!governance.Find(a.proposal_id)->Approved(121));
    auto restored = governance.Vote(genesis, v, electorate, 100);
    CHECK(restored);
    vote_undos.back() = *restored;
    m.nType = TRANSACTION_ADSCOIN_TREASURY_SPEND;
    m.vExtraPayload.clear();
    m.vout = p.payouts;
    // This method assumes separate UTXO and committed quorum checks have passed.
    const auto execution = governance.RecordVerifiedExecution(genesis, a, CTransaction{m}, 121);
    CHECK(execution);
    CHECK(!governance.RecordVerifiedExecution(genesis, a, CTransaction{m}, 122));
    CHECK(governance.Find(a.proposal_id)->executed_height == 121);
    DataStream state_stream;
    state_stream << *governance.Find(a.proposal_id);
    TreasuryProposalState loaded;
    state_stream >> loaded;
    CHECK(state_stream.empty() && loaded.executed_height == 121 && loaded.votes.size() == 17);
    governance.Undo(*execution);
    CHECK(governance.Find(a.proposal_id)->Approved(121));
    for (auto it = vote_undos.rbegin(); it != vote_undos.rend(); ++it) governance.Undo(*it);
    CHECK(governance.Find(a.proposal_id)->votes.empty());
    governance.Undo(*registration);
    CHECK(!governance.Find(a.proposal_id));
    // Value conservation uses coin facts, never amounts supplied by the spender.
    const CTransaction spend{m};
    const auto good_coin = [&](const COutPoint&) -> std::optional<TreasuryCoinFacts> {
        return TreasuryCoinFacts{CTxOut{COIN + a.fee, TreasuryScript()}, 1, true};
    };
    CHECK(CheckTreasuryValue(spend, a, 121, good_coin));
    const auto immature = [&](const COutPoint&) -> std::optional<TreasuryCoinFacts> {
        return TreasuryCoinFacts{CTxOut{COIN + a.fee, TreasuryScript()}, 22, true};
    };
    CHECK(!CheckTreasuryValue(spend, a, 121, immature));
    const auto ordinary = [&](const COutPoint&) -> std::optional<TreasuryCoinFacts> {
        return TreasuryCoinFacts{CTxOut{COIN + a.fee, CScript{} << OP_TRUE}, 1, true};
    };
    CHECK(!CheckTreasuryValue(spend, a, 121, ordinary));
    CHECK(!CheckTreasuryValue(spend, a, 121, [](const COutPoint&) -> std::optional<TreasuryCoinFacts> {
        return std::nullopt;
    }));
    auto bad_fee = a;
    ++bad_fee.fee;
    CHECK(!CheckTreasuryValue(spend, bad_fee, 121, good_coin));
    m.vout[0].nValue++;
    CHECK(!CheckTreasuryValue(CTransaction{m}, a, 121, good_coin));
    m.vout = p.payouts;
    m.vin.push_back(m.vin.front());
    CHECK(!CheckTreasuryValue(CTransaction{m}, a, 121, good_coin));
    TreasuryOverlay overlay([](const uint256&) -> std::optional<TreasuryProposalState> {
        return std::nullopt;
    });
    CHECK(overlay.Register(genesis, p, electorate, 61));
    CHECK(!overlay.Register(genesis, p, electorate, 62));
    for (uint8_t i = 1; i <= 17; ++i) {
        v.voter_protx_hash = uint256{i};
        v.approve = 1;
        v.signature = key.Sign(v.SigningHash(genesis)).ToBytes(BLSScheme::Basic);
        CHECK(overlay.Vote(genesis, v, electorate, 100));
        CHECK(!overlay.Vote(genesis, v, electorate, 100));
    }
    CHECK(overlay.Changes().size() == 1);
    CHECK(overlay.Read(a.proposal_id)->Approved(121));
    m.vin.resize(1);
    m.vout = p.payouts;
    const CTransaction overlay_spend{m};
    CHECK(!overlay.Execute(genesis, a, overlay_spend, 121,
        [](const TreasuryProposalState&, const CTransaction&) { return false; }));
    CHECK(overlay.Read(a.proposal_id)->executed_height == 0);
    // Stub successful external verification only for transition testing.
    CHECK(overlay.Execute(genesis, a, overlay_spend, 121,
        [](const TreasuryProposalState&, const CTransaction&) { return true; }));
    CHECK(!overlay.Execute(genesis, a, overlay_spend, 121,
        [](const TreasuryProposalState&, const CTransaction&) { return true; }));
    CHECK(overlay.Changes().at(a.proposal_id).executed_height == 121);
    TreasuryOverlay next([&](const uint256& id) { return overlay.Read(id); });
    CHECK(next.Read(a.proposal_id)->executed_height == 121);
    CHECK(next.Changes().empty());
    m.nType = TRANSACTION_ADSCOIN_TREASURY_SPEND;
    CHECK(ViolatesClosedTreasuryGate(CTransaction{m}));
    m.nType = TRANSACTION_ADSCOIN_TREASURY_PROPOSAL;
    CHECK(ViolatesClosedTreasuryGate(CTransaction{m}));
    m.nType = TRANSACTION_ADSCOIN_TREASURY_VOTE;
    CHECK(ViolatesClosedTreasuryGate(CTransaction{m}));
    m.nType = TRANSACTION_NORMAL;
    m.vExtraPayload.clear();
    CHECK(!ViolatesClosedTreasuryGate(CTransaction{m}));
    m.vout.emplace_back(COIN, TreasuryScript());
    CHECK(ViolatesClosedTreasuryGate(CTransaction{m}));
    Consensus::Params policy{};
    CHECK(!TreasuryScheduledAt(1, policy));
    CHECK(!TreasuryScheduledAt(std::numeric_limits<int>::max(), policy));
    policy.adscoinTreasuryHeight = 100;
    CHECK(!TreasuryScheduledAt(0, policy));
    CHECK(!TreasuryScheduledAt(99, policy));
    CHECK(TreasuryScheduledAt(100, policy));
    CHECK(TreasuryScheduledAt(101, policy));
    policy.adscoinTreasuryHeight = 0;
    CHECK(!TreasuryScheduledAt(1, policy));
    CHECK(TreasuryIssuance(1) == 0);
    return 0;
}
