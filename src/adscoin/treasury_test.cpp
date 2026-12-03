// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#include <adscoin/treasury_governance.h>
#include <streams.h>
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
    CHECK(TreasuryIssuance(1) == 0);
    return 0;
}
