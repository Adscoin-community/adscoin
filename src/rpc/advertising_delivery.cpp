// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#include <adscoin/ad_delivery_service.h>
#include <adscoin/ad_delivery_signer.h>
#include <adscoin/ad_creative_store.h>
#include <adscoin/ad_auction_db.h>
#include <adscoin/ad_dispute_db.h>
#include <adscoin/ad_delegation_db.h>
#include <adscoin/ad_dispute_crypto.h>
#include <adscoin/ad_reservation_db.h>
#include <adscoin/ad_claim_db.h>
#include <adscoin/ad_poad_proposal.h>
#include <chainparams.h>
#include <common/args.h>
#include <evo/evochainstate.h>
#include <hash.h>
#include <net_processing.h>
#include <node/context.h>
#include <random.h>
#include <rpc/server.h>
#include <rpc/server_util.h>
#include <rpc/util.h>
#include <streams.h>
#include <util/fs_helpers.h>
#include <util/strencodings.h>
#include <util/time.h>
#include <validation.h>
#include <univalue.h>
#include <algorithm>
#include <chrono>
#include <map>

RPCHelpMan putadvertisingcreative()
{
    return RPCHelpMan{"putadvertisingcreative",
        "Store raw advertising creative bytes locally and return their content commitment.",
        {{"data", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Raw creative bytes, at most 1 MiB"}},
        RPCResult{RPCResult::Type::STR_HEX, "", "Creative hash for campaign registration"},
        RPCExamples{""},
        [&](const RPCHelpMan&, const JSONRPCRequest& request) -> UniValue {
            const auto hex = request.params[0].get_str();
            if (hex.empty() || hex.size() > 2 * adscoin::AdCreativeStore::MAX_BYTES || hex.size() % 2)
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid creative length");
            const auto bytes = TryParseHex<unsigned char>(hex);
            if (!bytes) throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid creative hex");
            adscoin::AdCreativeStore store(gArgs.GetDataDirNet());
            const auto hash = adscoin::AdCreativeStore::Digest(*bytes);
            if (!store.Read(hash) && !store.Put(hash, *bytes))
                throw JSONRPCError(RPC_MISC_ERROR, "Creative storage unavailable or full");
            return hash.GetHex();
        },
    };
}

RPCHelpMan fetchadvertisingcreative()
{
    return RPCHelpMan{"fetchadvertisingcreative",
        "Request a missing creative from connected advertising peers. Poll getadvertisingcreative for verified data.",
        {{"creative", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Creative hash"}},
        RPCResult{RPCResult::Type::OBJ, "", "", {
            {RPCResult::Type::BOOL, "available", "Verified local content exists"},
            {RPCResult::Type::BOOL, "requested", "Request queued or already pending"},
        }},
        RPCExamples{""},
        [&](const RPCHelpMan&, const JSONRPCRequest& request) -> UniValue {
            const auto hash = ParseHashV(request.params[0], "creative");
            const auto* node = &EnsureAnyNodeContext(request.context);
            const bool available = adscoin::AdCreativeStore(gArgs.GetDataDirNet()).Read(hash).has_value();
            const bool requested = !available && node && node->peerman &&
                node->peerman->RequestAdvertisingCreative(hash);
            UniValue result{UniValue::VOBJ};
            result.pushKV("available", available);
            result.pushKV("requested", requested);
            return result;
        },
    };
}

RPCHelpMan getadvertisingcreative()
{
    return RPCHelpMan{"getadvertisingcreative",
        "Retrieve a locally stored creative by its content hash, verifying the bytes before returning them.",
        {{"creative", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Creative hash"}},
        RPCResult{RPCResult::Type::STR_HEX, "", "Verified creative bytes"},
        RPCExamples{""},
        [&](const RPCHelpMan&, const JSONRPCRequest& request) -> UniValue {
            const auto hash = ParseHashV(request.params[0], "creative");
            const adscoin::AdCreativeStore store(gArgs.GetDataDirNet());
            const auto bytes = store.Read(hash);
            if (!bytes) throw JSONRPCError(RPC_MISC_ERROR, "Creative missing or corrupt");
            return HexStr(*bytes);
        },
    };
}

// The existing content transport is public to advertising peers. Only
// explicitly public evidence may enter it; private evidence belongs outside
// the creative store. Resolve the digest from confirmed state, not RPC input.
namespace {
uint256 ConfirmedDisputeEvidence(const node::NodeContext& node, const uint256& award)
{
    LOCK(cs_main);
    if (!node.chainman || node.chainman->IsInitialBlockDownload())
        throw JSONRPCError(RPC_MISC_ERROR, "Advertising chainstate unavailable");
    const auto* tip = node.chainman->ActiveChain().Tip();
    auto* evo = node.chainman->ActiveEvoIfLoaded();
    const auto& params = Params().GetConsensus();
    if (!tip || !evo || !evo->evodb ||
        !adscoin::AdvertisingScheduledAt(tip->nHeight, params))
        throw JSONRPCError(RPC_MISC_ERROR, "Advertising chainstate unavailable");
    adscoin::AdAwardDb awards(*evo->evodb, params.hashGenesisBlock);
    adscoin::AdDisputeDb disputes(*evo->evodb, params.hashGenesisBlock);
    const auto block = tip->GetBlockHash();
    if (!awards.IsAtTip(block) || !disputes.IsAtTip(block))
        throw JSONRPCError(RPC_MISC_ERROR, "Dispute databases unavailable");
    const auto record = awards.Read(award);
    const auto dispute = disputes.ReadRecord(block, award);
    if (!record || !dispute || dispute->opening.award_id != award ||
        dispute->opening.award_commitment != record->award.Commitment(params.hashGenesisBlock) ||
        dispute->campaign != record->award.campaign_id)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "No matching confirmed dispute");
    return dispute->opening.evidence;
}
}

RPCHelpMan encryptadvertisingdisputeevidence()
{
    return RPCHelpMan{"encryptadvertisingdisputeevidence",
        "Encrypt confirmed evidence separately for each of the five authenticated dispute verifiers. Only ciphertext enters the public content store.",
        {{"award", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Award ID"},
         {"data", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Evidence bytes"}},
        RPCResult{RPCResult::Type::ARR, "", "", {{RPCResult::Type::OBJ, "", "", {
            {RPCResult::Type::STR_HEX, "node", "Recipient verifier"},
            {RPCResult::Type::STR_HEX, "content", "Encrypted content hash"}
        }}}},
        RPCExamples{""},
        [&](const RPCHelpMan&, const JSONRPCRequest& request) -> UniValue {
            const auto award = ParseHashV(request.params[0], "award");
            const auto& hex = request.params[1].get_str();
            if (hex.empty() || hex.size() > 2 * adscoin::AdPrivateEvidence::MAX_PLAIN || hex.size() % 2)
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid evidence length");
            const auto bytes = TryParseHex<unsigned char>(hex);
            const auto& node = EnsureAnyNodeContext(request.context);
            const auto evidence = ConfirmedDisputeEvidence(node, award);
            if (!bytes || adscoin::PrivateEvidenceDigest(*bytes) != evidence || !node.peerman)
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Evidence or peer manager unavailable");
            const auto keys = node.peerman->GetAdvertisingDisputeKeys(award);
            if (keys.size() != adscoin::AD_QUORUM_SIZE)
                throw JSONRPCError(RPC_MISC_ERROR, "All five authenticated recipient keys required");
            const auto genesis = Params().GetConsensus().hashGenesisBlock;
            std::vector<std::pair<uint256, std::vector<uint8_t>>> packets;
            for (const auto& raw : keys) {
                DataStream input{Span<const uint8_t>{raw}};
                adscoin::AdDisputeEncryptionKey key;
                input >> key;
                adscoin::AdPrivateEvidence packet;
                if (!input.empty() || key.award != award ||
                    !adscoin::EncryptPrivateEvidence(genesis, key, evidence, *bytes, packet))
                    throw JSONRPCError(RPC_MISC_ERROR, "Recipient encryption failed");
                DataStream wire{};
                wire << packet;
                packets.emplace_back(key.slot.node_id,
                    std::vector<uint8_t>(UCharCast(wire.data()), UCharCast(wire.data()) + wire.size()));
            }
            if (ConfirmedDisputeEvidence(node, award) != evidence ||
                node.peerman->GetAdvertisingDisputeKeys(award) != keys)
                throw JSONRPCError(RPC_MISC_ERROR, "Dispute assignment changed; retry");
            adscoin::AdCreativeStore store(gArgs.GetDataDirNet());
            UniValue result{UniValue::VARR};
            for (const auto& [recipient, raw] : packets) {
                const auto hash = adscoin::AdCreativeStore::Digest(raw);
                if (!store.Put(hash, raw, /*cache=*/false, /*evidence=*/true)) throw JSONRPCError(RPC_MISC_ERROR, "Encrypted evidence storage full");
                UniValue item{UniValue::VOBJ};
                item.pushKV("node", recipient.GetHex());
                item.pushKV("content", hash.GetHex());
                result.push_back(item);
            }
            return result;
        },
    };
}

RPCHelpMan putadvertisingdisputeevidence()
{
    return RPCHelpMan{"putadvertisingdisputeevidence",
        "Publish explicitly public dispute evidence into the existing content-addressed P2P store. Any advertising peer knowing its hash can retrieve it. Never upload personal or confidential data.",
        {
            {"award", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Award ID with confirmed dispute"},
            {"data", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Public evidence bytes, at most 1 MiB"},
            {"public", RPCArg::Type::BOOL, RPCArg::Optional::NO, "Explicit authorization for public peer retrieval"},
        },
        RPCResult{RPCResult::Type::STR_HEX, "", "Verified evidence hash"},
        RPCExamples{""},
        [&](const RPCHelpMan&, const JSONRPCRequest& request) -> UniValue {
            if (!request.params[2].get_bool())
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Public evidence authorization required");
            const auto award = ParseHashV(request.params[0], "award");
            const auto& hex = request.params[1].get_str();
            if (hex.empty() || hex.size() > 2 * adscoin::AdCreativeStore::MAX_BYTES || hex.size() % 2)
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid evidence length");
            const auto bytes = TryParseHex<unsigned char>(hex);
            if (!bytes) throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid evidence encoding");
            const auto& node = EnsureAnyNodeContext(request.context);
            const auto hash = ConfirmedDisputeEvidence(node, award);
            if (adscoin::AdCreativeStore::Digest(*bytes) != hash)
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Evidence does not match confirmed commitment");
            adscoin::AdCreativeStore store(gArgs.GetDataDirNet());
            if (!store.Put(hash, *bytes))
                throw JSONRPCError(RPC_MISC_ERROR, "Evidence storage unavailable or full");
            return hash.GetHex();
        },
    };
}

RPCHelpMan fetchadvertisingdisputeevidence()
{
    return RPCHelpMan{"fetchadvertisingdisputeevidence",
        "Retrieve or request public evidence matching the confirmed dispute commitment. Hash verification does not establish the truth of the evidence.",
        {
            {"award", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Award ID with confirmed dispute"},
        },
        RPCResult{RPCResult::Type::OBJ, "", "", {
            {RPCResult::Type::STR_HEX, "evidence", "Confirmed evidence commitment"},
            {RPCResult::Type::BOOL, "available", "Verified bytes available"},
            {RPCResult::Type::BOOL, "requested", "P2P request queued"},
            {RPCResult::Type::STR, "data", "Verified evidence hex, or empty if unavailable"},
        }},
        RPCExamples{""},
        [&](const RPCHelpMan&, const JSONRPCRequest& request) -> UniValue {
            const auto award = ParseHashV(request.params[0], "award");
            const auto& node = EnsureAnyNodeContext(request.context);
            const auto hash = ConfirmedDisputeEvidence(node, award);
            const auto bytes = adscoin::AdCreativeStore(gArgs.GetDataDirNet()).Read(hash);
            const bool requested = !bytes && node.peerman && node.peerman->RequestAdvertisingCreative(hash);
            if (ConfirmedDisputeEvidence(node, award) != hash)
                throw JSONRPCError(RPC_MISC_ERROR, "Dispute evidence commitment changed; retry");
            UniValue result{UniValue::VOBJ};
            result.pushKV("evidence", hash.GetHex());
            result.pushKV("available", bytes.has_value());
            result.pushKV("requested", requested);
            result.pushKV("data", bytes ? HexStr(*bytes) : "");
            return result;
        },
    };
}

// Resolve the opportunity against the confirmed chain both before and after
// disk/network work. Merely reading bytes is never a billable delivery event.
namespace {
struct AdDeliverySession {
    adscoin::AdDeliveryEvent event;
    uint160 publisher_key;
    adscoin::AdDeliveryKey delivery_key;
    uint64_t expires{0};
    bool submitting{false};
    bool accepted{false};
    SERIALIZE_METHODS(AdDeliverySession, obj) {
        // submitting is process-local; never persist a busy latch.
        READWRITE(obj.event, obj.publisher_key, obj.delivery_key, obj.expires, obj.accepted);
    }
};
Mutex g_ad_session_mutex;
std::map<uint256, AdDeliverySession> g_ad_sessions GUARDED_BY(g_ad_session_mutex);
std::map<uint256, uint256> g_ad_session_claims GUARDED_BY(g_ad_session_mutex);

// A bounded, checksummed, network-specific snapshot. All callers own the
// session mutex; failure leaves the service closed rather than resetting it.
bool g_ad_sessions_loaded GUARDED_BY(g_ad_session_mutex){false};
bool g_ad_sessions_healthy GUARDED_BY(g_ad_session_mutex){false};

bool SaveAdSessions(const uint256& genesis) EXCLUSIVE_LOCKS_REQUIRED(g_ad_session_mutex)
{
    const auto dir = gArgs.GetDataDirNet();
    const auto path = dir / "adsessions.dat";
    const auto temp = dir / fs::u8path(strprintf("adsessions.%016x.tmp", GetRand<uint64_t>()));
    AutoFile file{fsbridge::fopen(temp, "wb")};
    if (file.IsNull()) return false;
    bool written{false};
    try {
        HashedSourceWriter writer{file};
        writer << uint8_t{1} << genesis << static_cast<uint32_t>(g_ad_sessions.size());
        for (const auto& [token, session] : g_ad_sessions) writer << token << session;
        file << writer.GetHash();
        written = FileCommit(file.Get());
    } catch (const std::exception&) {}
    const bool closed = file.fclose() == 0;
    if (written && closed && RenameOver(temp, path)) return true;
    std::error_code ec;
    fs::remove(temp, ec);
    return false;
}

bool LoadAdSessions(const uint256& genesis) EXCLUSIVE_LOCKS_REQUIRED(g_ad_session_mutex)
{
    if (g_ad_sessions_loaded) return g_ad_sessions_healthy;
    g_ad_sessions_loaded = true;
    const auto path = gArgs.GetDataDirNet() / "adsessions.dat";
    AutoFile file{fsbridge::fopen(path, "rb")};
    if (file.IsNull()) {
        std::error_code ec;
        g_ad_sessions_healthy = !fs::exists(path, ec) && !ec;
        return g_ad_sessions_healthy;
    }
    try {
        HashVerifier reader{file};
        uint8_t version{0};
        uint256 network;
        uint32_t count{0};
        reader >> version >> network >> count;
        if (version != 1 || network != genesis || count > 4096) return false;
        std::map<uint256, AdDeliverySession> sessions;
        std::map<uint256, uint256> claims;
        for (uint32_t n = 0; n < count; ++n) {
            uint256 token;
            AdDeliverySession session;
            reader >> token >> session;
            const auto& event = session.event;
            if (token.IsNull() || token != event.nonce || event.auction_id.IsNull() ||
                event.campaign_id.IsNull() || event.publisher_id.IsNull() ||
                event.placement_id.IsNull() || event.creative_hash.IsNull() ||
                event.delivery_node_id.IsNull() || event.event_type < 1 || event.event_type > 3 ||
                session.publisher_key.IsNull() || !session.expires ||
                (event.evidence_hash.IsNull() != (event.timestamp_ms == 0)) ||
                event.timestamp_ms > session.expires) return false;
            const bool signed_event = std::any_of(event.delivery_signature.begin(),
                event.delivery_signature.end(), [](uint8_t b) { return b != 0; });
            if (signed_event || session.accepted) {
                const auto digest = event.Id(genesis);
                if (!event.ValidShape() || !VerifyEd25519Strict(session.delivery_key,
                    std::span<const uint8_t>{digest.begin(), digest.size()}, event.delivery_signature))
                    return false;
            }
            // A receipt may have been accepted just before a crash, but the
            // collector snapshot may not have reached disk yet. Replay it.
            session.accepted = false;
            if (!sessions.emplace(token, session).second ||
                !claims.emplace(event.ClaimKey(genesis), token).second) return false;
        }
        uint256 checksum;
        file >> checksum;
        if (checksum != reader.GetHash() || std::fgetc(file.Get()) != EOF ||
            std::ferror(file.Get())) return false;
        g_ad_sessions.swap(sessions);
        g_ad_session_claims.swap(claims);
        g_ad_sessions_healthy = true;
    } catch (const std::exception&) {}
    return g_ad_sessions_healthy;
}

uint256 AdSessionEvidenceDigest(const uint256& genesis, const uint256& token,
    const uint256& claim, const uint256& evidence)
{
    HashWriter h;
    h << std::string_view{"AdsCoin/Delivery/SessionEvidence/v1"} << genesis << token << claim << evidence;
    return h.GetHash();
}

std::optional<uint256> OpenAdSession(const uint256& genesis, const adscoin::AdAuctionAward& award,
    uint8_t type, uint64_t now, const uint256& delivery,
    const adscoin::AdDeliveryKey& key, uint64_t expires)
{
    LOCK(g_ad_session_mutex);
    if (!LoadAdSessions(genesis)) return std::nullopt;
    for (auto it = g_ad_sessions.begin(); it != g_ad_sessions.end();) {
        const bool signed_event = std::any_of(it->second.event.delivery_signature.begin(),
            it->second.event.delivery_signature.end(), [](uint8_t b) { return b != 0; });
        // A signed receipt can settle after its display window closes.
        // Only the chain-aware replay worker may retire it.
        if (it->second.expires < now && !it->second.submitting && !signed_event) {
            g_ad_session_claims.erase(it->second.event.ClaimKey(genesis));
            it = g_ad_sessions.erase(it);
        } else ++it;
    }
    adscoin::AdDeliveryEvent event;
    event.auction_id = award.Id(genesis);
    event.campaign_id = award.campaign_id;
    event.publisher_id = award.publisher_id;
    event.placement_id = award.placement_id;
    event.creative_hash = award.creative_hash;
    event.delivery_node_id = delivery;
    event.event_type = type;
    const auto claim = event.ClaimKey(genesis);
    const auto existing = g_ad_session_claims.find(claim);
    if (existing != g_ad_session_claims.end()) {
        const auto old = g_ad_sessions.find(existing->second);
        if (old == g_ad_sessions.end()) return std::nullopt;
        if (old->second.event.delivery_node_id == delivery && old->second.delivery_key == key &&
            old->second.expires >= now && old->second.expires == expires) return existing->second;
        // A chain reorganization or confirmed delegation can change an
        // unprepared session's route or deadline. Replace only unused tokens;
        // prepared evidence and signed receipts must remain immutable.
        const auto& prior = old->second;
        if (prior.submitting || prior.accepted || !prior.event.evidence_hash.IsNull() ||
            prior.event.timestamp_ms != 0 ||
            std::any_of(prior.event.delivery_signature.begin(), prior.event.delivery_signature.end(),
                [](uint8_t b) { return b != 0; })) return std::nullopt;
        if (now > expires) return std::nullopt;
        const auto replacement_token = GetRandHash();
        if (replacement_token.IsNull() || g_ad_sessions.count(replacement_token)) return std::nullopt;
        const auto old_token = existing->second;
        const auto backup = prior;
        event.nonce = replacement_token;
        g_ad_sessions.erase(old);
        g_ad_sessions.emplace(replacement_token, AdDeliverySession{event, award.publisher_key, key, expires});
        existing->second = replacement_token;
        if (!SaveAdSessions(genesis)) {
            g_ad_sessions.erase(replacement_token);
            g_ad_sessions.emplace(old_token, backup);
            existing->second = old_token;
            return std::nullopt;
        }
        return replacement_token;
    }
    if (g_ad_sessions.size() >= 4096 || now > expires) return std::nullopt;
    const auto token = GetRandHash();
    if (token.IsNull() || g_ad_sessions.count(token)) return std::nullopt;
    event.nonce = token;
    g_ad_sessions.emplace(token, AdDeliverySession{event, award.publisher_key,
        key, expires});
    g_ad_session_claims.emplace(claim, token);
    if (!SaveAdSessions(genesis)) {
        g_ad_session_claims.erase(claim);
        g_ad_sessions.erase(token);
        return std::nullopt;
    }
    return token;
}
} // namespace

// Node scheduler owns the cursor and retry cadence. Never hold the
// session mutex across chain reads or peer-manager admission.
void adscoin::ReplayAdvertisingDeliverySessions(const node::NodeContext& node)
{
    if (!node.chainman || !node.peerman || node.chainman->IsInitialBlockDownload()) return;
    const auto& params = Params().GetConsensus();
    const auto genesis = params.hashGenesisBlock;
    const auto configured = gArgs.GetArg("-addeliverynode", "");
    if (configured.size() != 64 || !IsHex(configured)) return;
    const auto delivery = uint256S(configured);
    if (delivery.IsNull()) return;
    static std::optional<uint256> cursor;
    std::vector<std::pair<uint256, adscoin::AdDeliveryEvent>> page;
    {
        LOCK(g_ad_session_mutex);
        if (!LoadAdSessions(genesis)) return;
        auto it = cursor ? g_ad_sessions.upper_bound(*cursor) : g_ad_sessions.begin();
        size_t scanned{0};
        for (; it != g_ad_sessions.end() && scanned < 128 && page.size() < 16; ++it, ++scanned) {
            cursor = it->first;
            const auto& session = it->second;
            if (session.submitting || session.event.delivery_node_id != delivery ||
                !session.event.ValidShape()) continue;
            if (key_path.empty() && std::all_of(session.event.delivery_signature.begin(),
                session.event.delivery_signature.end(), [](uint8_t b) { return b == 0; })) continue;
            page.emplace_back(it->first, session.event);
        }
        if (it == g_ad_sessions.end()) cursor.reset();
    }
    for (auto& [token, event] : page) {
        const auto claim = event.ClaimKey(genesis);
        const auto unsigned_id = event.Id(genesis);
        const auto original_signature = event.delivery_signature;
        const bool needs_signature = std::all_of(original_signature.begin(), original_signature.end(),
            [](uint8_t b) { return b == 0; });
        adscoin::AdDeliveryKey expected_key{};
        bool retire{false};
        bool eligible{false};
        try {
            LOCK(cs_main);
            const auto* tip = node.chainman->ActiveChain().Tip();
            auto* evo = node.chainman->ActiveEvoIfLoaded();
            if (!tip || tip->nHeight < 0 || !evo || !evo->evodb ||
                !adscoin::AdvertisingScheduledAt(tip->nHeight, params)) return;
            const auto policy = adscoin::BuildAdConsensusPolicy(params, *tip);
            if (!policy) return;
            adscoin::AdClaimDb claims(*evo->evodb);
            adscoin::AdAwardDb awards(*evo->evodb, genesis);
            adscoin::AdReservationDb reservations(*evo->evodb, genesis);
            const auto parent = tip->GetBlockHash();
            adscoin::AdDelegationDb delegations(*evo->evodb, genesis);
            adscoin::AdDisputeDb disputes(*evo->evodb, genesis);
            if (!claims.IsAtTip(parent) || !awards.IsAtTip(parent) || !reservations.IsAtTip(parent) ||
                !delegations.IsAtTip(parent) || !disputes.IsAtTip(parent)) return;
            const uint64_t height = static_cast<uint32_t>(tip->nHeight);
            const auto confirmed = claims.Read(claim);
            const auto award = awards.Read(event.auction_id);
            const auto reservation = reservations.ReadRecord(parent, event.auction_id);
            if (confirmed) {
                retire = height >= uint64_t{confirmed->height} + policy->epochs.max_history_depth;
            } else if (reservation && award) {
                const auto delegated = delegations.Read(event.auction_id);
                const auto dispute = disputes.ReadRecord(parent, event.auction_id);
                const auto facts = adscoin::ResolveAdAwardClaim(genesis, award->award, event,
                    delegated ? &delegated->certificate : nullptr);
                if (facts) expected_key = facts->facts.public_key;
                retire = height > uint64_t{reservation->expires_height} + policy->epochs.max_history_depth;
                eligible = !reservation->released && height + 1 <= reservation->expires_height &&
                    reservation->campaign == event.campaign_id &&
                    reservation->award_commitment == award->award.Commitment(genesis) &&
                    !(reservation->consumed & (1U << (event.event_type - 1))) &&
                    reservation->prices[event.event_type - 1] > 0 &&
                    facts.has_value() && (!dispute || dispute->verdict == static_cast<uint8_t>(adscoin::AdDisputeVerdict::UPHOLD_AWARD));
            }
        } catch (const std::exception&) { continue; }
        if (eligible && needs_signature) {
            // Only a locally prepared, publisher-authorized event can reach
            // this point. The current confirmed award selects the public key.
            if (!adscoin::SignHistoricalDeliveryEvent(expected_key,
                unsigned_id, event.delivery_signature)) continue;
        }
        {
            LOCK(g_ad_session_mutex);
            const auto it = g_ad_sessions.find(token);
            if (it == g_ad_sessions.end() || it->second.submitting ||
                it->second.event.Id(genesis) != unsigned_id ||
                it->second.event.delivery_signature != original_signature) continue;
            if (retire) {
                const auto saved = it->second;
                g_ad_sessions.erase(it);
                g_ad_session_claims.erase(claim);
                if (!SaveAdSessions(genesis)) {
                    g_ad_sessions.emplace(token, saved);
                    g_ad_session_claims.emplace(claim, token);
                }
                continue;
            }
            if (!eligible) continue;
            if (needs_signature) {
                if (it->second.delivery_key != expected_key) continue;
                it->second.event.delivery_signature = event.delivery_signature;
                if (!SaveAdSessions(genesis)) {
                    it->second.event.delivery_signature = original_signature;
                    continue;
                }
            }
            it->second.submitting = true;
        }
        bool accepted{false};
        try {
            DataStream wire{};
            wire << event;
            accepted = !node.peerman->SubmitAdvertising("adreceipt", wire);
        } catch (const std::exception&) {}
        {
            LOCK(g_ad_session_mutex);
            auto& session = g_ad_sessions.at(token);
            session.submitting = false;
            if (accepted && !session.accepted) {
                session.accepted = true;
                if (!SaveAdSessions(genesis)) session.accepted = false;
            }
        }
    }
}

RPCHelpMan getadvertisingdeliveryroute()
{
    return RPCHelpMan{"getadvertisingdeliveryroute",
        "Resolve the confirmed delivery route and automatically rank live replacement candidates. Missing heartbeats are local observations, not proof of failure or permission to transfer an award.",
        {{"award", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Confirmed award ID"}},
        RPCResult{RPCResult::Type::OBJ, "", "", {
            {RPCResult::Type::STR_HEX, "award", "Award ID"},
            {RPCResult::Type::STR_HEX, "delivery", "Current authorized delivery node"},
            {RPCResult::Type::STR_HEX, "public_key", "Current authorized delivery key"},
            {RPCResult::Type::STR, "health", "live, heartbeat_missing or unknown"},
            {RPCResult::Type::STR, "delegation", "Confirmed delegation commitment, empty if absent"},
            {RPCResult::Type::BOOL, "eligible", "Local candidate selection permitted"},
            {RPCResult::Type::ARR, "candidates", "Ranked live replacements", {{RPCResult::Type::OBJ, "", "", {
                {RPCResult::Type::STR_HEX, "node", "Replacement node ID"},
                {RPCResult::Type::STR_HEX, "public_key", "Authenticated delivery key"},
                {RPCResult::Type::NUM, "load", "Observed active request load"}
            }}}}
        }},
        RPCExamples{""},
        [&](const RPCHelpMan&, const JSONRPCRequest& request) -> UniValue {
            const auto award_id = ParseHashV(request.params[0], "award");
            const auto& node = EnsureAnyNodeContext(request.context);
            if (!node.chainman || !node.peerman) throw JSONRPCError(RPC_MISC_ERROR, "Advertising network unavailable");
            const auto genesis = Params().GetConsensus().hashGenesisBlock;
            uint256 observed_tip;
            {
                LOCK(cs_main);
                const auto* tip = node.chainman->ActiveChain().Tip();
                if (!tip || node.chainman->IsInitialBlockDownload())
                    throw JSONRPCError(RPC_MISC_ERROR, "Chainstate unavailable");
                observed_tip = tip->GetBlockHash();
            }
            const auto live = node.peerman->LiveAdvertisingDeliveryKeys();
            const auto load = node.peerman->AdvertisingAssignmentLoad().second;
            LOCK(cs_main);
            const auto* tip = node.chainman->ActiveChain().Tip();
            auto* evo = node.chainman->ActiveEvoIfLoaded();
            const auto now = GetTime<std::chrono::milliseconds>().count();
            if (!tip || tip->GetBlockHash() != observed_tip || !evo || !evo->evodb || now <= 0)
                throw JSONRPCError(RPC_MISC_ERROR, "Chainstate changed; retry");
            adscoin::AdAwardDb awards(*evo->evodb, genesis);
            adscoin::AdReservationDb reservations(*evo->evodb, genesis);
            adscoin::AdDisputeDb disputes(*evo->evodb, genesis);
            adscoin::AdDelegationDb delegations(*evo->evodb, genesis);
            adscoin::AdNodeDb nodes(*evo->evodb, genesis);
            adscoin::AdCampaignDb campaigns(*evo->evodb, genesis);
            if (!awards.IsAtTip(observed_tip) || !reservations.IsAtTip(observed_tip) ||
                !disputes.IsAtTip(observed_tip) || !delegations.IsAtTip(observed_tip) ||
                !nodes.IsAtTip(observed_tip) || !campaigns.IsAtTip(observed_tip))
                throw JSONRPCError(RPC_MISC_ERROR, "Advertising state unavailable");
            const auto record = awards.Read(award_id);
            if (!record) throw JSONRPCError(RPC_INVALID_PARAMETER, "Confirmed award unavailable");
            const auto& award = record->award;
            const auto reservation = reservations.ReadRecord(observed_tip, award_id);
            const auto dispute = disputes.ReadRecord(observed_tip, award_id);
            const auto delegated = delegations.Read(award_id);
            const auto campaign = campaigns.Read(award.campaign_id);
            if (!reservation || reservation->award_commitment != award.Commitment(genesis) ||
                reservation->campaign != award.campaign_id || !campaign ||
                (delegated && delegated->certificate.award_commitment != award.Commitment(genesis)))
                throw JSONRPCError(RPC_MISC_ERROR, "Award state inconsistent");
            uint256 delivery = award.delivery_id;
            auto key = award.delivery_key;
            if (delegated && static_cast<uint64_t>(now) >= delegated->certificate.starts_ms) {
                delivery = delegated->certificate.replacement;
                key = delegated->certificate.replacement_key;
            }
            const bool healthy = live && live->count(delivery) && live->at(delivery) == key;
            const bool eligible = live && !healthy && !delegated && campaign->IsOpen() &&
                !reservation->released && reservation->Outstanding() > 0 &&
                static_cast<uint64_t>(tip->nHeight) + 1 <= reservation->expires_height &&
                static_cast<uint64_t>(tip->nHeight) + 1 < campaign->campaign.expiry_height &&
                (!dispute || dispute->verdict == static_cast<uint8_t>(adscoin::AdDisputeVerdict::UPHOLD_AWARD)) &&
                static_cast<uint64_t>(now) >= award.earliest_ms &&
                static_cast<uint64_t>(now) < award.latest_ms;
            // Rank by observed load, then domain-separated award-specific hash.
            // Never use these local rankings as a consensus input.
            std::map<std::pair<uint32_t, uint256>, std::pair<uint256, adscoin::AdDeliveryKey>> ranked;
            if (eligible) for (const auto& [id, candidate_key] : *live) {
                if (id == award.delivery_id || id == award.exchange_id) continue;
                const auto state = nodes.Read(id);
                if (!state || !state->ValidShape() || !state->IsActive() ||
                    state->registration.Id(genesis) != id ||
                    state->registration.role != static_cast<uint8_t>(adscoin::AdNodeRole::DELIVERY) ||
                    state->current_service_hash != adscoin::AdDeliveryKeyCommitment(candidate_key)) continue;
                HashWriter rank;
                rank << std::string_view{"AdsCoin/Delivery/ReplacementRank/v1"} << genesis << award_id << id;
                const auto observed = load.find(id);
                ranked.emplace(std::make_pair(observed == load.end() ? 0U : observed->second, rank.GetHash()),
                    std::make_pair(id, candidate_key));
            }
            UniValue entries{UniValue::VARR};
            for (const auto& [rank, candidate] : ranked) {
                if (entries.size() >= 8) break;
                UniValue item{UniValue::VOBJ};
                item.pushKV("node", candidate.first.GetHex());
                item.pushKV("public_key", HexStr(candidate.second));
                item.pushKV("load", static_cast<int64_t>(rank.first));
                entries.push_back(item);
            }
            UniValue result{UniValue::VOBJ};
            result.pushKV("award", award_id.GetHex());
            result.pushKV("delivery", delivery.GetHex());
            result.pushKV("public_key", HexStr(key));
            result.pushKV("health", !live ? "unknown" : healthy ? "live" : "heartbeat_missing");
            result.pushKV("delegation", delegated ? delegated->certificate.Commitment(genesis).GetHex() : "");
            result.pushKV("eligible", eligible);
            result.pushKV("candidates", entries);
            return result;
        },
    };
}

RPCHelpMan serveadvertising()
{
    return RPCHelpMan{"serveadvertising",
        "Resolve a confirmed advertising opportunity and return its verified creative if available. "
        "Does not create an impression, receipt or charge. Optional relay fallback returns the exact confirmed creative without a billable session when the assigned delivery node is unavailable.",
        {
            {"opportunity", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Opportunity ID returned by requestadvertising"},
            {"publisher", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Expected publisher ID"},
            {"placement", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Expected placement ID"},
            {"event", RPCArg::Type::NUM, RPCArg::Optional::NO, "Authorized event type (1, 2 or 3)"},
            {"relay_fallback", RPCArg::Type::BOOL, RPCArg::Default{false}, "Allow verified unbillable content relay if the original delivery node is not local"},
        },
        RPCResult{RPCResult::Type::OBJ, "", "", {
            {RPCResult::Type::STR, "status", "pending, unavailable, fetching, ready or relay_ready"},
            {RPCResult::Type::BOOL, "billable", true, "Whether a local delivery session was issued"},
            {RPCResult::Type::STR_HEX, "delivery", true, "Currently authorized delivery node"},
            {RPCResult::Type::STR_HEX, "auction", true, "Confirmed auction ID"},
            {RPCResult::Type::STR_HEX, "creative", true, "Creative hash"},
            {RPCResult::Type::NUM, "expires_ms", true, "Delivery deadline"},
            {RPCResult::Type::STR_HEX, "data", true, "Verified raw creative bytes when ready"},
            {RPCResult::Type::STR_HEX, "session", true, "Delivery session token"},
            {RPCResult::Type::STR_HEX, "claim", true, "Claim identifier for publisher evidence authorization"},
        }},
        RPCExamples{""},
        [&](const RPCHelpMan&, const JSONRPCRequest& request) -> UniValue {
            const auto opportunity = ParseHashV(request.params[0], "opportunity");
            const auto publisher = ParseHashV(request.params[1], "publisher");
            const auto placement = ParseHashV(request.params[2], "placement");
            const auto event = request.params[3].getInt<int>();
            if (opportunity.IsNull() || publisher.IsNull() || placement.IsNull() || event < 1 || event > 3)
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid placement or event");
            const bool fallback = !request.params[4].isNull() && request.params[4].get_bool();
            const auto configured = gArgs.GetArg("-addeliverynode", "");
            uint256 delivery;
            if (!configured.empty()) {
                if (configured.size() != 64 || !IsHex(configured))
                    throw JSONRPCError(RPC_MISC_ERROR, "Invalid local delivery node");
                delivery = uint256S(configured);
                if (delivery.IsNull()) throw JSONRPCError(RPC_MISC_ERROR, "Invalid local delivery node");
            } else if (!fallback) throw JSONRPCError(RPC_MISC_ERROR, "Configure the local delivery node first");
            auto* node = &EnsureAnyNodeContext(request.context);
            if (!node || !node->chainman || !node->peerman)
                throw JSONRPCError(RPC_MISC_ERROR, "Advertising network unavailable");
            const auto& params = Params().GetConsensus();
            const auto genesis = params.hashGenesisBlock;
            struct DeliveryRoute {
                adscoin::AdAwardRecord record;
                uint256 delivery;
                adscoin::AdDeliveryKey key;
                uint64_t expires;
            };
            // The caller holds cs_main through the final route check and
            // session journal update, preventing a concurrent chain cutover.
            const auto resolve = [&]() -> std::pair<std::string, std::optional<DeliveryRoute>> {
                AssertLockHeld(cs_main);
                const auto* tip = node->chainman->ActiveChain().Tip();
                auto* evo = node->chainman->ActiveEvoIfLoaded();
                const auto now = GetTime<std::chrono::milliseconds>().count();
                if (!tip || !evo || !evo->evodb || now <= 0 || tip->nHeight < 0 ||
                    node->chainman->IsInitialBlockDownload() ||
                    !adscoin::AdvertisingScheduledAt(tip->nHeight, params))
                    return {"unavailable", std::nullopt};
                adscoin::AdAwardDb awards(*evo->evodb, genesis);
                adscoin::AdReservationDb reservations(*evo->evodb, genesis);
                adscoin::AdCampaignDb campaigns(*evo->evodb, genesis);
                adscoin::AdDisputeDb disputes(*evo->evodb, genesis);
                adscoin::AdDelegationDb delegations(*evo->evodb, genesis);
                const auto parent = tip->GetBlockHash();
                if (!awards.IsAtTip(parent) || !reservations.IsAtTip(parent) || !campaigns.IsAtTip(parent) || !disputes.IsAtTip(parent) || !delegations.IsAtTip(parent))
                    return {"unavailable", std::nullopt};
                const auto record = awards.ReadOpportunity(opportunity);
                if (!record) return {"pending", std::nullopt};
                const auto& award = record->award;
                if (award.publisher_id != publisher || award.placement_id != placement ||
                    static_cast<uint64_t>(now) < award.earliest_ms ||
                    static_cast<uint64_t>(now) > award.latest_ms)
                    return {"unavailable", std::nullopt};
                const auto dispute = disputes.ReadRecord(parent, award.Id(genesis));
                if (dispute && dispute->verdict != static_cast<uint8_t>(adscoin::AdDisputeVerdict::UPHOLD_AWARD))
                    return {"unavailable", std::nullopt};
                const auto reservation = reservations.ReadRecord(parent, award.Id(genesis));
                const auto campaign = campaigns.Read(award.campaign_id);
                if (!reservation || !campaign || !campaign->IsOpen() ||
                    static_cast<uint64_t>(tip->nHeight) + 1 >= campaign->campaign.expiry_height ||
                    reservation->campaign != award.campaign_id ||
                    reservation->award_commitment != award.Commitment(genesis) ||
                    reservation->released || static_cast<uint64_t>(tip->nHeight) + 1 > reservation->expires_height ||
                    reservation->prices[event - 1] <= 0 || (reservation->consumed & (1U << (event - 1))))
                    return {"unavailable", std::nullopt};
                DeliveryRoute route{*record, award.delivery_id, award.delivery_key, award.latest_ms};
                const auto delegated = delegations.Read(award.Id(genesis));
                if (delegated) {
                    const auto& cert = delegated->certificate;
                    if (cert.award_commitment != award.Commitment(genesis)) return {"unavailable", std::nullopt};
                    if (static_cast<uint64_t>(now) >= cert.starts_ms) {
                        route.delivery = cert.replacement;
                        route.key = cert.replacement_key;
                        route.expires = cert.ends_ms;
                    } else route.expires = std::min(route.expires, cert.starts_ms - 1);
                }
                if (static_cast<uint64_t>(now) > route.expires || (!fallback && route.delivery != delivery))
                    return {"unavailable", std::nullopt};
                return {"ready", route};
            };
            UniValue result{UniValue::VOBJ};
            try {
                const auto [status, record] = [&] {
                    LOCK(cs_main);
                    return resolve();
                }();
                if (!record) { result.pushKV("status", status); return result; }
                const auto& award = record->record.award;
                const auto bytes = adscoin::AdCreativeStore(gArgs.GetDataDirNet()).Read(award.creative_hash);
                if (!bytes) {
                    const bool queued = node->peerman->RequestAdvertisingCreative(award.creative_hash);
                    result.pushKV("status", queued ? "fetching" : "unavailable");
                } else {
                    LOCK(cs_main);
                    const auto [current_status, current] = resolve();
                    if (!current || current->record.award.Commitment(genesis) != award.Commitment(genesis) ||
                        current->delivery != record->delivery || current->key != record->key || current->expires != record->expires) {
                        result.pushKV("status", current ? "unavailable" : current_status);
                        return result;
                    }
                    // A relay cannot create a receipt on behalf of the original
                    // delivery signer. Preserve the exact award and no charge.
                    if (record->delivery != delivery) {
                        result.pushKV("status", "relay_ready");
                        result.pushKV("billable", false);
                        result.pushKV("data", HexStr(*bytes));
                        result.pushKV("auction", award.Id(genesis).GetHex());
                        result.pushKV("creative", award.creative_hash.GetHex());
                        result.pushKV("delivery", record->delivery.GetHex());
                        result.pushKV("expires_ms", static_cast<int64_t>(record->expires));
                        return result;
                    }
                    const auto now = GetTime<std::chrono::milliseconds>().count();
                    const auto session = now > 0 ? OpenAdSession(genesis, award,
                        static_cast<uint8_t>(event), static_cast<uint64_t>(now), record->delivery, record->key, record->expires) : std::nullopt;
                    if (!session) { result.pushKV("status", "unavailable"); return result; }
                    adscoin::AdDeliveryEvent claim;
                    claim.auction_id = award.Id(genesis);
                    claim.campaign_id = award.campaign_id;
                    claim.event_type = static_cast<uint8_t>(event);
                    result.pushKV("status", "ready");
                    result.pushKV("billable", true);
                    result.pushKV("data", HexStr(*bytes));
                    result.pushKV("session", session->GetHex());
                    result.pushKV("claim", claim.ClaimKey(genesis).GetHex());
                }
                result.pushKV("auction", award.Id(genesis).GetHex());
                result.pushKV("creative", award.creative_hash.GetHex());
                result.pushKV("delivery", record->delivery.GetHex());
                result.pushKV("expires_ms", static_cast<int64_t>(record->expires));
                return result;
            } catch (const EvoDbInconsistencyError&) {
                throw JSONRPCError(RPC_MISC_ERROR, "Advertising state inconsistent");
            }
        },
    };
}

// Caller holds cs_main; saved session keys alone are not authorization.
static bool CheckCurrentDelivery(const node::NodeContext& node, const uint256& genesis,
    const adscoin::AdDeliveryEvent& event, const adscoin::AdDeliveryKey& key)
{
    AssertLockHeld(cs_main);
    if (!node.chainman || node.chainman->IsInitialBlockDownload()) return false;
    const auto* tip = node.chainman->ActiveChain().Tip();
    auto* evo = node.chainman->ActiveEvoIfLoaded();
    if (!tip || !evo || !evo->evodb) return false;
    const auto block = tip->GetBlockHash();
    adscoin::AdAwardDb awards(*evo->evodb, genesis);
    adscoin::AdReservationDb reservations(*evo->evodb, genesis);
    adscoin::AdDelegationDb delegations(*evo->evodb, genesis);
    adscoin::AdDisputeDb disputes(*evo->evodb, genesis);
    if (!awards.IsAtTip(block) || !reservations.IsAtTip(block) ||
        !delegations.IsAtTip(block) || !disputes.IsAtTip(block)) return false;
    const auto award = awards.Read(event.auction_id);
    const auto reservation = reservations.ReadRecord(block, event.auction_id);
    const auto delegation = delegations.Read(event.auction_id);
    const auto dispute = disputes.ReadRecord(block, event.auction_id);
    if (!award || !reservation || reservation->released ||
        static_cast<uint64_t>(tip->nHeight) + 1 > reservation->expires_height ||
        (dispute && dispute->verdict != static_cast<uint8_t>(adscoin::AdDisputeVerdict::UPHOLD_AWARD))) return false;
    const auto claim = adscoin::ResolveAdAwardClaim(genesis, award->award, event,
        delegation ? &delegation->certificate : nullptr);
    return claim && claim->facts.public_key == key &&
        reservation->campaign == event.campaign_id &&
        reservation->award_commitment == award->award.Commitment(genesis) &&
        !(reservation->consumed & (1U << (event.event_type - 1))) &&
        reservation->prices[event.event_type - 1] == claim->price.gross;
}

RPCHelpMan prepareadvertisingevent()
{
    return RPCHelpMan{"prepareadvertisingevent",
        "Authorize an observed delivery event with a publisher signature and construct the exact receipt for the delivery signer. Does not charge or submit.",
        {
            {"session", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Session token"},
            {"evidence", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Hash of actual event evidence"},
            {"signature", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Publisher compact signature over SessionEvidence/v1 digest"},
        },
        RPCResult{RPCResult::Type::OBJ, "", "", {
            {RPCResult::Type::STR_HEX, "payload", "Unsigned delivery event"},
            {RPCResult::Type::STR_HEX, "digest", "Raw 32-byte event ID in uint256 hex representation"},
            {RPCResult::Type::STR_HEX, "claim", "Stable claim identifier"},
        }},
        RPCExamples{""},
        [&](const RPCHelpMan&, const JSONRPCRequest& request) -> UniValue {
            const auto token = ParseHashV(request.params[0], "session");
            const auto evidence = ParseHashV(request.params[1], "evidence");
            const auto signature = TryParseHex<unsigned char>(request.params[2].get_str());
            if (evidence.IsNull() || !signature || signature->size() != 65)
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid publisher evidence authorization");
            std::array<uint8_t, 65> compact{};
            std::copy(signature->begin(), signature->end(), compact.begin());
            const auto genesis = Params().GetConsensus().hashGenesisBlock;
            const auto now = GetTime<std::chrono::milliseconds>().count();
            const auto& node = EnsureAnyNodeContext(request.context);
            LOCK(cs_main);
            LOCK(g_ad_session_mutex);
            if (!LoadAdSessions(genesis))
                throw JSONRPCError(RPC_MISC_ERROR, "Delivery session journal unavailable");
            const auto it = g_ad_sessions.find(token);
            if (it == g_ad_sessions.end() || now <= 0 || static_cast<uint64_t>(now) > it->second.expires)
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Unknown or expired delivery session");
            auto& session = it->second;
            const auto claim = session.event.ClaimKey(genesis);
            if (!adscoin::VerifyAdAwardSignature(AdSessionEvidenceDigest(genesis, token, claim, evidence),
                session.publisher_key, compact))
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Publisher authorization rejected");
            if (!session.event.evidence_hash.IsNull() && session.event.evidence_hash != evidence)
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Conflicting session evidence");
            auto candidate = session.event;
            if (candidate.evidence_hash.IsNull()) {
                candidate.evidence_hash = evidence;
                candidate.timestamp_ms = static_cast<uint64_t>(now);
            }
            if (!CheckCurrentDelivery(node, genesis, candidate, session.delivery_key))
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Delivery authorization changed");
            if (session.event.evidence_hash.IsNull()) {
                session.event.evidence_hash = evidence;
                session.event.timestamp_ms = static_cast<uint64_t>(now);
                if (!SaveAdSessions(genesis)) {
                    session.event.evidence_hash.SetNull();
                    session.event.timestamp_ms = 0;
                    throw JSONRPCError(RPC_MISC_ERROR, "Cannot persist delivery evidence");
                }
            }
            auto unsigned_event = session.event;
            unsigned_event.delivery_signature = {};
            DataStream wire{};
            wire << unsigned_event;
            UniValue result{UniValue::VOBJ};
            result.pushKV("payload", HexStr(wire));
            result.pushKV("digest", unsigned_event.Id(genesis).GetHex());
            result.pushKV("claim", claim.GetHex());
            return result;
        },
    };
}

RPCHelpMan submitadvertisingevent()
{
    return RPCHelpMan{"submitadvertisingevent",
        "Attach the registered delivery signer's Ed25519 signature to a prepared session and submit it to the existing PoAD receipt collector.",
        {
            {"session", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Session token"},
            {"signature", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "64-byte delivery signature"},
        },
        RPCResult{RPCResult::Type::OBJ, "", "", {
            {RPCResult::Type::BOOL, "accepted", "Receipt accepted locally"},
            {RPCResult::Type::STR_HEX, "claim", "Stable claim identifier"},
        }},
        RPCExamples{""},
        [&](const RPCHelpMan&, const JSONRPCRequest& request) -> UniValue {
            const auto token = ParseHashV(request.params[0], "session");
            const auto signature = TryParseHex<unsigned char>(request.params[1].get_str());
            if (!signature || signature->size() != 64)
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid delivery signature");
            auto* node = &EnsureAnyNodeContext(request.context);
            if (!node || !node->peerman) throw JSONRPCError(RPC_MISC_ERROR, "Advertising network unavailable");
            const auto genesis = Params().GetConsensus().hashGenesisBlock;
            adscoin::AdDeliveryEvent event;
            {
                LOCK(cs_main);
                LOCK(g_ad_session_mutex);
                if (!LoadAdSessions(genesis))
                    throw JSONRPCError(RPC_MISC_ERROR, "Delivery session journal unavailable");
                const auto it = g_ad_sessions.find(token);
                if (it == g_ad_sessions.end() || !it->second.event.ValidShape() || it->second.submitting)
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "Session not prepared or busy");
                auto& session = it->second;
                if (session.accepted) {
                    if (!std::equal(signature->begin(), signature->end(), session.event.delivery_signature.begin()))
                        throw JSONRPCError(RPC_INVALID_PARAMETER, "Conflicting delivery signature");
                    UniValue result{UniValue::VOBJ};
                    result.pushKV("accepted", true);
                    result.pushKV("claim", session.event.ClaimKey(genesis).GetHex());
                    return result;
                }
                if (!CheckCurrentDelivery(*node, genesis, session.event, session.delivery_key))
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "Delivery authorization changed");
                event = session.event;
                std::copy(signature->begin(), signature->end(), event.delivery_signature.begin());
                const auto digest = event.Id(genesis);
                if (!VerifyEd25519Strict(session.delivery_key,
                    std::span<const uint8_t>{digest.begin(), digest.size()}, event.delivery_signature))
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "Delivery signature rejected");
                const auto previous = session.event;
                if (std::any_of(previous.delivery_signature.begin(), previous.delivery_signature.end(),
                        [](uint8_t b) { return b != 0; }) &&
                    previous.delivery_signature != event.delivery_signature)
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "Conflicting durable delivery signature");
                session.event = event;
                if (!SaveAdSessions(genesis)) {
                    session.event = previous;
                    throw JSONRPCError(RPC_MISC_ERROR, "Cannot persist signed delivery receipt");
                }
                session.submitting = true;
            }
            bool accepted{false};
            try {
                DataStream wire{};
                wire << event;
                accepted = !node->peerman->SubmitAdvertising("adreceipt", wire);
            } catch (...) {
                LOCK(g_ad_session_mutex);
                g_ad_sessions.at(token).submitting = false;
                throw;
            }
            {
                LOCK(g_ad_session_mutex);
                auto& session = g_ad_sessions.at(token);
                session.submitting = false;
                if (accepted) {
                    session.accepted = true;
                    if (!SaveAdSessions(genesis)) session.accepted = false;
                }
            }
            UniValue result{UniValue::VOBJ};
            result.pushKV("accepted", accepted);
            result.pushKV("claim", event.ClaimKey(genesis).GetHex());
            return result;
        },
    };
}


// Advisory only: never delete a private key from an RPC. The reservation
// and dispute ledgers are authoritative for live confirmed obligations,
// while the durable session journal covers locally prepared evidence.
RPCHelpMan getadvertisingdeliverykeyretirement()
{
    return RPCHelpMan{"getadvertisingdeliverykeyretirement",
        "Inspect a delivery key for outstanding confirmed obligations and local sessions. "
        "This is a conservative snapshot, not authorization to erase a secret.",
        {{"node", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Delivery node ID"},
         {"public_key", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Historical Ed25519 public key"}},
        RPCResult{RPCResult::Type::OBJ, "", "", {
            {RPCResult::Type::STR_HEX, "tip", "Inspected chain tip"},
            {RPCResult::Type::NUM, "height", "Inspected height"},
            {RPCResult::Type::BOOL, "current", "Currently registered key"},
            {RPCResult::Type::NUM, "reservations", "Potentially live matching reservations"},
            {RPCResult::Type::NUM, "disputes", "Matching dispute records"},
            {RPCResult::Type::NUM, "sessions", "Matching durable local sessions"},
            {RPCResult::Type::BOOL, "history_safe", "Current node update is past the history window"},
            {RPCResult::Type::BOOL, "clear", "No blockers in the inspected confirmed and local state"},
        }},
        RPCExamples{""},
        [&](const RPCHelpMan&, const JSONRPCRequest& request) -> UniValue {
            const auto id = ParseHashV(request.params[0], "node");
            const auto bytes = ParseHexV(request.params[1], "public_key");
            adscoin::AdDeliveryKey key{};
            if (id.IsNull() || bytes.size() != key.size() ||
                std::all_of(bytes.begin(), bytes.end(), [](uint8_t b) { return b == 0; }))
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid delivery key identity");
            std::copy(bytes.begin(), bytes.end(), key.begin());
            auto& node = EnsureAnyNodeContext(request.context);
            if (!node.chainman || node.chainman->IsInitialBlockDownload())
                throw JSONRPCError(RPC_MISC_ERROR, "Advertising chainstate unavailable");
            LOCK(cs_main);
            const auto* tip = node.chainman->ActiveChain().Tip();
            auto* evo = node.chainman->ActiveEvoIfLoaded();
            const auto& params = Params().GetConsensus();
            if (!tip || tip->nHeight < 0 || !evo || !evo->evodb ||
                !adscoin::AdvertisingScheduledAt(tip->nHeight, params))
                throw JSONRPCError(RPC_MISC_ERROR, "Advertising chainstate unavailable");
            const auto policy = adscoin::BuildAdConsensusPolicy(params, *tip);
            const auto genesis = params.hashGenesisBlock;
            const auto parent = tip->GetBlockHash();
            const uint64_t height = static_cast<uint32_t>(tip->nHeight);
            adscoin::AdNodeDb nodes(*evo->evodb, genesis);
            adscoin::AdAwardDb awards(*evo->evodb, genesis);
            adscoin::AdDelegationDb delegations(*evo->evodb, genesis);
            adscoin::AdReservationDb reservations(*evo->evodb, genesis);
            adscoin::AdDisputeDb disputes(*evo->evodb, genesis);
            if (!policy || !nodes.IsAtTip(parent) || !awards.IsAtTip(parent) ||
                !delegations.IsAtTip(parent) || !reservations.IsAtTip(parent) ||
                !disputes.IsAtTip(parent))
                throw JSONRPCError(RPC_MISC_ERROR, "Advertising ledgers unavailable");
            const auto state = nodes.Read(id);
            if (!state || state->registration.role != static_cast<uint8_t>(adscoin::AdNodeRole::DELIVERY))
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Unknown delivery node");
            const bool current = state->current_service_hash == adscoin::AdDeliveryKeyCommitment(key);
            const bool history_safe = state->update_sequence != 0 &&
                height >= uint64_t{state->updated_height} + policy->epochs.max_history_depth;
            const auto matches = [&](const uint256& award_id) {
                const auto record = awards.Read(award_id);
                if (!record) throw JSONRPCError(RPC_MISC_ERROR, "Missing confirmed award");
                const auto& award = record->award;
                if (award.delivery_id == id && award.delivery_key == key) return true;
                const auto delegated = delegations.Read(award_id);
                return delegated && delegated->certificate.replacement == id &&
                    delegated->certificate.replacement_key == key;
            };
            uint64_t live{0}, disputed{0}, sessions{0};
            for (const auto& [award_id, reservation] : reservations.Read(parent)) {
                if (height <= uint64_t{reservation.expires_height} + policy->epochs.max_history_depth &&
                    matches(award_id)) ++live;
            }
            // Conservatively count all retained matching disputes, even if
            // resolved. A separate retention policy can relax this later.
            for (const auto& [award_id, dispute] : disputes.Read(parent)) {
                (void)dispute;
                if (matches(award_id)) ++disputed;
            }
            {
                LOCK(g_ad_session_mutex);
                if (!LoadAdSessions(genesis))
                    throw JSONRPCError(RPC_MISC_ERROR, "Delivery session journal unavailable");
                for (const auto& [token, session] : g_ad_sessions) {
                    (void)token;
                    if (session.event.delivery_node_id == id && session.delivery_key == key) ++sessions;
                }
            }
            UniValue result{UniValue::VOBJ};
            result.pushKV("tip", parent.GetHex());
            result.pushKV("height", height);
            result.pushKV("current", current);
            result.pushKV("reservations", live);
            result.pushKV("disputes", disputed);
            result.pushKV("sessions", sessions);
            result.pushKV("history_safe", history_safe);
            result.pushKV("clear", !current && history_safe && live == 0 && disputed == 0 && sessions == 0);
            return result;
        },
    };
}

void RegisterAdvertisingDeliveryRPCCommands(CRPCTable& table)
{
    static const CRPCCommand commands[]{
        {"advertising", &putadvertisingcreative},
        {"advertising", &fetchadvertisingcreative},
        {"advertising", &getadvertisingcreative},
        {"advertising", &putadvertisingdisputeevidence},
        {"advertising", &encryptadvertisingdisputeevidence},
        {"advertising", &fetchadvertisingdisputeevidence},
        {"advertising", &serveadvertising},
        {"advertising", &getadvertisingdeliveryroute},
        {"advertising", &getadvertisingdeliverykeyretirement},
        {"advertising", &prepareadvertisingevent},
        {"advertising", &submitadvertisingevent},
    };
    for (const auto& command : commands) table.appendCommand(command.name, &command);
}
