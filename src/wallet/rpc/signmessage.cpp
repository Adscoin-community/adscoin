// Copyright (c) 2011-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <key_io.h>
#include <adscoin/ad_creative_store.h>
#include <adscoin/ad_auction_db.h>
#include <adscoin/ad_reservation_db.h>
#include <adscoin/ad_claim_db.h>
#include <common/args.h>
#include <wallet/ad_transaction.h>
#include <wallet/ad_delivery_signer.h>
#include <limits>
#include <random.h>
#include <hash.h>
#include <util/fs_helpers.h>
#include <streams.h>
#include <adscoin/ad_award_signing.h>
#include <adscoin/ad_poad_proposal.h>
#include <wallet/walletdb.h>
#include <chainparams.h>
#include <evo/evochainstate.h>
#include <node/context.h>
#include <net_processing.h>
#include <protocol.h>
#include <validation.h>
#include <wallet/context.h>
#include <util/time.h>
#include <util/strencodings.h>
#include <rpc/util.h>
#include <util/message.h>
#include <wallet/rpc/util.h>
#include <chrono>
#include <map>
#include <wallet/wallet.h>

#include <univalue.h>

namespace wallet {
RPCHelpMan signmessage()
{
    return RPCHelpMan{"signmessage",
        "\nSign a message with the private key of an address" +
          HELP_REQUIRING_PASSPHRASE,
        {
            {"address", RPCArg::Type::STR, RPCArg::Optional::NO, "The Dash address to use for the private key."},
            {"message", RPCArg::Type::STR, RPCArg::Optional::NO, "The message to create a signature of."},
        },
        RPCResult{
            RPCResult::Type::STR, "signature", "The signature of the message encoded in base 64"
        },
        RPCExamples{
            "\nUnlock the wallet for 30 seconds\n"
            + HelpExampleCli("walletpassphrase", "\"mypassphrase\" 30") +
            "\nCreate the signature\n"
            + HelpExampleCli("signmessage", "\"" + EXAMPLE_ADDRESS[0] + "\" \"my message\"") +
            "\nVerify the signature\n"
            + HelpExampleCli("verifymessage", "\"" + EXAMPLE_ADDRESS[0] + "\" \"signature\" \"my message\"") +
            "\nAs a JSON-RPC call\n"
            + HelpExampleRpc("signmessage", "\"" + EXAMPLE_ADDRESS[0] + "\", \"my message\"")
        },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
        {
            const std::shared_ptr<const CWallet> pwallet = GetWalletForJSONRPCRequest(request);
            if (!pwallet) return UniValue::VNULL;

            LOCK(pwallet->cs_wallet);

            EnsureWalletIsUnlocked(*pwallet);

            std::string strAddress = request.params[0].get_str();
            std::string strMessage = request.params[1].get_str();

            CTxDestination dest = DecodeDestination(strAddress);
            if (!IsValidDestination(dest)) {
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid address");
            }

            const PKHash* pkhash = std::get_if<PKHash>(&dest);
            if (!pkhash) {
                throw JSONRPCError(RPC_TYPE_ERROR, "Address does not refer to key");
            }

            std::string signature;
            SigningResult err = pwallet->SignMessage(strMessage, *pkhash, signature);
            if (err == SigningResult::SIGNING_FAILED) {
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, SigningResultString(err));
            } else if (err != SigningResult::OK) {
                throw JSONRPCError(RPC_WALLET_ERROR, SigningResultString(err));
            }

            return signature;
        },
    };
}
// Only sign typed advertising commitments, never an arbitrary caller hash.
// This creates an authorization, not a reservation or an on-chain transaction.
// Entry point for a real publisher placement request. The application supplies
// a unique request nonce so retries refer to the same opportunity identity.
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
            const auto* node = EnsureWalletContext(request.context).node_context;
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
    uint8_t type, uint64_t now)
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
    event.delivery_node_id = award.delivery_id;
    event.event_type = type;
    const auto claim = event.ClaimKey(genesis);
    const auto existing = g_ad_session_claims.find(claim);
    if (existing != g_ad_session_claims.end()) return existing->second;
    if (g_ad_sessions.size() >= 4096 || now > award.latest_ms) return std::nullopt;
    const auto token = GetRandHash();
    if (token.IsNull() || g_ad_sessions.count(token)) return std::nullopt;
    event.nonce = token;
    g_ad_sessions.emplace(token, AdDeliverySession{event, award.publisher_key,
        award.delivery_key, award.latest_ms});
    g_ad_session_claims.emplace(claim, token);
    if (!SaveAdSessions(genesis)) {
        g_ad_session_claims.erase(claim);
        g_ad_sessions.erase(token);
        return std::nullopt;
    }
    return token;
}
} // namespace

// Wallet scheduler owns the cursor and retry cadence. Never hold the
// session mutex across chain reads or peer-manager admission.
void ReplayAdvertisingDeliverySessions(node::NodeContext& node)
{
    if (!node.chainman || !node.peerman || node.chainman->IsInitialBlockDownload()) return;
    const auto& params = Params().GetConsensus();
    const auto genesis = params.hashGenesisBlock;
    const auto configured = gArgs.GetArg("-addeliverynode", "");
    if (configured.size() != 64 || !IsHex(configured)) return;
    const auto delivery = uint256S(configured);
    if (delivery.IsNull()) return;
    const auto key_path = gArgs.GetArg("-addeliverykeyfile", "");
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
            if (!claims.IsAtTip(parent) || !awards.IsAtTip(parent) || !reservations.IsAtTip(parent)) return;
            const uint64_t height = static_cast<uint32_t>(tip->nHeight);
            const auto confirmed = claims.Read(claim);
            const auto award = awards.Read(event.auction_id);
            const auto reservation = reservations.ReadRecord(parent, event.auction_id);
            if (confirmed) {
                retire = height >= uint64_t{confirmed->height} + policy->epochs.max_history_depth;
            } else if (reservation && award) {
                expected_key = award->award.delivery_key;
                retire = height > uint64_t{reservation->expires_height} + policy->epochs.max_history_depth;
                eligible = !reservation->released && height + 1 <= reservation->expires_height &&
                    reservation->campaign == event.campaign_id &&
                    reservation->award_commitment == award->award.Commitment(genesis) &&
                    !(reservation->consumed & (1U << (event.event_type - 1))) &&
                    reservation->prices[event.event_type - 1] > 0 &&
                    adscoin::ResolveAdAwardClaim(genesis, award->award, event).has_value();
            }
        } catch (const std::exception&) { continue; }
        if (eligible && needs_signature) {
            // Only a locally prepared, publisher-authorized event can reach
            // this point. The current confirmed award selects the public key.
            if (key_path.empty() || !SignDeliveryEvent(fs::u8path(key_path), expected_key,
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

RPCHelpMan serveadvertising()
{
    return RPCHelpMan{"serveadvertising",
        "Resolve a confirmed advertising opportunity and return its verified creative if available. "
        "Does not create an impression, receipt or charge.",
        {
            {"opportunity", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Opportunity ID returned by requestadvertising"},
            {"publisher", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Expected publisher ID"},
            {"placement", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Expected placement ID"},
            {"event", RPCArg::Type::NUM, RPCArg::Optional::NO, "Authorized event type (1, 2 or 3)"},
        },
        RPCResult{RPCResult::Type::OBJ, "", "", {
            {RPCResult::Type::STR, "status", "pending, unavailable, fetching or ready"},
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
            const auto configured = gArgs.GetArg("-addeliverynode", "");
            if (configured.size() != 64 || !IsHex(configured))
                throw JSONRPCError(RPC_MISC_ERROR, "Configure the local delivery node first");
            const auto delivery = uint256S(configured);
            if (delivery.IsNull()) throw JSONRPCError(RPC_MISC_ERROR, "Invalid local delivery node");
            auto* node = EnsureWalletContext(request.context).node_context;
            if (!node || !node->chainman || !node->peerman)
                throw JSONRPCError(RPC_MISC_ERROR, "Advertising network unavailable");
            const auto& params = Params().GetConsensus();
            const auto genesis = params.hashGenesisBlock;
            const auto resolve = [&]() -> std::pair<std::string, std::optional<adscoin::AdAwardRecord>> {
                LOCK(cs_main);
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
                const auto parent = tip->GetBlockHash();
                if (!awards.IsAtTip(parent) || !reservations.IsAtTip(parent) || !campaigns.IsAtTip(parent))
                    return {"unavailable", std::nullopt};
                const auto record = awards.ReadOpportunity(opportunity);
                if (!record) return {"pending", std::nullopt};
                const auto& award = record->award;
                if (award.publisher_id != publisher || award.placement_id != placement ||
                    award.delivery_id != delivery || static_cast<uint64_t>(now) < award.earliest_ms ||
                    static_cast<uint64_t>(now) > award.latest_ms)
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
                return {"ready", record};
            };
            UniValue result{UniValue::VOBJ};
            try {
                const auto [status, record] = resolve();
                if (!record) { result.pushKV("status", status); return result; }
                const auto& award = record->award;
                const auto bytes = adscoin::AdCreativeStore(gArgs.GetDataDirNet()).Read(award.creative_hash);
                if (!bytes) {
                    const bool queued = node->peerman->RequestAdvertisingCreative(award.creative_hash);
                    result.pushKV("status", queued ? "fetching" : "unavailable");
                } else {
                    const auto [current_status, current] = resolve();
                    if (!current || current->award.Commitment(genesis) != award.Commitment(genesis)) {
                        result.pushKV("status", current ? "unavailable" : current_status);
                        return result;
                    }
                    const auto now = GetTime<std::chrono::milliseconds>().count();
                    const auto session = now > 0 ? OpenAdSession(genesis, award,
                        static_cast<uint8_t>(event), static_cast<uint64_t>(now)) : std::nullopt;
                    if (!session) { result.pushKV("status", "unavailable"); return result; }
                    adscoin::AdDeliveryEvent claim;
                    claim.auction_id = award.Id(genesis);
                    claim.campaign_id = award.campaign_id;
                    claim.event_type = static_cast<uint8_t>(event);
                    result.pushKV("status", "ready");
                    result.pushKV("data", HexStr(*bytes));
                    result.pushKV("session", session->GetHex());
                    result.pushKV("claim", claim.ClaimKey(genesis).GetHex());
                }
                result.pushKV("auction", award.Id(genesis).GetHex());
                result.pushKV("creative", award.creative_hash.GetHex());
                result.pushKV("expires_ms", static_cast<int64_t>(award.latest_ms));
                return result;
            } catch (const EvoDbInconsistencyError&) {
                throw JSONRPCError(RPC_MISC_ERROR, "Advertising state inconsistent");
            }
        },
    };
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
            auto* node = EnsureWalletContext(request.context).node_context;
            if (!node || !node->peerman) throw JSONRPCError(RPC_MISC_ERROR, "Advertising network unavailable");
            const auto genesis = Params().GetConsensus().hashGenesisBlock;
            adscoin::AdDeliveryEvent event;
            {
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

RPCHelpMan requestadvertising()
{
    return RPCHelpMan{"requestadvertising",
        "Construct, authorize and submit an advertising opportunity using the active chain epoch. Call only for a real placement request.",
        {
            {"address", RPCArg::Type::STR, RPCArg::Optional::NO, "Publisher P2PKH wallet address"},
            {"placement_nonce", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Registered placement nonce"},
            {"nonce", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Unique application request nonce"},
            {"exchange", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Exchange node ID"},
            {"delivery", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Delivery node ID"},
            {"delivery_key", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Delivery Ed25519 public key"},
            {"event", RPCArg::Type::NUM, RPCArg::Optional::NO, "1 impression, 2 click, 3 conversion"},
            {"reserve", RPCArg::Type::AMOUNT, RPCArg::Optional::NO, "Minimum bid"},
            {"auction_ms", RPCArg::Type::NUM, RPCArg::Optional::NO, "Auction duration in milliseconds"},
            {"delivery_ms", RPCArg::Type::NUM, RPCArg::Optional::NO, "Delivery window after close in milliseconds"},
        },
        RPCResult{RPCResult::Type::OBJ, "", "", {
            {RPCResult::Type::STR_HEX, "opportunity", "Stable opportunity identifier"},
            {RPCResult::Type::STR_HEX, "payload", "Signed request for recovery or inspection"},
            {RPCResult::Type::NUM, "closes_ms", "Auction closing time"},
            {RPCResult::Type::NUM, "delivery_end_ms", "Delivery deadline"},
            {RPCResult::Type::BOOL, "accepted", "Accepted by local advertising admission"},
            {RPCResult::Type::STR, "error", "Admission diagnostic; empty on success"},
        }},
        RPCExamples{""},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            const auto wallet = GetWalletForJSONRPCRequest(request);
            if (!wallet) return UniValue::VNULL;
            auto* node = EnsureWalletContext(request.context).node_context;
            if (!node || !node->chainman || !node->peerman)
                throw JSONRPCError(RPC_MISC_ERROR, "Advertising network unavailable");
            const auto dest = DecodeDestination(request.params[0].get_str());
            const auto* pk = std::get_if<PKHash>(&dest);
            if (!pk) throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Publisher P2PKH address required");
            const CKeyID key = ToKeyID(*pk);
            adscoin::AdPeerRequest message;
            message.placement_nonce = ParseHashV(request.params[1], "placement_nonce");
            auto& r = message.opportunity;
            r.nonce = ParseHashV(request.params[2], "nonce");
            r.exchange_id = ParseHashV(request.params[3], "exchange");
            r.delivery_id = ParseHashV(request.params[4], "delivery");
            const auto delivery_key = TryParseHex<unsigned char>(request.params[5].get_str());
            if (!delivery_key || delivery_key->size() != r.delivery_key.size())
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid delivery public key");
            std::copy(delivery_key->begin(), delivery_key->end(), r.delivery_key.begin());
            const auto event = request.params[6].getInt<int>();
            if (event < 1 || event > 3) throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid event type");
            r.event_type = static_cast<uint8_t>(event);
            r.reserve = AmountFromValue(request.params[7]);
            const auto auction_ms = request.params[8].getInt<int64_t>();
            const auto delivery_ms = request.params[9].getInt<int64_t>();
            if (auction_ms <= 0 || delivery_ms <= 0 || r.reserve <= 0)
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Positive durations and reserve required");
            const auto& params = Params().GetConsensus();
            {
                LOCK(cs_main);
                const auto* tip = node->chainman->ActiveChain().Tip();
                auto* evo = node->chainman->ActiveEvoIfLoaded();
                const auto now = GetTime<std::chrono::milliseconds>().count();
                if (!tip || !evo || !evo->evodb || now <= 0 || tip->nHeight < 0 ||
                    node->chainman->IsInitialBlockDownload() ||
                    !adscoin::AdvertisingScheduledAt(tip->nHeight, params))
                    throw JSONRPCError(RPC_MISC_ERROR, "Advertising chainstate unavailable");
                const auto policy = adscoin::BuildAdConsensusPolicy(params, *tip);
                if (!policy || uint64_t(auction_ms) > policy->max_auction_ms ||
                    uint64_t(delivery_ms) > policy->max_delivery_ms ||
                    uint64_t(auction_ms) > uint64_t(std::numeric_limits<int64_t>::max() - now) ||
                    uint64_t(delivery_ms) > uint64_t(std::numeric_limits<int64_t>::max() - now - auction_ms))
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "Durations exceed advertising policy");
                const auto epoch = adscoin::AdEpochAt(policy->epochs, static_cast<uint32_t>(tip->nHeight) + 1);
                const auto anchor_height = epoch ? adscoin::AdEpochAnchor(policy->epochs, *epoch) : std::nullopt;
                const auto* anchor = anchor_height && *anchor_height <= static_cast<uint32_t>(tip->nHeight)
                    ? tip->GetAncestor(static_cast<int>(*anchor_height)) : nullptr;
                if (!anchor) throw JSONRPCError(RPC_MISC_ERROR, "No eligible epoch anchor");
                r.epoch = *epoch;
                r.anchor_height = *anchor_height;
                r.anchor = anchor->GetBlockHash();
                r.publisher_key = key;
                r.publisher_id = adscoin::AdPublisherId(params.hashGenesisBlock, key);
                r.placement_id = adscoin::AdPlacementId(params.hashGenesisBlock, r.publisher_id, message.placement_nonce);
                r.opens_ms = static_cast<uint64_t>(now);
                r.closes_ms = r.opens_ms + static_cast<uint64_t>(auction_ms);
                r.delivery_end_ms = r.closes_ms + static_cast<uint64_t>(delivery_ms);
                const adscoin::AdPeerValidation validator(*evo->evodb, params.hashGenesisBlock, *tip, *policy, r.opens_ms);
                if (!validator.Ready() || !validator.CanSign(message, key))
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "Placement or delivery assignment rejected");
                LOCK(wallet->cs_wallet);
                EnsureWalletIsUnlocked(*wallet);
                if (!SignAdWalletAuthorization(*wallet, r.Commitment(params.hashGenesisBlock), key, r.signature))
                    throw JSONRPCError(RPC_WALLET_ERROR, "Publisher authorization failed");
            }
            DataStream output{};
            output << message;
            const auto payload_hex = HexStr(output);
            const auto error = node->peerman->SubmitAdvertising(NetMsgType::ADREQUEST, output);
            UniValue result{UniValue::VOBJ};
            result.pushKV("opportunity", r.Id(params.hashGenesisBlock).GetHex());
            result.pushKV("payload", payload_hex);
            result.pushKV("closes_ms", static_cast<int64_t>(r.closes_ms));
            result.pushKV("delivery_end_ms", static_cast<int64_t>(r.delivery_end_ms));
            result.pushKV("accepted", !error);
            result.pushKV("error", error.value_or(""));
            return result;
        },
    };
}

RPCHelpMan signadvertising()
{
    return RPCHelpMan{"signadvertising",
        "Sign a structured advertising payload with a wallet key. "
        "Inspect the price, campaign and recipient before authorizing. "
        "The caller must submit the resulting payload separately." + HELP_REQUIRING_PASSPHRASE,
        {
            {"address", RPCArg::Type::STR, RPCArg::Optional::NO, "Wallet P2PKH signing address"},
            {"command", RPCArg::Type::STR, RPCArg::Optional::NO, "adrequest, adbid, advertiseraward or exchangeaward"},
            {"payload", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Unsigned serialized request, bid or award proposal"},
        },
        RPCResult{RPCResult::Type::OBJ, "", "", {
            {RPCResult::Type::STR, "command", "Command for submitadvertising"},
            {RPCResult::Type::STR_HEX, "payload", "Signed protocol payload"},
            {RPCResult::Type::STR_HEX, "digest", "Signed advertising commitment"},
        }},
        RPCExamples{HelpExampleCli("signadvertising", "\"<address>\" \"adrequest\" \"<hex>\"")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            const auto wallet = GetWalletForJSONRPCRequest(request);
            if (!wallet) return UniValue::VNULL;
            const auto dest = DecodeDestination(request.params[0].get_str());
            const auto* pkhash = std::get_if<PKHash>(&dest);
            if (!pkhash) throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Expected a P2PKH signing address");
            const auto keyid = ToKeyID(*pkhash);
            const auto& command = request.params[1].get_str();
            const auto& hex = request.params[2].get_str();
            const auto& genesis = Params().GetConsensus().hashGenesisBlock;
            size_t limit{0};
            if (command == "adrequest") limit = adscoin::AD_PEER_REQUEST_LIMIT;
            else if (command == "adbid") limit = adscoin::AD_PEER_BID_LIMIT;
            else if (command == "advertiseraward" || command == "exchangeaward") limit = adscoin::AD_PEER_AWARD_LIMIT;
            else throw JSONRPCError(RPC_INVALID_PARAMETER, "Unknown advertising signing command");
            if (hex.empty() || hex.size() > 2 * limit || hex.size() % 2)
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid payload length");
            const auto bytes = TryParseHex<unsigned char>(hex);
            if (!bytes) throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid payload hex");
            DataStream input{Span<const uint8_t>{*bytes}}, output{};
            uint256 digest;
            const std::array<uint8_t, 65> empty{};
            std::string wire_command = command;
            const auto* node = EnsureWalletContext(request.context).node_context;
            if (!node || !node->chainman)
                throw JSONRPCError(RPC_MISC_ERROR, "Advertising chainstate unavailable");
            auto& chainman = *node->chainman;
            LOCK(cs_main);
            const auto* tip = chainman.ActiveChain().Tip();
            const auto& params = Params().GetConsensus();
            const auto now = GetTime<std::chrono::milliseconds>().count();
            if (!tip || now <= 0 || chainman.IsInitialBlockDownload() ||
                !adscoin::AdvertisingScheduledAt(int64_t{tip->nHeight}, params))
                throw JSONRPCError(RPC_MISC_ERROR, "Advertising is not active on the synchronized chain");
            const auto policy = adscoin::BuildAdConsensusPolicy(params, *tip);
            auto* evo = chainman.ActiveEvoIfLoaded();
            if (!policy || !evo || !evo->evodb)
                throw JSONRPCError(RPC_MISC_ERROR, "Advertising chain policy unavailable");
            const adscoin::AdPeerValidation validator(*evo->evodb, genesis, *tip, *policy,
                static_cast<uint64_t>(now));
            if (!validator.Ready())
                throw JSONRPCError(RPC_MISC_ERROR, "Advertising database unavailable");
            LOCK(wallet->cs_wallet);
            EnsureWalletIsUnlocked(*wallet);
            const auto sign = [&](const uint256& hash, std::array<uint8_t, 65>& signature) {
                std::vector<unsigned char> compact;
                if (!wallet->SignSpecialTxPayload(hash, keyid, compact) || compact.size() != signature.size())
                    throw JSONRPCError(RPC_WALLET_ERROR, "Advertising signing key unavailable");
                std::copy(compact.begin(), compact.end(), signature.begin());
                if (!adscoin::VerifyAdAwardSignature(hash, keyid, signature))
                    throw JSONRPCError(RPC_WALLET_ERROR, "Advertising signature requires a compressed key");
                digest = hash;
            };
            if (command == "adrequest") {
                auto p = adscoin::DecodeAdPeerRequest(input);
                if (!p || p->opportunity.signature != empty || p->opportunity.publisher_key != keyid ||
                    p->opportunity.publisher_id != adscoin::AdPublisherId(genesis, keyid) ||
                    p->opportunity.placement_id != adscoin::AdPlacementId(genesis, p->opportunity.publisher_id, p->placement_nonce) ||
                    !validator.CanSign(*p, keyid))
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid unsigned publisher request");
                sign(p->opportunity.Commitment(genesis), p->opportunity.signature);
                output << *p;
            } else if (command == "adbid") {
                auto p = adscoin::DecodeAdPeerBid(input);
                if (!p || p->bid.signature != empty || !p->request.Verify(genesis) ||
                    p->bid.request != p->request.opportunity.Commitment(genesis) ||
                    !p->terms.Allows(p->request.opportunity, p->bid) || !validator.CanSign(*p, keyid))
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid unsigned advertising bid");
                sign(p->bid.Commitment(genesis), p->bid.signature);
                output << *p;
            } else {
                auto p = adscoin::DecodeAdPeerAward(input);
                if (!p || p->award.advertiser_signature != empty || p->award.exchange_signature != empty ||
                    !adscoin::AdPeerRequest{1, p->request, p->placement_nonce}.Verify(genesis))
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid unsigned award proposal");
                const auto winner = std::max_element(p->bids.begin(), p->bids.end(),
                    [](const auto& a, const auto& b) {
                        return a.price < b.price || (a.price == b.price && b.campaign_id < a.campaign_id);
                    });
                if (!adscoin::MatchAdWinningAward(genesis, p->request, *winner, p->award))
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "Award does not match winning bid");
                for (size_t i = 0; i < p->bids.size(); ++i)
                    if (p->bids[i].request != p->request.Commitment(genesis) ||
                        !p->terms[i].Allows(p->request, p->bids[i]))
                        throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid award bid terms");
                const auto signers = validator.ResolveAwardSigners(*p);
                if (!signers || (command == "advertiseraward" ? signers->advertiser : signers->exchange) != keyid)
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "Wallet key is not the authorized award signer");
                adscoin::AdAwardSignatureMessage message;
                message.role = command == "advertiseraward" ? 1 : 2;
                message.proposal = std::move(*p);
                sign(message.proposal.award.Commitment(genesis), message.signature);
                output << message;
                wire_command = "adawardsig";
            }
            UniValue result{UniValue::VOBJ};
            result.pushKV("command", wire_command);
            result.pushKV("payload", HexStr(output));
            result.pushKV("digest", digest.GetHex());
            return result;
        },
    };
}
static adscoin::AdPoADVoteMessage SignAdvertisingPoAD(CWallet& wallet, const node::NodeContext* node,
    const uint256& id, const adscoin::AdPoADProposal& proposal,
    const adscoin::AdPoADPrepareCertificate& certificate)
{
    if (!node || !node->chainman) throw JSONRPCError(RPC_MISC_ERROR, "Chainstate unavailable");
    auto& chainman = *node->chainman;
    LOCK(cs_main);
    const auto* tip = chainman.ActiveChain().Tip();
    const auto& params = Params().GetConsensus();
    auto* evo = chainman.ActiveEvoIfLoaded();
    if (!tip || !evo || !evo->evodb || chainman.IsInitialBlockDownload() ||
        !adscoin::AdvertisingScheduledAt(tip->nHeight, params))
        throw JSONRPCError(RPC_MISC_ERROR, "Advertising inactive or chain not synchronized");
    const auto policy = adscoin::BuildAdConsensusPolicy(params, *tip);
    adscoin::AdChainState state(*evo->evodb, params.hashGenesisBlock);
    if (!policy || !state.IsAtTip(tip->GetBlockHash()))
        throw JSONRPCError(RPC_MISC_ERROR, "Advertising state unavailable");
    auto candidate = state.Begin(*tip);
    const auto validated = adscoin::ValidateAdPoADProposal(params.hashGenesisBlock,
        *candidate, *policy, proposal);
    if (!validated) throw JSONRPCError(RPC_INVALID_PARAMETER, "PoAD proposal rejected");
    const auto& quorum = validated->quorum;
    const auto member = std::find_if(quorum.members.begin(), quorum.members.end(),
        [&](const auto& m) { return m.id == id; });
    if (member == quorum.members.end())
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Node is not an assigned verifier");
    const adscoin::AdVerifierSlot slot{quorum.anchor, quorum.assignment, member->id,
        quorum.anchor_height, member->sequence};
    const auto commitment = proposal.batch.Commitment(params.hashGenesisBlock);
    if (certificate.commitment != commitment ||
        !adscoin::VerifyAdPoADPrepareCertificate(params.hashGenesisBlock, quorum, certificate))
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Valid prepare certificate required");
    const auto digest = adscoin::AdVerifierDecisionHash(params.hashGenesisBlock, slot, commitment);
    LOCK(wallet.cs_wallet);
    EnsureWalletIsUnlocked(wallet);
    std::vector<unsigned char> signature;
    if (!wallet.SignSpecialTxPayload(digest, CKeyID{member->operator_key}, signature) ||
        signature.size() != 65)
        throw JSONRPCError(RPC_WALLET_ERROR, "Assigned operator key unavailable");
    adscoin::AdPoADVoteMessage message;
    message.proposal = proposal;
    message.vote.member_index = static_cast<uint8_t>(member - quorum.members.begin());
    std::copy(signature.begin(), signature.end(), message.vote.signature.begin());
    if (!adscoin::VerifyAdVerifierDecision(params.hashGenesisBlock, slot,
            adscoin::AdVerifierDecision{commitment, message.vote.signature}, member->operator_key))
        throw JSONRPCError(RPC_WALLET_ERROR, "Invalid verifier signature");
    // Never return a signature before the write-once decision commits.
    WalletBatch journal(wallet.GetDatabase());
    const auto journal_key = adscoin::AdVerifierJournalKey(params.hashGenesisBlock, slot);
    if (!journal.FinalizeAdPoADRound<adscoin::AdPoADRoundState>(journal_key, commitment, [&](auto& durable) {
            return durable.Lock(params.hashGenesisBlock, quorum, certificate) && durable.Finalize(commitment);
        }))
        throw JSONRPCError(RPC_WALLET_ERROR, "Prepare lock or irreversible decision rejected");
    return message;
}

// No validation callback waits on this scheduler path. Submit only after
// SignAdvertisingPoAD releases chain and wallet locks and commits its journal.
bool TryAutomaticAdvertisingVote(CWallet& wallet, node::NodeContext& node,
    const uint256& id, const std::vector<uint8_t>& bytes)
{
    if (!node.peerman || wallet.IsLocked() ||
        wallet.IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS)) return false;
    try {
        DataStream input{Span<const uint8_t>{bytes}};
        const auto prepared = adscoin::DecodeAdPeerPayload<adscoin::AdPoADPreparedProposal>(
            input, adscoin::AdPoADPreparedProposal::MAX_WIRE_BYTES);
        if (!prepared || !prepared->ValidShape()) return false;
        const auto vote = SignAdvertisingPoAD(wallet, &node, id, prepared->proposal, prepared->certificate);
        DataStream output{};
        output << vote;
        return !node.peerman->SubmitAdvertising(NetMsgType::ADPOADVOTE, output);
    } catch (const UniValue&) {
        return false;
    } catch (const std::exception& e) {
        LogPrint(BCLog::NET, "Automatic PoAD vote deferred: %s\n", e.what());
        return false;
    }
}

static adscoin::AdPoADPrepareMessage SignAdvertisingPrepare(CWallet& wallet,
    const node::NodeContext* node, const uint256& id,
    const adscoin::AdPoADProposal& proposal, uint32_t round)
{
    if (!node || !node->chainman) throw JSONRPCError(RPC_MISC_ERROR, "Chainstate unavailable");
    LOCK(cs_main);
    auto& chainman = *node->chainman;
    const auto* tip = chainman.ActiveChain().Tip();
    const auto& params = Params().GetConsensus();
    auto* evo = chainman.ActiveEvoIfLoaded();
    if (!tip || !evo || !evo->evodb || chainman.IsInitialBlockDownload() ||
        !adscoin::AdvertisingScheduledAt(tip->nHeight, params))
        throw JSONRPCError(RPC_MISC_ERROR, "Advertising state unavailable");
    const auto policy = adscoin::BuildAdConsensusPolicy(params, *tip);
    adscoin::AdChainState state(*evo->evodb, params.hashGenesisBlock);
    if (!policy || !state.IsAtTip(tip->GetBlockHash()))
        throw JSONRPCError(RPC_MISC_ERROR, "Advertising policy or database unavailable");
    auto candidate = state.Begin(*tip);
    const auto checked = adscoin::ValidateAdPoADProposal(params.hashGenesisBlock, *candidate, *policy, proposal);
    if (!checked) throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid PoAD proposal");
    const auto& quorum = checked->quorum;
    const auto member = std::find_if(quorum.members.begin(), quorum.members.end(),
        [&](const auto& m) { return m.id == id; });
    if (member == quorum.members.end())
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Node is not an assigned verifier");
    const adscoin::AdVerifierSlot slot{quorum.anchor, quorum.assignment, member->id,
        quorum.anchor_height, member->sequence};
    adscoin::AdPoADPrepareMessage message;
    message.proposal = proposal;
    message.prepare.round = round;
    message.prepare.commitment = proposal.batch.Commitment(params.hashGenesisBlock);
    message.prepare.vote.member_index = static_cast<uint8_t>(member - quorum.members.begin());
    LOCK(wallet.cs_wallet);
    EnsureWalletIsUnlocked(wallet);
    std::vector<unsigned char> signature;
    const auto digest = adscoin::AdPoADPrepareHash(params.hashGenesisBlock, slot, round,
        message.prepare.commitment);
    if (!wallet.SignSpecialTxPayload(digest, CKeyID{member->operator_key}, signature) || signature.size() != 65)
        throw JSONRPCError(RPC_WALLET_ERROR, "Assigned operator key unavailable");
    std::copy(signature.begin(), signature.end(), message.prepare.vote.signature.begin());
    if (!adscoin::VerifyAdPoADPrepare(params.hashGenesisBlock, quorum, message.prepare))
        throw JSONRPCError(RPC_WALLET_ERROR, "Invalid prepare signature");
    WalletBatch journal(wallet.GetDatabase());
    if (!journal.UpdateAdPoADRound<adscoin::AdPoADRoundState>(
            adscoin::AdVerifierJournalKey(params.hashGenesisBlock, slot), [&](auto& durable) {
                // Higher rounds require a future authenticated view-change proof.
                // An operator-supplied number alone cannot advance the state.
                return durable.round == round && durable.Prepare(message.prepare.commitment);
            }))
        throw JSONRPCError(RPC_WALLET_ERROR, "Conflicting prepare or unavailable round journal");
    return message;
}

bool TryAutomaticAdvertisingPrepare(CWallet& wallet, node::NodeContext& node,
    const uint256& id, const std::vector<uint8_t>& bytes)
{
    if (!node.peerman || wallet.IsLocked() ||
        wallet.IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS)) return false;
    try {
        DataStream input{Span<const uint8_t>{bytes}};
        const auto proposal = adscoin::DecodeAdPeerPayload<adscoin::AdPoADProposal>(
            input, adscoin::AdPoADProposal::MAX_WIRE_BYTES);
        if (!proposal) return false;
        const auto message = SignAdvertisingPrepare(wallet, &node, id, *proposal, 0);
        DataStream output{};
        output << message;
        return !node.peerman->SubmitAdvertising(NetMsgType::ADPOADPREP, output);
    } catch (const UniValue&) {
        return false;
    } catch (const std::exception& e) {
        LogPrint(BCLog::NET, "Automatic PoAD prepare deferred: %s\n", e.what());
        return false;
    }
}

// Validate the assignment under cs_main and keep wallet state transitions
// under cs_wallet. Network submission is deliberately outside both locks.
static adscoin::AdPoADViewMessage SignAdvertisingView(CWallet& wallet,
    const node::NodeContext* node, const uint256& id,
    const adscoin::AdPoADProposal& proposal, uint32_t next,
    const std::optional<adscoin::AdPoADPrepareCertificate>& lock)
{
    if (!node || !node->chainman) throw JSONRPCError(RPC_MISC_ERROR, "Chainstate unavailable");
    LOCK(cs_main);
    auto& chainman = *node->chainman;
    const auto* tip = chainman.ActiveChain().Tip();
    const auto& params = Params().GetConsensus();
    auto* evo = chainman.ActiveEvoIfLoaded();
    if (!tip || !evo || !evo->evodb || chainman.IsInitialBlockDownload() ||
        !adscoin::AdvertisingScheduledAt(tip->nHeight, params))
        throw JSONRPCError(RPC_MISC_ERROR, "Advertising state unavailable");
    const auto policy = adscoin::BuildAdConsensusPolicy(params, *tip);
    adscoin::AdChainState state(*evo->evodb, params.hashGenesisBlock);
    if (!policy || !state.IsAtTip(tip->GetBlockHash()))
        throw JSONRPCError(RPC_MISC_ERROR, "Advertising state unavailable");
    auto candidate = state.Begin(*tip);
    const auto checked = adscoin::ValidateAdPoADProposal(params.hashGenesisBlock, *candidate, *policy, proposal);
    if (!checked) throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid proposal");
    const auto& quorum = checked->quorum;
    const auto member = std::find_if(quorum.members.begin(), quorum.members.end(),
        [&](const auto& m) { return m.id == id; });
    if (member == quorum.members.end())
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Node is not an assigned verifier");
    const adscoin::AdVerifierSlot slot{quorum.anchor, quorum.assignment, member->id,
        quorum.anchor_height, member->sequence};
    const auto key = adscoin::AdVerifierJournalKey(params.hashGenesisBlock, slot);
    LOCK(wallet.cs_wallet);
    EnsureWalletIsUnlocked(wallet);
    WalletBatch journal(wallet.GetDatabase());
    uint256 decision;
    if (!journal.ReadAdVerifierDecision(key, decision) || !decision.IsNull())
        throw JSONRPCError(RPC_WALLET_ERROR, "Irreversible final decision exists or journal unreadable");
    adscoin::AdPoADViewMessage message;
    message.proposal = proposal;
    message.change.next_round = next;
    message.change.vote.member_index = static_cast<uint8_t>(member - quorum.members.begin());
    if (!journal.UpdateAdPoADRound<adscoin::AdPoADRoundState>(key, [&](auto& durable) {
            if (!durable.ReserveView(next)) return false;
            message.change.locked = durable.view_lock;
            message.change.locked_round = durable.view_lock_round;
            if (durable.view_lock.IsNull()) return !lock;
            if (!lock || lock->commitment != durable.view_lock ||
                lock->round != durable.view_lock_round ||
                !adscoin::VerifyAdPoADPrepareCertificate(params.hashGenesisBlock, quorum, *lock))
                return false;
            message.locks.push_back(*lock);
            return true;
        }))
        throw JSONRPCError(RPC_WALLET_ERROR, "View reservation or lock proof rejected");
    std::vector<unsigned char> signature;
    if (!wallet.SignSpecialTxPayload(adscoin::AdPoADViewChangeHash(params.hashGenesisBlock, slot,
            message.change), CKeyID{member->operator_key}, signature) || signature.size() != 65)
        throw JSONRPCError(RPC_WALLET_ERROR, "Operator key unavailable");
    std::copy(signature.begin(), signature.end(), message.change.vote.signature.begin());
    if (!adscoin::VerifyAdPoADViewChange(params.hashGenesisBlock, quorum, message.change))
        throw JSONRPCError(RPC_WALLET_ERROR, "Invalid view signature");
    return message;
}

static void ApplyAdvertisingView(CWallet& wallet, const node::NodeContext* node,
    const uint256& id, const adscoin::AdPoADProposal& proposal,
    const adscoin::AdPoADViewCertificate& certificate)
{
    if (!node || !node->chainman) throw JSONRPCError(RPC_MISC_ERROR, "Chainstate unavailable");
    LOCK(cs_main);
    auto& chainman = *node->chainman;
    const auto* tip = chainman.ActiveChain().Tip();
    const auto& params = Params().GetConsensus();
    auto* evo = chainman.ActiveEvoIfLoaded();
    if (!tip || !evo || !evo->evodb || chainman.IsInitialBlockDownload() ||
        !adscoin::AdvertisingScheduledAt(tip->nHeight, params))
        throw JSONRPCError(RPC_MISC_ERROR, "Advertising state unavailable");
    const auto policy = adscoin::BuildAdConsensusPolicy(params, *tip);
    adscoin::AdChainState state(*evo->evodb, params.hashGenesisBlock);
    if (!policy || !state.IsAtTip(tip->GetBlockHash()))
        throw JSONRPCError(RPC_MISC_ERROR, "Advertising state unavailable");
    auto candidate = state.Begin(*tip);
    const auto checked = adscoin::ValidateAdPoADProposal(params.hashGenesisBlock, *candidate, *policy, proposal);
    if (!checked) throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid proposal");
    const auto& quorum = checked->quorum;
    const auto member = std::find_if(quorum.members.begin(), quorum.members.end(),
        [&](const auto& m) { return m.id == id; });
    if (member == quorum.members.end())
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Node is not an assigned verifier");
    const adscoin::AdVerifierSlot slot{quorum.anchor, quorum.assignment, member->id,
        quorum.anchor_height, member->sequence};
    const auto key = adscoin::AdVerifierJournalKey(params.hashGenesisBlock, slot);
    LOCK(wallet.cs_wallet);
    EnsureWalletIsUnlocked(wallet);
    WalletBatch journal(wallet.GetDatabase());
    uint256 decision;
    if (!journal.ReadAdVerifierDecision(key, decision) || !decision.IsNull())
        throw JSONRPCError(RPC_WALLET_ERROR, "Irreversible final decision exists or journal unreadable");
    if (!journal.UpdateAdPoADRound<adscoin::AdPoADRoundState>(key, [&](auto& durable) {
            return durable.AdvanceCertified(params.hashGenesisBlock, quorum, certificate);
        }))
        throw JSONRPCError(RPC_WALLET_ERROR, "View certificate or durable transition rejected");
}

// Recovery scheduling is keyed by assignment, not proposal commitment:
// competing proposals must share one timeout and one durable vote.
bool TryAutomaticAdvertisingRecovery(CWallet& wallet, node::NodeContext& node,
    const uint256& id, const std::vector<uint8_t>& bytes,
    std::map<uint256, std::pair<uint32_t, std::chrono::steady_clock::time_point>>& deadlines)
{
    if (!node.peerman || !node.chainman || wallet.IsLocked() ||
        wallet.IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS)) return false;
    try {
        DataStream input{Span<const uint8_t>{bytes}};
        const auto proposal = adscoin::DecodeAdPeerPayload<adscoin::AdPoADProposal>(
            input, adscoin::AdPoADProposal::MAX_WIRE_BYTES);
        if (!proposal || !proposal->ValidShape()) return false;
        adscoin::AdPoADRoundState durable;
        uint256 key;
        uint256 genesis;
        {
            LOCK(cs_main);
            const auto* tip = node.chainman->ActiveChain().Tip();
            const auto& params = Params().GetConsensus();
            genesis = params.hashGenesisBlock;
            auto* evo = node.chainman->ActiveEvoIfLoaded();
            if (!tip || !evo || !evo->evodb || node.chainman->IsInitialBlockDownload() ||
                !adscoin::AdvertisingScheduledAt(tip->nHeight, params)) return false;
            const auto policy = adscoin::BuildAdConsensusPolicy(params, *tip);
            adscoin::AdChainState state(*evo->evodb, genesis);
            if (!policy || !state.IsAtTip(tip->GetBlockHash())) return false;
            auto candidate = state.Begin(*tip);
            const auto checked = adscoin::ValidateAdPoADProposal(genesis, *candidate, *policy, *proposal);
            if (!checked) return false;
            const auto& quorum = checked->quorum;
            const auto member = std::find_if(quorum.members.begin(), quorum.members.end(),
                [&](const auto& m) { return m.id == id; });
            if (member == quorum.members.end()) return false;
            const adscoin::AdVerifierSlot slot{quorum.anchor, quorum.assignment, member->id,
                quorum.anchor_height, member->sequence};
            key = adscoin::AdVerifierJournalKey(genesis, slot);
            LOCK(wallet.cs_wallet);
            WalletBatch journal(wallet.GetDatabase());
            uint256 decision;
            if (!journal.ReadAdVerifierDecision(key, decision) ||
                !journal.ReadAdPoADRound(key, durable)) return false;
            if (!decision.IsNull() || !durable.finalized.IsNull()) {
                deadlines.erase(key);
                return false;
            }
        }
        if (durable.round == std::numeric_limits<uint32_t>::max()) return false;
        const auto next = durable.round + 1;
        // Apply a collected certificate immediately, even if the local
        // timeout has not yet elapsed. No peer call holds wallet/chain locks.
        if (const auto cert_bytes = node.peerman->GetAdvertisingViewCertificate(bytes, next)) {
            DataStream cert_input{Span<const uint8_t>{*cert_bytes}};
            const auto cert = adscoin::DecodeAdPeerPayload<adscoin::AdPoADViewCertificate>(cert_input, 4096);
            if (cert && cert->next_round == next) {
                ApplyAdvertisingView(wallet, &node, id, *proposal, *cert);
                deadlines.erase(key);
                return true;
            }
        }
        const auto commitment = proposal->batch.Commitment(genesis);
        const auto now = std::chrono::steady_clock::now();
        // Bound local scheduling metadata independently of network pools.
        if (!deadlines.count(key) && deadlines.size() >= 256) {
            const auto oldest = std::min_element(deadlines.begin(), deadlines.end(),
                [](const auto& a, const auto& b) { return a.second.second < b.second.second; });
            deadlines.erase(oldest);
        }
        const auto delay = std::chrono::seconds{60 * (1U << std::min(durable.round, 4U))};
        auto [it, inserted] = deadlines.try_emplace(key, std::make_pair(durable.round, now + delay));
        if (!inserted && it->second.first != durable.round)
            it->second = {durable.round, now + delay};
        if (!durable.view_target && now < it->second.second) {
            // Recovered rounds use the same durable prepare reservation as
            // round zero. Never replace an already prepared or locked value.
            if (durable.round && (durable.locked.IsNull() || durable.locked == commitment) &&
                (durable.prepared.IsNull() || durable.prepared == commitment)) {
                const auto vote = SignAdvertisingPrepare(wallet, &node, id, *proposal, durable.round);
                DataStream output{};
                output << vote;
                return !node.peerman->SubmitAdvertising(NetMsgType::ADPOADPREP, output);
            }
            return false;
        }
        // A completed prepare quorum for this proposal gets a chance to
        // finalize before the worker abandons its current round.
        if (!durable.view_target && node.peerman->GetAdvertisingPrepareCertificate(bytes, commitment, durable.round)) {
            it->second.second = now + std::chrono::seconds{30};
            return false;
        }
        std::optional<adscoin::AdPoADPrepareCertificate> lock;
        const auto& locked = durable.view_target ? durable.view_lock : durable.locked;
        const auto lock_round = durable.view_target ? durable.view_lock_round : durable.lock_round;
        if (!locked.IsNull()) {
            const auto proof = node.peerman->GetAdvertisingPrepareCertificate(bytes, locked, lock_round);
            if (!proof) return false;
            DataStream proof_input{Span<const uint8_t>{*proof}};
            lock = adscoin::DecodeAdPeerPayload<adscoin::AdPoADPrepareCertificate>(proof_input, 512);
            if (!lock) return false;
        }
        const auto vote = SignAdvertisingView(wallet, &node, id, *proposal, next, lock);
        DataStream output{};
        output << vote;
        return !node.peerman->SubmitAdvertising(NetMsgType::ADPOADVIEW, output);
    } catch (const UniValue&) {
        return false;
    } catch (const std::exception& e) {
        LogPrint(BCLog::NET, "Automatic PoAD recovery deferred: %s\n", e.what());
        return false;
    }
}

RPCHelpMan changeadvertisingpoadview()
{
    return RPCHelpMan{"changeadvertisingpoadview",
        "Reserve and sign a view-change vote, or apply a locally collected view certificate. "
        "Does not clear an irreversible final decision.",
        {
            {"node", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Assigned verifier node ID"},
            {"proposal", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Serialized PoAD proposal"},
            {"round", RPCArg::Type::NUM, RPCArg::Optional::NO, "Target round"},
            {"apply", RPCArg::Type::BOOL, RPCArg::Default{false}, "Apply collected certificate instead of voting"},
            {"lock", RPCArg::Type::STR_HEX, RPCArg::Optional::OMITTED, "Prepare certificate matching the saved lock"},
        },
        RPCResult{RPCResult::Type::OBJ, "", "", {
            {RPCResult::Type::NUM, "round", "Target round"},
            {RPCResult::Type::BOOL, "applied", "Certificate applied"},
            {RPCResult::Type::STR_HEX, "payload", "Signed vote or applied certificate"},
        }},
        RPCExamples{""},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            const auto wallet = GetWalletForJSONRPCRequest(request);
            if (!wallet) return UniValue::VNULL;
            const auto id = ParseHashV(request.params[0], "node");
            const auto& hex = request.params[1].get_str();
            if (hex.size() > 2 * adscoin::AdPoADProposal::MAX_WIRE_BYTES)
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Proposal too large");
            const auto bytes = TryParseHex<unsigned char>(hex);
            if (!bytes) throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid proposal hex");
            DataStream input{Span<const uint8_t>{*bytes}};
            const auto proposal = adscoin::DecodeAdPeerPayload<adscoin::AdPoADProposal>(
                input, adscoin::AdPoADProposal::MAX_WIRE_BYTES);
            if (!proposal || !proposal->ValidShape()) throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid proposal");
            const auto round = request.params[2].getInt<int64_t>();
            if (round <= 0 || round > std::numeric_limits<uint32_t>::max())
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid round");
            auto* node = EnsureWalletContext(request.context).node_context;
            if (!node || !node->peerman) throw JSONRPCError(RPC_MISC_ERROR, "Peer manager unavailable");
            const bool apply = !request.params[3].isNull() && request.params[3].get_bool();
            DataStream output{};
            if (apply) {
                if (!request.params[4].isNull()) throw JSONRPCError(RPC_INVALID_PARAMETER, "Lock argument is for voting");
                const auto cert_bytes = node->peerman->GetAdvertisingViewCertificate(*bytes, static_cast<uint32_t>(round));
                if (!cert_bytes) throw JSONRPCError(RPC_MISC_ERROR, "View certificate unavailable");
                DataStream cert_input{Span<const uint8_t>{*cert_bytes}};
                const auto cert = adscoin::DecodeAdPeerPayload<adscoin::AdPoADViewCertificate>(cert_input, 4096);
                if (!cert || cert->next_round != round) throw JSONRPCError(RPC_MISC_ERROR, "Invalid view certificate");
                ApplyAdvertisingView(*wallet, node, id, *proposal, *cert);
                output << *cert;
            } else {
                std::optional<adscoin::AdPoADPrepareCertificate> lock;
                if (!request.params[4].isNull()) {
                    const auto& lock_hex = request.params[4].get_str();
                    if (lock_hex.size() > 1024) throw JSONRPCError(RPC_INVALID_PARAMETER, "Lock proof too large");
                    const auto lock_bytes = TryParseHex<unsigned char>(lock_hex);
                    if (!lock_bytes) throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid lock hex");
                    DataStream lock_input{Span<const uint8_t>{*lock_bytes}};
                    lock = adscoin::DecodeAdPeerPayload<adscoin::AdPoADPrepareCertificate>(lock_input, 512);
                    if (!lock) throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid lock proof");
                }
                const auto message = SignAdvertisingView(*wallet, node, id, *proposal, static_cast<uint32_t>(round), lock);
                output << message;
                DataStream relay{output};
                if (const auto error = node->peerman->SubmitAdvertising(NetMsgType::ADPOADVIEW, relay))
                    throw JSONRPCError(RPC_MISC_ERROR, *error);
            }
            UniValue result{UniValue::VOBJ};
            result.pushKV("round", round);
            result.pushKV("applied", apply);
            result.pushKV("payload", HexStr(output));
            return result;
        },
    };
}

RPCHelpMan prepareadvertisingpoad()
{
    return RPCHelpMan{"prepareadvertisingpoad",
        "Sign and optionally submit a PoAD prepare vote after durable round-state reservation. "
        "This does not authorize settlement or advance the round.",
        {
            {"node", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Assigned verifier node ID"},
            {"proposal", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Serialized PoAD proposal"},
            {"round", RPCArg::Type::NUM, RPCArg::Default{0}, "Current durable round"},
            {"broadcast", RPCArg::Type::BOOL, RPCArg::Default{true}, "Submit prepare to peers"},
        },
        RPCResult{RPCResult::Type::OBJ, "", "", {
            {RPCResult::Type::STR_HEX, "payload", "Signed prepare message"},
            {RPCResult::Type::BOOL, "broadcast", "Locally submitted"},
        }},
        RPCExamples{""},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            const auto wallet = GetWalletForJSONRPCRequest(request);
            if (!wallet) return UniValue::VNULL;
            const auto id = ParseHashV(request.params[0], "node");
            const auto& hex = request.params[1].get_str();
            if (hex.size() > 2 * adscoin::AdPoADProposal::MAX_WIRE_BYTES)
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Proposal too large");
            const auto bytes = TryParseHex<unsigned char>(hex);
            if (!bytes) throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid proposal hex");
            DataStream input{Span<const uint8_t>{*bytes}};
            const auto proposal = adscoin::DecodeAdPeerPayload<adscoin::AdPoADProposal>(
                input, adscoin::AdPoADProposal::MAX_WIRE_BYTES);
            if (!proposal) throw JSONRPCError(RPC_INVALID_PARAMETER, "Malformed proposal");
            const auto round = request.params[2].isNull() ? 0 : request.params[2].getInt<int64_t>();
            if (round < 0 || round > std::numeric_limits<uint32_t>::max())
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid round");
            auto* node = EnsureWalletContext(request.context).node_context;
            const auto message = SignAdvertisingPrepare(*wallet, node, id, *proposal, static_cast<uint32_t>(round));
            DataStream output{};
            output << message;
            UniValue result{UniValue::VOBJ};
            result.pushKV("payload", HexStr(output));
            const bool broadcast = request.params[3].isNull() || request.params[3].get_bool();
            if (broadcast) {
                if (!node || !node->peerman) throw JSONRPCError(RPC_MISC_ERROR, "Peer manager unavailable");
                if (const auto error = node->peerman->SubmitAdvertising(NetMsgType::ADPOADPREP, output))
                    throw JSONRPCError(RPC_MISC_ERROR, *error);
            }
            result.pushKV("broadcast", broadcast);
            return result;
        },
    };
}

RPCHelpMan signadvertisingpoad()
{
    return RPCHelpMan{"signadvertisingpoad",
        "Authenticate a prepared PoAD proposal against confirmed advertising state and sign as an assigned verifier. "
        "A conflicting decision for the same slot is permanently refused by this wallet. "
        "Does not submit or broadcast the vote.",
        {
            {"node", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Assigned verifier node identifier"},
            {"proposal", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Serialized PoAD proposal with 4-of-5 prepare certificate"},
        },
        RPCResult{RPCResult::Type::OBJ, "", "", {
            {RPCResult::Type::STR_HEX, "payload", "Serialized signed PoAD vote"},
            {RPCResult::Type::STR_HEX, "commitment", "Batch commitment"},
            {RPCResult::Type::NUM, "member_index", "Assigned quorum member index"},
        }},
        RPCExamples{""},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            const auto wallet = GetWalletForJSONRPCRequest(request);
            if (!wallet) return UniValue::VNULL;
            const auto id = ParseHashV(request.params[0], "node");
            const auto& hex = request.params[1].get_str();
            if (hex.empty() || hex.size() > 2 * adscoin::AdPoADPreparedProposal::MAX_WIRE_BYTES || hex.size() % 2)
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid PoAD proposal length");
            const auto bytes = TryParseHex<unsigned char>(hex);
            if (!bytes) throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid proposal hex");
            DataStream input{Span<const uint8_t>{*bytes}};
            const auto proposal = adscoin::DecodeAdPeerPayload<adscoin::AdPoADPreparedProposal>(
                input, adscoin::AdPoADPreparedProposal::MAX_WIRE_BYTES);
            if (!proposal || !proposal->ValidShape()) throw JSONRPCError(RPC_INVALID_PARAMETER, "Malformed PoAD proposal");
            const auto message = SignAdvertisingPoAD(*wallet,
                EnsureWalletContext(request.context).node_context, id, proposal->proposal, proposal->certificate);
            const auto commitment = proposal->proposal.batch.Commitment(Params().GetConsensus().hashGenesisBlock);
            DataStream output{};
            output << message;
            UniValue result{UniValue::VOBJ};
            result.pushKV("payload", HexStr(output));
            result.pushKV("commitment", commitment.GetHex());
            result.pushKV("member_index", static_cast<int>(message.vote.member_index));
            return result;
        },
    };
}
} // namespace wallet
