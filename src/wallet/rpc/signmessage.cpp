// Copyright (c) 2011-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <key_io.h>
#include <adscoin/ad_auction_db.h>
#include <adscoin/ad_reservation_db.h>
#include <adscoin/ad_dispute_db.h>
#include <adscoin/ad_delegation_db.h>
#include <adscoin/ad_dispute_crypto.h>
#include <adscoin/ad_creative_store.h>
#include <adscoin/ad_claim_db.h>
#include <common/args.h>
#include <wallet/ad_transaction.h>
#include <limits>
#include <random.h>
#include <hash.h>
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
RPCHelpMan requestadvertising()
{
    return RPCHelpMan{"requestadvertising",
        "Construct, authorize and submit an advertising opportunity using the active chain epoch. Call only for a real placement request.",
        {
            {"address", RPCArg::Type::STR, RPCArg::Optional::NO, "Publisher P2PKH wallet address"},
            {"placement_nonce", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Registered placement nonce"},
            {"nonce", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Unique application request nonce"},
            {"exchange", RPCArg::Type::STR, RPCArg::Optional::NO, "Exchange node ID or auto (fresh authenticated heartbeat required)"},
            {"delivery", RPCArg::Type::STR, RPCArg::Optional::NO, "Delivery node ID or auto (fresh authenticated heartbeat required)"},
            {"delivery_key", RPCArg::Type::STR, RPCArg::Optional::NO, "Delivery Ed25519 public key or auto (configured public key directory)"},
            {"event", RPCArg::Type::NUM, RPCArg::Optional::NO, "1 impression, 2 click, 3 conversion"},
            {"reserve", RPCArg::Type::AMOUNT, RPCArg::Optional::NO, "Minimum bid"},
            {"auction_ms", RPCArg::Type::NUM, RPCArg::Optional::NO, "Auction duration in milliseconds"},
            {"delivery_ms", RPCArg::Type::NUM, RPCArg::Optional::NO, "Delivery window after close in milliseconds"},
            {"previous_payload", RPCArg::Type::STR_HEX, RPCArg::Optional::OMITTED, "Signed previous request for recovery of the same opportunity after its consensus award window has expired"},
        },
        RPCResult{RPCResult::Type::OBJ, "", "", {
            {RPCResult::Type::STR_HEX, "opportunity", "Stable opportunity identifier"},
            {RPCResult::Type::STR_HEX, "payload", "Signed request for recovery or inspection"},
            {RPCResult::Type::STR_HEX, "exchange", "Selected exchange node"},
            {RPCResult::Type::STR_HEX, "delivery", "Selected delivery node"},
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
            std::optional<adscoin::AdPeerRequest> previous;
            if (!request.params[10].isNull()) {
                const auto hex = request.params[10].get_str();
                if (hex.empty() || hex.size() > 4096)
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid previous advertising payload size");
                const auto bytes = TryParseHex<unsigned char>(hex);
                if (!bytes) throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid previous advertising payload");
                DataStream input{Span<const uint8_t>{*bytes}};
                previous = adscoin::DecodeAdPeerRequest(input);
                if (!previous || !previous->Verify(Params().GetConsensus().hashGenesisBlock) ||
                    previous->opportunity.publisher_key != key ||
                    previous->opportunity.nonce != r.nonce ||
                    previous->placement_nonce != message.placement_nonce)
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "Previous signed request does not match publisher, placement and nonce");
            }
            const bool auto_exchange = request.params[3].get_str() == "auto";
            const bool auto_delivery = request.params[4].get_str() == "auto";
            const bool auto_key = request.params[5].get_str() == "auto";
            if (!auto_exchange) r.exchange_id = ParseHashV(request.params[3], "exchange");
            if (!auto_delivery) r.delivery_id = ParseHashV(request.params[4], "delivery");
            if ((!auto_exchange && r.exchange_id.IsNull()) || (!auto_delivery && r.delivery_id.IsNull()))
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid node ID");
            std::vector<adscoin::AdDeliveryKey> keys;
            const auto add_key = [&](const std::string& hex) {
                if (hex.size() != 64 || keys.size() >= 256)
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid or excessive delivery public keys");
                const auto bytes = TryParseHex<unsigned char>(hex);
                if (!bytes || bytes->size() != 32)
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid delivery public key");
                adscoin::AdDeliveryKey key{};
                std::copy(bytes->begin(), bytes->end(), key.begin());
                keys.push_back(key);
            };
            if (auto_key) {
                for (const auto& hex : gArgs.GetArgs("-addeliverypublickey")) add_key(hex);
                for (const auto& discovered : node->peerman->AdvertisingDeliveryKeys()) {
                    if (keys.size() >= 256) break;
                    if (std::find(keys.begin(), keys.end(), discovered) == keys.end()) keys.push_back(discovered);
                }
            } else {
                add_key(request.params[5].get_str());
                r.delivery_key = keys.front();
            }
            const auto active_delivery = auto_delivery ? node->peerman->ActiveAdvertisingDeliveryNodes() : std::set<uint256>{};
            const auto active_exchange = auto_exchange ? node->peerman->ActiveAdvertisingExchangeNodes() : std::set<uint256>{};
            if (auto_exchange && active_exchange.empty())
                throw JSONRPCError(RPC_MISC_ERROR, "No exchange node with a fresh authenticated heartbeat; retry after discovery");
            if (auto_delivery && active_delivery.empty())
                throw JSONRPCError(RPC_MISC_ERROR, "No delivery node with a fresh authenticated heartbeat; retry after discovery");
            const auto load = (auto_exchange || auto_delivery)
                ? node->peerman->AdvertisingAssignmentLoad()
                : std::pair<std::map<uint256, uint32_t>, std::map<uint256, uint32_t>>{};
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
                if (previous) {
                    const auto& old = previous->opportunity;
                    if (old.Id(params.hashGenesisBlock) != r.Id(params.hashGenesisBlock) ||
                        old.event_type != r.event_type || old.reserve != r.reserve)
                        throw JSONRPCError(RPC_INVALID_PARAMETER, "Recovery must preserve opportunity identity, event type and reserve");
                    // Wall clock and heartbeat loss cannot revoke an old
                    // signature. The consensus award window uses parent MTP.
                    if (*epoch < old.epoch || (*epoch == old.epoch &&
                        (policy->median_ms <= old.closes_ms ||
                         policy->median_ms - old.closes_ms <= policy->max_clock_skew_ms)))
                        throw JSONRPCError(RPC_MISC_ERROR, "Previous request can still authorize an award; wait for consensus expiry");
                    if (static_cast<uint64_t>(now) <= old.delivery_end_ms)
                        throw JSONRPCError(RPC_MISC_ERROR, "Previous delivery window has not ended");
                }
                r.opens_ms = static_cast<uint64_t>(now);
                r.closes_ms = r.opens_ms + static_cast<uint64_t>(auction_ms);
                r.delivery_end_ms = r.closes_ms + static_cast<uint64_t>(delivery_ms);
                const adscoin::AdPeerValidation validator(*evo->evodb, params.hashGenesisBlock, *tip, *policy, r.opens_ms);
                if (!validator.Ready())
                    throw JSONRPCError(RPC_MISC_ERROR, "Advertising database unavailable");
                if (!validator.OpportunityAvailable(r))
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "Opportunity already has a confirmed award; do not reissue this placement event");
                if ((auto_exchange || auto_delivery || auto_key) && !validator.SelectAssignment(r, keys, active_delivery, active_exchange, load.first, load.second, /*require_live_auto=*/true))
                    throw JSONRPCError(RPC_MISC_ERROR, "No eligible assignment with known delivery public key and required live heartbeat");
                if (!validator.Ready() || !validator.CanSign(message, key))
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "Placement or delivery assignment rejected");
                LOCK(wallet->cs_wallet);
                EnsureWalletIsUnlocked(*wallet);
                WalletBatch journal(wallet->GetDatabase());
                const auto genesis = params.hashGenesisBlock;
                const auto opportunity = r.Id(genesis);
                std::vector<uint8_t> saved;
                if (!journal.ReadAdRequestJournal(genesis, opportunity, saved))
                    throw JSONRPCError(RPC_WALLET_ERROR, "Publisher request journal unreadable");
                if (!saved.empty()) {
                    DataStream input{Span<const uint8_t>{saved}};
                    const auto old = adscoin::DecodeAdPeerRequest(input);
                    if (!old || !old->Verify(genesis) || old->opportunity.Id(genesis) != opportunity)
                        throw JSONRPCError(RPC_WALLET_ERROR, "Invalid publisher request journal");
                    if (!previous || previous->opportunity.Commitment(genesis) != old->opportunity.Commitment(genesis))
                        throw JSONRPCError(RPC_INVALID_PARAMETER, "Request already signed; recover with the latest signed payload");
                }
                if (!SignAdWalletAuthorization(*wallet, r.Commitment(genesis), key, r.signature))
                    throw JSONRPCError(RPC_WALLET_ERROR, "Publisher authorization failed");
                DataStream durable{};
                durable << message;
                const std::vector<uint8_t> payload(UCharCast(durable.data()), UCharCast(durable.data()) + durable.size());
                if (!journal.WriteAdRequestJournal(genesis, opportunity, saved, payload))
                    throw JSONRPCError(RPC_WALLET_ERROR, "Publisher request journal commit failed");
            }
            DataStream output{};
            output << message;
            const auto payload_hex = HexStr(output);
            const auto error = node->peerman->SubmitAdvertising(NetMsgType::ADREQUEST, output);
            UniValue result{UniValue::VOBJ};
            result.pushKV("opportunity", r.Id(params.hashGenesisBlock).GetHex());
            result.pushKV("payload", payload_hex);
            result.pushKV("exchange", r.exchange_id.GetHex());
            result.pushKV("delivery", r.delivery_id.GetHex());
            result.pushKV("closes_ms", static_cast<int64_t>(r.closes_ms));
            result.pushKV("delivery_end_ms", static_cast<int64_t>(r.delivery_end_ms));
            result.pushKV("accepted", !error);
            result.pushKV("error", error.value_or(""));
            return result;
        },
    };
}

// Heartbeats are local observations, not proof of delivery failure.
static std::string PublisherAssignmentHealth(const std::string& status, bool live,
    bool observation_available, bool another_live)
{
    if (status == "chain_unavailable" || !observation_available) return "unknown";
    if (live) return "heartbeat_fresh";
    return another_live ? "heartbeat_missing_alternative_seen" : "heartbeat_missing";
}

RPCHelpMan listadvertisingrequests()
{
    return RPCHelpMan{"listadvertisingrequests",
        "Enumerate durable publisher requests for this wallet and active network. No signing or relay is performed.",
        {
            {"limit", RPCArg::Type::NUM, RPCArg::Default{64}, "Maximum journal records per page (1-256)"},
            {"after", RPCArg::Type::STR_HEX, RPCArg::Optional::OMITTED, "Cursor from previous page"},
        },
        RPCResult{RPCResult::Type::OBJ, "", "", {
            {RPCResult::Type::ARR, "requests", "", {
                {RPCResult::Type::OBJ, "", "", {
                    {RPCResult::Type::STR_HEX, "opportunity", "Stable opportunity identifier"},
                    {RPCResult::Type::STR_HEX, "payload", "Signed request"},
                    {RPCResult::Type::STR_HEX, "exchange", "Assigned exchange"},
                    {RPCResult::Type::STR_HEX, "delivery", "Assigned delivery"},
                    {RPCResult::Type::STR, "status", "Current-chain recovery status"},
                    {RPCResult::Type::STR, "exchange_health", "Local authenticated heartbeat observation"},
                    {RPCResult::Type::STR, "delivery_health", "Local authenticated heartbeat observation"},
                    {RPCResult::Type::BOOL, "reassignment_candidate", "Expired unconfirmed request with a missing heartbeat and observed alternative"},
                }},
            }},
            {RPCResult::Type::STR, "next", "Cursor for the next page, or empty"},
        }},
        RPCExamples{""},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            const auto wallet = GetWalletForJSONRPCRequest(request);
            if (!wallet) return UniValue::VNULL;
            const int limit = request.params[0].isNull() ? 64 : request.params[0].getInt<int>();
            if (limit < 1 || limit > 256) throw JSONRPCError(RPC_INVALID_PARAMETER, "Limit must be 1-256");
            const auto after = request.params[1].isNull() ? uint256{} : ParseHashV(request.params[1], "after");
            const auto& params = Params().GetConsensus();
            const auto genesis = params.hashGenesisBlock;
            std::vector<std::pair<uint256, std::vector<uint8_t>>> records;
            bool more{false};
            {
                LOCK(wallet->cs_wallet);
                WalletBatch journal(wallet->GetDatabase());
                if (!journal.ListAdRequestJournal(genesis, after, limit, records, more))
                    throw JSONRPCError(RPC_WALLET_ERROR, "Publisher request journal enumeration failed");
            }
            auto* node = EnsureWalletContext(request.context).node_context;
            const bool observe = node && node->peerman && node->chainman &&
                !node->chainman->IsInitialBlockDownload();
            const auto exchanges = observe ? node->peerman->ActiveAdvertisingExchangeNodes() : std::set<uint256>{};
            const auto deliveries = observe ? node->peerman->ActiveAdvertisingDeliveryNodes() : std::set<uint256>{};
            UniValue rows{UniValue::VARR};
            LOCK(cs_main);
            const auto* tip = node && node->chainman ? node->chainman->ActiveChain().Tip() : nullptr;
            auto* evo = node && node->chainman ? node->chainman->ActiveEvoIfLoaded() : nullptr;
            const auto now = GetTime<std::chrono::milliseconds>().count();
            const auto policy = tip && evo && evo->evodb && now > 0 &&
                !node->chainman->IsInitialBlockDownload() && adscoin::AdvertisingScheduledAt(tip->nHeight, params)
                ? adscoin::BuildAdConsensusPolicy(params, *tip) : std::nullopt;
            for (const auto& [id, bytes] : records) {
                DataStream input{Span<const uint8_t>{bytes}};
                const auto previous = adscoin::DecodeAdPeerRequest(input);
                if (!previous || !previous->Verify(genesis) || previous->opportunity.Id(genesis) != id)
                    throw JSONRPCError(RPC_WALLET_ERROR, "Invalid publisher request journal");
                const auto& r = previous->opportunity;
                std::string status{"chain_unavailable"};
                if (policy) {
                    const adscoin::AdPeerValidation validator(*evo->evodb, genesis, *tip, *policy, static_cast<uint64_t>(now));
                    const auto epoch = adscoin::AdEpochAt(policy->epochs, static_cast<uint32_t>(tip->nHeight) + 1);
                    if (epoch && validator.Ready()) {
                        if (!validator.OpportunityAvailable(r)) status = "confirmed";
                        else if (validator.Verify(*previous)) status = "open";
                        else if (static_cast<uint64_t>(now) > r.delivery_end_ms &&
                            (*epoch > r.epoch || (*epoch == r.epoch && policy->median_ms > r.closes_ms &&
                            policy->median_ms - r.closes_ms > policy->max_clock_skew_ms))) status = "recoverable";
                        else status = "awaiting_expiry";
                    }
                }
                UniValue row{UniValue::VOBJ};
                row.pushKV("opportunity", id.GetHex());
                row.pushKV("payload", HexStr(bytes));
                row.pushKV("exchange", r.exchange_id.GetHex());
                row.pushKV("delivery", r.delivery_id.GetHex());
                row.pushKV("status", status);
                const auto exchange_health = PublisherAssignmentHealth(status, exchanges.count(r.exchange_id), observe, !exchanges.empty());
                const auto delivery_health = PublisherAssignmentHealth(status, deliveries.count(r.delivery_id), observe, !deliveries.empty());
                row.pushKV("exchange_health", exchange_health);
                row.pushKV("delivery_health", delivery_health);
                row.pushKV("reassignment_candidate", status == "recoverable" &&
                    (exchange_health == "heartbeat_missing_alternative_seen" ||
                     delivery_health == "heartbeat_missing_alternative_seen"));
                rows.push_back(row);
            }
            UniValue result{UniValue::VOBJ};
            result.pushKV("requests", rows);
            result.pushKV("next", more && !records.empty() ? records.back().first.GetHex() : "");
            return result;
        },
    };
}

// Caller holds cs_main. Never infer payment or cancellation from a heartbeat.
static UniValue PublisherConfirmedAwardState(CEvoDB& db, const uint256& genesis,
    const CBlockIndex& tip, const adscoin::AdDispatchPolicy& policy, const uint256& opportunity,
    uint64_t now)
{
    adscoin::AdAwardDb awards(db, genesis);
    adscoin::AdReservationDb reservations(db, genesis);
    adscoin::AdDisputeDb disputes(db, genesis);
    adscoin::AdDelegationDb delegations(db, genesis);
    const auto block = tip.GetBlockHash();
    if (!awards.IsAtTip(block) || !reservations.IsAtTip(block) || !disputes.IsAtTip(block) || !delegations.IsAtTip(block))
        throw JSONRPCError(RPC_MISC_ERROR, "Advertising award state unavailable");
    const auto record = awards.ReadOpportunity(opportunity);
    if (!record) return UniValue::VNULL;
    const auto& award = record->award;
    const auto id = award.Id(genesis);
    const auto delegation = delegations.Read(id);
    if (delegation && delegation->certificate.award_commitment != award.Commitment(genesis))
        throw JSONRPCError(RPC_MISC_ERROR, "Confirmed delegation inconsistent");
    const bool replaced = delegation && now >= delegation->certificate.starts_ms;
    const auto& effective_delivery = replaced ? delegation->certificate.replacement : award.delivery_id;
    const auto& effective_key = replaced ? delegation->certificate.replacement_key : award.delivery_key;
    const auto effective_end = replaced ? delegation->certificate.ends_ms :
        delegation ? std::min(award.latest_ms, delegation->certificate.starts_ms) : award.latest_ms;
    const auto reservation = reservations.ReadRecord(block, id);
    const auto dispute = disputes.ReadRecord(block, id);
    if (!reservation || reservation->campaign != award.campaign_id ||
        reservation->award_commitment != award.Commitment(genesis))
        throw JSONRPCError(RPC_MISC_ERROR, "Confirmed award reservation inconsistent");
    if (dispute && (dispute->campaign != award.campaign_id ||
        dispute->opening.award_id != id ||
        dispute->opening.award_commitment != reservation->award_commitment))
        throw JSONRPCError(RPC_MISC_ERROR, "Confirmed award dispute inconsistent");
    const auto next = static_cast<uint32_t>(tip.nHeight) + 1;
    const auto deadline = adscoin::AdDisputeDeadline(policy.epochs, next, reservation->expires_height);
    const bool can_dispute = !dispute && !reservation->released && !reservation->consumed &&
        reservation->Outstanding() > 0 && next > record->recorded_height && deadline.has_value();
    const char* status = reservation->consumed ? "consumed" :
        reservation->released ? "released" :
        dispute && dispute->Pending() ? "disputed" :
        now > (replaced ? effective_end : award.latest_ms) ? "delivery_window_ended" : "reserved";
    UniValue result{UniValue::VOBJ};
    result.pushKV("award", id.GetHex());
    result.pushKV("campaign", award.campaign_id.GetHex());
    result.pushKV("exchange", award.exchange_id.GetHex());
    result.pushKV("delivery", effective_delivery.GetHex());
    result.pushKV("delivery_key", HexStr(effective_key));
    result.pushKV("original_delivery", award.delivery_id.GetHex());
    result.pushKV("delegated", replaced);
    result.pushKV("delegation_confirmed", delegation.has_value());
    result.pushKV("replacement_delivery", delegation ? delegation->certificate.replacement.GetHex() : "");
    result.pushKV("delegation_starts_ms", delegation ? static_cast<int64_t>(delegation->certificate.starts_ms) : int64_t{0});
    result.pushKV("effective_delivery_end_ms", static_cast<int64_t>(effective_end));
    result.pushKV("recorded_height", static_cast<int64_t>(record->recorded_height));
    result.pushKV("expires_height", static_cast<int64_t>(reservation->expires_height));
    result.pushKV("outstanding", ValueFromAmount(reservation->Outstanding()));
    result.pushKV("consumed_mask", static_cast<int>(reservation->consumed));
    result.pushKV("state", status);
    result.pushKV("dispute_verdict", dispute ? static_cast<int>(dispute->verdict) : -1);
    result.pushKV("dispute_eligible", can_dispute);
    return result;
}

RPCHelpMan getadvertisingrequest()
{
    return RPCHelpMan{"getadvertisingrequest",
        "Read the latest durable signed publisher request and its current-chain recovery status. Does not sign or submit a new request.",
        {
            {"opportunity", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Stable opportunity identifier"},
            {"relay", RPCArg::Type::BOOL, RPCArg::Default{false}, "Resubmit the exact stored request if still valid for admission"},
        },
        RPCResult{RPCResult::Type::OBJ, "", "", {
            {RPCResult::Type::STR_HEX, "opportunity", "Stable opportunity identifier"},
            {RPCResult::Type::STR_HEX, "payload", "Latest signed request"},
            {RPCResult::Type::STR_HEX, "exchange", "Assigned exchange"},
            {RPCResult::Type::STR_HEX, "delivery", "Assigned delivery node"},
            {RPCResult::Type::NUM, "closes_ms", "Auction closing time"},
            {RPCResult::Type::NUM, "delivery_end_ms", "Delivery deadline"},
            {RPCResult::Type::STR, "status", "confirmed, open, awaiting_expiry, recoverable or chain_unavailable"},
            {RPCResult::Type::STR, "exchange_health", "Local authenticated heartbeat observation"},
            {RPCResult::Type::STR, "delivery_health", "Local authenticated heartbeat observation"},
            {RPCResult::Type::BOOL, "reassignment_candidate", "Expired unconfirmed request with a missing heartbeat and observed alternative"},
            {RPCResult::Type::OBJ, "confirmed_award", "Confirmed award and reservation, null if unavailable", {
                {RPCResult::Type::STR_HEX, "award", "Award ID"},
                {RPCResult::Type::STR_HEX, "campaign", "Campaign ID"},
                {RPCResult::Type::STR_HEX, "exchange", "Confirmed exchange"},
                {RPCResult::Type::STR_HEX, "delivery", "Effective confirmed delivery"},
                {RPCResult::Type::STR_HEX, "delivery_key", "Effective delivery public key"},
                {RPCResult::Type::STR_HEX, "original_delivery", "Original award delivery"},
                {RPCResult::Type::BOOL, "delegated", "Confirmed delegation has reached cutover"},
                {RPCResult::Type::BOOL, "delegation_confirmed", "Delegation recorded on active chain"},
                {RPCResult::Type::STR, "replacement_delivery", "Confirmed replacement or empty"},
                {RPCResult::Type::NUM, "delegation_starts_ms", "Cutover time or zero"},
                {RPCResult::Type::NUM, "effective_delivery_end_ms", "Current route deadline"},
                {RPCResult::Type::NUM, "recorded_height", "Confirmation height"},
                {RPCResult::Type::NUM, "expires_height", "Reservation expiry height"},
                {RPCResult::Type::STR_AMOUNT, "outstanding", "Remaining reserved amount"},
                {RPCResult::Type::NUM, "consumed_mask", "Consumed event mask"},
                {RPCResult::Type::STR, "state", "Reservation state"},
                {RPCResult::Type::NUM, "dispute_verdict", "Dispute verdict, -1 if none"},
                {RPCResult::Type::BOOL, "dispute_eligible", "Reservation and deadline permit opening a dispute"},
            }},
            {RPCResult::Type::BOOL, "relayed", "Local admission accepted the stored request"},
            {RPCResult::Type::STR, "error", "Relay diagnostic"},
        }},
        RPCExamples{""},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            const auto wallet = GetWalletForJSONRPCRequest(request);
            if (!wallet) return UniValue::VNULL;
            const auto id = ParseHashV(request.params[0], "opportunity");
            const bool relay = !request.params[1].isNull() && request.params[1].get_bool();
            const auto& params = Params().GetConsensus();
            const auto genesis = params.hashGenesisBlock;
            std::vector<uint8_t> saved;
            {
                LOCK(wallet->cs_wallet);
                WalletBatch journal(wallet->GetDatabase());
                if (!journal.ReadAdRequestJournal(genesis, id, saved))
                    throw JSONRPCError(RPC_WALLET_ERROR, "Publisher request journal unreadable");
            }
            if (saved.empty()) throw JSONRPCError(RPC_INVALID_PARAMETER, "No stored publisher request");
            DataStream input{Span<const uint8_t>{saved}};
            const auto previous = adscoin::DecodeAdPeerRequest(input);
            if (!previous || !previous->Verify(genesis) || previous->opportunity.Id(genesis) != id)
                throw JSONRPCError(RPC_WALLET_ERROR, "Invalid publisher request journal");
            const auto& r = previous->opportunity;
            auto* node = EnsureWalletContext(request.context).node_context;
            const bool observe = node && node->peerman && node->chainman &&
                !node->chainman->IsInitialBlockDownload();
            const auto exchanges = observe ? node->peerman->ActiveAdvertisingExchangeNodes() : std::set<uint256>{};
            const auto deliveries = observe ? node->peerman->ActiveAdvertisingDeliveryNodes() : std::set<uint256>{};
            std::string status{"chain_unavailable"}, error;
            UniValue confirmed_award;
            bool relayed{false};
            if (node && node->chainman) {
                LOCK(cs_main);
                const auto* tip = node->chainman->ActiveChain().Tip();
                auto* evo = node->chainman->ActiveEvoIfLoaded();
                const auto now = GetTime<std::chrono::milliseconds>().count();
                if (tip && evo && evo->evodb && now > 0 &&
                    !node->chainman->IsInitialBlockDownload() &&
                    adscoin::AdvertisingScheduledAt(tip->nHeight, params)) {
                    const auto policy = adscoin::BuildAdConsensusPolicy(params, *tip);
                    if (policy) {
                        const adscoin::AdPeerValidation validator(*evo->evodb, genesis, *tip, *policy, static_cast<uint64_t>(now));
                        const auto epoch = adscoin::AdEpochAt(policy->epochs, static_cast<uint32_t>(tip->nHeight) + 1);
                        if (epoch && validator.Ready()) {
                            if (!validator.OpportunityAvailable(r)) {
                                status = "confirmed";
                                confirmed_award = PublisherConfirmedAwardState(*evo->evodb, genesis, *tip, *policy, id, static_cast<uint64_t>(now));
                            }
                            else if (validator.Verify(*previous)) status = "open";
                            else if (static_cast<uint64_t>(now) > r.delivery_end_ms &&
                                (*epoch > r.epoch || (*epoch == r.epoch && policy->median_ms > r.closes_ms &&
                                 policy->median_ms - r.closes_ms > policy->max_clock_skew_ms))) status = "recoverable";
                            else status = "awaiting_expiry";
                        }
                    }
                }
            }
            if (relay) {
                if (status != "open" || !node || !node->peerman) {
                    error = "Stored request is not currently eligible for relay";
                } else {
                    DataStream wire{Span<const uint8_t>{saved}};
                    const auto rejected = node->peerman->SubmitAdvertising(NetMsgType::ADREQUEST, wire);
                    relayed = !rejected;
                    error = rejected.value_or("");
                }
            }
            UniValue result{UniValue::VOBJ};
            result.pushKV("opportunity", id.GetHex());
            result.pushKV("payload", HexStr(saved));
            result.pushKV("exchange", r.exchange_id.GetHex());
            result.pushKV("delivery", r.delivery_id.GetHex());
            result.pushKV("closes_ms", static_cast<int64_t>(r.closes_ms));
            result.pushKV("delivery_end_ms", static_cast<int64_t>(r.delivery_end_ms));
            result.pushKV("status", status);
            const auto exchange_health = PublisherAssignmentHealth(status, exchanges.count(r.exchange_id), observe, !exchanges.empty());
            const auto effective_delivery = confirmed_award.isObject()
                ? uint256S(confirmed_award["delivery"].get_str()) : r.delivery_id;
            const auto delivery_health = PublisherAssignmentHealth(status, deliveries.count(effective_delivery), observe, !deliveries.empty());
            result.pushKV("exchange_health", exchange_health);
            result.pushKV("delivery_health", delivery_health);
            result.pushKV("reassignment_candidate", status == "recoverable" &&
                (exchange_health == "heartbeat_missing_alternative_seen" ||
                 delivery_health == "heartbeat_missing_alternative_seen"));
            result.pushKV("confirmed_award", confirmed_award);
            result.pushKV("relayed", relayed);
            result.pushKV("error", error);
            return result;
        },
    };
}

RPCHelpMan recoveradvertisingrequest()
{
    return RPCHelpMan{"recoveradvertisingrequest",
        "Reassign a durable publisher request after consensus expiry. Only call while the original placement event remains real and available.",
        {
            {"opportunity", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Stable opportunity identifier"},
            {"placement_live", RPCArg::Type::BOOL, RPCArg::Optional::NO, "Confirm the original placement event is still available"},
        },
        RPCResult{RPCResult::Type::OBJ, "", "", {
            {RPCResult::Type::STR_HEX, "opportunity", "Stable opportunity identifier"},
            {RPCResult::Type::STR_HEX, "payload", "Replacement signed request"},
            {RPCResult::Type::STR_HEX, "exchange", "Selected exchange"},
            {RPCResult::Type::STR_HEX, "delivery", "Selected delivery"},
            {RPCResult::Type::BOOL, "accepted", "Local admission accepted the replacement"},
            {RPCResult::Type::STR, "error", "Admission diagnostic"},
        }},
        RPCExamples{""},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            const auto wallet = GetWalletForJSONRPCRequest(request);
            if (!wallet) return UniValue::VNULL;
            if (!request.params[1].get_bool())
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Original placement must still be available");
            const auto id = ParseHashV(request.params[0], "opportunity");
            const auto& params = Params().GetConsensus();
            const auto genesis = params.hashGenesisBlock;
            auto* node = EnsureWalletContext(request.context).node_context;
            if (!node || !node->chainman || !node->peerman || node->chainman->IsInitialBlockDownload())
                throw JSONRPCError(RPC_MISC_ERROR, "Advertising network unavailable");
            std::vector<uint8_t> saved;
            {
                LOCK(wallet->cs_wallet);
                WalletBatch journal(wallet->GetDatabase());
                if (!journal.ReadAdRequestJournal(genesis, id, saved) || saved.empty())
                    throw JSONRPCError(RPC_WALLET_ERROR, "Stored publisher request unavailable");
            }
            DataStream input{Span<const uint8_t>{saved}};
            auto previous = adscoin::DecodeAdPeerRequest(input);
            if (!previous || !previous->Verify(genesis) || previous->opportunity.Id(genesis) != id)
                throw JSONRPCError(RPC_WALLET_ERROR, "Invalid publisher request journal");
            const auto old = previous->opportunity;
            auto exchanges = node->peerman->ActiveAdvertisingExchangeNodes();
            auto deliveries = node->peerman->ActiveAdvertisingDeliveryNodes();
            const auto keys = node->peerman->AdvertisingDeliveryKeys();
            const auto load = node->peerman->AdvertisingAssignmentLoad();
            if (exchanges.count(old.exchange_id) && deliveries.count(old.delivery_id))
                throw JSONRPCError(RPC_MISC_ERROR, "Both original assignments have fresh heartbeats");
            if (exchanges.empty() || deliveries.empty())
                throw JSONRPCError(RPC_MISC_ERROR, "No live replacement assignment");
            auto message = *previous;
            auto& r = message.opportunity;
            {
                LOCK(cs_main);
                const auto* tip = node->chainman->ActiveChain().Tip();
                auto* evo = node->chainman->ActiveEvoIfLoaded();
                const auto wall = GetTime<std::chrono::milliseconds>().count();
                if (!tip || !evo || !evo->evodb || wall <= 0 ||
                    node->chainman->IsInitialBlockDownload())
                    throw JSONRPCError(RPC_MISC_ERROR, "Advertising chain unavailable");
                const auto policy = adscoin::BuildAdConsensusPolicy(params, *tip);
                if (!policy) throw JSONRPCError(RPC_MISC_ERROR, "Advertising policy unavailable");
                const auto epoch = adscoin::AdEpochAt(policy->epochs, static_cast<uint32_t>(tip->nHeight) + 1);
                if (!epoch || *epoch < old.epoch || (*epoch == old.epoch &&
                    (policy->median_ms <= old.closes_ms ||
                     policy->median_ms - old.closes_ms <= policy->max_clock_skew_ms)) ||
                    static_cast<uint64_t>(wall) <= old.delivery_end_ms)
                    throw JSONRPCError(RPC_MISC_ERROR, "Previous request has not expired");
                const auto anchor_height = adscoin::AdEpochAnchor(policy->epochs, *epoch);
                const auto* anchor = anchor_height && *anchor_height <= static_cast<uint32_t>(tip->nHeight)
                    ? tip->GetAncestor(static_cast<int>(*anchor_height)) : nullptr;
                if (!anchor) throw JSONRPCError(RPC_MISC_ERROR, "No eligible epoch anchor");
                const auto auction = old.closes_ms - old.opens_ms;
                const auto delivery = old.delivery_end_ms - old.closes_ms;
                if (!auction || !delivery || auction > policy->max_auction_ms ||
                    delivery > policy->max_delivery_ms ||
                    auction > uint64_t(std::numeric_limits<int64_t>::max() - wall) ||
                    delivery > uint64_t(std::numeric_limits<int64_t>::max() - wall) - auction)
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "Stored durations exceed policy");
                r.epoch = *epoch;
                r.anchor_height = *anchor_height;
                r.anchor = anchor->GetBlockHash();
                r.opens_ms = static_cast<uint64_t>(wall);
                r.closes_ms = r.opens_ms + auction;
                r.delivery_end_ms = r.closes_ms + delivery;
                r.exchange_id.SetNull();
                r.delivery_id.SetNull();
                r.signature = {};
                const adscoin::AdPeerValidation validator(*evo->evodb, genesis, *tip, *policy, r.opens_ms);
                if (!validator.OpportunityAvailable(r) ||
                    !validator.SelectAssignment(r, keys, deliveries, exchanges, load.first, load.second, true) ||
                    !validator.CanSign(message, CKeyID(r.publisher_key)))
                    throw JSONRPCError(RPC_MISC_ERROR, "No eligible unconfirmed recovery assignment");
                LOCK(wallet->cs_wallet);
                EnsureWalletIsUnlocked(*wallet);
                WalletBatch journal(wallet->GetDatabase());
                std::vector<uint8_t> latest;
                if (!journal.ReadAdRequestJournal(genesis, id, latest) || latest != saved)
                    throw JSONRPCError(RPC_WALLET_ERROR, "Publisher request changed during recovery");
                if (!SignAdWalletAuthorization(*wallet, r.Commitment(genesis), CKeyID(r.publisher_key), r.signature))
                    throw JSONRPCError(RPC_WALLET_ERROR, "Publisher authorization failed");
                DataStream durable{};
                durable << message;
                const std::vector<uint8_t> payload(UCharCast(durable.data()), UCharCast(durable.data()) + durable.size());
                if (!journal.WriteAdRequestJournal(genesis, id, saved, payload))
                    throw JSONRPCError(RPC_WALLET_ERROR, "Publisher request journal commit failed");
            }
            DataStream wire{};
            wire << message;
            const auto payload = HexStr(wire);
            const auto error = node->peerman->SubmitAdvertising(NetMsgType::ADREQUEST, wire);
            UniValue result{UniValue::VOBJ};
            result.pushKV("opportunity", id.GetHex());
            result.pushKV("payload", payload);
            result.pushKV("exchange", r.exchange_id.GetHex());
            result.pushKV("delivery", r.delivery_id.GetHex());
            result.pushKV("accepted", !error);
            result.pushKV("error", error.value_or(""));
            return result;
        },
    };
}

RPCHelpMan getadvertisingresolutioncertificate()
{
    return RPCHelpMan{"getadvertisingresolutioncertificate",
        "Retrieve a locally collected and currently valid dispute resolution certificate.",
        {
            {"award", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Award ID"},
            {"findings", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Reviewed findings commitment"},
            {"verdict", RPCArg::Type::NUM, RPCArg::Optional::NO, "1 uphold award, 2 cancel award"},
        },
        RPCResult{RPCResult::Type::OBJ, "", "", {
            {RPCResult::Type::BOOL, "ready", "Valid threshold certificate available"},
            {RPCResult::Type::STR, "certificate", "Serialized certificate or empty"},
        }},
        RPCExamples{""},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            auto* node = EnsureWalletContext(request.context).node_context;
            if (!node || !node->peerman) throw JSONRPCError(RPC_MISC_ERROR, "Peer manager unavailable");
            const auto award = ParseHashV(request.params[0], "award");
            const auto findings = ParseHashV(request.params[1], "findings");
            const int verdict = request.params[2].getInt<int>();
            if (award.IsNull() || findings.IsNull() || (verdict != 1 && verdict != 2))
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid resolution identity");
            const auto cert = node->peerman->GetAdvertisingDisputeCertificate(award, findings, static_cast<uint8_t>(verdict));
            UniValue result{UniValue::VOBJ};
            result.pushKV("ready", cert.has_value());
            result.pushKV("certificate", cert ? HexStr(*cert) : "");
            return result;
        },
    };
}

// The encryption key is generated and retained by the verifier's encryption
// service. Only its public half crosses this RPC boundary.
RPCHelpMan publishadvertisingdelegation()
{
    return RPCHelpMan{"publishadvertisingdelegation",
        "Publish a partially or jointly signed delivery delegation proposal. Does not activate replacement settlement rights.",
        {{"payload", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Delegation with at least one valid party signature"}},
        RPCResult{RPCResult::Type::BOOL, "", "Accepted by local proposal pool"},
        RPCExamples{""},
        [&](const RPCHelpMan&, const JSONRPCRequest& request) -> UniValue {
            auto* node = EnsureWalletContext(request.context).node_context;
            if (!node || !node->peerman) throw JSONRPCError(RPC_MISC_ERROR, "Network unavailable");
            const auto hex = request.params[0].get_str();
            if (hex.size() != 2 * adscoin::AdDeliveryDelegation::WIRE_SIZE)
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid delegation length");
            const auto raw = TryParseHex<unsigned char>(hex);
            if (!raw) throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid delegation encoding");
            DataStream wire{Span<const uint8_t>{*raw}};
            return !node->peerman->SubmitAdvertising(NetMsgType::ADDELEGATE, wire);
        },
    };
}

RPCHelpMan listadvertisingdelegations()
{
    return RPCHelpMan{"listadvertisingdelegations",
        "Read the confirmed delivery delegation and locally known proposals. Only the confirmed certificate is authoritative for settlement.",
        {{"award", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Award ID"}},
        RPCResult{RPCResult::Type::OBJ, "", "", {
            {RPCResult::Type::BOOL, "confirmed", "A delegation is recorded on the active chain"},
            {RPCResult::Type::NUM, "confirmed_height", "Confirmation height or zero"},
            {RPCResult::Type::STR, "confirmed_payload", "Confirmed certificate hex or empty"},
            {RPCResult::Type::BOOL, "multiple", "More than one proposal"},
            {RPCResult::Type::ARR, "proposals", "Locally authenticated proposals", {{RPCResult::Type::OBJ, "", "", {
                {RPCResult::Type::STR_HEX, "commitment", "Delegation commitment"},
                {RPCResult::Type::STR_HEX, "replacement", "Replacement node"},
                {RPCResult::Type::BOOL, "advertiser_signed", "Advertiser signature present"},
                {RPCResult::Type::BOOL, "publisher_signed", "Publisher signature present"},
                {RPCResult::Type::BOOL, "complete", "Both signatures present in authenticated proposal"},
                {RPCResult::Type::STR_HEX, "payload", "Partial or complete signed certificate"}
            }}}}
        }},
        RPCExamples{""},
        [&](const RPCHelpMan&, const JSONRPCRequest& request) -> UniValue {
            auto* node = EnsureWalletContext(request.context).node_context;
            if (!node || !node->peerman) throw JSONRPCError(RPC_MISC_ERROR, "Network unavailable");
            const auto award = ParseHashV(request.params[0], "award");
            const auto genesis = Params().GetConsensus().hashGenesisBlock;
            const auto proposals = node->peerman->GetAdvertisingDelegations(award);
            uint32_t confirmed_height{0};
            std::string confirmed_payload;
            {
                LOCK(cs_main);
                if (!node->chainman || node->chainman->IsInitialBlockDownload())
                    throw JSONRPCError(RPC_MISC_ERROR, "Chainstate unavailable");
                const auto* tip = node->chainman->ActiveChain().Tip();
                auto* evo = node->chainman->ActiveEvoIfLoaded();
                if (!tip || !evo || !evo->evodb ||
                    !adscoin::AdvertisingScheduledAt(tip->nHeight, Params().GetConsensus()))
                    throw JSONRPCError(RPC_MISC_ERROR, "Advertising state unavailable");
                adscoin::AdDelegationDb delegations(*evo->evodb, genesis);
                if (!delegations.IsAtTip(tip->GetBlockHash()))
                    throw JSONRPCError(RPC_MISC_ERROR, "Delegation state unavailable");
                if (const auto record = delegations.Read(award)) {
                    DataStream wire{};
                    wire << record->certificate;
                    confirmed_payload = HexStr(wire);
                    confirmed_height = record->height;
                }
            }
            UniValue entries{UniValue::VARR};
            for (const auto& raw : proposals) {
                DataStream input{Span<const uint8_t>{raw}};
                adscoin::AdDeliveryDelegation delegation;
                input >> delegation;
                if (!input.empty() || !delegation.ValidShape() || delegation.award != award)
                    throw JSONRPCError(RPC_MISC_ERROR, "Invalid delegation pool entry");
                UniValue entry{UniValue::VOBJ};
                entry.pushKV("commitment", delegation.Commitment(genesis).GetHex());
                entry.pushKV("replacement", delegation.replacement.GetHex());
                const std::array<uint8_t, 65> empty{};
                const bool advertiser = delegation.advertiser_signature != empty;
                const bool publisher = delegation.publisher_signature != empty;
                entry.pushKV("advertiser_signed", advertiser);
                entry.pushKV("publisher_signed", publisher);
                entry.pushKV("complete", advertiser && publisher);
                entry.pushKV("payload", HexStr(raw));
                entries.push_back(entry);
            }
            UniValue result{UniValue::VOBJ};
            result.pushKV("confirmed", confirmed_height != 0);
            result.pushKV("confirmed_height", static_cast<int64_t>(confirmed_height));
            result.pushKV("confirmed_payload", confirmed_payload);
            result.pushKV("multiple", proposals.size() > 1);
            result.pushKV("proposals", entries);
            return result;
        },
    };
}

RPCHelpMan getadvertisingfailoversuggestion()
{
    return RPCHelpMan{"getadvertisingfailoversuggestion",
        "Read a durable unsigned failover suggestion created by the publisher wallet monitor. Historical observation only; revalidate the current route before signing.",
        {{"award", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Award ID"}},
        RPCResult{RPCResult::Type::OBJ, "", "", {
            {RPCResult::Type::BOOL, "available", "Saved suggestion exists"},
            {RPCResult::Type::STR, "replacement", "Suggested delivery node"},
            {RPCResult::Type::STR, "public_key", "Suggested delivery key"}
        }},
        RPCExamples{""},
        [&](const RPCHelpMan&, const JSONRPCRequest& request) -> UniValue {
            const auto wallet = GetWalletForJSONRPCRequest(request);
            if (!wallet) return UniValue::VNULL;
            const auto award = ParseHashV(request.params[0], "award");
            const auto genesis = Params().GetConsensus().hashGenesisBlock;
            LOCK(wallet->cs_wallet);
            WalletBatch journal(wallet->GetDatabase());
            std::vector<uint8_t> payload;
            if (!journal.ReadAdFailoverSuggestion(genesis, award, payload))
                throw JSONRPCError(RPC_WALLET_ERROR, "Failover journal unreadable");
            uint256 replacement;
            adscoin::AdDeliveryKey key{};
            if (!payload.empty()) {
                DataStream wire{Span<const uint8_t>{payload}};
                wire >> replacement >> key;
            }
            UniValue result{UniValue::VOBJ};
            result.pushKV("available", !payload.empty());
            result.pushKV("replacement", payload.empty() ? "" : replacement.GetHex());
            result.pushKV("public_key", payload.empty() ? "" : HexStr(key));
            return result;
        },
    };
}

RPCHelpMan signadvertisingdelegation()
{
    return RPCHelpMan{"signadvertisingdelegation",
        "Prepare or co-sign a delivery delegation for a confirmed award. Both advertiser and publisher must authorize the identical replacement. This certificate alone does not yet authorize consensus settlement.",
        {
            {"award", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Confirmed award ID"},
            {"replacement", RPCArg::Type::STR, RPCArg::Optional::NO, "Replacement delivery node, or auto to use the publisher wallet failover suggestion"},
            {"key", RPCArg::Type::STR, RPCArg::Optional::NO, "Replacement registered Ed25519 public key, or auto with automatic replacement"},
            {"role", RPCArg::Type::STR, RPCArg::Optional::NO, "advertiser or publisher"},
            {"previous", RPCArg::Type::STR_HEX, RPCArg::Optional::OMITTED, "Existing delegation to co-sign"},
        },
        RPCResult{RPCResult::Type::OBJ, "", "", {
            {RPCResult::Type::STR_HEX, "payload", "Serialized signed delegation"},
            {RPCResult::Type::STR_HEX, "commitment", "Stable delegation commitment"},
            {RPCResult::Type::BOOL, "complete", "Both signatures verified"}
        }},
        RPCExamples{""},
        [&](const RPCHelpMan&, const JSONRPCRequest& request) -> UniValue {
            const auto wallet = GetWalletForJSONRPCRequest(request);
            if (!wallet) return UniValue::VNULL;
            auto* node = EnsureWalletContext(request.context).node_context;
            if (!node || !node->chainman) throw JSONRPCError(RPC_MISC_ERROR, "Chainstate unavailable");
            const auto award_id = ParseHashV(request.params[0], "award");
            const auto role = request.params[3].get_str();
            const auto genesis = Params().GetConsensus().hashGenesisBlock;
            const bool automatic = request.params[1].get_str() == "auto";
            uint256 replacement;
            std::string key_hex;
            std::optional<std::map<uint256, adscoin::AdDeliveryKey>> live;
            if (automatic) {
                if (role != "publisher" || !request.params[4].isNull() || request.params[2].get_str() != "auto")
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "Automatic replacement is only for a new publisher authorization");
                if (!node->peerman) throw JSONRPCError(RPC_MISC_ERROR, "Advertising network unavailable");
                const auto snapshot = node->peerman->LiveAdvertisingDeliveryKeys();
                if (!snapshot || snapshot->empty())
                    throw JSONRPCError(RPC_MISC_ERROR, "Live delivery routes unavailable");
                live.emplace(snapshot->begin(), snapshot->end());
                std::vector<uint8_t> payload;
                {
                    LOCK(wallet->cs_wallet);
                    WalletBatch journal(wallet->GetDatabase());
                    if (!journal.ReadAdFailoverSuggestion(genesis, award_id, payload))
                        throw JSONRPCError(RPC_WALLET_ERROR, "Failover journal unreadable");
                }
                if (payload.empty())
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "No saved failover suggestion");
                adscoin::AdDeliveryKey suggested_key{};
                DataStream wire{Span<const uint8_t>{payload}};
                wire >> replacement >> suggested_key;
                if (!wire.empty() || replacement.IsNull() || !live->count(replacement) ||
                    live->at(replacement) != suggested_key)
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "Suggested replacement is no longer live");
                key_hex = HexStr(suggested_key);
            } else {
                replacement = ParseHashV(request.params[1], "replacement");
                key_hex = request.params[2].get_str();
            }
            if (key_hex.size() != 64 || (role != "advertiser" && role != "publisher"))
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid key or role");
            const auto key = TryParseHex<unsigned char>(key_hex);
            if (!key || key->size() != 32) throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid delivery key");
            adscoin::AdDeliveryDelegation delegation;
            const bool previous = !request.params[4].isNull();
            if (previous) {
                const auto hex = request.params[4].get_str();
                if (hex.size() != 2 * adscoin::AdDeliveryDelegation::WIRE_SIZE)
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid delegation length");
                const auto raw = TryParseHex<unsigned char>(hex);
                if (!raw) throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid delegation encoding");
                DataStream input{Span<const uint8_t>{*raw}};
                input >> delegation;
                if (!input.empty() || delegation.award != award_id || delegation.replacement != replacement ||
                    !std::equal(key->begin(), key->end(), delegation.replacement_key.begin()))
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "Delegation does not match requested replacement");
            }
            LOCK(cs_main);
            const auto* tip = node->chainman->ActiveChain().Tip();
            auto* evo = node->chainman->ActiveEvoIfLoaded();
            const auto now = GetTime<std::chrono::milliseconds>().count();
            if (!tip || !evo || !evo->evodb || now <= 0 || node->chainman->IsInitialBlockDownload())
                throw JSONRPCError(RPC_MISC_ERROR, "Chainstate unavailable");
            const auto policy = adscoin::BuildAdConsensusPolicy(Params().GetConsensus(), *tip);
            adscoin::AdAwardDb awards(*evo->evodb, genesis);
            adscoin::AdCampaignDb campaigns(*evo->evodb, genesis);
            adscoin::AdReservationDb reservations(*evo->evodb, genesis);
            adscoin::AdDisputeDb disputes(*evo->evodb, genesis);
            adscoin::AdNodeDb nodes(*evo->evodb, genesis);
            adscoin::AdDelegationDb delegations(*evo->evodb, genesis);
            const auto block = tip->GetBlockHash();
            if (!policy || !awards.IsAtTip(block) || !campaigns.IsAtTip(block) ||
                !reservations.IsAtTip(block) || !disputes.IsAtTip(block) || !nodes.IsAtTip(block) || !delegations.IsAtTip(block))
                throw JSONRPCError(RPC_MISC_ERROR, "Advertising state unavailable");
            if (delegations.Read(award_id))
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Award already has a confirmed delegation");
            const auto award = awards.Read(award_id);
            if (!award) throw JSONRPCError(RPC_INVALID_PARAMETER, "Award unavailable");
            if (automatic && ((live->count(award->award.delivery_id) &&
                live->at(award->award.delivery_id) == award->award.delivery_key) ||
                static_cast<uint64_t>(now) < award->award.earliest_ms ||
                static_cast<uint64_t>(now) >= award->award.latest_ms))
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Original route recovered or award is outside delivery window");
            const auto campaign = campaigns.Read(award->award.campaign_id);
            const auto reservation = reservations.ReadRecord(block, award_id);
            const auto dispute = disputes.ReadRecord(block, award_id);
            const auto replacement_state = nodes.Read(replacement);
            if (!campaign || !campaign->IsOpen() || static_cast<uint64_t>(tip->nHeight) + 1 >= campaign->campaign.expiry_height || !reservation || reservation->released ||
                reservation->Outstanding() <= 0 || reservation->award_commitment != award->award.Commitment(genesis) ||
                static_cast<uint64_t>(tip->nHeight) + 1 > reservation->expires_height ||
                (dispute && dispute->verdict != static_cast<uint8_t>(adscoin::AdDisputeVerdict::UPHOLD_AWARD)) ||
                !replacement_state || static_cast<uint64_t>(now) > award->award.latest_ms)
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Award or replacement not eligible");
            if (!previous) {
                delegation.award = award_id;
                delegation.award_commitment = award->award.Commitment(genesis);
                delegation.replacement = replacement;
                delegation.anchor = block;
                delegation.anchor_height = static_cast<uint32_t>(tip->nHeight);
                delegation.operator_sequence = replacement_state->update_sequence;
                delegation.starts_ms = std::max<uint64_t>(now, award->award.earliest_ms);
                delegation.ends_ms = award->award.latest_ms;
                std::copy(key->begin(), key->end(), delegation.replacement_key.begin());
            }
            if (delegation.anchor_height > static_cast<uint32_t>(tip->nHeight) ||
                static_cast<uint64_t>(now) >= delegation.ends_ms)
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Delegation anchor or time window expired");
            const auto* anchor = tip->GetAncestor(static_cast<int>(delegation.anchor_height));
            if (!anchor || anchor->GetBlockHash() != delegation.anchor ||
                !delegation.Matches(genesis, award->award, *replacement_state, award->recorded_height))
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Delegation anchor or registered service key mismatch");
            const auto digest = delegation.Commitment(genesis);
            const auto& other = role == "advertiser" ? delegation.publisher_signature : delegation.advertiser_signature;
            const auto& other_key = role == "advertiser" ? award->award.publisher_key : campaign->campaign.advertiser_key;
            if (previous && !adscoin::VerifyAdAwardSignature(digest, other_key, other))
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Other party signature unavailable");
            const CKeyID signer{role == "advertiser" ? campaign->campaign.advertiser_key : award->award.publisher_key};
            auto& signature = role == "advertiser" ? delegation.advertiser_signature : delegation.publisher_signature;
            LOCK(wallet->cs_wallet);
            EnsureWalletIsUnlocked(*wallet);
            if (!SignAdWalletAuthorization(*wallet, digest, signer, signature) ||
                !adscoin::VerifyAdAwardSignature(digest, signer, signature))
                throw JSONRPCError(RPC_WALLET_ERROR, "Delegation signing failed");
            DataStream wire{};
            wire << delegation;
            UniValue result{UniValue::VOBJ};
            result.pushKV("payload", HexStr(wire));
            result.pushKV("commitment", digest.GetHex());
            result.pushKV("complete", delegation.Verify(genesis, award->award, *campaign, *replacement_state, award->recorded_height));
            return result;
        },
    };
}

RPCHelpMan publishadvertisingdisputeevidence()
{
    return RPCHelpMan{"publishadvertisingdisputeevidence",
        "Authenticate and announce a locally stored encrypted evidence packet as the dispute opener.",
        {{"award", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Award ID"},
         {"content", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Encrypted content hash"}},
        RPCResult{RPCResult::Type::BOOL, "", "Announcement accepted"},
        RPCExamples{""},
        [&](const RPCHelpMan&, const JSONRPCRequest& request) -> UniValue {
            const auto wallet = GetWalletForJSONRPCRequest(request);
            if (!wallet) return UniValue::VNULL;
            auto* node = EnsureWalletContext(request.context).node_context;
            if (!node || !node->peerman || !node->chainman) throw JSONRPCError(RPC_MISC_ERROR, "Network unavailable");
            const auto award_id = ParseHashV(request.params[0], "award");
            const auto content = ParseHashV(request.params[1], "content");
            const auto raw = adscoin::AdCreativeStore(gArgs.GetDataDirNet()).Read(content);
            if (!raw) throw JSONRPCError(RPC_INVALID_PARAMETER, "Encrypted packet unavailable");
            DataStream stream{Span<const uint8_t>{*raw}};
            adscoin::AdPrivateEvidence packet;
            stream >> packet;
            if (!stream.empty() || !packet.ValidShape() || packet.award != award_id)
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid encrypted packet");
            const auto genesis = Params().GetConsensus().hashGenesisBlock;
            adscoin::AdPrivateEvidenceNotice notice;
            notice.award = award_id;
            notice.assignment = packet.assignment;
            notice.anchor = packet.anchor;
            notice.evidence = packet.evidence;
            notice.recipient = packet.recipient;
            notice.content = content;
            for (const auto& raw_key : node->peerman->GetAdvertisingDisputeKeys(award_id)) {
                DataStream input{Span<const uint8_t>{raw_key}};
                adscoin::AdDisputeEncryptionKey key;
                input >> key;
                if (input.empty() && key.slot.node_id == packet.recipient &&
                    key.slot.anchor == packet.anchor && key.slot.assignment == packet.assignment &&
                    key.encryption_key == packet.recipient_key)
                    notice.key_commitment = key.Commitment(genesis);
            }
            if (!notice.ValidShape()) throw JSONRPCError(RPC_INVALID_PARAMETER, "Recipient authorization unavailable");
            {
                LOCK(cs_main);
                const auto* tip = node->chainman->ActiveChain().Tip();
                auto* evo = node->chainman->ActiveEvoIfLoaded();
                if (!tip || !evo || !evo->evodb) throw JSONRPCError(RPC_MISC_ERROR, "Chainstate unavailable");
                adscoin::AdDisputeDb disputes(*evo->evodb, genesis);
                adscoin::AdAwardDb awards(*evo->evodb, genesis);
                adscoin::AdCampaignDb campaigns(*evo->evodb, genesis);
                const auto block = tip->GetBlockHash();
                if (!disputes.IsAtTip(block) || !awards.IsAtTip(block) || !campaigns.IsAtTip(block))
                    throw JSONRPCError(RPC_MISC_ERROR, "Dispute state unavailable");
                const auto state = disputes.ReadRecord(block, award_id);
                const auto award = awards.Read(award_id);
                if (!state || !award || !state->Pending() || state->opening.evidence != notice.evidence ||
                    state->Assignment(genesis) != notice.assignment)
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "Dispute mismatch");
                const auto campaign = campaigns.Read(award->award.campaign_id);
                if (!campaign) throw JSONRPCError(RPC_MISC_ERROR, "Campaign unavailable");
                const CKeyID signer{state->opening.party == 1 ? campaign->campaign.advertiser_key : award->award.publisher_key};
                LOCK(wallet->cs_wallet);
                EnsureWalletIsUnlocked(*wallet);
                if (!SignAdWalletAuthorization(*wallet, notice.Commitment(genesis), signer, notice.signature))
                    throw JSONRPCError(RPC_WALLET_ERROR, "Dispute opener signature unavailable");
            }
            DataStream wire{};
            wire << notice;
            return !node->peerman->SubmitAdvertising(NetMsgType::ADDISPEVID, wire);
        },
    };
}

RPCHelpMan listadvertisingdisputeevidence()
{
    return RPCHelpMan{"listadvertisingdisputeevidence",
        "List authenticated active dispute evidence notices addressed to a verifier. Ciphertext availability is not proof of successful decryption or evidence review.",
        {{"node", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Verifier node ID"},
         {"after", RPCArg::Type::STR_HEX, RPCArg::Optional::OMITTED, "Exclusive award cursor"},
         {"limit", RPCArg::Type::NUM, RPCArg::Default{32}, "Maximum entries (1-256)"}},
        RPCResult{RPCResult::Type::OBJ, "", "", {
            {RPCResult::Type::ARR, "entries", "Active review inbox", {{RPCResult::Type::OBJ, "", "", {
                {RPCResult::Type::STR_HEX, "award", "Award ID"},
                {RPCResult::Type::STR_HEX, "evidence", "Plaintext commitment"},
                {RPCResult::Type::STR_HEX, "content", "Ciphertext commitment"},
                {RPCResult::Type::BOOL, "available", "Hash-verified ciphertext stored locally"},
                {RPCResult::Type::STR, "status", "Awaiting download or awaiting review"}
            }}}},
            {RPCResult::Type::STR, "next", "Exclusive cursor, empty at end"}
        }},
        RPCExamples{""},
        [&](const RPCHelpMan&, const JSONRPCRequest& request) -> UniValue {
            auto* node = EnsureWalletContext(request.context).node_context;
            if (!node || !node->peerman) throw JSONRPCError(RPC_MISC_ERROR, "Network unavailable");
            const auto id = ParseHashV(request.params[0], "node");
            std::optional<uint256> after;
            if (!request.params[1].isNull()) after = ParseHashV(request.params[1], "after");
            const int limit = request.params[2].isNull() ? 32 : request.params[2].getInt<int>();
            if (id.IsNull() || limit < 1 || limit > 256)
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid verifier or limit");
            const auto page = node->peerman->ListAdvertisingEvidenceWork(id, after, limit);
            adscoin::AdCreativeStore store(gArgs.GetDataDirNet());
            UniValue entries{UniValue::VARR};
            std::string next;
            for (const auto& raw : page) {
                DataStream input{Span<const uint8_t>{raw}};
                adscoin::AdPrivateEvidenceNotice notice;
                input >> notice;
                if (!input.empty() || !notice.ValidShape() || notice.recipient != id)
                    throw JSONRPCError(RPC_MISC_ERROR, "Invalid review inbox entry");
                const bool available = store.Read(notice.content).has_value();
                UniValue item{UniValue::VOBJ};
                item.pushKV("award", notice.award.GetHex());
                item.pushKV("evidence", notice.evidence.GetHex());
                item.pushKV("content", notice.content.GetHex());
                item.pushKV("available", available);
                item.pushKV("status", available ? "awaiting_review" : "awaiting_download");
                entries.push_back(item);
                next = notice.award.GetHex();
            }
            UniValue result{UniValue::VOBJ};
            result.pushKV("entries", entries);
            result.pushKV("next", page.size() == static_cast<size_t>(limit) ? next : "");
            return result;
        },
    };
}

RPCHelpMan decryptadvertisingdisputeevidence()
{
    return RPCHelpMan{"decryptadvertisingdisputeevidence",
        "Retrieve and decrypt evidence addressed to an assigned verifier using its encrypted wallet key. Returns plaintext only through the local authenticated RPC.",
        {{"award", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Award ID"},
         {"node", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Verifier ID"},
         {"content", RPCArg::Type::STR_HEX, RPCArg::Optional::OMITTED, "Encrypted content hash; omit to use authenticated announcement"}},
        RPCResult{RPCResult::Type::OBJ, "", "", {
            {RPCResult::Type::BOOL, "available", "Verified plaintext available"},
            {RPCResult::Type::BOOL, "requested", "Encrypted content requested"},
            {RPCResult::Type::STR, "data", "Plaintext hex or empty"}
        }},
        RPCExamples{""},
        [&](const RPCHelpMan&, const JSONRPCRequest& request) -> UniValue {
            const auto wallet = GetWalletForJSONRPCRequest(request);
            if (!wallet) return UniValue::VNULL;
            auto* node = EnsureWalletContext(request.context).node_context;
            if (!node || !node->peerman || !node->chainman) throw JSONRPCError(RPC_MISC_ERROR, "Advertising network unavailable");
            const auto award = ParseHashV(request.params[0], "award");
            const auto id = ParseHashV(request.params[1], "node");
            uint256 hash;
            if (!request.params[2].isNull()) hash = ParseHashV(request.params[2], "content");
            else {
                for (const auto& raw : node->peerman->GetAdvertisingEvidenceNotices(award)) {
                    DataStream input{Span<const uint8_t>{raw}};
                    adscoin::AdPrivateEvidenceNotice notice;
                    input >> notice;
                    if (input.empty() && notice.recipient == id) hash = notice.content;
                }
                if (hash.IsNull()) throw JSONRPCError(RPC_MISC_ERROR, "Authenticated evidence announcement unavailable");
            }
            const auto keys = node->peerman->GetAdvertisingDisputeKeys(award);
            std::optional<adscoin::AdDisputeEncryptionKey> recipient;
            for (const auto& raw : keys) {
                DataStream input{Span<const uint8_t>{raw}};
                adscoin::AdDisputeEncryptionKey key;
                input >> key;
                if (input.empty() && key.award == award && key.slot.node_id == id) recipient = key;
            }
            if (!recipient) throw JSONRPCError(RPC_INVALID_PARAMETER, "Authenticated recipient key unavailable");
            const auto& params = Params().GetConsensus();
            const auto genesis = params.hashGenesisBlock;
            SecureVector secret;
            {
                LOCK(wallet->cs_wallet);
                EnsureWalletIsUnlocked(*wallet);
                std::array<uint8_t, 32> pub{};
                if (!wallet->GetAdDisputeEncryptionKey(adscoin::AdVerifierJournalKey(genesis, recipient->slot),
                        pub, secret, false) || pub != recipient->encryption_key)
                    throw JSONRPCError(RPC_WALLET_ERROR, "Matching wallet encryption key unavailable");
            }
            const auto raw = adscoin::AdCreativeStore(gArgs.GetDataDirNet()).Read(hash);
            UniValue result{UniValue::VOBJ};
            if (!raw) {
                result.pushKV("available", false);
                result.pushKV("requested", node->peerman->RequestAdvertisingCreative(hash));
                result.pushKV("data", "");
                return result;
            }
            DataStream input{Span<const uint8_t>{*raw}};
            adscoin::AdPrivateEvidence packet;
            input >> packet;
            if (!input.empty() || packet.award != award || packet.recipient != id ||
                packet.anchor != recipient->slot.anchor || packet.assignment != recipient->slot.assignment ||
                packet.recipient_key != recipient->encryption_key)
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Encrypted evidence recipient mismatch");
            SecureVector plain;
            if (!adscoin::DecryptPrivateEvidence(genesis, packet, secret, plain))
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Evidence authentication failed");
            {
                LOCK(cs_main);
                const auto* tip = node->chainman->ActiveChain().Tip();
                auto* evo = node->chainman->ActiveEvoIfLoaded();
                if (!tip || !evo || !evo->evodb) throw JSONRPCError(RPC_MISC_ERROR, "Chainstate unavailable");
                adscoin::AdDisputeDb disputes(*evo->evodb, genesis);
                const auto state = disputes.ReadRecord(tip->GetBlockHash(), award);
                const auto* anchor = state ? tip->GetAncestor(static_cast<int>(state->opened_height)) : nullptr;
                if (!disputes.IsAtTip(tip->GetBlockHash()) || !state || !state->Pending() ||
                    static_cast<uint32_t>(tip->nHeight) >= state->resolve_by || !anchor ||
                    anchor->GetBlockHash() != packet.anchor || state->Assignment(genesis) != packet.assignment ||
                    state->opening.evidence != packet.evidence)
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "Evidence does not match active dispute");
            }
            result.pushKV("available", true);
            result.pushKV("requested", false);
            result.pushKV("data", HexStr(plain));
            return result;
        },
    };
}

RPCHelpMan authorizeadvertisingdisputekey()
{
    return RPCHelpMan{"authorizeadvertisingdisputekey",
        "Authorize a separate X25519 public key for a confirmed dispute as its assigned verifier.",
        {
            {"award", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Award ID"},
            {"node", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Assigned verifier node ID"},
            {"public_key", RPCArg::Type::STR_HEX, RPCArg::Optional::OMITTED, "External 32-byte encryption public key; omit to generate or reuse an encrypted wallet key"},
        },
        RPCResult{RPCResult::Type::OBJ, "", "", {
            {RPCResult::Type::STR_HEX, "payload", "Signed encryption key authorization"},
            {RPCResult::Type::STR_HEX, "commitment", "Domain-separated authorization commitment"},
            {RPCResult::Type::STR_HEX, "public_key", "Authorized encryption public key"},
            {RPCResult::Type::BOOL, "managed", "Private key stored in encrypted wallet"},
            {RPCResult::Type::BOOL, "accepted", "Authorization accepted by local P2P admission"},
        }},
        RPCExamples{""},
        [&](const RPCHelpMan&, const JSONRPCRequest& request) -> UniValue {
            const auto wallet = GetWalletForJSONRPCRequest(request);
            if (!wallet) return UniValue::VNULL;
            auto* node = EnsureWalletContext(request.context).node_context;
            if (!node || !node->chainman) throw JSONRPCError(RPC_MISC_ERROR, "Chainstate unavailable");
            adscoin::AdDisputeEncryptionKey key;
            key.award = ParseHashV(request.params[0], "award");
            const auto id = ParseHashV(request.params[1], "node");
            const bool managed = request.params[2].isNull();
            if (key.award.IsNull() || id.IsNull())
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid dispute or verifier");
            if (!managed) {
                const auto& hex = request.params[2].get_str();
                if (hex.size() != 64) throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid public key length");
                const auto bytes = TryParseHex<unsigned char>(hex);
                if (!bytes || bytes->size() != key.encryption_key.size())
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid encryption public key");
                std::copy(bytes->begin(), bytes->end(), key.encryption_key.begin());
            }
            const auto& params = Params().GetConsensus();
            const auto genesis = params.hashGenesisBlock;
            {
            LOCK(cs_main);
            const auto* tip = node->chainman->ActiveChain().Tip();
            auto* evo = node->chainman->ActiveEvoIfLoaded();
            if (!tip || !evo || !evo->evodb || node->chainman->IsInitialBlockDownload())
                throw JSONRPCError(RPC_MISC_ERROR, "Advertising chainstate unavailable");
            const auto policy = adscoin::BuildAdConsensusPolicy(params, *tip);
            adscoin::AdDisputeDb disputes(*evo->evodb, genesis);
            adscoin::AdNodeDb nodes(*evo->evodb, genesis);
            const auto block = tip->GetBlockHash();
            if (!policy || !disputes.IsAtTip(block) || !nodes.IsAtTip(block))
                throw JSONRPCError(RPC_MISC_ERROR, "Dispute databases unavailable");
            const auto state = disputes.ReadRecord(block, key.award);
            if (!state || !state->Pending() || static_cast<uint32_t>(tip->nHeight) >= state->resolve_by)
                throw JSONRPCError(RPC_INVALID_PARAMETER, "No active dispute");
            const auto* anchor = tip->GetAncestor(static_cast<int>(state->opened_height));
            if (!anchor) throw JSONRPCError(RPC_MISC_ERROR, "Dispute anchor unavailable");
            const auto quorum = adscoin::ResolveAdQuorum(nodes, genesis, *tip, state->opened_height,
                anchor->GetBlockHash(), state->Assignment(genesis), policy->min_verifier_age,
                policy->epochs.max_history_depth);
            if (!quorum) throw JSONRPCError(RPC_MISC_ERROR, "Dispute quorum unavailable");
            const auto member = std::find_if(quorum->members.begin(), quorum->members.end(),
                [&](const auto& m) { return m.id == id; });
            if (member == quorum->members.end())
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Not an assigned dispute verifier");
            key.slot = {quorum->anchor, quorum->assignment, member->id, quorum->anchor_height, member->sequence};
            LOCK(wallet->cs_wallet);
            EnsureWalletIsUnlocked(*wallet);
            if (managed) {
                CKeyingMaterial secret;
                if (!wallet->GetAdDisputeEncryptionKey(adscoin::AdVerifierJournalKey(genesis, key.slot),
                        key.encryption_key, secret, true))
                    throw JSONRPCError(RPC_WALLET_ERROR, "Encrypted wallet or native X25519 support unavailable");
            }
            if (!key.ValidShape()) throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid encryption key");
            if (!SignAdWalletAuthorization(*wallet, key.Commitment(genesis),
                    CKeyID{member->operator_key}, key.signature) || !key.Verify(genesis, *quorum))
                throw JSONRPCError(RPC_WALLET_ERROR, "Encryption key authorization failed");
            }
            DataStream wire{};
            wire << key;
            const auto payload = HexStr(wire);
            const bool accepted = node->peerman && !node->peerman->SubmitAdvertising(NetMsgType::ADDISPKEY, wire);
            UniValue result{UniValue::VOBJ};
            result.pushKV("payload", payload);
            result.pushKV("commitment", key.Commitment(genesis).GetHex());
            result.pushKV("public_key", HexStr(key.encryption_key));
            result.pushKV("managed", managed);
            result.pushKV("accepted", accepted);
            return result;
        },
    };
}

RPCHelpMan signadvertisingresolution()
{
    return RPCHelpMan{"signadvertisingresolution",
        "Sign an explicitly reviewed dispute decision as an assigned verifier. The wallet permanently refuses a conflicting decision in the same verifier slot.",
        {
            {"award", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Award with confirmed pending dispute"},
            {"node", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Assigned verifier node ID"},
            {"findings", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Commitment to reviewed findings"},
            {"verdict", RPCArg::Type::NUM, RPCArg::Optional::NO, "1 uphold award, 2 cancel award"},
            {"reviewed", RPCArg::Type::BOOL, RPCArg::Optional::NO, "Explicit confirmation of evidence review"},
            {"broadcast", RPCArg::Type::BOOL, RPCArg::Default{true}, "Submit the signed vote to local P2P admission"},
        },
        RPCResult{RPCResult::Type::OBJ, "", "", {
            {RPCResult::Type::STR_HEX, "commitment", "Resolution commitment"},
            {RPCResult::Type::STR_HEX, "anchor", "Opening block hash"},
            {RPCResult::Type::STR_HEX, "assignment", "Verifier assignment"},
            {RPCResult::Type::NUM, "member_index", "Assigned quorum member index"},
            {RPCResult::Type::STR_HEX, "signature", "Compact verifier signature"},
            {RPCResult::Type::STR_HEX, "vote", "Serialized AdQuorumSignature"},
            {RPCResult::Type::STR_HEX, "payload", "Serialized dispute vote message"},
            {RPCResult::Type::BOOL, "accepted", "Vote accepted by local P2P admission"},
            {RPCResult::Type::STR, "error", "Submission diagnostic"},
        }},
        RPCExamples{""},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            const auto wallet = GetWalletForJSONRPCRequest(request);
            if (!wallet) return UniValue::VNULL;
            auto* node = EnsureWalletContext(request.context).node_context;
            if (!node || !node->chainman) throw JSONRPCError(RPC_MISC_ERROR, "Chainstate unavailable");
            adscoin::AdDisputeResolution resolution;
            resolution.award_id = ParseHashV(request.params[0], "award");
            const auto id = ParseHashV(request.params[1], "node");
            resolution.findings = ParseHashV(request.params[2], "findings");
            const int verdict = request.params[3].getInt<int>();
            if (resolution.award_id.IsNull() || id.IsNull() || resolution.findings.IsNull() ||
                (verdict != 1 && verdict != 2) || !request.params[4].get_bool())
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Valid resolution and explicit evidence review required");
            resolution.verdict = static_cast<uint8_t>(verdict);
            const auto& params = Params().GetConsensus();
            const auto genesis = params.hashGenesisBlock;
            const bool broadcast = request.params[5].isNull() || request.params[5].get_bool();
            adscoin::AdQuorumSignature vote;
            uint256 commitment, anchor_hash, assignment;
            {
            LOCK(cs_main);
            const auto* tip = node->chainman->ActiveChain().Tip();
            auto* evo = node->chainman->ActiveEvoIfLoaded();
            if (!tip || !evo || !evo->evodb || node->chainman->IsInitialBlockDownload() ||
                !adscoin::AdvertisingScheduledAt(tip->nHeight, params))
                throw JSONRPCError(RPC_MISC_ERROR, "Advertising chainstate unavailable");
            const auto policy = adscoin::BuildAdConsensusPolicy(params, *tip);
            adscoin::AdDisputeDb disputes(*evo->evodb, genesis);
            adscoin::AdNodeDb nodes(*evo->evodb, genesis);
            const auto block = tip->GetBlockHash();
            if (!policy || !disputes.IsAtTip(block) || !nodes.IsAtTip(block))
                throw JSONRPCError(RPC_MISC_ERROR, "Dispute databases unavailable");
            const auto state = disputes.ReadRecord(block, resolution.award_id);
            const auto height = static_cast<uint32_t>(tip->nHeight) + 1;
            if (!state || !state->Pending() || height <= state->opened_height || height > state->resolve_by)
                throw JSONRPCError(RPC_INVALID_PARAMETER, "No pending dispute within resolution deadline");
            const auto* anchor = tip->GetAncestor(static_cast<int>(state->opened_height));
            if (!anchor) throw JSONRPCError(RPC_MISC_ERROR, "Dispute anchor unavailable");
            const auto quorum = adscoin::ResolveAdQuorum(nodes, genesis, *tip, state->opened_height,
                anchor->GetBlockHash(), state->Assignment(genesis), policy->min_verifier_age,
                policy->epochs.max_history_depth);
            if (!quorum) throw JSONRPCError(RPC_MISC_ERROR, "Dispute quorum unavailable");
            const auto member = std::find_if(quorum->members.begin(), quorum->members.end(),
                [&](const auto& m) { return m.id == id; });
            if (member == quorum->members.end())
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Node is not an assigned dispute verifier");
            resolution.dispute_commitment = state->opening.Commitment(genesis);
            commitment = resolution.Commitment(genesis);
            anchor_hash = quorum->anchor;
            assignment = quorum->assignment;
            const adscoin::AdVerifierSlot slot{quorum->anchor, quorum->assignment, member->id,
                quorum->anchor_height, member->sequence};
            vote.member_index = static_cast<uint8_t>(member - quorum->members.begin());
            LOCK(wallet->cs_wallet);
            EnsureWalletIsUnlocked(*wallet);
            WalletBatch journal(wallet->GetDatabase());
            const auto journal_key = adscoin::AdVerifierJournalKey(genesis, slot);
            uint256 previous;
            if (!journal.ReadAdVerifierDecision(journal_key, previous) ||
                (!previous.IsNull() && previous != commitment))
                throw JSONRPCError(RPC_WALLET_ERROR, "Conflicting irreversible verifier decision");
            if (!SignAdWalletAuthorization(*wallet, adscoin::AdVerifierDecisionHash(genesis, slot, commitment),
                    CKeyID{member->operator_key}, vote.signature) ||
                !adscoin::VerifyAdVerifierDecision(genesis, slot,
                    adscoin::AdVerifierDecision{commitment, vote.signature}, member->operator_key))
                throw JSONRPCError(RPC_WALLET_ERROR, "Assigned operator signature unavailable");
            if (!journal.ReserveAdVerifierDecision(journal_key, commitment))
                throw JSONRPCError(RPC_WALLET_ERROR, "Verifier decision journal commit failed");
            }
            DataStream wire{};
            wire << vote;
            DataStream relay{};
            relay << adscoin::AdDisputeVote{resolution.award_id, resolution.findings, resolution.verdict, vote};
            const auto payload = HexStr(relay);
            bool accepted{false};
            std::string error;
            if (broadcast) {
                if (!node->peerman) error = "Peer manager unavailable";
                else {
                    const auto rejected = node->peerman->SubmitAdvertising(NetMsgType::ADDISPVOTE, relay);
                    accepted = !rejected;
                    error = rejected.value_or("");
                }
            }
            UniValue result{UniValue::VOBJ};
            result.pushKV("commitment", commitment.GetHex());
            result.pushKV("anchor", anchor_hash.GetHex());
            result.pushKV("assignment", assignment.GetHex());
            result.pushKV("member_index", static_cast<int>(vote.member_index));
            result.pushKV("signature", HexStr(vote.signature));
            result.pushKV("vote", HexStr(wire));
            result.pushKV("payload", payload);
            result.pushKV("accepted", accepted);
            result.pushKV("error", error);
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
                WalletBatch journal(wallet->GetDatabase());
                const auto opportunity = p->opportunity.Id(genesis);
                std::vector<uint8_t> saved;
                if (!journal.ReadAdRequestJournal(genesis, opportunity, saved))
                    throw JSONRPCError(RPC_WALLET_ERROR, "Publisher request journal unreadable");
                if (!saved.empty()) {
                    DataStream old_input{Span<const uint8_t>{saved}};
                    const auto old = adscoin::DecodeAdPeerRequest(old_input);
                    if (!old || !old->Verify(genesis) || old->opportunity.Id(genesis) != opportunity ||
                        old->opportunity.Commitment(genesis) != p->opportunity.Commitment(genesis))
                        throw JSONRPCError(RPC_INVALID_PARAMETER, "Conflicting publisher request; use requestadvertising recovery");
                    p->opportunity.signature = old->opportunity.signature;
                    digest = p->opportunity.Commitment(genesis);
                } else {
                    sign(p->opportunity.Commitment(genesis), p->opportunity.signature);
                    DataStream durable{};
                    durable << *p;
                    const std::vector<uint8_t> payload(UCharCast(durable.data()), UCharCast(durable.data()) + durable.size());
                    if (!journal.WriteAdRequestJournal(genesis, opportunity, saved, payload))
                        throw JSONRPCError(RPC_WALLET_ERROR, "Publisher request journal commit failed");
                }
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
