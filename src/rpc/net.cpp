// Copyright (c) 2009-2022 The Bitcoin Core developers
// Copyright (c) 2014-2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <rpc/server.h>

#include <addrman.h>
#include <key_io.h>
#include <random.h>
#include <evo/evochainstate.h>
#include <adscoin/ad_award_signing.h>
#include <adscoin/ad_poad_proposal.h>
#include <streams.h>
#include <addrman_impl.h>
#include <banman.h>
#include <chainparams.h>
#include <clientversion.h>
#include <core_io.h>
#include <net_permissions.h>
#include <net_processing.h>
#include <net_types.h> // For banmap_t
#include <netbase.h>
#include <node/context.h>
#include <node/protocol_version.h>
#include <policy/settings.h>
#include <protocol.h>
#include <rpc/blockchain.h>
#include <rpc/protocol.h>
#include <rpc/server_util.h>
#include <rpc/util.h>
#include <sync.h>
#include <util/chaintype.h>
#include <util/strencodings.h>
#include <util/string.h>
#include <util/time.h>
#include <util/translation.h>
#include <validation.h>

#include <univalue.h>

using node::NodeContext;

const std::vector<std::string> CONNECTION_TYPE_DOC{
        "outbound-full-relay (default automatic connections)",
        "block-relay-only (does not relay transactions or addresses)",
        "inbound (initiated by the peer)",
        "manual (added via addnode RPC or -addnode/-connect configuration options)",
        "addr-fetch (short-lived automatic connection for soliciting addresses)",
        "feeler (short-lived automatic connection for testing addresses)"
};

const std::vector<std::string> TRANSPORT_TYPE_DOC{
    "detecting (peer could be v1 or v2)",
    "v1 (plaintext transport protocol)",
    "v2 (BIP324 encrypted transport protocol)"
};

static RPCHelpMan getconnectioncount()
{
    return RPCHelpMan{"getconnectioncount",
                "\nReturns the number of connections to other nodes.\n",
                {},
                RPCResult{
                    RPCResult::Type::NUM, "", "The connection count"
                },
                RPCExamples{
                    HelpExampleCli("getconnectioncount", "")
            + HelpExampleRpc("getconnectioncount", "")
                },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    const NodeContext& node = EnsureAnyNodeContext(request.context);
    const CConnman& connman = EnsureConnman(node);

    return connman.GetNodeCount(ConnectionDirection::Both);
},
    };
}

static RPCHelpMan ping()
{
    return RPCHelpMan{"ping",
                "\nRequests that a ping be sent to all other nodes, to measure ping time.\n"
                "Results provided in getpeerinfo, pingtime and pingwait fields are decimal seconds.\n"
                "Ping command is handled in queue with all other commands, so it measures processing backlog, not just network ping.\n",
                {},
                RPCResult{RPCResult::Type::NONE, "", ""},
                RPCExamples{
                    HelpExampleCli("ping", "")
            + HelpExampleRpc("ping", "")
                },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    const NodeContext& node = EnsureAnyNodeContext(request.context);
    PeerManager& peerman = EnsurePeerman(node);

    // Request that each node send a ping during next message processing pass
    peerman.SendPings();
    return UniValue::VNULL;
},
    };
}

/** Returns, given services flags, a list of humanly readable (known) network services */
static UniValue GetServicesNames(ServiceFlags services)
{
    UniValue servicesNames(UniValue::VARR);

    for (const auto& flag : serviceFlagsToStr(services)) {
        servicesNames.push_back(flag);
    }

    return servicesNames;
}

static RPCHelpMan getpeerinfo()
{
    return RPCHelpMan{
        "getpeerinfo",
        "Returns data about each connected network peer as a json array of objects.",
        {},
        RPCResult{
            RPCResult::Type::ARR, "", "",
            {
                {RPCResult::Type::OBJ, "", "",
                {
                    {
                    {RPCResult::Type::NUM, "id", "Peer index"},
                    {RPCResult::Type::STR, "addr", "(host:port) The IP address and port of the peer"},
                    {RPCResult::Type::STR, "addrbind", /*optional=*/true, "(ip:port) Bind address of the connection to the peer"},
                    {RPCResult::Type::STR, "addrlocal", /*optional=*/true, "(ip:port) Local address as reported by the peer"},
                    {RPCResult::Type::STR, "network", "Network (" + Join(GetNetworkNames(/* append_unroutable */ true), ", ") + ")"},
                    {RPCResult::Type::NUM, "mapped_as", /*optional=*/true, "The AS in the BGP route to the peer used for diversifying peer selection"},
                    {RPCResult::Type::STR_HEX, "services", "The services offered"},
                    {RPCResult::Type::ARR, "servicesnames", "the services offered, in human-readable form",
                    {
                        {RPCResult::Type::STR, "SERVICE_NAME", "the service name if it is recognised"}
                    }},
                    {RPCResult::Type::STR_HEX, "verified_proregtx_hash", /*optional=*/true, "Only present when the peer is a masternode and successfully "
                                                                        "authenticated via MNAUTH. In this case, this field contains the "
                                                                        "protx hash of the masternode"},
                    {RPCResult::Type::STR_HEX, "verified_pubkey_hash", /*optional=*/true, "Only present when the peer is a masternode and successfully "
                                                                        "authenticated via MNAUTH. In this case, this field contains the "
                                                                        "hash of the masternode's operator public key"},
                    {RPCResult::Type::BOOL, "relaytxes", /*optional=*/true, "Whether we relay transactions to this peer"},
                    {RPCResult::Type::NUM_TIME, "lastsend", "The " + UNIX_EPOCH_TIME + " of the last send"},
                    {RPCResult::Type::NUM_TIME, "lastrecv", "The " + UNIX_EPOCH_TIME + " of the last receive"},
                    {RPCResult::Type::NUM_TIME, "last_transaction", "The " + UNIX_EPOCH_TIME + " of the last valid transaction received from this peer"},
                    {RPCResult::Type::NUM_TIME, "last_block", "The " + UNIX_EPOCH_TIME + " of the last block received from this peer"},
                    {RPCResult::Type::NUM, "bytessent", "The total bytes sent"},
                    {RPCResult::Type::NUM, "bytesrecv", "The total bytes received"},
                    {RPCResult::Type::NUM_TIME, "conntime", "The " + UNIX_EPOCH_TIME + " of the connection"},
                    {RPCResult::Type::NUM, "timeoffset", "The time offset in seconds"},
                    {RPCResult::Type::NUM, "pingtime", /*optional=*/true, "The last ping time in milliseconds (ms), if any"},
                    {RPCResult::Type::NUM, "minping", /*optional=*/true, "The minimum observed ping time in milliseconds (ms), if any"},
                    {RPCResult::Type::NUM, "pingwait", /*optional=*/true, "The duration in milliseconds (ms) of an outstanding ping (if non-zero)"},
                    {RPCResult::Type::NUM, "version", "The peer version, such as 70001"},
                    {RPCResult::Type::STR, "subver", "The string version"},
                    {RPCResult::Type::BOOL, "inbound", "Inbound (true) or Outbound (false)"},
                    {RPCResult::Type::BOOL, "bip152_hb_to", "Whether we selected peer as (compact blocks) high-bandwidth peer"},
                    {RPCResult::Type::BOOL, "bip152_hb_from", "Whether peer selected us as (compact blocks) high-bandwidth peer"},
                    {RPCResult::Type::BOOL, "masternode", "Whether connection was due to masternode connection attempt"},
                    {RPCResult::Type::NUM, "banscore", /*optional=*/true, "The ban score (DEPRECATED, returned only if config option -deprecatedrpc=banscore is passed)"},
                    {RPCResult::Type::NUM, "startingheight", "The starting height (block) of the peer"},
                    {RPCResult::Type::NUM, "synced_headers", "The last header we have in common with this peer"},
                    {RPCResult::Type::NUM, "synced_blocks", "The last block we have in common with this peer"},
                    {RPCResult::Type::ARR, "inflight", "",
                    {
                        {RPCResult::Type::NUM, "n", "The heights of blocks we're currently asking from this peer"},
                    }},
                    {RPCResult::Type::BOOL, "addr_relay_enabled", "Whether we participate in address relay with this peer"},
                    {RPCResult::Type::NUM, "addr_processed", "The total number of addresses processed, excluding those dropped due to rate limiting"},
                    {RPCResult::Type::NUM, "addr_rate_limited", "The total number of addresses dropped due to rate limiting"},
                    {RPCResult::Type::ARR, "permissions", "Any special permissions that have been granted to this peer",
                    {
                        {RPCResult::Type::STR, "permission_type", Join(NET_PERMISSIONS_DOC, ",\n") + ".\n"},
                    }},
                    {RPCResult::Type::OBJ_DYN, "bytessent_per_msg", "",
                    {
                        {RPCResult::Type::NUM, "msg", "The total bytes sent aggregated by message type\n"
                                                      "When a message type is not listed in this json object, the bytes sent are 0.\n"
                                                      "Only known message types can appear as keys in the object."}
                    }},
                    {RPCResult::Type::OBJ_DYN, "bytesrecv_per_msg", "",
                    {
                        {RPCResult::Type::NUM, "msg", "The total bytes received aggregated by message type\n"
                                                      "When a message type is not listed in this json object, the bytes received are 0.\n"
                                                      "Only known message types can appear as keys in the object and all bytes received of unknown message types are listed under '"+NET_MESSAGE_TYPE_OTHER+"'."}
                    }},
                    {RPCResult::Type::STR, "connection_type", "Type of connection: \n" + Join(CONNECTION_TYPE_DOC, ",\n") + ".\n"
                                                              "Please note this output is unlikely to be stable in upcoming releases as we iterate to\n"
                                                              "best capture connection behaviors."},
                    {RPCResult::Type::STR, "transport_protocol_type", "Type of transport protocol: \n" + Join(TRANSPORT_TYPE_DOC, ",\n") + ".\n"},
                    {RPCResult::Type::STR, "session_id", "The session ID for this connection, or \"\" if there is none (\"v2\" transport protocol only).\n"},
                }},
            }},
        },
        RPCExamples{
            HelpExampleCli("getpeerinfo", "")
            + HelpExampleRpc("getpeerinfo", "")
        },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    const NodeContext& node = EnsureAnyNodeContext(request.context);
    const CConnman& connman = EnsureConnman(node);
    const PeerManager& peerman = EnsurePeerman(node);

    std::vector<CNodeStats> vstats;
    connman.GetNodeStats(vstats);

    UniValue ret(UniValue::VARR);

    for (const CNodeStats& stats : vstats) {
        UniValue obj(UniValue::VOBJ);
        CNodeStateStats statestats;
        bool fStateStats = peerman.GetNodeStateStats(stats.nodeid, statestats);
        // GetNodeStateStats() requires the existence of a CNodeState and a Peer object
        // to succeed for this peer. These are created at connection initialisation and
        // exist for the duration of the connection - except if there is a race where the
        // peer got disconnected in between the GetNodeStats() and the GetNodeStateStats()
        // calls. In this case, the peer doesn't need to be reported here.
        if (!fStateStats) {
            continue;
        }
        obj.pushKV("id", stats.nodeid);
        obj.pushKV("addr", stats.m_addr_name);
        if (stats.addrBind.IsValid()) {
            obj.pushKV("addrbind", stats.addrBind.ToStringAddrPort());
        }
        if (!(stats.addrLocal.empty())) {
            obj.pushKV("addrlocal", stats.addrLocal);
        }
        obj.pushKV("network", GetNetworkName(stats.m_network));
        if (stats.m_mapped_as != 0) {
            obj.pushKV("mapped_as", uint64_t(stats.m_mapped_as));
        }
        ServiceFlags services{statestats.their_services};
        obj.pushKV("services", strprintf("%016x", services));
        obj.pushKV("servicesnames", GetServicesNames(services));
        if (fStateStats) {
            obj.pushKV("relaytxes", statestats.m_relay_txs);
        }
        if (!stats.verifiedProRegTxHash.IsNull()) {
            obj.pushKV("verified_proregtx_hash", stats.verifiedProRegTxHash.ToString());
        }
        if (!stats.verifiedPubKeyHash.IsNull()) {
            obj.pushKV("verified_pubkey_hash", stats.verifiedPubKeyHash.ToString());
        }
        obj.pushKV("lastsend", count_seconds(stats.m_last_send));
        obj.pushKV("lastrecv", count_seconds(stats.m_last_recv));
        obj.pushKV("last_transaction", count_seconds(stats.m_last_tx_time));
        obj.pushKV("last_block", count_seconds(stats.m_last_block_time));
        obj.pushKV("bytessent", stats.nSendBytes);
        obj.pushKV("bytesrecv", stats.nRecvBytes);
        obj.pushKV("conntime", count_seconds(stats.m_connected));
        obj.pushKV("timeoffset", Ticks<std::chrono::seconds>(statestats.time_offset));
        if (stats.m_last_ping_time > 0us) {
            obj.pushKV("pingtime", Ticks<SecondsDouble>(stats.m_last_ping_time));
        }
        if (stats.m_min_ping_time < std::chrono::microseconds::max()) {
            obj.pushKV("minping", Ticks<SecondsDouble>(stats.m_min_ping_time));
        }
        if (statestats.m_ping_wait > 0s) {
            obj.pushKV("pingwait", Ticks<SecondsDouble>(statestats.m_ping_wait));
        }
        obj.pushKV("version", stats.nVersion);
        // Use the sanitized form of subver here, to avoid tricksy remote peers from
        // corrupting or modifying the JSON output by putting special characters in
        // their ver message.
        obj.pushKV("subver", stats.cleanSubVer);
        obj.pushKV("inbound", stats.fInbound);
        obj.pushKV("bip152_hb_to", stats.m_bip152_highbandwidth_to);
        obj.pushKV("bip152_hb_from", stats.m_bip152_highbandwidth_from);
        obj.pushKV("masternode", stats.m_masternode_connection);
        if (IsDeprecatedRPCEnabled("banscore")) {
            // TODO: banscore is deprecated in v21 for removal in v22, maybe impossible due to usages in p2p_quorum_data.py
            obj.pushKV("banscore", statestats.m_misbehavior_score);
        }
        obj.pushKV("startingheight", statestats.m_starting_height);
        obj.pushKV("synced_headers", statestats.nSyncHeight);
        obj.pushKV("synced_blocks", statestats.nCommonHeight);
        UniValue heights(UniValue::VARR);
        for (const int height : statestats.vHeightInFlight) {
            heights.push_back(height);
        }
        obj.pushKV("inflight", heights);
        obj.pushKV("addr_relay_enabled", statestats.m_addr_relay_enabled);
        obj.pushKV("addr_processed", statestats.m_addr_processed);
        obj.pushKV("addr_rate_limited", statestats.m_addr_rate_limited);
        UniValue permissions(UniValue::VARR);
        for (const auto& permission : NetPermissions::ToStrings(stats.m_permission_flags)) {
            permissions.push_back(permission);
        }
        obj.pushKV("permissions", permissions);

        UniValue sendPerMsgType(UniValue::VOBJ);
        for (const auto& i : stats.mapSendBytesPerMsgType) {
            if (i.second > 0)
                sendPerMsgType.pushKV(i.first, i.second);
        }
        obj.pushKV("bytessent_per_msg", sendPerMsgType);

        UniValue recvPerMsgType(UniValue::VOBJ);
        for (const auto& i : stats.mapRecvBytesPerMsgType) {
            if (i.second > 0)
                recvPerMsgType.pushKV(i.first, i.second);
        }
        obj.pushKV("bytesrecv_per_msg", recvPerMsgType);
        obj.pushKV("connection_type", ConnectionTypeAsString(stats.m_conn_type));
        obj.pushKV("transport_protocol_type", TransportTypeAsString(stats.m_transport_type));
        obj.pushKV("session_id", stats.m_session_id);

        ret.push_back(obj);
    }

    return ret;
},
    };
}

static RPCHelpMan addnode()
{
    return RPCHelpMan{"addnode",
                "\nAttempts to add or remove a node from the addnode list.\n"
                "Or try a connection to a node once.\n"
                "Nodes added using addnode (or -connect) are protected from DoS disconnection and are not required to be\n"
                "full nodes as other outbound peers are (though such peers will not be synced from).\n" +
                strprintf("Addnode connections are limited to %u at a time", MAX_ADDNODE_CONNECTIONS) +
                " and are counted separately from the -maxconnections limit.\n",
                {
                    {"node", RPCArg::Type::STR, RPCArg::Optional::NO, "The address of the peer to connect to"},
                    {"command", RPCArg::Type::STR, RPCArg::Optional::NO, "'add' to add a node to the list, 'remove' to remove a node from the list, 'onetry' to try a connection to the node once"},
                    {"v2transport", RPCArg::Type::BOOL, RPCArg::DefaultHint{"set by -v2transport"}, "Attempt to connect using BIP324 v2 transport protocol (ignored for 'remove' command)"},
                },
                RPCResult{RPCResult::Type::NONE, "", ""},
                RPCExamples{
                    HelpExampleCli("addnode", "\"192.168.0.6:9999\" \"onetry\" true")
            + HelpExampleRpc("addnode", "\"192.168.0.6:9999\", \"onetry\" true")
                },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    const auto command{self.Arg<std::string>("command")};
    if (command != "onetry" && command != "add" && command != "remove") {
        throw std::runtime_error(
            self.ToString());
    }

    const NodeContext& node = EnsureAnyNodeContext(request.context);
    CConnman& connman = EnsureConnman(node);

    const auto node_arg{self.Arg<std::string>("node")};
    bool node_v2transport = connman.GetLocalServices() & NODE_P2P_V2;
    bool use_v2transport = self.MaybeArg<bool>("v2transport").value_or(node_v2transport);

    if (use_v2transport && !node_v2transport) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Error: v2transport requested but not enabled (see -v2transport)");
    }

    if (command == "onetry")
    {
        CAddress addr;
        connman.OpenNetworkConnection(addr, /*fCountFailure=*/false, /*grant_outbound=*/{}, node_arg.c_str(), ConnectionType::MANUAL, use_v2transport);
        return UniValue::VNULL;
    }

    if (command == "add")
    {
        if (!connman.AddNode({node_arg, use_v2transport})) {
            throw JSONRPCError(RPC_CLIENT_NODE_ALREADY_ADDED, "Error: Node already added");
        }
    }
    else if (command == "remove")
    {
        if (!connman.RemoveAddedNode(node_arg)) {
            throw JSONRPCError(RPC_CLIENT_NODE_NOT_ADDED, "Error: Node could not be removed. It has not been added previously.");
        }
    }

    return UniValue::VNULL;
},
    };
}

static RPCHelpMan addconnection()
{
    return RPCHelpMan{"addconnection",
        "\nOpen an outbound connection to a specified node. This RPC is for testing only.\n",
        {
            {"address", RPCArg::Type::STR, RPCArg::Optional::NO, "The IP address and port to attempt connecting to."},
            {"connection_type", RPCArg::Type::STR, RPCArg::Optional::NO, "Type of connection to open (\"outbound-full-relay\", \"block-relay-only\", \"addr-fetch\" or \"feeler\")."},
            {"v2transport", RPCArg::Type::BOOL, RPCArg::Optional::NO, "Attempt to connect using BIP324 v2 transport protocol"},
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "",
            {
                { RPCResult::Type::STR, "address", "Address of newly added connection." },
                { RPCResult::Type::STR, "connection_type", "Type of connection opened." },
            }},
        RPCExamples{
            HelpExampleCli("addconnection", "\"192.168.0.6:8333\" \"outbound-full-relay\" true")
            + HelpExampleRpc("addconnection", "\"192.168.0.6:8333\" \"outbound-full-relay\" true")
        },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    if (Params().GetChainType() != ChainType::REGTEST) {
        throw std::runtime_error("addconnection is for regression testing (-regtest mode) only.");
    }

    const std::string address = request.params[0].get_str();
    const std::string conn_type_in{TrimString(request.params[1].get_str())};
    ConnectionType conn_type{};
    if (conn_type_in == "outbound-full-relay") {
        conn_type = ConnectionType::OUTBOUND_FULL_RELAY;
    } else if (conn_type_in == "block-relay-only") {
        conn_type = ConnectionType::BLOCK_RELAY;
    } else if (conn_type_in == "addr-fetch") {
        conn_type = ConnectionType::ADDR_FETCH;
    } else if (conn_type_in == "feeler") {
        conn_type = ConnectionType::FEELER;
    } else {
        throw JSONRPCError(RPC_INVALID_PARAMETER, self.ToString());
    }
    bool use_v2transport = !request.params[2].isNull() && request.params[2].get_bool();

    NodeContext& node = EnsureAnyNodeContext(request.context);
    CConnman& connman = EnsureConnman(node);

    if (use_v2transport && !(connman.GetLocalServices() & NODE_P2P_V2)) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Error: Adding v2transport connections requires -v2transport init flag to be set.");
    }

    const bool success = connman.AddConnection(address, conn_type, use_v2transport);
    if (!success) {
        throw JSONRPCError(RPC_CLIENT_NODE_CAPACITY_REACHED, "Error: Already at capacity for specified connection type.");
    }

    UniValue info(UniValue::VOBJ);
    info.pushKV("address", address);
    info.pushKV("connection_type", conn_type_in);

    return info;
},
    };
}

static RPCHelpMan disconnectnode()
{
    return RPCHelpMan{"disconnectnode",
                "\nImmediately disconnects from the specified peer node.\n"
                "\nStrictly one out of 'address' and 'nodeid' can be provided to identify the node.\n"
                "\nTo disconnect by nodeid, either set 'address' to the empty string, or call using the named 'nodeid' argument only.\n",
                {
                    {"address", RPCArg::Type::STR, RPCArg::DefaultHint{"fallback to nodeid"}, "The IP address/port of the node"},
                    {"nodeid", RPCArg::Type::NUM, RPCArg::DefaultHint{"fallback to address"}, "The node ID (see getpeerinfo for node IDs)"},
                },
                RPCResult{RPCResult::Type::NONE, "", ""},
                RPCExamples{
                    HelpExampleCli("disconnectnode", "\"192.168.0.6:9999\"")
            + HelpExampleCli("disconnectnode", "\"\" 1")
            + HelpExampleRpc("disconnectnode", "\"192.168.0.6:9999\"")
            + HelpExampleRpc("disconnectnode", "\"\", 1")
                },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{

    const NodeContext& node = EnsureAnyNodeContext(request.context);
    CConnman& connman = EnsureConnman(node);

    bool success;
    const UniValue &address_arg = request.params[0];
    const UniValue &id_arg = request.params[1];

    if (!address_arg.isNull() && id_arg.isNull()) {
        /* handle disconnect-by-address */
        success = connman.DisconnectNode(address_arg.get_str());
    } else if (!id_arg.isNull() && (address_arg.isNull() || (address_arg.isStr() && address_arg.get_str().empty()))) {
        /* handle disconnect-by-id */
        NodeId nodeid = (NodeId) id_arg.getInt<int64_t>();
        success = connman.DisconnectNode(nodeid);
    } else {
        throw JSONRPCError(RPC_INVALID_PARAMS, "Only one of address and nodeid should be provided.");
    }

    if (!success) {
        throw JSONRPCError(RPC_CLIENT_NODE_NOT_CONNECTED, "Node not found in connected nodes");
    }

    return UniValue::VNULL;
},
    };
}

static RPCHelpMan getaddednodeinfo()
{
    return RPCHelpMan{"getaddednodeinfo",
                "\nReturns information about the given added node, or all added nodes\n"
                "(note that onetry addnodes are not listed here)\n",
                {
                    {"node", RPCArg::Type::STR, RPCArg::DefaultHint{"all nodes"}, "If provided, return information about this specific node, otherwise all nodes are returned."},
                },
                RPCResult{
                    RPCResult::Type::ARR, "", "",
                    {
                        {RPCResult::Type::OBJ, "", "",
                        {
                            {RPCResult::Type::STR, "addednode", "The node IP address or name (as provided to addnode)"},
                            {RPCResult::Type::BOOL, "connected", "If connected"},
                            {RPCResult::Type::ARR, "addresses", "Only when connected = true",
                            {
                                {RPCResult::Type::OBJ, "", "",
                                {
                                    {RPCResult::Type::STR, "address", "The Dash server IP and port we're connected to"},
                                    {RPCResult::Type::STR, "connected", "connection, inbound or outbound"},
                                }},
                            }},
                        }},
                    }
                },
                RPCExamples{
                    HelpExampleCli("getaddednodeinfo", "\"192.168.0.201\"")
            + HelpExampleRpc("getaddednodeinfo", "\"192.168.0.201\"")
                },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{

    const NodeContext& node = EnsureAnyNodeContext(request.context);
    const CConnman& connman = EnsureConnman(node);;

    std::vector<AddedNodeInfo> vInfo = connman.GetAddedNodeInfo(/*include_connected=*/true);

    if (!request.params[0].isNull()) {
        bool found = false;
        for (const AddedNodeInfo& info : vInfo) {
            if (info.m_params.m_added_node == request.params[0].get_str()) {
                vInfo.assign(1, info);
                found = true;
                break;
            }
        }
        if (!found) {
            throw JSONRPCError(RPC_CLIENT_NODE_NOT_ADDED, "Error: Node has not been added.");
        }
    }

    UniValue ret(UniValue::VARR);

    for (const AddedNodeInfo& info : vInfo) {
        UniValue obj(UniValue::VOBJ);
        obj.pushKV("addednode", info.m_params.m_added_node);
        obj.pushKV("connected", info.fConnected);
        UniValue addresses(UniValue::VARR);
        if (info.fConnected) {
            UniValue address(UniValue::VOBJ);
            address.pushKV("address", info.resolvedAddress.ToStringAddrPort());
            address.pushKV("connected", info.fInbound ? "inbound" : "outbound");
            addresses.push_back(address);
        }
        obj.pushKV("addresses", addresses);
        ret.push_back(obj);
    }

    return ret;
},
    };
}

static RPCHelpMan getnettotals()
{
    return RPCHelpMan{"getnettotals",
        "Returns information about network traffic, including bytes in, bytes out,\n"
        "and current system time.",
        {},
                RPCResult{
                   RPCResult::Type::OBJ, "", "",
                   {
                       {RPCResult::Type::NUM, "totalbytesrecv", "Total bytes received"},
                       {RPCResult::Type::NUM, "totalbytessent", "Total bytes sent"},
                       {RPCResult::Type::NUM_TIME, "timemillis", "Current system " + UNIX_EPOCH_TIME + " in milliseconds"},
                       {RPCResult::Type::OBJ, "uploadtarget", "",
                       {
                           {RPCResult::Type::NUM, "timeframe", "Length of the measuring timeframe in seconds"},
                           {RPCResult::Type::NUM, "target", "Target in bytes"},
                           {RPCResult::Type::BOOL, "target_reached", "True if target is reached"},
                           {RPCResult::Type::BOOL, "serve_historical_blocks", "True if serving historical blocks"},
                           {RPCResult::Type::NUM, "bytes_left_in_cycle", "Bytes left in current time cycle"},
                           {RPCResult::Type::NUM, "time_left_in_cycle", "Seconds left in current time cycle"},
                        }},
                    }
                },
                RPCExamples{
                    HelpExampleCli("getnettotals", "")
            + HelpExampleRpc("getnettotals", "")
                },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    const NodeContext& node = EnsureAnyNodeContext(request.context);
    const CConnman& connman = EnsureConnman(node);

    UniValue obj(UniValue::VOBJ);
    obj.pushKV("totalbytesrecv", connman.GetTotalBytesRecv());
    obj.pushKV("totalbytessent", connman.GetTotalBytesSent());
    obj.pushKV("timemillis", TicksSinceEpoch<std::chrono::milliseconds>(SystemClock::now()));

    UniValue outboundLimit(UniValue::VOBJ);
    outboundLimit.pushKV("timeframe", count_seconds(connman.GetMaxOutboundTimeframe()));
    outboundLimit.pushKV("target", connman.GetMaxOutboundTarget());
    outboundLimit.pushKV("target_reached", connman.OutboundTargetReached(false));
    outboundLimit.pushKV("serve_historical_blocks", !connman.OutboundTargetReached(true));
    outboundLimit.pushKV("bytes_left_in_cycle", connman.GetOutboundTargetBytesLeft());
    outboundLimit.pushKV("time_left_in_cycle", count_seconds(connman.GetMaxOutboundTimeLeftInCycle()));
    obj.pushKV("uploadtarget", outboundLimit);
    return obj;
},
    };
}

static UniValue GetNetworksInfo()
{
    UniValue networks(UniValue::VARR);
    for (int n = 0; n < NET_MAX; ++n) {
        enum Network network = static_cast<enum Network>(n);
        if (network == NET_UNROUTABLE || network == NET_INTERNAL) continue;
        Proxy proxy;
        UniValue obj(UniValue::VOBJ);
        GetProxy(network, proxy);
        obj.pushKV("name", GetNetworkName(network));
        obj.pushKV("limited", !g_reachable_nets.Contains(network));
        obj.pushKV("reachable", g_reachable_nets.Contains(network));
        obj.pushKV("proxy", proxy.IsValid() ? proxy.ToString() : std::string());
        obj.pushKV("proxy_randomize_credentials", proxy.m_randomize_credentials);
        networks.push_back(obj);
    }
    return networks;
}

static RPCHelpMan getnetworkinfo()
{
    return RPCHelpMan{"getnetworkinfo",
                "Returns an object containing various state info regarding P2P networking.\n",
                {},
                RPCResult{
                    RPCResult::Type::OBJ, "", "",
                    {
                        {RPCResult::Type::NUM, "version", "the server version"},
                        {RPCResult::Type::STR, "buildversion", "the server build version including RC info or commit as relevant"},
                        {RPCResult::Type::STR, "subversion", "the server subversion string"},
                        {RPCResult::Type::NUM, "protocolversion", "the protocol version"},
                        {RPCResult::Type::STR_HEX, "localservices", "the services we offer to the network"},
                        {RPCResult::Type::ARR, "localservicesnames", "the services we offer to the network, in human-readable form",
                        {
                            {RPCResult::Type::STR, "SERVICE_NAME", "the service name"},
                        }},
                        {RPCResult::Type::BOOL, "localrelay", "true if transaction relay is requested from peers"},
                        {RPCResult::Type::NUM, "timeoffset", "the time offset"},
                        {RPCResult::Type::NUM, "connections", "the total number of connections"},
                        {RPCResult::Type::NUM, "connections_in", "the number of inbound connections"},
                        {RPCResult::Type::NUM, "connections_out", "the number of outbound connections"},
                        {RPCResult::Type::NUM, "connections_mn", "the number of verified mn connections"},
                        {RPCResult::Type::NUM, "connections_mn_in", "the number of inbound verified mn connections"},
                        {RPCResult::Type::NUM, "connections_mn_out", "the number of outbound verified mn connections"},
                        {RPCResult::Type::BOOL, "networkactive", "whether p2p networking is enabled"},
                        {RPCResult::Type::STR, "socketevents", "the socket events mode, either kqueue, epoll, poll or select"},
                        {RPCResult::Type::ARR, "networks", "information per network",
                        {
                            {RPCResult::Type::OBJ, "", "",
                            {
                                {RPCResult::Type::STR, "name", "network (" + Join(GetNetworkNames(), ", ") + ")"},
                                {RPCResult::Type::BOOL, "limited", "is the network limited using -onlynet?"},
                                {RPCResult::Type::BOOL, "reachable", "is the network reachable?"},
                                {RPCResult::Type::STR, "proxy", "(\"host:port\") the proxy that is used for this network, or empty if none"},
                                {RPCResult::Type::BOOL, "proxy_randomize_credentials", "Whether randomized credentials are used"},
                            }},
                        }},
                        {RPCResult::Type::NUM, "relayfee", "minimum relay fee for transactions in " + CURRENCY_UNIT + "/kB"},
                        {RPCResult::Type::NUM, "incrementalfee", "minimum fee increment for mempool limiting in " + CURRENCY_UNIT + "/kB"},
                        {RPCResult::Type::ARR, "localaddresses", "list of local addresses",
                        {
                            {RPCResult::Type::OBJ, "", "",
                            {
                                {RPCResult::Type::STR, "address", "network address"},
                                {RPCResult::Type::NUM, "port", "network port"},
                                {RPCResult::Type::NUM, "score", "relative score"},
                            }},
                        }},
                        (IsDeprecatedRPCEnabled("warnings") ?
                            RPCResult{RPCResult::Type::STR, "warnings", "any network and blockchain warnings (DEPRECATED)"} :
                            RPCResult{RPCResult::Type::ARR, "warnings", "any network and blockchain warnings (run with `-deprecatedrpc=warnings` to return the latest warning as a single string)",
                            {
                                {RPCResult::Type::STR, "", "warning"},
                            }
                            }
                        ),
                    }
                },
                RPCExamples{
                    HelpExampleCli("getnetworkinfo", "")
            + HelpExampleRpc("getnetworkinfo", "")
                },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    LOCK(cs_main);
    UniValue obj(UniValue::VOBJ);
    obj.pushKV("version",       CLIENT_VERSION);
    obj.pushKV("buildversion",  FormatFullVersion());
    obj.pushKV("subversion",    strSubVersion);
    obj.pushKV("protocolversion",PROTOCOL_VERSION);
    const NodeContext& node = EnsureAnyNodeContext(request.context);
    if (node.connman) {
        ServiceFlags services = node.connman->GetLocalServices();
        obj.pushKV("localservices", strprintf("%016x", services));
        obj.pushKV("localservicesnames", GetServicesNames(services));
    }
    if (node.peerman) {
        auto peerman_info{node.peerman->GetInfo()};
        obj.pushKV("localrelay", !peerman_info.ignores_incoming_txs);
        obj.pushKV("timeoffset", Ticks<std::chrono::seconds>(peerman_info.median_outbound_time_offset));
    }
    if (node.connman) {
        obj.pushKV("networkactive", node.connman->GetNetworkActive());
        obj.pushKV("connections", node.connman->GetNodeCount(ConnectionDirection::Both));
        obj.pushKV("connections_in", node.connman->GetNodeCount(ConnectionDirection::In));
        obj.pushKV("connections_out", node.connman->GetNodeCount(ConnectionDirection::Out));
        obj.pushKV("connections_mn", node.connman->GetNodeCount(ConnectionDirection::Verified));
        obj.pushKV("connections_mn_in", node.connman->GetNodeCount(ConnectionDirection::VerifiedIn));
        obj.pushKV("connections_mn_out", node.connman->GetNodeCount(ConnectionDirection::VerifiedOut));
        std::string_view sem_str = SEMToString(node.connman->GetSocketEventsMode());
        CHECK_NONFATAL(sem_str != "unknown");
        obj.pushKV("socketevents", std::string(sem_str));
    }
    obj.pushKV("networks",      GetNetworksInfo());
    if (node.mempool) {
        // Those fields can be deprecated, to be replaced by the getmempoolinfo fields
        obj.pushKV("relayfee", ValueFromAmount(node.mempool->m_min_relay_feerate.GetFeePerK()));
        obj.pushKV("incrementalfee", ValueFromAmount(node.mempool->m_incremental_relay_feerate.GetFeePerK()));
    }
    UniValue localAddresses(UniValue::VARR);
    {
        LOCK(g_maplocalhost_mutex);
        for (const std::pair<const CNetAddr, LocalServiceInfo> &item : mapLocalHost)
        {
            UniValue rec(UniValue::VOBJ);
            rec.pushKV("address", item.first.ToStringAddr());
            rec.pushKV("port", item.second.nPort);
            rec.pushKV("score", item.second.nScore);
            localAddresses.push_back(rec);
        }
    }
    obj.pushKV("localaddresses", localAddresses);
    obj.pushKV("warnings", GetNodeWarnings(IsDeprecatedRPCEnabled("warnings")));
    return obj;
},
    };
}

static RPCHelpMan setban()
{
    return RPCHelpMan{"setban",
                "\nAttempts to add or remove an IP/Subnet from the banned list.\n",
                {
                    {"subnet", RPCArg::Type::STR, RPCArg::Optional::NO, "The IP/Subnet (see getpeerinfo for nodes IP) with an optional netmask (default is /32 = single IP)"},
                    {"command", RPCArg::Type::STR, RPCArg::Optional::NO, "'add' to add an IP/Subnet to the list, 'remove' to remove an IP/Subnet from the list"},
                    {"bantime", RPCArg::Type::NUM, RPCArg::Default{0}, "time in seconds how long (or until when if [absolute] is set) the IP is banned (0 or empty means using the default time of 24h which can also be overwritten by the -bantime startup argument)"},
                    {"absolute", RPCArg::Type::BOOL, RPCArg::Default{false}, "If set, the bantime must be an absolute timestamp expressed in " + UNIX_EPOCH_TIME},
                },
                RPCResult{RPCResult::Type::NONE, "", ""},
                RPCExamples{
                    HelpExampleCli("setban", "\"192.168.0.6\" \"add\" 86400")
                            + HelpExampleCli("setban", "\"192.168.0.0/24\" \"add\"")
                            + HelpExampleRpc("setban", "\"192.168.0.6\", \"add\", 86400")
                },
        [&](const RPCHelpMan& help, const JSONRPCRequest& request) -> UniValue
{
    std::string strCommand;
    if (!request.params[1].isNull())
        strCommand = request.params[1].get_str();
    if (strCommand != "add" && strCommand != "remove") {
        throw std::runtime_error(help.ToString());
    }
    const NodeContext& node = EnsureAnyNodeContext(request.context);
    BanMan& banman = EnsureBanman(node);

    CSubNet subNet;
    CNetAddr netAddr;
    bool isSubnet = false;

    if (request.params[0].get_str().find('/') != std::string::npos)
        isSubnet = true;

    if (!isSubnet) {
        const std::optional<CNetAddr> addr{LookupHost(request.params[0].get_str(), false)};
        if (addr.has_value()) {
            netAddr = static_cast<CNetAddr>(MaybeFlipIPv6toCJDNS(CService{addr.value(), /*port=*/0}));
        }
    }
    else
        subNet = LookupSubNet(request.params[0].get_str());

    if (! (isSubnet ? subNet.IsValid() : netAddr.IsValid()) )
        throw JSONRPCError(RPC_CLIENT_INVALID_IP_OR_SUBNET, "Error: Invalid IP/Subnet");

    if (strCommand == "add")
    {
        if (isSubnet ? banman.IsBanned(subNet) : banman.IsBanned(netAddr)) {
            throw JSONRPCError(RPC_CLIENT_NODE_ALREADY_ADDED, "Error: IP/Subnet already banned");
        }

        int64_t banTime = 0; //use standard bantime if not specified
        if (!request.params[2].isNull())
            banTime = request.params[2].getInt<int64_t>();

        const bool absolute{request.params[3].isNull() ? false : request.params[3].get_bool()};

        if (absolute && banTime < GetTime()) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Error: Absolute timestamp is in the past");
        }

        if (isSubnet) {
            banman.Ban(subNet, banTime, absolute);
            if (node.connman) {
                node.connman->DisconnectNode(subNet);
            }
        } else {
            banman.Ban(netAddr, banTime, absolute);
            if (node.connman) {
                node.connman->DisconnectNode(netAddr);
            }
        }
    }
    else if(strCommand == "remove")
    {
        if (!( isSubnet ? banman.Unban(subNet) : banman.Unban(netAddr) )) {
            throw JSONRPCError(RPC_CLIENT_INVALID_IP_OR_SUBNET, "Error: Unban failed. Requested address/subnet was not previously manually banned.");
        }
    }
    return UniValue::VNULL;
},
    };
}

static RPCHelpMan listbanned()
{
    return RPCHelpMan{"listbanned",
        "\nList all manually banned IPs/Subnets.\n",
        {},
        RPCResult{RPCResult::Type::ARR, "", "",
            {
                {RPCResult::Type::OBJ, "", "",
                    {
                        {RPCResult::Type::STR, "address", "The IP/Subnet of the banned node"},
                        {RPCResult::Type::NUM_TIME, "ban_created", "The " + UNIX_EPOCH_TIME + " the ban was created"},
                        {RPCResult::Type::NUM_TIME, "banned_until", "The " + UNIX_EPOCH_TIME + " the ban expires"},
                        {RPCResult::Type::NUM_TIME, "ban_duration", "The ban duration, in seconds"},
                        {RPCResult::Type::NUM_TIME, "time_remaining", "The time remaining until the ban expires, in seconds"},
                    }},
            }},
                RPCExamples{
                    HelpExampleCli("listbanned", "")
                            + HelpExampleRpc("listbanned", "")
                },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    BanMan& banman = EnsureAnyBanman(request.context);

    banmap_t banMap;
    banman.GetBanned(banMap);
    const int64_t current_time{GetTime()};

    UniValue bannedAddresses(UniValue::VARR);
    for (const auto& entry : banMap)
    {
        const CBanEntry& banEntry = entry.second;
        UniValue rec(UniValue::VOBJ);
        rec.pushKV("address", entry.first.ToString());
        rec.pushKV("ban_created", banEntry.nCreateTime);
        rec.pushKV("banned_until", banEntry.nBanUntil);
        rec.pushKV("ban_duration", (banEntry.nBanUntil - banEntry.nCreateTime));
        rec.pushKV("time_remaining", (banEntry.nBanUntil - current_time));

        bannedAddresses.push_back(rec);
    }

    return bannedAddresses;
},
    };
}

static RPCHelpMan clearbanned()
{
    return RPCHelpMan{"clearbanned",
                "\nClear all banned IPs.\n",
                {},
                RPCResult{RPCResult::Type::NONE, "", ""},
                RPCExamples{
                    HelpExampleCli("clearbanned", "")
                            + HelpExampleRpc("clearbanned", "")
                },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    BanMan& banman = EnsureAnyBanman(request.context);

    banman.ClearBanned();

    return UniValue::VNULL;
},
    };
}

static RPCHelpMan cleardiscouraged()
{
    return RPCHelpMan{"cleardiscouraged",
               "\nClear all discouraged nodes.\n",
               {},
               RPCResult{RPCResult::Type::NONE, "", ""},
               RPCExamples{
                       HelpExampleCli("cleardiscouraged", "")
                       + HelpExampleRpc("cleardiscouraged", "")
               },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    BanMan& banman = EnsureAnyBanman(request.context);

    banman.ClearDiscouraged();

    return UniValue::VNULL;
},
    };
}

static RPCHelpMan setnetworkactive()
{
    return RPCHelpMan{"setnetworkactive",
                "\nDisable/enable all p2p network activity.\n",
                {
                    {"state", RPCArg::Type::BOOL, RPCArg::Optional::NO, "true to enable networking, false to disable"},
                },
                RPCResult{RPCResult::Type::BOOL, "", "The value that was passed in"},
                RPCExamples{""},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{

    const NodeContext& node = EnsureAnyNodeContext(request.context);
    CConnman& connman = EnsureConnman(node);

    connman.SetNetworkActive(request.params[0].get_bool(), node.mn_sync.get());

    return connman.GetNetworkActive();
},
    };
}

static RPCHelpMan getnodeaddresses()
{
    return RPCHelpMan{"getnodeaddresses",
                "Return known addresses, after filtering for quality and recency.\n"
                "These can potentially be used to find new peers in the network.\n"
                "The total number of addresses known to the node may be higher.",
                {
                    {"count", RPCArg::Type::NUM, RPCArg::Default{1}, "The maximum number of addresses to return. Specify 0 to return all known addresses."},
                    {"network", RPCArg::Type::STR, RPCArg::DefaultHint{"all networks"}, "Return only addresses of the specified network. Can be one of: " + Join(GetNetworkNames(), ", ") + "."},
                },
                RPCResult{
                    RPCResult::Type::ARR, "", "",
                    {
                        {RPCResult::Type::OBJ, "", "",
                        {
                            {RPCResult::Type::NUM_TIME, "time", "The " + UNIX_EPOCH_TIME + " when the node was last seen"},
                            {RPCResult::Type::NUM, "services", "The services offered by the node"},
                            {RPCResult::Type::STR, "address", "The address of the node"},
                            {RPCResult::Type::NUM, "port", "The port number of the node"},
                            {RPCResult::Type::STR, "network", "The network (" + Join(GetNetworkNames(), ", ") + ") the node connected through"},
                        }},
                    }
                },
                RPCExamples{
                    HelpExampleCli("getnodeaddresses", "8")
                    + HelpExampleCli("getnodeaddresses", "4 \"i2p\"")
                    + HelpExampleCli("-named getnodeaddresses", "network=onion count=12")
                    + HelpExampleRpc("getnodeaddresses", "8")
                    + HelpExampleRpc("getnodeaddresses", "4, \"i2p\"")
                },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    const NodeContext& node = EnsureAnyNodeContext(request.context);
    const CConnman& connman = EnsureConnman(node);

    const int count{request.params[0].isNull() ? 1 : request.params[0].getInt<int>()};
    if (count < 0) throw JSONRPCError(RPC_INVALID_PARAMETER, "Address count out of range");

    const std::optional<Network> network{request.params[1].isNull() ? std::nullopt : std::optional<Network>{ParseNetwork(request.params[1].get_str())}};
    if (network == NET_UNROUTABLE) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("Network not recognized: %s", request.params[1].get_str()));
    }

    // returns a shuffled list of CAddress
    const std::vector<CAddress> vAddr{connman.GetAddresses(count, /*max_pct=*/0, network)};
    UniValue ret(UniValue::VARR);

    for (const CAddress& addr : vAddr) {
        UniValue obj(UniValue::VOBJ);
        obj.pushKV("time", int64_t{TicksSinceEpoch<std::chrono::seconds>(addr.nTime)});
        obj.pushKV("services", (uint64_t)addr.nServices);
        obj.pushKV("address", addr.ToStringAddr());
        obj.pushKV("port", addr.GetPort());
        obj.pushKV("network", GetNetworkName(addr.GetNetClass()));
        ret.push_back(obj);
    }
    return ret;
},
    };
}

static RPCHelpMan addpeeraddress()
{
    return RPCHelpMan{"addpeeraddress",
        "\nAdd the address of a potential peer to the address manager. This RPC is for testing only.\n",
        {
            {"address", RPCArg::Type::STR, RPCArg::Optional::NO, "The IP address of the peer"},
            {"port", RPCArg::Type::NUM, RPCArg::Optional::NO, "The port of the peer"},
            {"tried", RPCArg::Type::BOOL, RPCArg::Default{false}, "If true, attempt to add the peer to the tried addresses table"},
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "",
            {
                {RPCResult::Type::BOOL, "success", "whether the peer address was successfully added to the address manager"},
            },
        },
        RPCExamples{
            HelpExampleCli("addpeeraddress", "\"1.2.3.4\" 9999 true")
    + HelpExampleRpc("addpeeraddress", "\"1.2.3.4\", 9999, true")
        },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    AddrMan& addrman = EnsureAnyAddrman(request.context);

    const std::string& addr_string{request.params[0].get_str()};
    const auto port{request.params[1].getInt<uint16_t>()};
    const bool tried{request.params[2].isNull() ? false : request.params[2].get_bool()};

    UniValue obj(UniValue::VOBJ);
    std::optional<CNetAddr> net_addr{LookupHost(addr_string, false)};
    bool success{false};

    if (net_addr.has_value()) {
        CService service{net_addr.value(), port};
        CAddress address{MaybeFlipIPv6toCJDNS(service), ServiceFlags{NODE_NETWORK}};
        address.nTime = Now<NodeSeconds>();
        // The source address is set equal to the address. This is equivalent to the peer
        // announcing itself.
        if (addrman.Add({address}, address)) {
            success = true;
            if (tried) {
                // Attempt to move the address to the tried addresses table.
                addrman.Good(address);
            }
        }
    }

    obj.pushKV("success", success);
    return obj;
},
    };
}

static RPCHelpMan sendmsgtopeer()
{
    return RPCHelpMan{
        "sendmsgtopeer",
        "Send a p2p message to a peer specified by id.\n"
        "The message type and body must be provided, the message header will be generated.\n"
        "This RPC is for testing only.",
        {
            {"peer_id", RPCArg::Type::NUM, RPCArg::Optional::NO, "The peer to send the message to."},
            {"msg_type", RPCArg::Type::STR, RPCArg::Optional::NO, strprintf("The message type (maximum length %i)", CMessageHeader::COMMAND_SIZE)},
            {"msg", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The serialized message body to send, in hex, without a message header"},
        },
        RPCResult{RPCResult::Type::OBJ, "", "", std::vector<RPCResult>{}},
        RPCExamples{
            HelpExampleCli("sendmsgtopeer", "0 \"addr\" \"ffffff\"") + HelpExampleRpc("sendmsgtopeer", "0 \"addr\" \"ffffff\"")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            const NodeId peer_id{request.params[0].getInt<int64_t>()};
            const std::string& msg_type{request.params[1].get_str()};
            if (msg_type.size() > CMessageHeader::COMMAND_SIZE) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("Error: msg_type too long, max length is %i", CMessageHeader::COMMAND_SIZE));
            }
            auto msg{TryParseHex<unsigned char>(request.params[2].get_str())};
            if (!msg.has_value()) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Error parsing input for msg");
            }

            NodeContext& node = EnsureAnyNodeContext(request.context);
            CConnman& connman = EnsureConnman(node);

            CSerializedNetMsg msg_ser;
            msg_ser.data = msg.value();
            msg_ser.m_type = msg_type;

            bool success = connman.ForNode(peer_id, [&](CNode* node) {
                connman.PushMessage(node, std::move(msg_ser));
                return true;
            });

            if (!success) {
                throw JSONRPCError(RPC_MISC_ERROR, "Error: Could not send message to peer");
            }

            UniValue ret{UniValue::VOBJ};
            return ret;
        },
    };
}

static RPCHelpMan setmnthreadactive()
{
    return RPCHelpMan{"setmnthreadactive",
        "\nDisable/enable automatic masternode connections thread activity.\n",
        {
            {"state", RPCArg::Type::BOOL, RPCArg::Optional::NO, "true to enable the thread, false to disable"},
        },
        RPCResult{RPCResult::Type::BOOL, "", "The value that was passed in"},
        RPCExamples{""},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{

    if (Params().GetChainType() != ChainType::REGTEST) {
        throw std::runtime_error("setmnthreadactive is for regression testing (-regtest mode) only.");
    }

    const NodeContext& node = EnsureAnyNodeContext(request.context);
    CConnman& connman = EnsureConnman(node);

    connman.SetMasternodeThreadActive(request.params[0].get_bool());

    return connman.GetMasternodeThreadActive();
},
    };
}

static RPCHelpMan getaddrmaninfo()
{
    return RPCHelpMan{
        "getaddrmaninfo",
        "\nProvides information about the node's address manager by returning the number of "
        "addresses in the `new` and `tried` tables and their sum for all networks.\n",
        {},
        RPCResult{
            RPCResult::Type::OBJ_DYN, "", "json object with network type as keys", {
                {RPCResult::Type::OBJ, "network", "the network (" + Join(GetNetworkNames(), ", ") + ", all_networks)", {
                {RPCResult::Type::NUM, "new", "number of addresses in the new table, which represent potential peers the node has discovered but hasn't yet successfully connected to."},
                {RPCResult::Type::NUM, "tried", "number of addresses in the tried table, which represent peers the node has successfully connected to in the past."},
                {RPCResult::Type::NUM, "total", "total number of addresses in both new/tried tables"},
            }},
        }},
        RPCExamples{HelpExampleCli("getaddrmaninfo", "") + HelpExampleRpc("getaddrmaninfo", "")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            AddrMan& addrman = EnsureAnyAddrman(request.context);

            UniValue ret(UniValue::VOBJ);
            for (int n = 0; n < NET_MAX; ++n) {
                enum Network network = static_cast<enum Network>(n);
                if (network == NET_UNROUTABLE || network == NET_INTERNAL) continue;
                UniValue obj(UniValue::VOBJ);
                obj.pushKV("new", addrman.Size(network, true));
                obj.pushKV("tried", addrman.Size(network, false));
                obj.pushKV("total", addrman.Size(network));
                ret.pushKV(GetNetworkName(network), obj);
            }
            UniValue obj(UniValue::VOBJ);
            obj.pushKV("new", addrman.Size(std::nullopt, true));
            obj.pushKV("tried", addrman.Size(std::nullopt, false));
            obj.pushKV("total", addrman.Size());
            ret.pushKV("all_networks", obj);
            return ret;
        },
    };
}

UniValue AddrmanEntryToJSON(const AddrInfo& info, CConnman& connman)
{
    UniValue ret(UniValue::VOBJ);
    ret.pushKV("address", info.ToStringAddr());
    const auto mapped_as{connman.GetMappedAS(info)};
    if (mapped_as != 0) {
        ret.pushKV("mapped_as", mapped_as);
    }
    ret.pushKV("port", info.GetPort());
    ret.pushKV("services", (uint64_t)info.nServices);
    ret.pushKV("time", int64_t{TicksSinceEpoch<std::chrono::seconds>(info.nTime)});
    ret.pushKV("network", GetNetworkName(info.GetNetClass()));
    ret.pushKV("source", info.source.ToStringAddr());
    ret.pushKV("source_network", GetNetworkName(info.source.GetNetClass()));
    const auto source_mapped_as{connman.GetMappedAS(info.source)};
    if (source_mapped_as != 0) {
        ret.pushKV("source_mapped_as", source_mapped_as);
    }
    return ret;
}

UniValue AddrmanTableToJSON(const std::vector<std::pair<AddrInfo, AddressPosition>>& tableInfos, CConnman& connman)
{
    UniValue table(UniValue::VOBJ);
    for (const auto& e : tableInfos) {
        AddrInfo info = e.first;
        AddressPosition location = e.second;
        std::ostringstream key;
        key << location.bucket << "/" << location.position;
        // Address manager tables have unique entries so there is no advantage
        // in using UniValue::pushKV, which checks if the key already exists
        // in O(N). UniValue::pushKVEnd is used instead which currently is O(1).
        table.pushKVEnd(key.str(), AddrmanEntryToJSON(info, connman));
    }
    return table;
}

static RPCHelpMan getrawaddrman()
{
    return RPCHelpMan{"getrawaddrman",
        "EXPERIMENTAL warning: this call may be changed in future releases.\n"
        "\nReturns information on all address manager entries for the new and tried tables.\n",
        {},
        RPCResult{
            RPCResult::Type::OBJ_DYN, "", "", {
                {RPCResult::Type::OBJ_DYN, "table", "buckets with addresses in the address manager table ( new, tried )", {
                    {RPCResult::Type::OBJ, "bucket/position", "the location in the address manager table (<bucket>/<position>)", {
                        {RPCResult::Type::STR, "address", "The address of the node"},
                        {RPCResult::Type::NUM, "mapped_as", /*optional=*/true, "The ASN mapped to the IP of this peer per our current ASMap"},
                        {RPCResult::Type::NUM, "port", "The port number of the node"},
                        {RPCResult::Type::STR, "network", "The network (" + Join(GetNetworkNames(), ", ") + ") of the address"},
                        {RPCResult::Type::NUM, "services", "The services offered by the node"},
                        {RPCResult::Type::NUM_TIME, "time", "The " + UNIX_EPOCH_TIME + " when the node was last seen"},
                        {RPCResult::Type::STR, "source", "The address that relayed the address to us"},
                        {RPCResult::Type::STR, "source_network", "The network (" + Join(GetNetworkNames(), ", ") + ") of the source address"},
                        {RPCResult::Type::NUM, "source_mapped_as", /*optional=*/true, "The ASN mapped to the IP of this peer's source per our current ASMap"}
                    }}
                }}
            }
        },
        RPCExamples{
            HelpExampleCli("getrawaddrman", "")
            + HelpExampleRpc("getrawaddrman", "")
        },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            AddrMan& addrman = EnsureAnyAddrman(request.context);
            NodeContext& node_context = EnsureAnyNodeContext(request.context);
            CConnman& connman = EnsureConnman(node_context);

            UniValue ret(UniValue::VOBJ);
            ret.pushKV("new", AddrmanTableToJSON(addrman.GetEntries(false), connman));
            ret.pushKV("tried", AddrmanTableToJSON(addrman.GetEntries(true), connman));
            return ret;
        },
    };
}

static RPCHelpMan submitadvertising()
{
    return RPCHelpMan{
        "submitadvertising",
        "Validate and submit a signed advertising protocol message to the local RTB engine and eligible peers.\n"
        "Acceptance is local and does not guarantee peer delivery or on-chain confirmation.",
        {
            {"command", RPCArg::Type::STR, RPCArg::Optional::NO, "adrequest, adbid, adawardsig, adaward, adpoadview, adpoadprep, adpoadprop, adpoadvote, adpoadcert, adequivoc or local adreceipt"},
            {"payload", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Serialized signed message body without network header"},
        },
        RPCResult{RPCResult::Type::BOOL, "", "True if locally accepted"},
        RPCExamples{HelpExampleCli("submitadvertising", "\"adrequest\" \"<hex>\"")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            const auto& command = request.params[0].get_str();
            size_t limit{0};
            if (command == "adreceipt") limit = 330;
            else if (command == NetMsgType::ADREQUEST) limit = adscoin::AD_PEER_REQUEST_LIMIT;
            else if (command == NetMsgType::ADBID) limit = adscoin::AD_PEER_BID_LIMIT;
            else if (command == NetMsgType::ADAWARD) limit = adscoin::AD_PEER_AWARD_LIMIT;
            else if (command == NetMsgType::ADAWARDSIG) limit = adscoin::AD_PEER_SIGNATURE_LIMIT;
            else if (command == NetMsgType::ADPOADVIEW) limit = adscoin::AdPoADViewMessage::MAX_WIRE_BYTES;
            else if (command == NetMsgType::ADPOADPREP) limit = adscoin::AdPoADPrepareMessage::MAX_WIRE_BYTES;
            else if (command == NetMsgType::ADPOADPROP) limit = adscoin::AdPoADProposal::MAX_WIRE_BYTES;
            else if (command == NetMsgType::ADPOADVOTE) limit = adscoin::AdPoADVoteMessage::MAX_WIRE_BYTES;
            else if (command == NetMsgType::ADEQUIVOCATION) limit = adscoin::AdEquivocationProof::WIRE_SIZE;
            else if (command == NetMsgType::ADPOADCERT) limit = adscoin::AdSettlement::MAX_WIRE_BYTES;
            else throw JSONRPCError(RPC_INVALID_PARAMETER, "Unknown advertising command");
            const auto& hex = request.params[1].get_str();
            if (hex.empty() || hex.size() > limit * 2 || hex.size() % 2)
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid advertising payload length");
            const auto bytes = TryParseHex<unsigned char>(hex);
            if (!bytes || bytes->empty())
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid advertising payload hex");
            DataStream stream{Span<const uint8_t>{*bytes}};
            NodeContext& node = EnsureAnyNodeContext(request.context);
            PeerManager& peerman = EnsurePeerman(node);
            if (auto error = peerman.SubmitAdvertising(command, stream))
                throw JSONRPCError(RPC_MISC_ERROR, *error);
            return true;
        },
    };
}

static RPCHelpMan getadvertisingproposal()
{
    return RPCHelpMan{
        "getadvertisingproposal",
        "Return the unsigned award proposal for a closed locally observed auction. "
        "The bid book may not include every bid on the network. No funds are reserved by this call.",
        {
            {"opportunity", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Opportunity identifier"},
        },
        RPCResult{RPCResult::Type::OBJ, "", "", {
            {RPCResult::Type::STR_HEX, "payload", "Unsigned serialized award payload"},
            {RPCResult::Type::STR_HEX, "digest", "Award signature commitment"},
            {RPCResult::Type::STR_HEX, "campaign", "Winning campaign identifier"},
        }},
        RPCExamples{HelpExampleCli("getadvertisingproposal", "\"<opportunity-id>\"")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            const auto id = ParseHashV(request.params[0], "opportunity");
            NodeContext& node = EnsureAnyNodeContext(request.context);
            const auto bytes = EnsurePeerman(node).GetAdvertisingProposal(id);
            if (!bytes) throw JSONRPCError(RPC_MISC_ERROR, "No currently valid closed auction proposal");
            DataStream stream{Span<const uint8_t>{*bytes}};
            const auto proposal = adscoin::DecodeAdPeerAward(stream);
            if (!proposal) throw JSONRPCError(RPC_INTERNAL_ERROR, "Invalid local award proposal");
            UniValue result{UniValue::VOBJ};
            result.pushKV("payload", HexStr(*bytes));
            result.pushKV("digest", proposal->award.Commitment(Params().GetConsensus().hashGenesisBlock).GetHex());
            result.pushKV("campaign", proposal->award.campaign_id.GetHex());
            return result;
        },
    };
}

// Unsigned builders share the same active-chain checks as wallet signing.
static RPCHelpMan createadvertisingrequest()
{
    return RPCHelpMan{"createadvertisingrequest",
        "Construct an unsigned advertising request using the active epoch and anchor. "
        "The placement nonce must remain stable for the same placement.",
        {
            {"publisher", RPCArg::Type::STR, RPCArg::Optional::NO, "Publisher P2PKH address"},
            {"placement_nonce", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Stable placement nonce"},
            {"exchange", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Exchange node identifier"},
            {"delivery", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Delivery node identifier"},
            {"delivery_key", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "32-byte Ed25519 delivery public key"},
            {"event_type", RPCArg::Type::NUM, RPCArg::Optional::NO, "1 impression, 2 click, 3 conversion"},
            {"reserve", RPCArg::Type::AMOUNT, RPCArg::Optional::NO, "Minimum price per event"},
            {"auction_ms", RPCArg::Type::NUM, RPCArg::Optional::NO, "Auction duration in milliseconds"},
            {"delivery_ms", RPCArg::Type::NUM, RPCArg::Optional::NO, "Delivery duration after closing in milliseconds"},
        },
        RPCResult{RPCResult::Type::OBJ, "", "", {
            {RPCResult::Type::STR_HEX, "payload", "Unsigned request"},
            {RPCResult::Type::STR_HEX, "opportunity", "Opportunity identifier"},
            {RPCResult::Type::STR_HEX, "publisher", "Publisher identifier"},
            {RPCResult::Type::STR_HEX, "placement", "Placement identifier"},
            {RPCResult::Type::STR_HEX, "digest", "Request signing commitment"},
        }},
        RPCExamples{""},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            const auto dest = DecodeDestination(request.params[0].get_str());
            const auto* pk = std::get_if<PKHash>(&dest);
            if (!pk) throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Expected publisher P2PKH address");
            adscoin::AdPeerRequest message;
            auto& r = message.opportunity;
            r.publisher_key = ToKeyID(*pk);
            message.placement_nonce = ParseHashV(request.params[1], "placement_nonce");
            r.exchange_id = ParseHashV(request.params[2], "exchange");
            r.delivery_id = ParseHashV(request.params[3], "delivery");
            const auto& key_hex = request.params[4].get_str();
            if (key_hex.size() != 64) throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid delivery key length");
            const auto key = TryParseHex<unsigned char>(key_hex);
            if (!key || key->size() != r.delivery_key.size())
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid delivery key");
            std::copy(key->begin(), key->end(), r.delivery_key.begin());
            const auto event = request.params[5].getInt<int>();
            const auto auction = request.params[7].getInt<int64_t>();
            const auto delivery = request.params[8].getInt<int64_t>();
            if (event < 1 || event > 3 || auction <= 0 || delivery <= 0)
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid event or duration");
            r.event_type = static_cast<uint8_t>(event);
            r.reserve = AmountFromValue(request.params[6]);
            auto& chainman = EnsureAnyChainman(request.context);
            LOCK(cs_main);
            const auto& params = Params().GetConsensus();
            const auto* tip = chainman.ActiveChain().Tip();
            const auto now = GetTime<std::chrono::milliseconds>().count();
            if (!tip || now <= 0 || chainman.IsInitialBlockDownload() ||
                !adscoin::AdvertisingScheduledAt(int64_t{tip->nHeight}, params))
                throw JSONRPCError(RPC_MISC_ERROR, "Advertising inactive or chain not synchronized");
            const auto policy = adscoin::BuildAdConsensusPolicy(params, *tip);
            auto* evo = chainman.ActiveEvoIfLoaded();
            if (!policy || !evo || !evo->evodb)
                throw JSONRPCError(RPC_MISC_ERROR, "Advertising state unavailable");
            const auto wall = static_cast<uint64_t>(now);
            const auto a = static_cast<uint64_t>(auction);
            const auto d = static_cast<uint64_t>(delivery);
            if (a > policy->max_auction_ms || d > policy->max_delivery_ms ||
                a > std::numeric_limits<uint64_t>::max() - wall ||
                d > std::numeric_limits<uint64_t>::max() - wall - a)
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Advertising duration exceeds policy");
            const auto epoch = adscoin::AdEpochAt(policy->epochs, static_cast<uint32_t>(tip->nHeight) + 1);
            const auto height = epoch ? adscoin::AdEpochAnchor(policy->epochs, *epoch) : std::nullopt;
            const auto* anchor = height && *height <= static_cast<uint32_t>(tip->nHeight)
                ? tip->GetAncestor(static_cast<int>(*height)) : nullptr;
            if (!anchor) throw JSONRPCError(RPC_MISC_ERROR, "No eligible advertising epoch anchor");
            r.epoch = *epoch;
            r.anchor_height = *height;
            r.anchor = anchor->GetBlockHash();
            r.nonce = GetRandHash();
            r.publisher_id = adscoin::AdPublisherId(params.hashGenesisBlock, r.publisher_key);
            r.placement_id = adscoin::AdPlacementId(params.hashGenesisBlock, r.publisher_id, message.placement_nonce);
            r.opens_ms = wall;
            r.closes_ms = wall + a;
            r.delivery_end_ms = r.closes_ms + d;
            const adscoin::AdPeerValidation validator(*evo->evodb, params.hashGenesisBlock, *tip, *policy, wall);
            if (!validator.Ready() || !validator.CanSign(message, r.publisher_key))
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid advertising request or ineligible nodes");
            DataStream stream{};
            stream << message;
            UniValue result{UniValue::VOBJ};
            result.pushKV("payload", HexStr(stream));
            result.pushKV("opportunity", r.Id(params.hashGenesisBlock).GetHex());
            result.pushKV("publisher", r.publisher_id.GetHex());
            result.pushKV("placement", r.placement_id.GetHex());
            result.pushKV("digest", r.Commitment(params.hashGenesisBlock).GetHex());
            return result;
        },
    };
}

static RPCHelpMan createadvertisingbid()
{
    return RPCHelpMan{"createadvertisingbid",
        "Construct an unsigned bid for an authenticated publisher request. "
        "Campaign terms must match the on-chain campaign commitment. Prices are per event.",
        {
            {"advertiser", RPCArg::Type::STR, RPCArg::Optional::NO, "Advertiser P2PKH address"},
            {"request", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Signed advertising request payload"},
            {"campaign", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Registered campaign identifier"},
            {"creative", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Committed creative hash"},
            {"price", RPCArg::Type::AMOUNT, RPCArg::Optional::NO, "Bid price per event"},
            {"max_impression", RPCArg::Type::AMOUNT, RPCArg::Optional::NO, "Committed maximum impression price, zero if disabled"},
            {"max_click", RPCArg::Type::AMOUNT, RPCArg::Optional::NO, "Committed maximum click price, zero if disabled"},
            {"max_conversion", RPCArg::Type::AMOUNT, RPCArg::Optional::NO, "Committed maximum conversion price, zero if disabled"},
        },
        RPCResult{RPCResult::Type::OBJ, "", "", {
            {RPCResult::Type::STR_HEX, "payload", "Unsigned bid"},
            {RPCResult::Type::STR_HEX, "opportunity", "Opportunity identifier"},
            {RPCResult::Type::STR_HEX, "digest", "Bid signing commitment"},
            {RPCResult::Type::STR_HEX, "terms", "Campaign terms commitment"},
        }},
        RPCExamples{""},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            const auto dest = DecodeDestination(request.params[0].get_str());
            const auto* pk = std::get_if<PKHash>(&dest);
            if (!pk) throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Expected advertiser P2PKH address");
            const auto& hex = request.params[1].get_str();
            if (hex.empty() || hex.size() > 2 * adscoin::AD_PEER_REQUEST_LIMIT || hex.size() % 2)
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid request payload length");
            const auto bytes = TryParseHex<unsigned char>(hex);
            if (!bytes) throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid request payload hex");
            DataStream input{Span<const uint8_t>{*bytes}};
            const auto signed_request = adscoin::DecodeAdPeerRequest(input);
            if (!signed_request) throw JSONRPCError(RPC_INVALID_PARAMETER, "Malformed advertising request");
            adscoin::AdPeerBid message;
            message.request = *signed_request;
            const auto& r = message.request.opportunity;
            auto& b = message.bid;
            auto& terms = message.terms;
            const auto& params = Params().GetConsensus();
            b.request = r.Commitment(params.hashGenesisBlock);
            b.campaign_id = ParseHashV(request.params[2], "campaign");
            b.creative_hash = ParseHashV(request.params[3], "creative");
            b.price = AmountFromValue(request.params[4]);
            terms.creative_hash = b.creative_hash;
            terms.publisher_id = r.publisher_id;
            terms.placement_id = r.placement_id;
            terms.max_impression = AmountFromValue(request.params[5]);
            terms.max_click = AmountFromValue(request.params[6]);
            terms.max_conversion = AmountFromValue(request.params[7]);
            terms.event_mask = (terms.max_impression > 0 ? 1 : 0) |
                (terms.max_click > 0 ? 2 : 0) | (terms.max_conversion > 0 ? 4 : 0);
            auto& chainman = EnsureAnyChainman(request.context);
            LOCK(cs_main);
            const auto* tip = chainman.ActiveChain().Tip();
            const auto now = GetTime<std::chrono::milliseconds>().count();
            if (!tip || now <= 0 || chainman.IsInitialBlockDownload() ||
                !adscoin::AdvertisingScheduledAt(int64_t{tip->nHeight}, params))
                throw JSONRPCError(RPC_MISC_ERROR, "Advertising inactive or chain not synchronized");
            const auto policy = adscoin::BuildAdConsensusPolicy(params, *tip);
            auto* evo = chainman.ActiveEvoIfLoaded();
            if (!policy || !evo || !evo->evodb)
                throw JSONRPCError(RPC_MISC_ERROR, "Advertising state unavailable");
            const adscoin::AdPeerValidation validator(*evo->evodb, params.hashGenesisBlock, *tip, *policy,
                static_cast<uint64_t>(now));
            if (!validator.Ready() || !validator.CanSign(message, ToKeyID(*pk)))
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Bid not authorized by campaign, request or available budget");
            DataStream output{};
            output << message;
            UniValue result{UniValue::VOBJ};
            result.pushKV("payload", HexStr(output));
            result.pushKV("opportunity", r.Id(params.hashGenesisBlock).GetHex());
            result.pushKV("digest", b.Commitment(params.hashGenesisBlock).GetHex());
            result.pushKV("terms", terms.Commitment(params.hashGenesisBlock).GetHex());
            return result;
        },
    };
}

static RPCHelpMan createadvertisingpoad()
{
    return RPCHelpMan{"createadvertisingpoad",
        "Construct a canonical PoAD proposal from signed delivery receipts and confirmed awards. Does not sign or broadcast.",
        {
            {"events", RPCArg::Type::ARR, RPCArg::Optional::NO, "Serialized signed delivery receipts", {
                {"event", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "One serialized AdDeliveryEvent"},
            }},
        },
        RPCResult{RPCResult::Type::OBJ, "", "", {
            {RPCResult::Type::STR_HEX, "proposal", "Canonical unsigned PoAD proposal"},
            {RPCResult::Type::STR_HEX, "commitment", "Batch commitment"},
            {RPCResult::Type::STR_HEX, "assignment", "Verifier assignment"},
            {RPCResult::Type::NUM, "sequence", "Next campaign settlement sequence"},
            {RPCResult::Type::AMOUNT, "gross", "Total authorized advertising charges"},
            {RPCResult::Type::ARR, "verifiers", "Assigned verifier identifiers", {
                {RPCResult::Type::STR_HEX, "", "Node identifier"},
            }},
        }},
        RPCExamples{""},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            const auto& list = request.params[0].get_array();
            if (list.empty() || list.size() > adscoin::AdSettlement::MAX_EVENTS)
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid receipt count");
            adscoin::AdPoADProposal proposal;
            for (size_t i = 0; i < list.size(); ++i) {
                const auto& hex = list[i].get_str();
                if (hex.empty() || hex.size() > 660 || hex.size() % 2)
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid receipt length");
                const auto bytes = TryParseHex<unsigned char>(hex);
                if (!bytes) throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid receipt hex");
                DataStream stream{Span<const uint8_t>{*bytes}};
                const auto event = adscoin::DecodeAdPeerPayload<adscoin::AdDeliveryEvent>(stream, 330);
                if (!event) throw JSONRPCError(RPC_INVALID_PARAMETER, "Malformed receipt");
                proposal.events.push_back(*event);
            }
            auto& chainman = EnsureAnyChainman(request.context);
            LOCK(cs_main);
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
            const auto& first = proposal.events.front();
            const auto award = candidate->Market().ReadAward(first.auction_id);
            const auto campaign = candidate->Market().ReadCampaign(first.campaign_id);
            if (!award || !campaign || campaign->settlement_sequence == std::numeric_limits<uint32_t>::max())
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Unknown award or campaign, or exhausted sequence");
            const auto batch = adscoin::BuildAdPoADBatch(params.hashGenesisBlock, first.campaign_id,
                award->award.anchor, award->award.anchor_height, award->award.epoch,
                proposal.events, policy->max_events, campaign->settlement_sequence + 1);
            if (!batch) throw JSONRPCError(RPC_INVALID_PARAMETER, "Cannot construct canonical batch");
            proposal.batch = *batch;
            const auto validated = adscoin::ValidateAdPoADProposal(params.hashGenesisBlock,
                *candidate, *policy, proposal);
            if (!validated) throw JSONRPCError(RPC_INVALID_PARAMETER, "Receipts rejected by confirmed advertising state");
            DataStream output{};
            output << proposal;
            UniValue verifiers{UniValue::VARR};
            for (const auto& member : validated->quorum.members) verifiers.push_back(member.id.GetHex());
            UniValue result{UniValue::VOBJ};
            result.pushKV("proposal", HexStr(output));
            result.pushKV("commitment", batch->Commitment(params.hashGenesisBlock).GetHex());
            result.pushKV("assignment", batch->Assignment(params.hashGenesisBlock).GetHex());
            result.pushKV("sequence", static_cast<int64_t>(batch->sequence));
            result.pushKV("gross", ValueFromAmount(validated->amounts.gross));
            result.pushKV("verifiers", verifiers);
            return result;
        },
    };
}

static RPCHelpMan getadvertisingpoad()
{
    return RPCHelpMan{"getadvertisingpoad",
        "Retrieve a currently valid PoAD settlement payload after the local node has collected a quorum certificate. Does not create or broadcast a transaction.",
        {
            {"commitment", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "PoAD batch commitment"},
        },
        RPCResult{RPCResult::Type::OBJ, "", "", {
            {RPCResult::Type::STR_HEX, "payload", "Certified settlement payload"},
            {RPCResult::Type::STR_HEX, "commitment", "Batch commitment"},
        }},
        RPCExamples{HelpExampleCli("getadvertisingpoad", "\"<commitment>\"")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            const auto commitment = ParseHashV(request.params[0], "commitment");
            auto& node = EnsureAnyNodeContext(request.context);
            const auto payload = EnsurePeerman(node).GetAdvertisingPoAD(commitment);
            if (!payload)
                throw JSONRPCError(RPC_MISC_ERROR, "No currently valid certified PoAD batch for this commitment");
            UniValue result{UniValue::VOBJ};
            result.pushKV("payload", HexStr(*payload));
            result.pushKV("commitment", commitment.GetHex());
            return result;
        },
    };
}

static RPCHelpMan listadvertisingpoad()
{
    return RPCHelpMan{"listadvertisingpoad",
        "List currently valid certified PoAD commitments awaiting confirmed settlement. "
        "A listed commitment may already have a pending mempool transaction.",
        {
            {"after", RPCArg::Type::STR_HEX, RPCArg::Optional::OMITTED, "Exclusive pagination cursor"},
            {"limit", RPCArg::Type::NUM, RPCArg::Default{32}, "Maximum number of commitments (1-256)"},
        },
        RPCResult{RPCResult::Type::ARR, "", "", {
            {RPCResult::Type::STR_HEX, "", "PoAD commitment"},
        }},
        RPCExamples{HelpExampleCli("listadvertisingpoad", "")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            std::optional<uint256> after;
            if (!request.params[0].isNull()) after = ParseHashV(request.params[0], "after");
            const auto limit = request.params[1].isNull() ? 32 : request.params[1].getInt<int>();
            if (limit < 1 || limit > 256)
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Limit must be between 1 and 256");
            const auto ids = EnsurePeerman(EnsureAnyNodeContext(request.context)).ListAdvertisingPoAD(after, limit);
            if (!ids) throw JSONRPCError(RPC_MISC_ERROR, "Certified PoAD queue unavailable");
            UniValue result{UniValue::VARR};
            for (const auto& id : *ids) result.push_back(id.GetHex());
            return result;
        },
    };
}

static RPCHelpMan listadvertisingequivocation()
{
    return RPCHelpMan{"listadvertisingequivocation",
        "List locally collected conflicting PoAD signatures validated against the active chain. "
        "Does not construct, fund or broadcast a penalty transaction.",
        {
            {"after", RPCArg::Type::STR_HEX, RPCArg::Optional::OMITTED, "Exclusive evidence ID cursor"},
            {"limit", RPCArg::Type::NUM, RPCArg::Default{32}, "Maximum evidence records (1-256)"},
        },
        RPCResult{RPCResult::Type::ARR, "", "", {
            {RPCResult::Type::OBJ, "", "", {
                {RPCResult::Type::STR_HEX, "id", "Evidence ID"},
                {RPCResult::Type::STR_HEX, "node", "Verifier node ID"},
                {RPCResult::Type::STR_HEX, "first", "First signed commitment"},
                {RPCResult::Type::STR_HEX, "second", "Second signed commitment"},
                {RPCResult::Type::STR_HEX, "payload", "Serialized equivocation proof"},
            }},
        }},
        RPCExamples{HelpExampleCli("listadvertisingequivocation", "")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            std::optional<uint256> after;
            if (!request.params[0].isNull()) after = ParseHashV(request.params[0], "after");
            const auto limit = request.params[1].isNull() ? 32 : request.params[1].getInt<int>();
            if (limit < 1 || limit > 256)
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Limit must be between 1 and 256");
            const auto evidence = EnsurePeerman(EnsureAnyNodeContext(request.context)).ListAdvertisingEquivocation(after, limit);
            if (!evidence) throw JSONRPCError(RPC_MISC_ERROR, "Advertising evidence unavailable");
            UniValue result{UniValue::VARR};
            for (const auto& bytes : *evidence) {
                DataStream stream{Span<const uint8_t>{bytes}};
                adscoin::AdEquivocationProof proof;
                stream >> proof;
                if (!stream.empty() || !proof.ValidShape()) continue;
                UniValue row{UniValue::VOBJ};
                row.pushKV("id", proof.Id(Params().GetConsensus().hashGenesisBlock).GetHex());
                row.pushKV("node", proof.slot.node_id.GetHex());
                row.pushKV("first", proof.first.commitment.GetHex());
                row.pushKV("second", proof.second.commitment.GetHex());
                row.pushKV("payload", HexStr(bytes));
                result.push_back(row);
            }
            return result;
        },
    };
}

void RegisterNetRPCCommands(CRPCTable &t)
{
    static const CRPCCommand commands[]{
        {"network", &getconnectioncount},
        {"network", &ping},
        {"network", &submitadvertising},
        {"network", &createadvertisingrequest},
        {"network", &createadvertisingbid},
        {"network", &createadvertisingpoad},
        {"network", &getadvertisingpoad},
        {"network", &listadvertisingpoad},
        {"network", &listadvertisingequivocation},
        {"network", &getadvertisingproposal},
        {"network", &getpeerinfo},
        {"network", &addnode},
        {"network", &disconnectnode},
        {"network", &getaddednodeinfo},
        {"network", &getnettotals},
        {"network", &getnetworkinfo},
        {"network", &setban},
        {"network", &listbanned},
        {"network", &clearbanned},
        {"network", &setnetworkactive},
        {"network", &getnodeaddresses},
        {"network", &getaddrmaninfo},
        {"hidden", &cleardiscouraged},
        {"hidden", &addconnection},
        {"hidden", &addpeeraddress},
        {"hidden", &sendmsgtopeer},
        {"hidden", &setmnthreadactive},
        {"hidden", &getrawaddrman},
    };
    for (const auto& c : commands) {
        t.appendCommand(c.name, &c);
    }
}
