// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#ifndef ADSCOIN_AD_DELIVERY_SERVICE_H
#define ADSCOIN_AD_DELIVERY_SERVICE_H
namespace node { struct NodeContext; }
namespace adscoin {
void ReplayAdvertisingDeliverySessions(const node::NodeContext& node);
}
#endif
