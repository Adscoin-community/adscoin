// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#ifndef ADSCOIN_AD_COW_MAP_H
#define ADSCOIN_AD_COW_MAP_H

#include <uint256.h>
#include <array>
#include <map>
#include <memory>
#include <utility>

namespace adscoin {
// Copies share immutable shards. Only a mutated shard is detached.
// No mutable references are exposed to callers.
template <typename Value>
class AdCowMap {
    using Map = std::map<uint256, Value>;
    std::array<std::shared_ptr<Map>, 256> shards{};
    static size_t Index(const uint256& id) { return *id.begin(); }
    Map& WriteShard(const uint256& id) {
        auto& ptr = shards[Index(id)];
        if (!ptr) ptr = std::make_shared<Map>();
        else if (!ptr.unique()) ptr = std::make_shared<Map>(*ptr);
        return *ptr;
    }
public:
    AdCowMap() = default;
    explicit AdCowMap(Map parent) {
        while (!parent.empty()) {
            auto node = parent.extract(parent.begin());
            WriteShard(node.key()).insert(std::move(node));
        }
    }
    [[nodiscard]] const Value* Find(const uint256& id) const {
        const auto& ptr = shards[Index(id)];
        if (!ptr) return nullptr;
        const auto it = ptr->find(id);
        return it == ptr->end() ? nullptr : &it->second;
    }
    [[nodiscard]] bool Contains(const uint256& id) const { return Find(id) != nullptr; }
    void Set(const uint256& id, Value value) {
        WriteShard(id).insert_or_assign(id, std::move(value));
    }
    void Erase(const uint256& id) {
        if (!Contains(id)) return;
        auto& shard = WriteShard(id);
        shard.erase(id);
        if (shard.empty()) shards[Index(id)].reset();
    }
    template <typename Visitor>
    void Visit(Visitor&& visitor) const {
        for (const auto& ptr : shards)
            if (ptr) for (const auto& [id, value] : *ptr) visitor(id, value);
    }
    // Preserve the canonical uint256 ordering used by existing serialization.
    [[nodiscard]] Map Materialize() const {
        Map result;
        Visit([&](const uint256& id, const Value& value) { result.emplace(id, value); });
        return result;
    }
};
}
#endif
