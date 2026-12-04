// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#ifndef ADSCOIN_AD_COW_MAP_H
#define ADSCOIN_AD_COW_MAP_H

#include <uint256.h>
#include <array>
#include <bitset>
#include <functional>
#include <map>
#include <memory>
#include <utility>
#include <stdexcept>
#include <cstdint>

namespace adscoin {
// Copies share immutable shards. Only a mutated shard is detached.
// No mutable references are exposed to callers.
template <typename Value>
class AdCowMap {
public:
    using Map = std::map<uint256, Value>;
    using Loader = std::function<Map(uint8_t)>;
private:
    mutable std::array<std::shared_ptr<Map>, 256> shards{};
    mutable std::bitset<256> unloaded;
    Loader loader;
    void EnsureLoaded(size_t index) const {
        if (!unloaded.test(index)) return;
        auto values = loader(static_cast<uint8_t>(index));
        for (const auto& [id, value] : values)
            if (Index(id) != index) throw std::logic_error("Invalid advertising shard loader result");
        if (!values.empty()) shards[index] = std::make_shared<Map>(std::move(values));
        unloaded.reset(index);
    }
    static size_t Index(const uint256& id) { return *id.begin(); }
    Map& WriteShard(const uint256& id) {
        EnsureLoaded(Index(id));
        auto& ptr = shards[Index(id)];
        if (!ptr) ptr = std::make_shared<Map>();
        else if (!ptr.unique()) ptr = std::make_shared<Map>(*ptr);
        return *ptr;
    }
public:
    AdCowMap() = default;
    explicit AdCowMap(Loader read, std::bitset<256> occupied)
        : unloaded(occupied), loader(std::move(read)) {
        if (unloaded.any() && !loader) throw std::invalid_argument("Missing advertising shard loader");
    }
    explicit AdCowMap(Map parent) {
        while (!parent.empty()) {
            auto node = parent.extract(parent.begin());
            WriteShard(node.key()).insert(std::move(node));
        }
    }
    [[nodiscard]] const Value* Find(const uint256& id) const {
        EnsureLoaded(Index(id));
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
        for (size_t i = 0; i < shards.size(); ++i) {
            EnsureLoaded(i);
            const auto& ptr = shards[i];
            if (ptr) for (const auto& [id, value] : *ptr) visitor(id, value);
        }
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
