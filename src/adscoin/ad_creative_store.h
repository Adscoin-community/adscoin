// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#ifndef ADSCOIN_AD_CREATIVE_STORE_H
#define ADSCOIN_AD_CREATIVE_STORE_H

#include <crypto/sha256.h>
#include <random.h>
#include <sync.h>
#include <uint256.h>
#include <util/fs.h>
#include <util/fs_helpers.h>
#include <tinyformat.h>
#include <cstdio>
#include <optional>
#include <vector>

namespace adscoin {
// Local content-addressed storage, not consensus state. Hash raw bytes with
// SHA256; use uint256's conventional hexadecimal representation in RPCs.
class AdCreativeStore {
    fs::path root;
    static inline Mutex mutex;
public:
    static constexpr size_t MAX_BYTES = 1024 * 1024;
    static constexpr uint64_t MAX_STORE_BYTES = 256 * 1024 * 1024;
    explicit AdCreativeStore(const fs::path& datadir) : root(datadir / "adcreatives") {}
    static uint256 Digest(const std::vector<uint8_t>& bytes) {
        uint256 hash;
        CSHA256().Write(bytes.data(), bytes.size()).Finalize(hash.begin());
        return hash;
    }
    [[nodiscard]] std::optional<std::vector<uint8_t>> Read(const uint256& hash) const {
        if (hash.IsNull()) return std::nullopt;
        LOCK(mutex);
        const auto path = root / fs::u8path(hash.GetHex());
        std::error_code ec;
        const auto status = fs::symlink_status(path, ec);
        if (ec || !fs::is_regular_file(status)) return std::nullopt;
        const auto size = fs::file_size(path, ec);
        if (ec || size == 0 || size > MAX_BYTES) return std::nullopt;
        FILE* file = fsbridge::fopen(path, "rb");
        if (!file) return std::nullopt;
        std::vector<uint8_t> bytes(static_cast<size_t>(size));
        const bool ok = std::fread(bytes.data(), 1, bytes.size(), file) == bytes.size() &&
            std::fgetc(file) == EOF && !std::ferror(file);
        std::fclose(file);
        if (!ok || Digest(bytes) != hash) return std::nullopt;
        return bytes;
    }
    [[nodiscard]] bool Put(const uint256& hash, const std::vector<uint8_t>& bytes) {
        if (hash.IsNull() || bytes.empty() || bytes.size() > MAX_BYTES || Digest(bytes) != hash)
            return false;
        LOCK(mutex);
        std::error_code ec;
        fs::create_directories(root, ec);
        if (ec || !fs::is_directory(fs::symlink_status(root, ec)) || ec) return false;
        const auto path = root / fs::u8path(hash.GetHex());
        uint64_t used{0};
        bool already_present{false};
        for (fs::directory_iterator it(root, ec), end; !ec && it != end; it.increment(ec)) {
            const auto status = it->symlink_status(ec);
            if (ec || !fs::is_regular_file(status)) return false;
            const auto size = it->file_size(ec);
            if (ec || size > MAX_STORE_BYTES - used) return false;
            used += size;
            if (it->path() != path || size != bytes.size()) continue;
            // Idempotent uploads must succeed even when the store is full.
            // Verify the existing bytes rather than trusting the filename.
            FILE* existing = fsbridge::fopen(path, "rb");
            if (!existing) return false;
            std::vector<uint8_t> stored(bytes.size());
            already_present = std::fread(stored.data(), 1, stored.size(), existing) == stored.size() &&
                std::fgetc(existing) == EOF && !std::ferror(existing) && stored == bytes;
            if (std::fclose(existing) != 0) return false;
        }
        if (ec) return false;
        if (already_present) return true;
        // Keep the temporary file within the physical quota even when
        // replacing a corrupt object. Never evict an unrelated creative.
        if (bytes.size() > MAX_STORE_BYTES - used) return false;
        const auto temp = root / fs::u8path(strprintf(".creative-%016x.tmp", GetRand<uint64_t>()));
        FILE* file = fsbridge::fopen(temp, "wb");
        if (!file) return false;
        const bool written = std::fwrite(bytes.data(), 1, bytes.size(), file) == bytes.size() &&
            FileCommit(file);
        const bool closed = std::fclose(file) == 0;
        if (written && closed && RenameOver(temp, path)) return true;
        fs::remove(temp, ec);
        return false;
    }
};
}
#endif
