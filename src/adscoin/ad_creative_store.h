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
#include <algorithm>
#include <chrono>
#include <cstdio>
#include <set>
#include <optional>
#include <vector>

namespace adscoin {
// Local content-addressed storage, not consensus state. Hash raw bytes with
// SHA256; use uint256's conventional hexadecimal representation in RPCs.
class AdCreativeStore {
    fs::path root;
    static inline Mutex mutex;
    static bool IsHexName(const std::string& name, size_t offset, size_t count) {
        return name.size() >= offset + count &&
            std::all_of(name.begin() + offset, name.begin() + offset + count,
                [](char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); });
    }
    static std::optional<std::vector<uint8_t>> ReadFile(const fs::path& path, const uint256& hash) {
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
        const bool closed = std::fclose(file) == 0;
        if (!ok || !closed || Digest(bytes) != hash) return std::nullopt;
        return bytes;
    }
public:
    static constexpr size_t MAX_BYTES = 1024 * 1024;
    static constexpr uint64_t MAX_STORE_BYTES = 256 * 1024 * 1024;
    static constexpr uint64_t MAX_CACHE_BYTES = 64 * 1024 * 1024;
    explicit AdCreativeStore(const fs::path& datadir) : root(datadir / "adcreatives") {}
    static uint256 Digest(const std::vector<uint8_t>& bytes) {
        uint256 hash;
        CSHA256().Write(bytes.data(), bytes.size()).Finalize(hash.begin());
        return hash;
    }
    [[nodiscard]] std::optional<std::vector<uint8_t>> Read(const uint256& hash) const {
        if (hash.IsNull()) return std::nullopt;
        LOCK(mutex);
        auto original = ReadFile(root / fs::u8path(hash.GetHex()), hash);
        if (original) return original;
        auto evidence = ReadFile(root / fs::u8path("evidence-" + hash.GetHex()), hash);
        if (evidence) return evidence;
        return ReadFile(root / fs::u8path("cache-" + hash.GetHex()), hash);
    }
    // Only invoke with a complete, authenticated active-award snapshot.
    // Keep recent downloads to cover pending requests and new awards.
    struct ReclaimCandidate { fs::path path; fs::file_time_type time; uint64_t size; };
    static constexpr auto EVIDENCE_RETENTION = std::chrono::hours{24 * 30};
    [[nodiscard]] std::vector<ReclaimCandidate> PlanCacheReclaim(const std::set<uint256>& protected_hashes) {
        LOCK(mutex);
        std::error_code ec;
        if (!fs::is_directory(fs::symlink_status(root, ec)) || ec) return {};
        std::vector<ReclaimCandidate> candidates;
        uint64_t used{0};
        const auto cutoff = fs::file_time_type::clock::now() - std::chrono::hours{1};
        for (fs::directory_iterator it(root, ec), end; !ec && it != end; it.increment(ec)) {
            const auto status = it->symlink_status(ec);
            if (ec || !fs::is_regular_file(status)) return {};
            const auto name = fs::path(it->path().filename()).utf8string();
            if (name.size() != 70 || name.compare(0, 6, "cache-") != 0 ||
                !IsHexName(name, 6, 64)) continue;
            const auto size = it->file_size(ec);
            if (ec || size > MAX_STORE_BYTES - used) return {};
            used += size;
            const auto time = it->last_write_time(ec);
            if (ec) return {};
            if (time <= cutoff && !protected_hashes.count(uint256S(name.substr(6))))
                candidates.push_back({it->path(), time, size});
        }
        if (ec || used <= MAX_CACHE_BYTES * 3 / 4) return {};
        std::sort(candidates.begin(), candidates.end(), [](const auto& a, const auto& b) {
            return a.time < b.time;
        });
        size_t count{0};
        for (const auto& candidate : candidates) {
            if (used <= MAX_CACHE_BYTES / 2 || count >= 32) break;
            used -= candidate.size;
            ++count;
        }
        candidates.resize(count);
        return candidates;
    }
    // Caller serializes the active chain against the snapshot during deletion.
    // Recheck the file identity and age after the unlocked planning stage.
    // Only locally published encrypted packets use this namespace. Ordinary
    // original creatives (including explicitly public evidence) are untouched.
    [[nodiscard]] std::vector<ReclaimCandidate> PlanEvidenceReclaim(const std::set<uint256>& protected_hashes) {
        LOCK(mutex);
        std::error_code ec;
        if (!fs::is_directory(fs::symlink_status(root, ec)) || ec) return {};
        std::vector<ReclaimCandidate> candidates;
        const auto cutoff = fs::file_time_type::clock::now() - EVIDENCE_RETENTION;
        for (fs::directory_iterator it(root, ec), end; !ec && it != end; it.increment(ec)) {
            const auto status = it->symlink_status(ec);
            if (ec || !fs::is_regular_file(status)) return {};
            const auto name = fs::path(it->path().filename()).utf8string();
            if (name.size() != 73 || name.compare(0, 9, "evidence-") != 0 ||
                !IsHexName(name, 9, 64) || protected_hashes.count(uint256S(name.substr(9)))) continue;
            const auto modified = it->last_write_time(ec);
            if (ec) return {};
            const auto size = it->file_size(ec);
            if (ec) return {};
            if (modified <= cutoff) candidates.push_back({it->path(), modified, size});
        }
        if (ec) return {};
        std::sort(candidates.begin(), candidates.end(), [](const auto& a, const auto& b) { return a.time < b.time; });
        if (candidates.size() > 32) candidates.resize(32);
        return candidates;
    }

    void ApplyCacheReclaim(const std::vector<ReclaimCandidate>& candidates,
        const std::set<uint256>& protected_hashes = {}) {
        LOCK(mutex);
        std::error_code ec;
        if (!fs::is_directory(fs::symlink_status(root, ec)) || ec) return;
        for (const auto& candidate : candidates) {
            if (candidate.path.parent_path() != root) continue;
            const auto name = fs::path(candidate.path.filename()).utf8string();
            const bool cache = name.size() == 70 && name.compare(0, 6, "cache-") == 0 && IsHexName(name, 6, 64);
            const bool evidence = name.size() == 73 && name.compare(0, 9, "evidence-") == 0 && IsHexName(name, 9, 64);
            if ((!cache && !evidence) || protected_hashes.count(uint256S(name.substr(cache ? 6 : 9)))) continue;
            if (evidence && candidate.time > fs::file_time_type::clock::now() - EVIDENCE_RETENTION) continue;
            const auto status = fs::symlink_status(candidate.path, ec);
            if (ec || !fs::is_regular_file(status)) { ec.clear(); continue; }
            const auto size = fs::file_size(candidate.path, ec);
            if (ec || size != candidate.size) { ec.clear(); continue; }
            const auto time = fs::last_write_time(candidate.path, ec);
            if (ec || time != candidate.time) { ec.clear(); continue; }
            if (!fs::remove(candidate.path, ec) || ec) return;
        }
    }
    // Checkpoints are untrusted local transfer hints, never served as creatives.
    // A separate bounded directory avoids consuming the permanent store quota.
    struct Partial { uint32_t received; std::vector<uint8_t> bytes; };
    static constexpr uint32_t CHUNK_BYTES = 64 * 1024;
    static constexpr uint64_t PARTIAL_LIMIT = 32 * 1024 * 1024;
    static bool ValidPartial(uint32_t mask, size_t size) {
        if (!size || size > MAX_BYTES || !mask) return false;
        const auto chunks = (size + CHUNK_BYTES - 1) / CHUNK_BYTES;
        return (mask >> chunks) == 0;
    }
    [[nodiscard]] std::optional<Partial> LoadPartial(const uint256& hash) const {
        LOCK(mutex);
        if (hash.IsNull()) return std::nullopt;
        const auto dir = fs::path(root.parent_path()) / "adcreative-partials";
        const auto path = fs::path(dir) / fs::u8path(hash.GetHex());
        std::error_code ec;
        if (!fs::is_directory(fs::symlink_status(dir, ec)) || ec ||
            !fs::is_regular_file(fs::symlink_status(path, ec)) || ec) return std::nullopt;
        const auto size = fs::file_size(path, ec);
        if (ec || size <= 36 || size > MAX_BYTES + 36) return std::nullopt;
        const auto modified = fs::last_write_time(path, ec);
        if (ec || modified < fs::file_time_type::clock::now() - std::chrono::hours{24})
            return std::nullopt;
        std::vector<uint8_t> raw(static_cast<size_t>(size));
        FILE* file = fsbridge::fopen(path, "rb");
        if (!file) return std::nullopt;
        const bool ok = std::fread(raw.data(), 1, raw.size(), file) == raw.size() &&
            std::fgetc(file) == EOF && !std::ferror(file);
        const bool closed = std::fclose(file) == 0;
        if (!ok || !closed) return std::nullopt;
        uint256 checksum;
        CSHA256().Write(raw.data(), raw.size() - 32).Finalize(checksum.begin());
        if (!std::equal(checksum.begin(), checksum.end(), raw.end() - 32)) return std::nullopt;
        uint32_t mask{0};
        for (size_t i = 0; i < 4; ++i) mask |= uint32_t{raw[i]} << (8 * i);
        if (!ValidPartial(mask, raw.size() - 36)) return std::nullopt;
        return Partial{mask, std::vector<uint8_t>(raw.begin() + 4, raw.end() - 32)};
    }
    void DropPartial(const uint256& hash) {
        LOCK(mutex);
        if (hash.IsNull()) return;
        const auto dir = fs::path(root.parent_path()) / "adcreative-partials";
        const auto path = fs::path(dir) / fs::u8path(hash.GetHex());
        std::error_code ec;
        if (fs::is_directory(fs::symlink_status(dir, ec)) && !ec &&
            fs::is_regular_file(fs::symlink_status(path, ec)) && !ec)
            fs::remove(path, ec);
    }
    void SavePartial(const uint256& hash, uint32_t mask, const std::vector<uint8_t>& bytes) {
        if (hash.IsNull() || !ValidPartial(mask, bytes.size())) return;
        LOCK(mutex);
        const auto dir = fs::path(root.parent_path()) / "adcreative-partials";
        std::error_code ec;
        std::filesystem::create_directories(dir, ec);
        if (ec || !fs::is_directory(fs::symlink_status(dir, ec)) || ec) return;
        const auto path = dir / fs::u8path(hash.GetHex());
        const auto temp = dir / ".checkpoint.tmp";
        // One writer under the store mutex; discard a crash-left temporary file.
        const auto status = fs::symlink_status(temp, ec);
        if (fs::exists(status)) {
            if (ec || !fs::is_regular_file(status) || !fs::remove(temp, ec) || ec) return;
        }
        ec.clear();
        uint64_t used{0};
        const auto cutoff = fs::file_time_type::clock::now() - std::chrono::hours{24};
        for (fs::directory_iterator it(dir, ec), end; !ec && it != end; it.increment(ec)) {
            const auto st = it->symlink_status(ec);
            if (ec || !fs::is_regular_file(st)) return;
            const auto name = fs::path(it->path().filename()).utf8string();
            const auto modified = it->last_write_time(ec);
            if (ec) return;
            if (name.size() == 64 && IsHexName(name, 0, 64) && modified < cutoff) {
                if (!fs::remove(it->path(), ec) || ec) return;
                continue;
            }
            const auto size = it->file_size(ec);
            if (ec || size > PARTIAL_LIMIT - used) return;
            used += size;
        }
        if (ec || bytes.size() + 36 > PARTIAL_LIMIT - used) return;
        std::vector<uint8_t> raw;
        raw.reserve(bytes.size() + 36);
        for (size_t i = 0; i < 4; ++i) raw.push_back(static_cast<uint8_t>(mask >> (8 * i)));
        raw.insert(raw.end(), bytes.begin(), bytes.end());
        uint256 checksum = Digest(raw);
        raw.insert(raw.end(), checksum.begin(), checksum.end());
        FILE* file = fsbridge::fopen(temp, "wb");
        if (!file) return;
        const bool written = std::fwrite(raw.data(), 1, raw.size(), file) == raw.size() && FileCommit(file);
        const bool closed = std::fclose(file) == 0;
        if (!(written && closed && RenameOver(temp, path))) fs::remove(temp, ec);
    }
    [[nodiscard]] bool Put(const uint256& hash, const std::vector<uint8_t>& bytes, bool cache = false, bool evidence = false) {
        if ((cache && evidence) || hash.IsNull() || bytes.empty() || bytes.size() > MAX_BYTES || Digest(bytes) != hash)
            return false;
        LOCK(mutex);
        std::error_code ec;
        // The fs wrapper deliberately deletes its error_code overload.
        std::filesystem::create_directories(root, ec);
        if (ec || !fs::is_directory(fs::symlink_status(root, ec)) || ec) return false;
        const auto original = root / fs::u8path(hash.GetHex());
        const auto cached = root / fs::u8path("cache-" + hash.GetHex());
        const auto published = root / fs::u8path("evidence-" + hash.GetHex());
        const auto& path = cache ? cached : (evidence ? published : original);
        uint64_t used{0}, cache_used{0};
        std::vector<fs::path> abandoned;
        for (fs::directory_iterator it(root, ec), end; !ec && it != end; it.increment(ec)) {
            const auto status = it->symlink_status(ec);
            if (ec || !fs::is_regular_file(status)) return false;
            const auto name = fs::path(it->path().filename()).utf8string();
            // No live writer can own a temporary file while this lock is held.
            if (name.size() == 30 && name.compare(0, 10, ".creative-") == 0 &&
                name.compare(26, 4, ".tmp") == 0 && IsHexName(name, 10, 16)) {
                abandoned.emplace_back(it->path());
                continue;
            }
            const auto size = it->file_size(ec);
            if (ec || size > MAX_STORE_BYTES - used) return false;
            used += size;
            if (name.size() == 70 && name.compare(0, 6, "cache-") == 0 &&
                IsHexName(name, 6, 64)) cache_used += size;
        }
        if (ec) return false;
        for (const auto& temp : abandoned) {
            if (!fs::remove(temp, ec) || ec) return false;
        }
        // A valid original always satisfies a network cache request.
        if (ReadFile(original, hash)) return true;
        if (ReadFile(published, hash)) {
            if (cache || evidence) return true;
            return RenameOver(published, original);
        }
        if (ReadFile(cached, hash)) {
            if (cache) return true;
            // Promote verified network data to permanent local storage without
            // allocating another copy or charging the quota twice.
            return RenameOver(cached, path);
        }
        if (bytes.size() > MAX_STORE_BYTES - used ||
            (cache && (cache_used >= MAX_CACHE_BYTES || bytes.size() > MAX_CACHE_BYTES - cache_used)))
            return false;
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
