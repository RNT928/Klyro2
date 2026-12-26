// Klyro Captcha state stores and shared helpers.
//
// In-memory port of the rate limiter, fingerprint store, token store, suspicion
// ledger, admission limiter, site-key guard, proof-of-work challenge store and
// the small crypto/text helpers they share.

#include "CaptchaPort.h"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <openssl/sha.h>

#include <arpa/inet.h>

#include <algorithm>
#include <chrono>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <limits>
#include <mutex>
#include <string>
#include <unordered_map>
#include <utility>

namespace Captcha::Port
{
namespace
{
constexpr double kSuspicionStrongScore = 0.8;
constexpr std::int64_t kSuspicionWindowMs = 15LL * 60 * 1000;
constexpr std::size_t kSuspicionMaxHits = 16;
constexpr std::size_t kSuspicionMaxSources = 50000;

constexpr int kDefaultMaxSiteKeysPerIP = 8;
constexpr std::size_t kMaxTrackedSiteKeyIPs = 50000;
constexpr std::int64_t kSiteKeyWindowMs = 60LL * 60 * 1000;

constexpr std::size_t kUsedSolutionsCap = 100000;
constexpr std::int64_t kUsedSolutionsTtlMs = 10LL * 60 * 1000;
constexpr std::size_t kChallengeCap = 100000;

constexpr std::size_t kUsedTokensCap = 100000;
constexpr std::int64_t kUsedTokensTtlMs = 10LL * 60 * 1000;

constexpr std::size_t kFingerprintMembersCap = 16;
constexpr std::size_t kFingerprintEntriesCap = 100000;
constexpr std::int64_t kFingerprintTtlMs = 15LL * 60 * 1000;

constexpr std::size_t kRateLimiterMapCap = 100000;
constexpr std::size_t kAdmissionEntriesCap = 100000;

constexpr int kMaxDifficulty = 5;
constexpr std::int64_t kMaxMinAgeMs = 15000;

std::string HexLower(const unsigned char* data, std::size_t length)
{
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out(length * 2, '0');
    for (std::size_t i = 0; i < length; ++i)
    {
        out[i * 2] = kHex[(data[i] >> 4) & 0x0F];
        out[i * 2 + 1] = kHex[data[i] & 0x0F];
    }
    return out;
}

// SplitHostPort-equivalent used by NetworkIdentity. Returns the host part of a
// host:port pair, or the value with surrounding brackets removed.
std::string HostOnly(const std::string& address)
{
    if (address.empty())
        return {};
    if (address.front() == '[')
    {
        const std::size_t close = address.find(']');
        if (close != std::string::npos)
        {
            if (close + 1 == address.size() || address[close + 1] == ':')
                return address.substr(1, close - 1);
        }
    }
    const std::size_t first = address.find(':');
    if (first != std::string::npos)
    {
        const std::size_t last = address.rfind(':');
        if (first == last)
        {
            // Exactly one colon: host:port (an empty port is allowed).
            if (first > 0)
                return address.substr(0, first);
        }
        else
        {
            // Multiple colons: a bare IPv6 literal.
            return address;
        }
    }
    std::size_t begin = 0;
    std::size_t end = address.size();
    while (begin < end && (address[begin] == '[' || address[begin] == ']'))
        ++begin;
    while (end > begin && (address[end - 1] == '[' || address[end - 1] == ']'))
        --end;
    return address.substr(begin, end - begin);
}

std::string FormatIpv4(const unsigned char* bytes, unsigned char lastByte)
{
    unsigned char masked[4] = {bytes[0], bytes[1], bytes[2], lastByte};
    char buffer[INET_ADDRSTRLEN] = {};
    if (inet_ntop(AF_INET, masked, buffer, sizeof(buffer)) == nullptr)
        return {};
    return std::string(buffer) + "/24";
}

std::string FormatIpv6(const unsigned char* bytes)
{
    unsigned char masked[16] = {};
    for (int i = 0; i < 7; ++i)
        masked[i] = bytes[i];
    char buffer[INET6_ADDRSTRLEN] = {};
    if (inet_ntop(AF_INET6, masked, buffer, sizeof(buffer)) == nullptr)
        return {};
    return std::string(buffer) + "/56";
}

} // namespace

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

std::string Sha256Hex(std::string_view value)
{
    unsigned char digest[EVP_MAX_MD_SIZE] = {};
    unsigned int length = 0;
    EVP_MD_CTX* context = EVP_MD_CTX_new();
    if (context == nullptr)
        return {};
    if (EVP_DigestInit_ex(context, EVP_sha256(), nullptr) != 1 ||
        EVP_DigestUpdate(context, value.data(), value.size()) != 1 ||
        EVP_DigestFinal_ex(context, digest, &length) != 1)
    {
        EVP_MD_CTX_free(context);
        return {};
    }
    EVP_MD_CTX_free(context);
    return HexLower(digest, length);
}

std::string HmacSha256Hex(std::string_view key, std::string_view value)
{
    unsigned char digest[EVP_MAX_MD_SIZE] = {};
    unsigned int length = 0;
    if (HMAC(EVP_sha256(), key.data(), static_cast<int>(key.size()),
             reinterpret_cast<const unsigned char*>(value.data()), value.size(),
             digest, &length) == nullptr)
    {
        return {};
    }
    return HexLower(digest, length);
}

std::string HexEncode(std::string_view bytes)
{
    return HexLower(reinterpret_cast<const unsigned char*>(bytes.data()), bytes.size());
}

std::string Base64UrlEncode(std::string_view input)
{
    static constexpr char kTable[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    std::string out;
    out.reserve(((input.size() + 2) / 3) * 4);
    std::size_t i = 0;
    while (i + 2 < input.size())
    {
        const unsigned int value =
            (static_cast<unsigned int>(static_cast<unsigned char>(input[i])) << 16) |
            (static_cast<unsigned int>(static_cast<unsigned char>(input[i + 1])) << 8) |
            static_cast<unsigned int>(static_cast<unsigned char>(input[i + 2]));
        out.push_back(kTable[(value >> 18) & 0x3F]);
        out.push_back(kTable[(value >> 12) & 0x3F]);
        out.push_back(kTable[(value >> 6) & 0x3F]);
        out.push_back(kTable[value & 0x3F]);
        i += 3;
    }
    const std::size_t remaining = input.size() - i;
    if (remaining == 1)
    {
        const unsigned int value =
            static_cast<unsigned int>(static_cast<unsigned char>(input[i])) << 16;
        out.push_back(kTable[(value >> 18) & 0x3F]);
        out.push_back(kTable[(value >> 12) & 0x3F]);
    }
    else if (remaining == 2)
    {
        const unsigned int value =
            (static_cast<unsigned int>(static_cast<unsigned char>(input[i])) << 16) |
            (static_cast<unsigned int>(static_cast<unsigned char>(input[i + 1])) << 8);
        out.push_back(kTable[(value >> 18) & 0x3F]);
        out.push_back(kTable[(value >> 12) & 0x3F]);
        out.push_back(kTable[(value >> 6) & 0x3F]);
    }
    return out;
}

bool Base64UrlDecode(std::string_view input, std::string& output)
{
    std::size_t length = input.size();
    while (length > 0 && input[length - 1] == '=')
        --length;
    if (length % 4 == 1)
        return false;

    output.clear();
    output.reserve((length / 4) * 3 + 2);
    std::uint64_t accumulator = 0;
    int bits = 0;
    for (std::size_t i = 0; i < length; ++i)
    {
        const unsigned char ch = static_cast<unsigned char>(input[i]);
        int value = -1;
        if (ch >= 'A' && ch <= 'Z')
            value = ch - 'A';
        else if (ch >= 'a' && ch <= 'z')
            value = ch - 'a' + 26;
        else if (ch >= '0' && ch <= '9')
            value = ch - '0' + 52;
        else if (ch == '-')
            value = 62;
        else if (ch == '_')
            value = 63;
        if (value < 0)
            return false;
        accumulator = (accumulator << 6) | static_cast<std::uint64_t>(value);
        bits += 6;
        if (bits >= 8)
        {
            bits -= 8;
            output.push_back(static_cast<char>((accumulator >> bits) & 0xFF));
        }
    }
    if (bits > 0)
        accumulator &= (std::uint64_t(1) << bits) - 1;
    return true;
}

std::string RandomHex(std::size_t bytes)
{
    std::string buffer(bytes, '\0');
    if (bytes == 0)
        return {};
    // RAND_bytes takes an int; chunk very large requests defensively.
    std::size_t offset = 0;
    bool ok = true;
    while (offset < bytes)
    {
        const std::size_t chunk = std::min<std::size_t>(bytes - offset, 1024 * 1024);
        if (RAND_bytes(reinterpret_cast<unsigned char*>(&buffer[offset]),
                       static_cast<int>(chunk)) != 1)
        {
            ok = false;
            break;
        }
        offset += chunk;
    }
    if (!ok)
    {
        // Match the upstream fallback: a timestamp-derived value.
        const std::int64_t stamp = NowMillis();
        std::string raw = std::to_string(stamp);
        while (raw.size() < bytes * 2)
            raw += raw;
        return raw.substr(0, bytes * 2);
    }
    return HexEncode(std::string_view(buffer));
}

std::string Lower(std::string value)
{
    for (char& ch : value)
    {
        const unsigned char c = static_cast<unsigned char>(ch);
        if (c >= 'A' && c <= 'Z')
            ch = static_cast<char>(c - 'A' + 'a');
    }
    return value;
}

std::string Trim(std::string value)
{
    std::size_t start = 0;
    while (start < value.size() &&
           std::isspace(static_cast<unsigned char>(value[start])))
        ++start;
    std::size_t end = value.size();
    while (end > start &&
           std::isspace(static_cast<unsigned char>(value[end - 1])))
        --end;
    return value.substr(start, end - start);
}

std::int64_t NowMillis()
{
    return std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

std::int64_t NowSeconds()
{
    return std::chrono::duration_cast<std::chrono::seconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

bool ConstantTimeEquals(std::string_view left, std::string_view right)
{
    if (left.size() != right.size())
        return false;
    if (left.empty())
        return true;
    return CRYPTO_memcmp(left.data(), right.data(), left.size()) == 0;
}

std::string NetworkIdentity(const std::string& value)
{
    const std::string host = HostOnly(value);
    if (host.empty())
        return {};

    in_addr v4 = {};
    if (inet_pton(AF_INET, host.c_str(), &v4) == 1)
    {
        const unsigned char* bytes = reinterpret_cast<const unsigned char*>(&v4);
        return FormatIpv4(bytes, 0);
    }

    in6_addr v6 = {};
    if (inet_pton(AF_INET6, host.c_str(), &v6) == 1)
    {
        const unsigned char* bytes = v6.s6_addr;
        bool v4Mapped = true;
        for (int i = 0; i < 10; ++i)
        {
            if (bytes[i] != 0)
            {
                v4Mapped = false;
                break;
            }
        }
        if (v4Mapped && bytes[10] == 0xFF && bytes[11] == 0xFF)
            return FormatIpv4(bytes + 12, 0);
        return FormatIpv6(bytes);
    }
    return {};
}

// ---------------------------------------------------------------------------
// Challenge cost
// ---------------------------------------------------------------------------

ChallengeCost ComputeChallengeCost(int strongHits, bool isDatacenter, int requestCount,
                                   bool rateExceeded, int baseDifficulty,
                                   std::int64_t baseMinAgeMs)
{
    ChallengeCost cost;
    cost.difficulty = baseDifficulty;
    cost.minAgeMs = baseMinAgeMs;

    if (strongHits >= 6)
    {
        cost.difficulty = std::max(cost.difficulty, 5);
        cost.minAgeMs = std::max<std::int64_t>(cost.minAgeMs, 15000);
    }
    else if (strongHits >= 3)
    {
        cost.difficulty = std::max(cost.difficulty, 5);
        cost.minAgeMs = std::max<std::int64_t>(cost.minAgeMs, 8000);
    }
    else if (strongHits >= 1)
    {
        cost.minAgeMs = std::max<std::int64_t>(cost.minAgeMs, 4000);
    }

    const auto raiseTo = [&cost](std::int64_t ms) {
        if (cost.minAgeMs < ms)
            cost.minAgeMs = ms;
    };
    if (isDatacenter)
        raiseTo(3000);
    if (requestCount > 10)
        raiseTo(6000);
    if (rateExceeded)
        raiseTo(10000);

    const int maxDifficulty = std::max(kMaxDifficulty, baseDifficulty);
    if (cost.difficulty > maxDifficulty)
        cost.difficulty = maxDifficulty;
    if (cost.difficulty < 1)
        cost.difficulty = 1;
    if (cost.minAgeMs > kMaxMinAgeMs)
        cost.minAgeMs = kMaxMinAgeMs;
    if (cost.minAgeMs < 0)
        cost.minAgeMs = 0;
    return cost;
}

// ---------------------------------------------------------------------------
// SuspicionLedger
// ---------------------------------------------------------------------------

struct SuspicionLedger::Impl
{
    struct Entry
    {
        std::vector<std::int64_t> hits;
        std::int64_t touchedAt = 0;
    };

    std::mutex mutex;
    std::unordered_map<std::string, Entry> hits;

    static std::string Key(const std::string& siteKey, const std::string& ip)
    {
        return siteKey + "|" + ip;
    }

    void EvictOldestLocked()
    {
        auto oldest = hits.end();
        for (auto it = hits.begin(); it != hits.end(); ++it)
        {
            if (oldest == hits.end() || it->second.touchedAt < oldest->second.touchedAt)
                oldest = it;
        }
        if (oldest != hits.end())
            hits.erase(oldest);
    }
};

SuspicionLedger::SuspicionLedger() : impl_(std::make_unique<Impl>()) {}
SuspicionLedger::~SuspicionLedger() = default;

void SuspicionLedger::Record(const std::string& siteKey, const std::string& ip, double score)
{
    if (score < kSuspicionStrongScore || ip.empty())
        return;
    const std::string key = Impl::Key(siteKey, ip);
    const std::int64_t now = NowMillis();
    const std::int64_t cutoff = now - kSuspicionWindowMs;

    std::lock_guard<std::mutex> lock(impl_->mutex);
    auto it = impl_->hits.find(key);
    if (it != impl_->hits.end() &&
        now - it->second.touchedAt >= kSuspicionWindowMs)
    {
        impl_->hits.erase(it);
        it = impl_->hits.end();
    }

    std::vector<std::int64_t> kept;
    if (it != impl_->hits.end())
    {
        kept.reserve(it->second.hits.size() + 1);
        for (std::int64_t timestamp : it->second.hits)
        {
            if (timestamp > cutoff)
                kept.push_back(timestamp);
        }
    }
    kept.push_back(now);
    if (kept.size() > kSuspicionMaxHits)
        kept.erase(kept.begin(), kept.end() - static_cast<std::ptrdiff_t>(kSuspicionMaxHits));

    if (it == impl_->hits.end() && impl_->hits.size() >= kSuspicionMaxSources)
        impl_->EvictOldestLocked();
    impl_->hits[key] = Impl::Entry{std::move(kept), now};
}

int SuspicionLedger::Count(const std::string& siteKey, const std::string& ip)
{
    if (ip.empty())
        return 0;
    const std::string key = Impl::Key(siteKey, ip);
    const std::int64_t now = NowMillis();
    const std::int64_t cutoff = now - kSuspicionWindowMs;

    std::lock_guard<std::mutex> lock(impl_->mutex);
    auto it = impl_->hits.find(key);
    if (it == impl_->hits.end())
        return 0;
    if (now - it->second.touchedAt >= kSuspicionWindowMs)
    {
        impl_->hits.erase(it);
        return 0;
    }
    int count = 0;
    for (std::int64_t timestamp : it->second.hits)
    {
        if (timestamp > cutoff)
            ++count;
    }
    return count;
}

// ---------------------------------------------------------------------------
// RateLimiter
// ---------------------------------------------------------------------------

struct RateLimiter::Impl
{
    std::mutex mutex;
    std::unordered_map<std::string, std::vector<std::int64_t>> requests;
    std::int64_t nextCleanup = 0;
};

RateLimiter::RateLimiter() : impl_(std::make_unique<Impl>()) {}
RateLimiter::~RateLimiter() = default;

bool RateLimiter::Check(const std::string& key, std::int64_t windowSeconds,
                        int maxRequests, int& count)
{
    std::lock_guard<std::mutex> lock(impl_->mutex);
    const std::int64_t now = NowSeconds();
    const std::int64_t cutoff = now - windowSeconds;

    if (now >= impl_->nextCleanup)
    {
        for (auto it = impl_->requests.begin(); it != impl_->requests.end();)
        {
            if (it->second.empty() || it->second.back() <= now - 3600)
                it = impl_->requests.erase(it);
            else
                ++it;
        }
        impl_->nextCleanup = now + 60;
    }

    auto it = impl_->requests.find(key);
    if (it == impl_->requests.end() && impl_->requests.size() >= kRateLimiterMapCap)
    {
        count = maxRequests;
        return true;
    }

    if (it != impl_->requests.end())
    {
        auto& timestamps = it->second;
        timestamps.erase(std::remove_if(timestamps.begin(), timestamps.end(),
                                        [cutoff](std::int64_t value) {
                                            return value <= cutoff;
                                        }),
                         timestamps.end());
    }

    const int current = it == impl_->requests.end()
                            ? 0
                            : static_cast<int>(it->second.size());
    if (current >= maxRequests)
    {
        count = current;
        return true;
    }

    if (it == impl_->requests.end())
        impl_->requests[key].push_back(now);
    else
        it->second.push_back(now);
    count = current + 1;
    return false;
}

// ---------------------------------------------------------------------------
// FingerprintStore
// ---------------------------------------------------------------------------

struct FingerprintStore::Impl
{
    struct Entry
    {
        std::unordered_map<std::string, bool> members;
        std::int64_t createdAt = 0;
        std::int64_t expiresAt = 0;
    };

    std::mutex mutex;
    std::unordered_map<std::string, Entry> ipFingerprints;
    std::unordered_map<std::string, Entry> fingerprints;

    static void PurgeExpired(
        std::unordered_map<std::string, Entry>& table, std::int64_t now)
    {
        for (auto it = table.begin(); it != table.end();)
        {
            if (now >= it->second.expiresAt)
                it = table.erase(it);
            else
                ++it;
        }
    }

    static void EvictOldest(std::unordered_map<std::string, Entry>& table)
    {
        auto oldest = table.end();
        for (auto it = table.begin(); it != table.end(); ++it)
        {
            if (oldest == table.end() || it->second.createdAt < oldest->second.createdAt)
                oldest = it;
        }
        if (oldest != table.end())
            table.erase(oldest);
    }

    static Entry* GetOrCreate(std::unordered_map<std::string, Entry>& table,
                              const std::string& key, std::int64_t now)
    {
        auto it = table.find(key);
        if (it != table.end())
        {
            if (now >= it->second.expiresAt)
            {
                table.erase(it);
                it = table.end();
            }
        }
        if (it == table.end())
        {
            if (table.size() >= kFingerprintEntriesCap)
            {
                PurgeExpired(table, now);
                while (table.size() >= kFingerprintEntriesCap)
                    EvictOldest(table);
            }
            Entry entry;
            entry.createdAt = now;
            entry.expiresAt = now + kFingerprintTtlMs;
            it = table.emplace(key, std::move(entry)).first;
        }
        return &it->second;
    }

    static int LiveCount(std::unordered_map<std::string, Entry>& table,
                         const std::string& key, std::int64_t now)
    {
        auto it = table.find(key);
        if (it == table.end())
            return 0;
        if (now >= it->second.expiresAt)
        {
            table.erase(it);
            return 0;
        }
        return static_cast<int>(it->second.members.size());
    }
};

FingerprintStore::FingerprintStore() : impl_(std::make_unique<Impl>()) {}
FingerprintStore::~FingerprintStore() = default;

void FingerprintStore::Record(const std::string& fingerprint, const std::string& ip,
                              const std::string& siteKey)
{
    const std::int64_t now = NowMillis();
    std::lock_guard<std::mutex> lock(impl_->mutex);

    Impl::Entry* fps = Impl::GetOrCreate(impl_->ipFingerprints, ip, now);
    if (fps->members.size() >= kFingerprintMembersCap &&
        fps->members.find(fingerprint) == fps->members.end())
        return;
    if (fps->members.size() < kFingerprintMembersCap)
        fps->members[fingerprint] = true;

    const std::string key = siteKey + ":" + fingerprint;
    Impl::Entry* ips = Impl::GetOrCreate(impl_->fingerprints, key, now);
    if (ips->members.size() < kFingerprintMembersCap)
        ips->members[ip] = true;
}

int FingerprintStore::GetIPFingerprintCount(const std::string& ip)
{
    const std::int64_t now = NowMillis();
    std::lock_guard<std::mutex> lock(impl_->mutex);
    return Impl::LiveCount(impl_->ipFingerprints, ip, now);
}

int FingerprintStore::GetFingerprintIPCount(const std::string& fingerprint,
                                            const std::string& siteKey)
{
    const std::int64_t now = NowMillis();
    std::lock_guard<std::mutex> lock(impl_->mutex);
    return Impl::LiveCount(impl_->fingerprints, siteKey + ":" + fingerprint, now);
}

// ---------------------------------------------------------------------------
// TokenStore
// ---------------------------------------------------------------------------

struct TokenStore::Impl
{
    std::mutex mutex;
    std::unordered_map<std::string, std::int64_t> used;
    std::int64_t nextCleanup = 0;

    void PruneLocked(std::int64_t now)
    {
        for (auto it = used.begin(); it != used.end();)
        {
            if (now >= it->second)
                it = used.erase(it);
            else
                ++it;
        }
    }
};

TokenStore::TokenStore() : impl_(std::make_unique<Impl>()) {}
TokenStore::~TokenStore() = default;

bool TokenStore::IsUsed(const std::string& sig)
{
    const std::int64_t now = NowMillis();
    std::lock_guard<std::mutex> lock(impl_->mutex);
    impl_->PruneLocked(now);
    return impl_->used.find(sig) != impl_->used.end();
}

TokenStore::ClaimResult TokenStore::Claim(const std::string& sig)
{
    const std::int64_t now = NowMillis();
    std::lock_guard<std::mutex> lock(impl_->mutex);
    impl_->PruneLocked(now);
    if (impl_->used.find(sig) != impl_->used.end())
        return ClaimResult::AlreadyUsed;
    if (impl_->used.size() >= kUsedTokensCap)
        return ClaimResult::Full;
    impl_->used[sig] = now + kUsedTokensTtlMs;
    return ClaimResult::Claimed;
}

// ---------------------------------------------------------------------------
// AdmissionLimiter
// ---------------------------------------------------------------------------

struct AdmissionLimiter::Impl
{
    struct Entry
    {
        int count = 0;
        std::int64_t expiresAt = 0;
    };

    std::mutex mutex;
    std::unordered_map<std::string, Entry> entries;
    std::int64_t nextCleanup = 0;
};

AdmissionLimiter::AdmissionLimiter() : impl_(std::make_unique<Impl>()) {}
AdmissionLimiter::~AdmissionLimiter() = default;

bool AdmissionLimiter::Allow(const std::string& key, int maximum, int seconds)
{
    const std::int64_t now = NowMillis();
    std::lock_guard<std::mutex> lock(impl_->mutex);
    if (now >= impl_->nextCleanup)
    {
        for (auto it = impl_->entries.begin(); it != impl_->entries.end();)
        {
            if (now >= it->second.expiresAt)
                it = impl_->entries.erase(it);
            else
                ++it;
        }
        impl_->nextCleanup = now + 60 * 1000;
    }

    auto it = impl_->entries.find(key);
    if (it != impl_->entries.end() && now >= it->second.expiresAt)
    {
        impl_->entries.erase(it);
        it = impl_->entries.end();
    }
    if (it == impl_->entries.end())
    {
        if (impl_->entries.size() >= kAdmissionEntriesCap)
            return false;
        Impl::Entry entry;
        entry.expiresAt = now + static_cast<std::int64_t>(seconds) * 1000;
        it = impl_->entries.emplace(key, entry).first;
    }
    if (it->second.count >= maximum)
        return false;
    ++it->second.count;
    return true;
}

// ---------------------------------------------------------------------------
// SiteKeyGuard
// ---------------------------------------------------------------------------

struct SiteKeyGuard::Impl
{
    struct SetEntry
    {
        std::unordered_map<std::string, bool> keys;
        std::int64_t createdAt = 0;
        std::int64_t expiresAt = 0;
    };

    std::mutex mutex;
    bool hasAllowlist = false;
    std::unordered_map<std::string, bool> allowlist;
    int maxPerIP = kDefaultMaxSiteKeysPerIP;
    std::size_t maxTracked = kMaxTrackedSiteKeyIPs;
    std::unordered_map<std::string, SetEntry> seen;
};

SiteKeyGuard::SiteKeyGuard(std::vector<std::string> allowlist, int maxPerIP, int maxTracked)
    : impl_(std::make_unique<Impl>())
{
    impl_->maxPerIP = maxPerIP > 0 ? maxPerIP : kDefaultMaxSiteKeysPerIP;
    impl_->maxTracked = maxTracked > 0 ? static_cast<std::size_t>(maxTracked)
                                       : kMaxTrackedSiteKeyIPs;
    if (!allowlist.empty())
        impl_->hasAllowlist = true;
    for (std::string key : allowlist)
    {
        key = Trim(std::move(key));
        if (!key.empty())
            impl_->allowlist[key] = true;
    }
}

SiteKeyGuard::~SiteKeyGuard() = default;

std::string SiteKeyGuard::Normalize(const std::string& siteKey, const std::string& ip)
{
    const std::string key = siteKey.empty() ? std::string("default") : siteKey;
    if (impl_->hasAllowlist &&
        impl_->allowlist.find(key) == impl_->allowlist.end())
        return " overflow";
    if (ip.empty())
        return key;

    const std::int64_t now = NowMillis();
    std::lock_guard<std::mutex> lock(impl_->mutex);

    auto it = impl_->seen.find(ip);
    if (it != impl_->seen.end() && now >= it->second.expiresAt)
    {
        impl_->seen.erase(it);
        it = impl_->seen.end();
    }
    if (it == impl_->seen.end())
    {
        std::int64_t oldestCreated = std::numeric_limits<std::int64_t>::max();
        auto oldest = impl_->seen.end();
        for (auto scan = impl_->seen.begin(); scan != impl_->seen.end();)
        {
            if (now >= scan->second.expiresAt)
            {
                scan = impl_->seen.erase(scan);
                continue;
            }
            if (scan->second.createdAt < oldestCreated)
            {
                oldestCreated = scan->second.createdAt;
                oldest = scan;
            }
            ++scan;
        }
        while (impl_->seen.size() >= impl_->maxTracked && oldest != impl_->seen.end())
        {
            impl_->seen.erase(oldest);
            // Only one eviction is needed; the loop guards an unchanged limit.
            break;
        }
        Impl::SetEntry entry;
        entry.createdAt = now;
        entry.expiresAt = now + kSiteKeyWindowMs;
        it = impl_->seen.emplace(ip, std::move(entry)).first;
    }

    if (it->second.keys.find(key) != it->second.keys.end())
        return key;
    if (static_cast<int>(it->second.keys.size()) >= impl_->maxPerIP)
        return " overflow";
    it->second.keys[key] = true;
    return key;
}

// ---------------------------------------------------------------------------
// PoWChallengeStore
// ---------------------------------------------------------------------------

struct PoWChallengeStore::Impl
{
    std::mutex mutex;
    std::unordered_map<std::string, PoWChallenge> challenges;
    std::unordered_map<std::string, std::int64_t> usedSolutions;
    AdmissionLimiter issuance;

    void PruneUsedLocked(std::int64_t now)
    {
        for (auto it = usedSolutions.begin(); it != usedSolutions.end();)
        {
            if (now >= it->second)
                it = usedSolutions.erase(it);
            else
                ++it;
        }
    }

    void MarkSolutionLocked(const std::string& solutionKey, std::int64_t now)
    {
        if (usedSolutions.size() >= kUsedSolutionsCap)
        {
            PruneUsedLocked(now);
            while (usedSolutions.size() >= kUsedSolutionsCap)
            {
                auto oldest = usedSolutions.begin();
                for (auto it = usedSolutions.begin(); it != usedSolutions.end(); ++it)
                {
                    if (it->second < oldest->second)
                        oldest = it;
                }
                if (oldest == usedSolutions.end())
                    break;
                usedSolutions.erase(oldest);
            }
        }
        usedSolutions[solutionKey] = now + kUsedSolutionsTtlMs;
    }
};

PoWChallengeStore::PoWChallengeStore() : impl_(std::make_unique<Impl>()) {}
PoWChallengeStore::~PoWChallengeStore() = default;

bool PoWChallengeStore::PutChallenge(const PoWChallenge& challenge, std::string* error)
{
    const std::int64_t now = NowMillis();
    std::lock_guard<std::mutex> lock(impl_->mutex);

    for (auto it = impl_->challenges.begin(); it != impl_->challenges.end();)
    {
        if (now > it->second.expiresAt)
            it = impl_->challenges.erase(it);
        else
            ++it;
    }
    if (impl_->challenges.size() >= kChallengeCap)
    {
        if (error != nullptr)
            *error = "challenge_store_full";
        return false;
    }
    if (!impl_->issuance.Allow(challenge.ip, 128, 300))
    {
        if (error != nullptr)
            *error = "challenge_quota_exceeded";
        return false;
    }
    impl_->challenges[challenge.id] = challenge;
    return true;
}

bool PoWChallengeStore::GetChallenge(const std::string& id, PoWChallenge& out)
{
    std::lock_guard<std::mutex> lock(impl_->mutex);
    auto it = impl_->challenges.find(id);
    if (it == impl_->challenges.end())
        return false;
    out = it->second;
    return true;
}

void PoWChallengeStore::DeleteChallenge(const std::string& id)
{
    std::lock_guard<std::mutex> lock(impl_->mutex);
    impl_->challenges.erase(id);
}

bool PoWChallengeStore::IsSolutionUsed(const std::string& key)
{
    const std::int64_t now = NowMillis();
    std::lock_guard<std::mutex> lock(impl_->mutex);
    impl_->PruneUsedLocked(now);
    return impl_->usedSolutions.find(key) != impl_->usedSolutions.end();
}

bool PoWChallengeStore::MarkSolutionUsed(const std::string& key)
{
    const std::int64_t now = NowMillis();
    std::lock_guard<std::mutex> lock(impl_->mutex);
    impl_->PruneUsedLocked(now);
    if (impl_->usedSolutions.find(key) != impl_->usedSolutions.end())
        return false;
    impl_->MarkSolutionLocked(key, now);
    return true;
}

bool PoWChallengeStore::ClaimChallenge(const std::string& challengeId,
                                       const std::string& solutionKey,
                                       std::string& reason, bool& stateOk)
{
    const std::int64_t now = NowMillis();
    std::lock_guard<std::mutex> lock(impl_->mutex);
    stateOk = true;
    impl_->PruneUsedLocked(now);

    if (impl_->challenges.find(challengeId) == impl_->challenges.end())
    {
        reason = "challenge_not_found";
        return false;
    }
    if (impl_->usedSolutions.find(solutionKey) != impl_->usedSolutions.end())
    {
        reason = "solution_already_used";
        return false;
    }
    impl_->MarkSolutionLocked(solutionKey, now);
    impl_->challenges.erase(challengeId);
    reason.clear();
    return true;
}
}
