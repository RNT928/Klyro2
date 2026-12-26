#pragma once

#include <nlohmann/json.hpp>

#include <cstdint>
#include <initializer_list>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

// C++ port of the Klyro Captcha engine.
//
// The engine is split into four translation units:
//   CaptchaState.cpp       - stores, limits, site keys, cost, IP helpers
//   CaptchaObservation.cpp - evidence families, experimental observations,
//                            siteverify helpers, hostname allowlist
//   CaptchaDetection.cpp   - browser/header/network detectors and input
//                            forensics
//   CaptchaEngine.cpp      - verification pipeline, proof of work, tokens,
//                            scoring aggregation
//
// All public names live in Captcha::Port.
namespace Captcha::Port
{
using Json = nlohmann::json;

struct ChallengeCost
{
    int difficulty = 4;
    std::int64_t minAgeMs = 1500;
};

struct DetectionResult
{
    std::string category;
    double score = 0.0;
    double confidence = 0.0;
    std::string reason;
    Json details = nullptr;
    std::string evidenceFamily;
    bool dispositive = false;
    bool nonCorroborating = false;
};

struct ExperimentalDetection
{
    std::string id;
    std::string reason;
};

struct ExperimentalResult
{
    std::string mode = "observe";
    std::string policy = "stealth-corroboration-v1";
    double score = 0.0;
    bool wouldBlock = false;
    std::vector<ExperimentalDetection> detections;
    std::vector<std::string> corroboratingCategories;
    Json observations = Json::object();
};

struct TokenBinding
{
    std::string hostname;
    std::string action;
    std::string cdata;
};

struct PoWSolution
{
    std::string challengeId;
    int nonce = 0;
    std::string hash;
    std::string signalsHash;
};

struct PowTiming
{
    double duration = 0.0;
    int iterations = 0;
    int difficulty = 0;
};

struct PoWChallenge
{
    int protocolVersion = 1;
    std::string id;
    std::string siteKey;
    std::string prefix;
    int difficulty = 0;
    std::int64_t timestamp = 0;
    std::int64_t expiresAt = 0;
    std::string nonce;
    std::string sig;
    std::int64_t minAgeMs = 0;
    std::string ip;
};

struct PoWVerifyResult
{
    bool valid = false;
    std::string reason;
    int difficulty = 0;
    std::int64_t serverElapsed = 0;
    std::string nonce;
    std::int64_t minAgeMs = 0;
};

struct VerificationResult
{
    bool success = false;
    double score = 0.0;
    ExperimentalResult experimental;
    std::string token;
    std::int64_t timestamp = 0;
    std::vector<DetectionResult> detections;
    std::map<std::string, double> categoryScores;
    std::string recommendation;
    std::string reason;
};

struct EngineConfig
{
    std::string signingSecret;
    int baseDifficulty = 4;
    std::int64_t baseMinAgeMs = 1500;
    double threshold = 0.5;
    std::vector<std::string> allowedHostnames;
    std::vector<std::string> allowedSiteKeys;
    int maxSiteKeysPerIp = 8;
    bool experimentalBlocking = false;
};

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------
std::string Sha256Hex(std::string_view value);
std::string HmacSha256Hex(std::string_view key, std::string_view value);
std::string HexEncode(std::string_view bytes);
std::string Base64UrlEncode(std::string_view input);
bool Base64UrlDecode(std::string_view input, std::string& output);
std::string RandomHex(std::size_t bytes);
std::string Lower(std::string value);
std::string Trim(std::string value);
std::int64_t NowMillis();
std::int64_t NowSeconds();
bool ConstantTimeEquals(std::string_view left, std::string_view right);

// Coarse network identity used for challenge binding: IPv4 /24, IPv6 /56.
std::string NetworkIdentity(const std::string& value);

// ---------------------------------------------------------------------------
// Stores and limits (CaptchaState.cpp)
// ---------------------------------------------------------------------------
ChallengeCost ComputeChallengeCost(int strongHits, bool isDatacenter, int requestCount,
                                   bool rateExceeded, int baseDifficulty = 4,
                                   std::int64_t baseMinAgeMs = 1500);

class SuspicionLedger
{
public:
    SuspicionLedger();
    ~SuspicionLedger();
    SuspicionLedger(const SuspicionLedger&) = delete;
    SuspicionLedger& operator=(const SuspicionLedger&) = delete;

    void Record(const std::string& siteKey, const std::string& ip, double score);
    int Count(const std::string& siteKey, const std::string& ip);

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

class RateLimiter
{
public:
    RateLimiter();
    ~RateLimiter();
    RateLimiter(const RateLimiter&) = delete;
    RateLimiter& operator=(const RateLimiter&) = delete;

    // Returns true when the limit is already reached (the request is refused).
    // count is the existing count on refusal, or the new count after adding.
    bool Check(const std::string& key, std::int64_t windowSeconds, int maxRequests,
               int& count);

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

class FingerprintStore
{
public:
    FingerprintStore();
    ~FingerprintStore();
    FingerprintStore(const FingerprintStore&) = delete;
    FingerprintStore& operator=(const FingerprintStore&) = delete;

    void Record(const std::string& fingerprint, const std::string& ip,
                const std::string& siteKey);
    int GetIPFingerprintCount(const std::string& ip);
    int GetFingerprintIPCount(const std::string& fingerprint, const std::string& siteKey);

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

class TokenStore
{
public:
    enum class ClaimResult
    {
        Claimed,
        AlreadyUsed,
        Full,
    };

    TokenStore();
    ~TokenStore();
    TokenStore(const TokenStore&) = delete;
    TokenStore& operator=(const TokenStore&) = delete;

    bool IsUsed(const std::string& sig);
    ClaimResult Claim(const std::string& sig);

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

class AdmissionLimiter
{
public:
    AdmissionLimiter();
    ~AdmissionLimiter();
    AdmissionLimiter(const AdmissionLimiter&) = delete;
    AdmissionLimiter& operator=(const AdmissionLimiter&) = delete;

    bool Allow(const std::string& key, int maximum, int seconds);

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

class SiteKeyGuard
{
public:
    SiteKeyGuard(std::vector<std::string> allowlist, int maxPerIP, int maxTracked = 50000);
    ~SiteKeyGuard();
    SiteKeyGuard(const SiteKeyGuard&) = delete;
    SiteKeyGuard& operator=(const SiteKeyGuard&) = delete;

    std::string Normalize(const std::string& siteKey, const std::string& ip);

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

class PoWChallengeStore
{
public:
    PoWChallengeStore();
    ~PoWChallengeStore();
    PoWChallengeStore(const PoWChallengeStore&) = delete;
    PoWChallengeStore& operator=(const PoWChallengeStore&) = delete;

    // Stores a challenge and enforces the global cap and the per-source issuance
    // quota (128 per 5 minutes). Returns false with a short error code.
    bool PutChallenge(const PoWChallenge& challenge, std::string* error = nullptr);
    // Returns false when no challenge exists for the id.
    bool GetChallenge(const std::string& id, PoWChallenge& out);
    void DeleteChallenge(const std::string& id);
    bool IsSolutionUsed(const std::string& key);
    bool MarkSolutionUsed(const std::string& key);
    // Atomically consumes a challenge and records the solution. reason is set
    // to "challenge_not_found" or "solution_already_used" on refusal. stateOk is
    // false only for an internal state failure.
    bool ClaimChallenge(const std::string& challengeId, const std::string& solutionKey,
                        std::string& reason, bool& stateOk);

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

// ---------------------------------------------------------------------------
// Observation and siteverify helpers (CaptchaObservation.cpp)
// ---------------------------------------------------------------------------
std::vector<DetectionResult> AnnotateEvidenceFamilies(
    const std::vector<DetectionResult>& detections);

ExperimentalResult EvaluateExperimental(const Json& signals, double productionScore,
                                        const std::vector<DetectionResult>& detections,
                                        bool blocking, double threshold = 0.5,
                                        const std::string& ja4 = "");

std::string SanitizeAction(const std::string& value);
std::string SanitizeCData(const std::string& value);
bool SecretMatches(const std::string& provided, const std::string& expected);
std::string HostFromURL(const std::string& value);
std::string RequestHostname(const std::map<std::string, std::string>& headers);
std::string ReasonToErrorCode(const std::string& reason);
Json SiteverifyFailure(std::initializer_list<const char*> codes);
Json SiteverifyFailure(const std::vector<std::string>& codes);
Json SiteverifySuccess(const std::string& challengeTs, const std::string& hostname,
                       const std::string& action, const std::string& cdata, double score);
Json AsRecaptchaScore(const Json& response);

class HostnameAllowlist
{
public:
    explicit HostnameAllowlist(std::vector<std::string> hostnames);
    ~HostnameAllowlist();
    HostnameAllowlist(const HostnameAllowlist&) = delete;
    HostnameAllowlist& operator=(const HostnameAllowlist&) = delete;

    bool Enabled() const;
    bool Permits(const std::string& hostname) const;
    std::string Describe() const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

class IdempotencyStore
{
public:
    IdempotencyStore();
    ~IdempotencyStore();
    IdempotencyStore(const IdempotencyStore&) = delete;
    IdempotencyStore& operator=(const IdempotencyStore&) = delete;

    bool Get(const std::string& idempotencyKey, const std::string& token, Json& out);
    void Set(const std::string& idempotencyKey, const std::string& token,
             const Json& response);

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

// ---------------------------------------------------------------------------
// Detectors (CaptchaDetection.cpp)
// ---------------------------------------------------------------------------
bool IsDatacenterIP(const std::string& ip);
bool IsMobileUA(const std::string& userAgent);

std::vector<DetectionResult> CheckDeclaredAIAgent(
    const std::string& userAgent, const std::map<std::string, std::string>& headers);
std::vector<DetectionResult> AnalyzeAdvancedSignals(const Json& signals,
                                                    const std::string& userAgent);
std::vector<DetectionResult> CheckIPReputation(const std::string& ip);
std::vector<DetectionResult> AnalyzeHeaders(
    const std::map<std::string, std::string>& headers, bool peerTrusted);
std::vector<DetectionResult> CheckBrowserConsistency(const std::string& userAgent,
                                                     const Json& signals);
std::vector<DetectionResult> CheckJA3Fingerprint(const std::string& ja3Hash);
std::vector<DetectionResult> CheckJA4Fingerprint(const std::string& ja4);
std::vector<std::string> GetTrustedJA4HeaderNames();
std::string ReadJA4FromHeaders(const std::map<std::string, std::string>& headers,
                               const std::vector<std::string>& trusted);
std::vector<DetectionResult> DetectInputForensics(const Json& signals);
std::vector<DetectionResult> AnalyzeFormInteraction(const Json& formAnalysis,
                                                    bool humanPresent);

// ---------------------------------------------------------------------------
// Engine (CaptchaEngine.cpp)
// ---------------------------------------------------------------------------
class Engine
{
public:
    explicit Engine(EngineConfig config);
    ~Engine();
    Engine(const Engine&) = delete;
    Engine& operator=(const Engine&) = delete;

    const EngineConfig& Config() const;

    VerificationResult VerifyWithHeaders(
        const Json& signals, const std::string& ip, const std::string& siteKey,
        const std::string& userAgent, const std::map<std::string, std::string>& headers,
        const std::string& ja3Hash, const std::string& nativeJA4, bool peerTrusted,
        const std::vector<DetectionResult>& preDetections, const TokenBinding& binding,
        bool commitmentValid, const std::optional<PoWSolution>& powSolution);

    VerificationResult Verify(const Json& signals, const std::string& ip,
                              const std::string& siteKey, const std::string& userAgent);

    // Returns false when the challenge store refuses the challenge (full/quota).
    bool GeneratePoWChallenge(const std::string& siteKey, const std::string& ip,
                              bool isDatacenter, PoWChallenge& out);

    PoWVerifyResult VerifyPoWSolutionFromIP(const PoWSolution& solution,
                                            const std::string& siteKey,
                                            const std::string& ip,
                                            const std::string& signalsHash = "");
    PoWVerifyResult VerifyPoWSolution(const PoWSolution& solution,
                                      const std::string& siteKey,
                                      const std::string& signalsHash = "");

    Json VerifyTokenWithIP(const std::string& token, const std::string& ip);
    Json VerifyToken(const std::string& token);
    std::string GenerateToken(const std::string& ip, const std::string& siteKey,
                              double score, const TokenBinding& binding);

    std::string NormalizeSiteKey(const std::string& siteKey, const std::string& ip);
    std::string IpBindingFor(const std::string& ip) const;
    ChallengeCost ChallengeCostFor(int strongHits, bool isDatacenter, int requestCount,
                                   bool rateExceeded) const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};
}
