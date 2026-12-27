#include "Captcha.h"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <ctime>
#include <iomanip>
#include <optional>
#include <set>
#include <sstream>
#include <string_view>
#include <vector>

namespace Captcha
{
namespace
{
using Json = nlohmann::json;

constexpr long long kTokenTtlSeconds = 300;
constexpr size_t kMaxVerdicts = 2500;

struct Settings
{
    bool enabled = true;
    std::string mode = "checkbox";
    bool protectSignup = true;
    bool protectLogin = true;
    int difficulty = 4;
    int minAgeMs = 1200;
    double threshold = 0.5;
    std::string siteKey = "klyro-web";
    std::string signingSecret;
    std::string verifySecret;
    std::string updatedAt;
};

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

std::int64_t NowMillis()
{
    using namespace std::chrono;
    return duration_cast<milliseconds>(system_clock::now().time_since_epoch()).count();
}

std::int64_t NowSeconds()
{
    return NowMillis() / 1000;
}

std::string IsoFromSeconds(std::int64_t seconds)
{
    const std::time_t value = static_cast<std::time_t>(seconds);
    std::tm utc{};
#ifdef _WIN32
    gmtime_s(&utc, &value);
#else
    gmtime_r(&value, &utc);
#endif
    std::ostringstream result;
    result << std::put_time(&utc, "%Y-%m-%dT%H:%M:%S") << ".000Z";
    return result.str();
}

std::string NowIso()
{
    using namespace std::chrono;
    const auto now = system_clock::now();
    const auto seconds = system_clock::to_time_t(now);
    const auto millis = duration_cast<milliseconds>(now.time_since_epoch()).count() % 1000;
    std::tm utc{};
#ifdef _WIN32
    gmtime_s(&utc, &seconds);
#else
    gmtime_r(&seconds, &utc);
#endif
    std::ostringstream result;
    result << std::put_time(&utc, "%Y-%m-%dT%H:%M:%S") << '.'
           << std::setw(3) << std::setfill('0') << millis << 'Z';
    return result.str();
}

std::string IsoAfterSeconds(long long seconds)
{
    return IsoFromSeconds(NowSeconds() + seconds);
}

double Round4(double value)
{
    return std::round(value * 10000.0) / 10000.0;
}

std::string TrimCopy(std::string value)
{
    return Port::Trim(std::move(value));
}

std::string LowerCopy(std::string value)
{
    return Port::Lower(std::move(value));
}

const char* EnvValue(const char* name)
{
    const char* value = std::getenv(name);
    return value == nullptr ? "" : value;
}

std::vector<std::string> EnvList(const char* name)
{
    std::vector<std::string> items;
    const std::string raw = EnvValue(name);
    size_t start = 0;
    while (start <= raw.size())
    {
        const size_t comma = raw.find(',', start);
        const std::string item = TrimCopy(raw.substr(
            start, comma == std::string::npos ? std::string::npos : comma - start));
        if (!item.empty())
            items.push_back(item);
        if (comma == std::string::npos)
            break;
        start = comma + 1;
    }
    return items;
}

std::string UrlDecode(std::string_view value)
{
    std::string out;
    out.reserve(value.size());
    auto hex = [](unsigned char ch) -> int
    {
        if (ch >= '0' && ch <= '9') return ch - '0';
        if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
        if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
        return -1;
    };
    for (size_t i = 0; i < value.size(); ++i)
    {
        const unsigned char ch = static_cast<unsigned char>(value[i]);
        if (ch == '+')
        {
            out.push_back(' ');
        }
        else if (ch == '%' && i + 2 < value.size())
        {
            const int high = hex(static_cast<unsigned char>(value[i + 1]));
            const int low = hex(static_cast<unsigned char>(value[i + 2]));
            if (high >= 0 && low >= 0)
            {
                out.push_back(static_cast<char>((high << 4) | low));
                i += 2;
            }
            else
            {
                out.push_back(static_cast<char>(ch));
            }
        }
        else
        {
            out.push_back(static_cast<char>(ch));
        }
    }
    return out;
}

std::map<std::string, std::string> ParseForm(const std::string& body)
{
    std::map<std::string, std::string> params;
    size_t start = 0;
    while (start <= body.size())
    {
        const size_t ampersand = body.find('&', start);
        const std::string_view pair = std::string_view(body).substr(
            start, ampersand == std::string::npos ? std::string::npos : ampersand - start);
        if (!pair.empty())
        {
            const size_t equals = pair.find('=');
            const std::string key = UrlDecode(pair.substr(0, equals));
            const std::string value = equals == std::string_view::npos
                ? std::string() : UrlDecode(pair.substr(equals + 1));
            params[key] = value;
        }
        if (ampersand == std::string::npos)
            break;
        start = ampersand + 1;
    }
    return params;
}

// ---------------------------------------------------------------------------
// Settings
// ---------------------------------------------------------------------------

Settings LoadSettings(Database& db)
{
    Settings settings;
    const Json row = db.One(
        "SELECT enabled, mode, protect_signup, protect_login, difficulty, min_age_ms, "
        "threshold, site_key, signing_secret, verify_secret, updated_at "
        "FROM captcha_settings WHERE id = 1");
    if (row.is_null())
    {
        settings.signingSecret = Port::Sha256Hex("klyro-captcha-fallback-signing");
        settings.verifySecret = Port::Sha256Hex("klyro-captcha-fallback-verify");
        return settings;
    }
    // Klyro Captcha is mandatory for every login and signup route. Ignore
    // stored disabled flags from older rows.
    settings.enabled = true;
    settings.mode = row.value("mode", std::string("checkbox")) == "invisible" ? "invisible" : "checkbox";
    settings.protectSignup = true;
    settings.protectLogin = true;
    settings.difficulty = std::clamp(static_cast<int>(row.value("difficulty", 4LL)), 2, 6);
    settings.minAgeMs = std::clamp(static_cast<int>(row.value("min_age_ms", 1200LL)), 0, 15000);
    settings.threshold = std::clamp(row.value("threshold", 0.5), 0.05, 0.95);
    settings.siteKey = row.value("site_key", std::string("klyro-web"));
    settings.signingSecret = row.value("signing_secret", std::string(""));
    settings.verifySecret = row.value("verify_secret", std::string(""));
    settings.updatedAt = row.value("updated_at", std::string(""));
    if (settings.signingSecret.empty())
        settings.signingSecret = Port::Sha256Hex("klyro-captcha-fallback-signing");
    if (settings.verifySecret.empty())
        settings.verifySecret = Port::Sha256Hex("klyro-captcha-fallback-verify");
    return settings;
}

// ---------------------------------------------------------------------------
// Ported engine lifecycle
// ---------------------------------------------------------------------------

std::string EngineSignature(const Settings& settings)
{
    return settings.signingSecret + "|" + std::to_string(settings.difficulty) + "|" +
           std::to_string(settings.minAgeMs) + "|" + std::to_string(settings.threshold);
}

Port::EngineConfig BuildEngineConfig(const Settings& settings)
{
    Port::EngineConfig config;
    config.signingSecret = settings.signingSecret;
    config.baseDifficulty = settings.difficulty;
    config.baseMinAgeMs = settings.minAgeMs;
    config.threshold = settings.threshold;
    config.allowedHostnames = EnvList("KLYRO_CAPTCHA_ALLOWED_HOSTNAMES");
    config.allowedSiteKeys = EnvList("KLYRO_CAPTCHA_SITE_KEYS");
    config.maxSiteKeysPerIp = 8;
    config.experimentalBlocking = false;
    const std::string policy = LowerCopy(TrimCopy(EnvValue("KLYRO_CAPTCHA_EXPERIMENTAL_BLOCKING")));
    if (policy == "stealth-corroboration-v1")
        config.experimentalBlocking = true;
    return config;
}

std::shared_ptr<Port::Engine> EnsureEngine(Database& db, Runtime& runtime)
{
    const Settings settings = LoadSettings(db);
    const std::string signature = EngineSignature(settings);
    std::lock_guard<std::mutex> lock(runtime.mutex);
    if (!runtime.engine || runtime.engineSignature != signature)
    {
        runtime.engine = std::make_shared<Port::Engine>(BuildEngineConfig(settings));
        runtime.engineSignature = signature;
    }
    return runtime.engine;
}

// Admission limits from the ported middleware: 20,000 requests per minute
// globally, 600 per source address, and 60 challenge requests per source.
bool PassAdmission(Runtime& runtime, const std::string& ip, bool challenge)
{
    if (!runtime.admission.Allow("global", 20000, 60))
        return false;
    if (!ip.empty() && !runtime.admission.Allow("source:" + ip, 600, 60))
        return false;
    if (challenge && !runtime.admission.Allow("challenge:" + ip, 60, 60))
        return false;
    return true;
}

// ---------------------------------------------------------------------------
// Verdict storage and reporting
// ---------------------------------------------------------------------------

void PruneVerdicts(Database& db)
{
    db.Execute("DELETE FROM captcha_verdicts WHERE id < "
               "(SELECT COALESCE(MAX(id), 0) - ? FROM captcha_verdicts)",
               static_cast<long long>(kMaxVerdicts));
}

void RecordVerdict(Database& db, const std::string& action, const std::string& mode,
                   double score, bool passed, const std::string& reason,
                   const Json& reasons, const std::string& ipHash)
{
    db.Execute("INSERT INTO captcha_verdicts(action, mode, score, passed, reason, reasons, ip_hash, created_at) "
               "VALUES(?, ?, ?, ?, ?, ?, ?, ?)",
               action, mode, Round4(score), passed ? 1 : 0, reason, reasons.dump(),
               ipHash, NowIso());
    PruneVerdicts(db);
}

Json DetectionsJson(const std::vector<Port::DetectionResult>& detections)
{
    Json result = Json::array();
    for (const Port::DetectionResult& detection : detections)
    {
        Json item = {
            {"category", detection.category},
            {"score", detection.score},
            {"confidence", detection.confidence},
            {"reason", detection.reason},
        };
        if (!detection.evidenceFamily.empty())
            item["evidenceFamily"] = detection.evidenceFamily;
        result.push_back(std::move(item));
    }
    return result;
}

Json ExperimentalJson(const Port::ExperimentalResult& experimental)
{
    Json detections = Json::array();
    for (const Port::ExperimentalDetection& detection : experimental.detections)
        detections.push_back({{"id", detection.id}, {"reason", detection.reason}});
    return {
        {"mode", experimental.mode},
        {"policy", experimental.policy},
        {"score", experimental.score},
        {"wouldBlock", experimental.wouldBlock},
        {"detections", detections},
        {"corroboratingCategories", experimental.corroboratingCategories},
        {"observations", experimental.observations},
    };
}

Json CategoryScoresJson(const std::map<std::string, double>& scores)
{
    Json result = Json::object();
    for (const auto& [category, score] : scores)
        result[category] = score;
    return result;
}

// Reads the payload of a base64url token without verifying it. Only used to
// read the token id for the persistent single-use record after the engine has
// already verified the signature.
Json DecodeTokenPayload(const std::string& token)
{
    std::string trimmed = token;
    while (!trimmed.empty() && trimmed.back() == '=')
        trimmed.pop_back();
    std::string decoded;
    if (!Port::Base64UrlDecode(trimmed, decoded))
        return Json();
    Json payload = Json::parse(decoded, nullptr, false);
    if (payload.is_discarded() || !payload.is_object())
        return Json();
    return payload;
}

bool ClaimPersistentToken(Database& db, const std::string& jti)
{
    const int inserted = db.Execute(
        "INSERT OR IGNORE INTO captcha_used_tokens(token_id, used_at) VALUES(?, ?)",
        jti, NowIso());
    if (inserted == 0)
        return false;
    db.Execute("DELETE FROM captcha_used_tokens WHERE used_at < ?", IsoAfterSeconds(-3600));
    return true;
}

// Checks the persistent single-use record after the engine has verified and
// claimed the token signature. Returns an empty string on success, otherwise a
// failure reason.
std::string ConsumePersistentToken(Database& db, const std::string& token)
{
    const Json payload = DecodeTokenPayload(token);
    if (!payload.is_object() || !payload.contains("jti") || !payload["jti"].is_string() ||
        payload["jti"].get<std::string>().empty())
        return "invalid_token";
    if (!ClaimPersistentToken(db, payload["jti"].get<std::string>()))
        return "token_already_used";
    return "";
}

} // namespace

// ---------------------------------------------------------------------------
// Public: runtime and helpers
// ---------------------------------------------------------------------------

Runtime MakeRuntime()
{
    return Runtime{};
}

std::string Hostname(const std::string& origin, const std::string& referer,
                     const std::string& host)
{
    std::string value = TrimCopy(origin);
    if (value.empty())
        value = TrimCopy(referer);
    if (value.empty())
        value = TrimCopy(host);
    const auto scheme = value.find("://");
    if (scheme != std::string::npos)
        value = value.substr(scheme + 3);
    const auto slash = value.find_first_of("/?#");
    if (slash != std::string::npos)
        value = value.substr(0, slash);
    const auto at = value.rfind('@');
    if (at != std::string::npos)
        value = value.substr(at + 1);
    if (!value.empty() && value.front() == '[')
    {
        const auto end = value.find(']');
        if (end != std::string::npos)
            value = value.substr(0, end + 1);
    }
    else
    {
        const auto colon = value.rfind(':');
        if (colon != std::string::npos && value.find(':') == colon)
            value = value.substr(0, colon);
    }
    return LowerCopy(value);
}

Json PublicConfig(Database& db)
{
    const Settings settings = LoadSettings(db);
    return {
        {"enabled", settings.enabled},
        {"mode", settings.mode},
        {"siteKey", settings.siteKey},
        {"loginEnabled", settings.enabled && settings.protectLogin},
        {"signupEnabled", settings.enabled && settings.protectSignup},
        {"scriptUrl", "/klyro-captcha.js"},
        {"widget", "KlyroCaptcha"},
        {"responseField", "klyro_captcha_token"},
        {"header", "X-Klyro-Captcha-Token"},
    };
}

ApiResult Challenge(Database& db, Runtime& runtime, const std::string& ip,
                    const std::string& siteKey, const std::string& offeredVersions)
{
    const std::string versions = TrimCopy(offeredVersions);
    if (!versions.empty())
    {
        bool supportsV1 = false;
        size_t start = 0;
        while (start <= versions.size())
        {
            const size_t comma = versions.find(',', start);
            const std::string item = TrimCopy(versions.substr(
                start, comma == std::string::npos ? std::string::npos : comma - start));
            if (item == "1")
            {
                supportsV1 = true;
                break;
            }
            if (comma == std::string::npos)
                break;
            start = comma + 1;
        }
        if (!supportsV1)
            return {400, {{"error", "unsupported_protocol_version"}}};
    }

    if (!PassAdmission(runtime, ip, true))
        return {429, {{"error", "rate_limited"}}};

    const Settings settings = LoadSettings(db);
    const auto engine = EnsureEngine(db, runtime);
    std::string key = siteKey.empty() ? settings.siteKey : siteKey;
    key = engine->NormalizeSiteKey(key, ip);

    Port::PoWChallenge challenge;
    std::string error;
    const bool isDatacenter = Port::IsDatacenterIP(ip);
    if (!engine->GeneratePoWChallenge(key, ip, isDatacenter, challenge))
        return {503, {{"error", "state_unavailable"}}};

    return {200, {
        {"protocolVersion", challenge.protocolVersion},
        {"challengeId", challenge.id},
        {"prefix", challenge.prefix},
        {"difficulty", challenge.difficulty},
        {"expiresAt", challenge.expiresAt},
        {"nonce", challenge.nonce},
        {"minAgeMs", challenge.minAgeMs},
        {"sig", challenge.sig},
    }};
}

ApiResult Verify(Database& db, Runtime& runtime, const Json& body,
                 const RequestInfo& request, bool scoreOnly)
{
    if (!body.is_object())
        return {400, {{"error", "Invalid request body"}}};
    if (!PassAdmission(runtime, request.ip, false))
        return {429, {{"error", "rate_limited"}}};

    const Settings settings = LoadSettings(db);
    const auto engine = EnsureEngine(db, runtime);

    const std::string rawSiteKey = body.contains("siteKey") && body["siteKey"].is_string()
        ? body["siteKey"].get<std::string>() : std::string();
    const std::string siteKey = engine->NormalizeSiteKey(
        rawSiteKey.empty() ? settings.siteKey : rawSiteKey, request.ip);

    // resolveCommittedSignals from the ported HTTP layer: when the proof of
    // work committed to a signals hash, only the exact signalsJson bytes count.
    Json signals = Json(nullptr);
    if (body.contains("signals") && body["signals"].is_object())
        signals = body["signals"];
    const std::string signalsJson = body.contains("signalsJson") && body["signalsJson"].is_string()
        ? body["signalsJson"].get<std::string>() : std::string();
    bool commitmentValid = true;
    std::optional<Port::PoWSolution> powSolution;

    if (body.contains("powSolution") && body["powSolution"].is_object())
    {
        const Json& proof = body["powSolution"];
        Port::PoWSolution solution;
        if (proof.contains("challengeId") && proof["challengeId"].is_string())
            solution.challengeId = proof["challengeId"].get<std::string>();
        if (proof.contains("nonce") && proof["nonce"].is_number_integer())
            solution.nonce = proof["nonce"].get<int>();
        if (proof.contains("hash") && proof["hash"].is_string())
            solution.hash = proof["hash"].get<std::string>();
        if (proof.contains("signalsHash") && proof["signalsHash"].is_string())
            solution.signalsHash = proof["signalsHash"].get<std::string>();

        if (!solution.signalsHash.empty())
        {
            commitmentValid = !signalsJson.empty() &&
                              Port::Sha256Hex(signalsJson) == solution.signalsHash;
            if (!signalsJson.empty())
            {
                Json parsed = Json::parse(signalsJson, nullptr, false);
                if (parsed.is_discarded() || !parsed.is_object())
                    return {400, {{"error", "Invalid signals"}}};
                signals = std::move(parsed);
            }
        }
        powSolution = std::move(solution);
    }
    if (!signals.is_object())
        return {400, {{"error", "Invalid signals"}}};

    // Inject the client's PoW timing into signals.temporal.pow, as the ported
    // verify and score handlers do.
    if (body.contains("powTiming") && body["powTiming"].is_object())
    {
        const Json& timing = body["powTiming"];
        Port::PowTiming values;
        if (timing.contains("duration") && timing["duration"].is_number())
            values.duration = timing["duration"].get<double>();
        if (timing.contains("iterations") && timing["iterations"].is_number())
            values.iterations = static_cast<int>(timing["iterations"].get<double>());
        if (timing.contains("difficulty") && timing["difficulty"].is_number())
            values.difficulty = static_cast<int>(timing["difficulty"].get<double>());
        if (!signals.contains("temporal") || !signals["temporal"].is_object())
            signals["temporal"] = Json::object();
        signals["temporal"]["pow"] = {
            {"duration", values.duration},
            {"iterations", values.iterations},
            {"difficulty", values.difficulty},
        };
    }

    // Interaction mode always comes from the endpoint, never from the client.
    if (!signals.contains("serverContext") || !signals["serverContext"].is_object())
        signals["serverContext"] = Json::object();
    signals["serverContext"]["widgetInteraction"] = !scoreOnly;

    Port::TokenBinding binding;
    if (body.contains("action") && body["action"].is_string())
        binding.action = body["action"].get<std::string>();
    if (body.contains("cdata") && body["cdata"].is_string())
        binding.cdata = body["cdata"].get<std::string>();

    const Port::VerificationResult result = engine->VerifyWithHeaders(
        signals, request.ip, siteKey, request.userAgent, request.headers,
        std::string(), std::string(), request.peerTrusted, {},
        binding, commitmentValid, powSolution);

    const std::string action = Port::SanitizeAction(binding.action);
    const std::string cdata = Port::SanitizeCData(binding.cdata);
    const std::string mode = scoreOnly ? "invisible" : "checkbox";
    std::string verdictReason = result.success ? "ok" : result.reason;
    if (verdictReason.empty())
        verdictReason = "score_too_high";

    RecordVerdict(db, action, mode, result.score, result.success, verdictReason,
                  DetectionsJson(result.detections), engine->IpBindingFor(request.ip));

    if (scoreOnly)
    {
        Json response = {
            {"success", result.success},
            {"score", result.score},
            {"experimental", ExperimentalJson(result.experimental)},
            {"token", result.token},
            {"action", action},
            {"cdata", cdata},
            {"recommendation", result.recommendation},
        };
        if (!result.reason.empty())
            response["reason"] = result.reason;
        return {200, response};
    }

    Json response = {
        {"success", result.success},
        {"score", result.score},
        {"experimental", ExperimentalJson(result.experimental)},
        {"timestamp", result.timestamp},
        {"recommendation", result.recommendation},
        {"categoryScores", CategoryScoresJson(result.categoryScores)},
        {"detections", DetectionsJson(result.detections)},
        {"action", action},
        {"cdata", cdata},
        {"hostname", Port::RequestHostname(request.headers)},
        {"mode", mode},
    };
    if (!result.token.empty())
    {
        response["token"] = result.token;
        response["expiresAt"] = (NowSeconds() + kTokenTtlSeconds) * 1000;
    }
    if (!result.reason.empty())
        response["reason"] = result.reason;
    return {200, response};
}

ApiResult TokenVerify(Database& db, Runtime& runtime, const Json& body)
{
    if (!body.is_object())
        return {400, {{"valid", false}, {"reason", "bad_request"}}};
    const Settings settings = LoadSettings(db);
    const std::string secret = body.contains("secret") && body["secret"].is_string()
        ? body["secret"].get<std::string>() : std::string();
    if (secret.empty())
        return {401, {{"valid", false}, {"reason", "missing_secret"}}};
    if (!Port::SecretMatches(secret, settings.verifySecret))
        return {401, {{"valid", false}, {"reason", "invalid_secret"}}};

    const std::string token = body.contains("token") && body["token"].is_string()
        ? body["token"].get<std::string>() : std::string();
    std::string remoteIp;
    if (body.contains("remoteip") && body["remoteip"].is_string())
        remoteIp = body["remoteip"].get<std::string>();
    else if (body.contains("remoteIp") && body["remoteIp"].is_string())
        remoteIp = body["remoteIp"].get<std::string>();

    const auto engine = EnsureEngine(db, runtime);
    Json result = engine->VerifyTokenWithIP(token, remoteIp);
    if (result.value("valid", false))
    {
        const std::string reason = ConsumePersistentToken(db, token);
        if (!reason.empty())
            result = {{"valid", false}, {"reason", reason}};
    }
    return {200, result};
}

ApiResult SiteVerify(Database& db, Runtime& runtime, const std::string& contentType,
                     const std::string& rawBody, bool recaptcha)
{
    auto respond = [recaptcha](Json result) -> ApiResult
    {
        if (!result.is_object())
            result = Json::object();
        if (!result.contains("error-codes") || result["error-codes"].is_null())
            result["error-codes"] = Json::array();
        if (recaptcha)
            result = Port::AsRecaptchaScore(result);
        return {200, result};
    };

    if (rawBody.size() > 64 * 1024)
        return respond(Port::SiteverifyFailure({"bad-request"}));

    std::string mediaType = contentType;
    const auto semicolon = mediaType.find(';');
    if (semicolon != std::string::npos)
        mediaType = mediaType.substr(0, semicolon);
    mediaType = LowerCopy(TrimCopy(mediaType));

    std::map<std::string, std::string> params;
    if (mediaType == "application/json")
    {
        const Json parsed = Json::parse(rawBody, nullptr, false);
        if (parsed.is_discarded() || !parsed.is_object())
            return respond(Port::SiteverifyFailure({"bad-request"}));
        for (const char* key : {"secret", "response", "remoteip", "idempotency_key"})
        {
            if (parsed.contains(key) && parsed[key].is_string())
                params[key] = parsed[key].get<std::string>();
        }
    }
    else
    {
        params = ParseForm(rawBody);
    }
    auto param = [&](const char* key) -> std::string
    {
        const auto it = params.find(key);
        return it == params.end() ? std::string() : it->second;
    };

    const Settings settings = LoadSettings(db);
    const std::string secret = param("secret");
    if (secret.empty())
        return respond(Port::SiteverifyFailure({"missing-input-secret"}));
    if (!Port::SecretMatches(secret, settings.verifySecret))
        return respond(Port::SiteverifyFailure({"invalid-input-secret"}));
    const std::string response = param("response");
    if (response.empty())
        return respond(Port::SiteverifyFailure({"missing-input-response"}));

    const std::string idempotencyKey = param("idempotency_key");
    Json cached;
    if (runtime.idempotency.Get(idempotencyKey, response, cached))
        return respond(cached);

    const auto engine = EnsureEngine(db, runtime);
    Json result = engine->VerifyTokenWithIP(response, param("remoteip"));
    if (result.value("valid", false))
    {
        const std::string reason = ConsumePersistentToken(db, response);
        if (!reason.empty())
            result = {{"valid", false}, {"reason", reason}};
    }

    Json answer;
    if (result.value("valid", false))
    {
        std::int64_t timestampSeconds = 0;
        if (result.contains("timestamp") && result["timestamp"].is_number())
            timestampSeconds = static_cast<std::int64_t>(result["timestamp"].get<double>());
        double score = 0.0;
        if (result.contains("score") && result["score"].is_number())
            score = result["score"].get<double>();
        auto text = [&](const char* key) -> std::string
        {
            return result.contains(key) && result[key].is_string()
                ? result[key].get<std::string>() : std::string();
        };
        answer = Port::SiteverifySuccess(IsoFromSeconds(timestampSeconds), text("hostname"),
                                         text("action"), text("cdata"), score);
    }
    else
    {
        const std::string reason = result.contains("reason") && result["reason"].is_string()
            ? result["reason"].get<std::string>() : std::string();
        answer = Port::SiteverifyFailure(std::vector<std::string>{Port::ReasonToErrorCode(reason)});
    }

    runtime.idempotency.Set(idempotencyKey, response, answer);
    return respond(answer);
}

// ---------------------------------------------------------------------------
// Admin
// ---------------------------------------------------------------------------

ApiResult GetSettings(Database& db)
{
    const Settings settings = LoadSettings(db);
    const Json overall = db.One(
        "SELECT COUNT(*) AS total, COALESCE(SUM(passed), 0) AS passed, "
        "COALESCE(AVG(score), 0) AS avg_score FROM captcha_verdicts");
    const std::int64_t total = overall.value("total", 0LL);
    const std::int64_t passed = overall.value("passed", 0LL);
    const double averageScore = overall.value("avg_score", 0.0);
    const Json last24 = db.One(
        "SELECT COUNT(*) AS total, COALESCE(SUM(passed), 0) AS passed "
        "FROM captcha_verdicts WHERE created_at >= ?", IsoAfterSeconds(-86400));
    const std::int64_t redeemed =
        db.One("SELECT COUNT(*) AS count FROM captcha_used_tokens").value("count", 0LL);

    Json actions = Json::array();
    for (const Json& row : db.Rows(
             "SELECT action, COUNT(*) AS total, COALESCE(SUM(passed), 0) AS passed "
             "FROM captcha_verdicts GROUP BY action ORDER BY total DESC LIMIT 10"))
    {
        actions.push_back({{"action", row.value("action", "")}, {"total", row["total"]},
                           {"passed", row["passed"]}});
    }

    const Json stats = {
        {"total", total},
        {"passed", passed},
        {"failed", total - passed},
        {"passRate", total > 0 ? Round4(static_cast<double>(passed) / static_cast<double>(total)) : 0.0},
        {"avgScore", Round4(averageScore)},
        {"redeemed", redeemed},
        {"last24h", {{"total", last24.value("total", 0LL)}, {"passed", last24.value("passed", 0LL)}}},
        {"verdictPrunedAt", NowIso()},
    };
    const Json setup = {
        {"scriptUrl", "/klyro-captcha.js"},
        {"challengeUrl", "/api/v1/captcha/challenge"},
        {"verifyUrl", "/api/v1/captcha/verify"},
        {"scoreUrl", "/api/v1/captcha/score"},
        {"tokenVerifyUrl", "/api/v1/captcha/token/verify"},
        {"siteverifyUrl", "/api/v1/captcha/siteverify"},
        {"widget", "KlyroCaptcha"},
        {"responseField", "klyro_captcha_token"},
        {"header", "X-Klyro-Captcha-Token"},
        {"verifySecret", settings.verifySecret},
        {"tokenTtlSeconds", kTokenTtlSeconds},
        {"protectedRoutes", Json::array({
            {{"method", "POST"}, {"path", "/api/v1/auth/signup"}, {"action", "signup"},
             {"enabled", true}},
            {{"method", "POST"}, {"path", "/api/v1/auth/web/signup"}, {"action", "signup"},
             {"enabled", true}},
            {{"method", "POST"}, {"path", "/api/v1/auth/login"}, {"action", "login"},
             {"enabled", true}},
            {{"method", "POST"}, {"path", "/api/v1/auth/web/login"}, {"action", "login"},
             {"enabled", true}},
        })},
    };
    const Json verdicts = ListVerdicts(db, 25).body.value("items", Json::array());

    return {200, {
        {"enabled", settings.enabled},
        {"mode", settings.mode},
        {"protectSignup", settings.protectSignup},
        {"protectLogin", settings.protectLogin},
        {"difficulty", settings.difficulty},
        {"minAgeMs", settings.minAgeMs},
        {"threshold", settings.threshold},
        {"siteKey", settings.siteKey},
        {"updatedAt", settings.updatedAt},
        {"setup", setup},
        {"stats", stats},
        {"actions", actions},
        {"verdicts", verdicts},
    }};
}

ApiResult UpdateSettings(Database& db, const Json& body)
{
    if (!body.is_object())
        return {400, {{"error", "Request body must be a JSON object"}}};
    static const std::set<std::string> allowed = {
        "enabled", "mode", "protectSignup", "protectLogin",
        "difficulty", "minAgeMs", "threshold", "siteKey",
    };
    for (auto it = body.begin(); it != body.end(); ++it)
    {
        if (!allowed.count(it.key()))
            return {400, {{"error", "Unknown field: " + it.key()}}};
    }
    Settings settings = LoadSettings(db);
    // Login and signup protection is always on. Accept the legacy fields and
    // keep them true so older admin clients do not break.
    if (body.contains("enabled"))
    {
        if (!body["enabled"].is_boolean())
            return {400, {{"error", "enabled must be a boolean"}}};
        settings.enabled = true;
    }
    if (body.contains("protectSignup"))
    {
        if (!body["protectSignup"].is_boolean())
            return {400, {{"error", "protectSignup must be a boolean"}}};
        settings.protectSignup = true;
    }
    if (body.contains("protectLogin"))
    {
        if (!body["protectLogin"].is_boolean())
            return {400, {{"error", "protectLogin must be a boolean"}}};
        settings.protectLogin = true;
    }
    if (body.contains("mode"))
    {
        if (!body["mode"].is_string() ||
            (body["mode"].get<std::string>() != "checkbox" &&
             body["mode"].get<std::string>() != "invisible"))
            return {400, {{"error", "mode must be checkbox or invisible"}}};
        settings.mode = body["mode"].get<std::string>();
    }
    if (body.contains("difficulty"))
    {
        if (!body["difficulty"].is_number_integer())
            return {400, {{"error", "difficulty must be an integer"}}};
        const auto value = body["difficulty"].get<std::int64_t>();
        if (value < 2 || value > 6)
            return {400, {{"error", "difficulty must be between 2 and 6"}}};
        settings.difficulty = static_cast<int>(value);
    }
    if (body.contains("minAgeMs"))
    {
        if (!body["minAgeMs"].is_number_integer())
            return {400, {{"error", "minAgeMs must be an integer"}}};
        const auto value = body["minAgeMs"].get<std::int64_t>();
        if (value < 0 || value > 15000)
            return {400, {{"error", "minAgeMs must be between 0 and 15000"}}};
        settings.minAgeMs = static_cast<int>(value);
    }
    if (body.contains("threshold"))
    {
        if (!body["threshold"].is_number())
            return {400, {{"error", "threshold must be a number"}}};
        const double value = body["threshold"].get<double>();
        if (!std::isfinite(value) || value < 0.05 || value > 0.95)
            return {400, {{"error", "threshold must be between 0.05 and 0.95"}}};
        settings.threshold = value;
    }
    if (body.contains("siteKey"))
    {
        if (!body["siteKey"].is_string())
            return {400, {{"error", "siteKey must be a string"}}};
        const std::string key = LowerCopy(TrimCopy(body["siteKey"].get<std::string>()));
        if (key.size() < 3 || key.size() > 64)
            return {400, {{"error", "siteKey must be 3-64 characters"}}};
        for (unsigned char ch : key)
        {
            if (!(std::isalnum(ch) || ch == '-' || ch == '_' || ch == '.'))
                return {400, {{"error", "siteKey may only contain letters, numbers, -, _ and ."}}};
        }
        settings.siteKey = key;
    }
    db.Execute(
        "UPDATE captcha_settings SET enabled = ?, mode = ?, protect_signup = ?, protect_login = ?, "
        "difficulty = ?, min_age_ms = ?, threshold = ?, site_key = ?, updated_at = ? WHERE id = 1",
        settings.enabled, settings.mode, settings.protectSignup, settings.protectLogin,
        settings.difficulty, settings.minAgeMs, settings.threshold, settings.siteKey, NowIso());
    return GetSettings(db);
}

ApiResult RotateVerifySecret(Database& db)
{
    const std::string secret = Port::RandomHex(24);
    db.Execute("UPDATE captcha_settings SET verify_secret = ?, updated_at = ? WHERE id = 1",
               secret, NowIso());
    return {200, {{"verifySecret", secret},
                  {"message", "Verification secret rotated. Existing tokens stay valid until they expire."}}};
}

ApiResult ListVerdicts(Database& db, int limit)
{
    limit = std::clamp(limit, 1, 200);
    Json items = Json::array();
    for (const Json& row : db.Rows(
             "SELECT id, action, mode, score, passed, reason, reasons, ip_hash, created_at "
             "FROM captcha_verdicts ORDER BY id DESC LIMIT ?", limit))
    {
        Json reasons = Json::parse(row.value("reasons", std::string("[]")), nullptr, false);
        if (reasons.is_discarded())
            reasons = Json::array();
        std::string ipHash = row.value("ip_hash", std::string(""));
        if (ipHash.size() > 16)
            ipHash = ipHash.substr(0, 16) + "...";
        items.push_back({
            {"id", row["id"]},
            {"action", row["action"]},
            {"mode", row["mode"]},
            {"score", row["score"]},
            {"passed", row.value("passed", 0LL) != 0},
            {"reason", row["reason"]},
            {"reasons", reasons},
            {"ipHash", ipHash},
            {"createdAt", row["created_at"]},
        });
    }
    return {200, {{"items", items}}};
}

// ---------------------------------------------------------------------------
// Web auth
// ---------------------------------------------------------------------------

WebAuthCheck CheckWebAuth(Database& db, Runtime& runtime, const std::string& action,
                          const std::string& token, const std::string& hostname,
                          const std::string& ip)
{
    WebAuthCheck result;
    // Every login and signup route requires a valid proof-of-work token.
    if (token.empty())
    {
        result.ok = false;
        result.failure = {403, {{"error", "captcha_required"},
                                {"message", "Complete the security check and try again."}}};
        return result;
    }

    const auto engine = EnsureEngine(db, runtime);
    const Json verified = engine->VerifyTokenWithIP(token, ip);
    std::string reason;
    if (!verified.value("valid", false))
    {
        reason = verified.contains("reason") && verified["reason"].is_string()
            ? verified["reason"].get<std::string>() : "invalid_token";
    }
    else
    {
        const std::string tokenAction = verified.contains("action") && verified["action"].is_string()
            ? verified["action"].get<std::string>() : std::string();
        const std::string tokenHostname = verified.contains("hostname") && verified["hostname"].is_string()
            ? verified["hostname"].get<std::string>() : std::string();
        if (tokenAction != action)
            reason = "action_mismatch";
        else if (!tokenHostname.empty() && !hostname.empty() && tokenHostname != hostname)
            reason = "hostname_mismatch";
        else
            reason = ConsumePersistentToken(db, token);
    }

    if (!reason.empty())
    {
        result.ok = false;
        result.failure = {403, {{"error", "captcha_failed"},
                                {"message", "Security check failed. Try again."},
                                {"reason", reason}}};
    }
    return result;
}
}
