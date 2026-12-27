#pragma once

#include "CaptchaPort.h"
#include "Database.h"

#include <nlohmann/json.hpp>

#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <string>

namespace Captcha
{
struct ApiResult
{
    int status = 200;
    nlohmann::json body;
};

struct RequestInfo
{
    std::string ip;
    std::string userAgent;
    std::string hostname;
    std::map<std::string, std::string> headers;
    bool peerTrusted = true;
};

struct Runtime
{
    std::mutex mutex;
    std::shared_ptr<Port::Engine> engine;
    std::string engineSignature;
    Port::AdmissionLimiter admission;
    Port::IdempotencyStore idempotency;
};

Runtime MakeRuntime();

std::string Hostname(const std::string& origin, const std::string& referer,
                     const std::string& host);

nlohmann::json PublicConfig(Database& db);
ApiResult Challenge(Database& db, Runtime& runtime, const std::string& ip,
                    const std::string& siteKey, const std::string& offeredVersions = "");
ApiResult Verify(Database& db, Runtime& runtime, const nlohmann::json& body,
                 const RequestInfo& request, bool scoreOnly);
ApiResult TokenVerify(Database& db, Runtime& runtime, const nlohmann::json& body);
ApiResult SiteVerify(Database& db, Runtime& runtime, const std::string& contentType,
                     const std::string& rawBody, bool recaptcha = false);

ApiResult GetSettings(Database& db);
ApiResult UpdateSettings(Database& db, const nlohmann::json& body);
ApiResult RotateVerifySecret(Database& db);
ApiResult ListVerdicts(Database& db, int limit);

struct WebAuthCheck
{
    bool ok = true;
    ApiResult failure;
};

WebAuthCheck CheckWebAuth(Database& db, Runtime& runtime, const std::string& action,
                          const std::string& token, const std::string& hostname,
                          const std::string& ip);
}
