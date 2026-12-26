#include "CaptchaPort.h"

#include <openssl/evp.h>
#include <openssl/hmac.h>

#include <arpa/inet.h>
#include <netinet/in.h>

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <iterator>
#include <map>
#include <regex>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace Captcha::Port
{
namespace
{
constexpr const char* kCategoryVisionAI = "vision_ai";
constexpr const char* kCategoryHeadless = "headless";
constexpr const char* kCategoryAutomation = "automation";
constexpr const char* kCategoryCDP = "cdp";
constexpr const char* kCategoryBot = "bot";
constexpr const char* kCategoryCaptchaFarm = "captcha_farm";
constexpr const char* kCategoryBehavioral = "behavioral";
constexpr const char* kCategoryFingerprint = "fingerprint";
constexpr const char* kCategoryRateLimit = "rate_limit";
constexpr const char* kCategoryDatacenter = "datacenter";
constexpr const char* kCategoryTorVPN = "tor_vpn";
constexpr const char* kCategoryDeclaredAI = "declared_ai";

constexpr double kDispositiveFloor = 0.9;
constexpr double kCorroborationAgreeAt = 0.4;
constexpr int kCorroborationMinAgree = 2;
constexpr double kCorroborationFloor = 0.6;
constexpr double kCorroborationEpsilon = 1e-9;
constexpr int kDeviceVerificationsPerMinute = 10;
constexpr double kMachineKeyHoldMs = 20.0;
constexpr double kMinKeyHoldSamples = 3.0;

DetectionResult MakeDetection(std::string category, double score, double confidence,
                              std::string reason, Json details = nullptr,
                              bool dispositive = false)
{
    DetectionResult result;
    result.category = std::move(category);
    result.score = score;
    result.confidence = confidence;
    result.reason = std::move(reason);
    result.details = std::move(details);
    result.dispositive = dispositive;
    return result;
}

const Json* GetMap(const Json& object, const char* key)
{
    if (!object.is_object())
        return nullptr;
    const auto it = object.find(key);
    if (it == object.end() || !it->is_object())
        return nullptr;
    return &*it;
}

const Json* GetMap(const Json* object, const char* key)
{
    return object ? GetMap(*object, key) : nullptr;
}

const Json* GetArray(const Json* object, const char* key)
{
    if (!object || !object->is_object())
        return nullptr;
    const auto it = object->find(key);
    if (it == object->end() || !it->is_array())
        return nullptr;
    return &*it;
}

double GetFloat(const Json* object, const char* key, double fallback = 0.0)
{
    if (!object || !object->is_object())
        return fallback;
    const auto it = object->find(key);
    if (it == object->end() || !it->is_number())
        return fallback;
    return it->get<double>();
}

std::string GetString(const Json* object, const char* key)
{
    if (!object || !object->is_object())
        return "";
    const auto it = object->find(key);
    if (it == object->end() || !it->is_string())
        return "";
    return it->get<std::string>();
}

bool GetBool(const Json* object, const char* key)
{
    if (!object || !object->is_object())
        return false;
    const auto it = object->find(key);
    if (it == object->end() || !it->is_boolean())
        return false;
    return it->get<bool>();
}

bool GetBoolValue(const Json* object, const char* key, bool& value)
{
    if (!object || !object->is_object())
        return false;
    const auto it = object->find(key);
    if (it == object->end() || !it->is_boolean())
        return false;
    value = it->get<bool>();
    return true;
}

std::vector<double> GetFloatSlice(const Json* object, const char* key)
{
    std::vector<double> values;
    if (!object || !object->is_object())
        return values;
    const auto it = object->find(key);
    if (it == object->end() || !it->is_array())
        return values;
    for (const auto& item : *it)
    {
        if (item.is_number())
            values.push_back(item.get<double>());
    }
    return values;
}

bool HasHumanMovementMarkers(const Json* behavioral)
{
    const double tremor = GetFloat(behavioral, "microTremorScore", 0.5);
    const double corrections = GetFloat(behavioral, "overshootCorrections");
    const double changes = GetFloat(behavioral, "directionChanges");
    return tremor >= 0.5 && (corrections >= 1 || changes >= 10);
}

bool HasHumanPresence(const Json* behavioral)
{
    return GetFloat(behavioral, "totalPoints") >= 5 ||
           GetFloat(behavioral, "touchEvents") >= 1;
}

bool IsTouchModality(const Json* behavioral)
{
    const double touchEvents = GetFloat(behavioral, "touchEvents");
    if (touchEvents >= 3)
        return true;
    const bool nonMouse = GetBool(behavioral, "pointerHasNonMouseType");
    return (touchEvents >= 1 || GetFloat(behavioral, "touchTotalPoints") >= 1) && nonMouse;
}

bool HasWidgetInteraction(const Json& signals)
{
    const Json* context = GetMap(signals, "serverContext");
    if (!context)
        return true;
    const auto it = context->find("widgetInteraction");
    if (it != context->end() && it->is_boolean())
        return it->get<bool>();
    return true;
}

bool MechanicalKeyHold(const Json& signals, const Json* behavioral)
{
    double n = GetFloat(behavioral, "keyHoldSamples");
    double sum = n * GetFloat(behavioral, "keyHoldAvg");
    const Json* formAnalysis = GetMap(signals, "formAnalysis");
    const Json* textareaKeyboard = GetMap(formAnalysis, "textareaKeyboard");
    if (textareaKeyboard)
    {
        for (const auto& [fieldId, stats] : textareaKeyboard->items())
        {
            (void)fieldId;
            if (!stats.is_object())
                continue;
            for (const double dwell : GetFloatSlice(&stats, "dwellTimes"))
            {
                n += 1;
                sum += dwell;
            }
        }
    }
    return n >= kMinKeyHoldSamples && sum / n < kMachineKeyHoldMs;
}

bool KeyboardOnlyUser(const Json& signals, const Json* behavioral)
{
    if (GetFloat(behavioral, "keyEvents") < 2 || GetFloat(behavioral, "totalPoints") != 0)
        return false;
    return !MechanicalKeyHold(signals, behavioral);
}

std::string WidgetInstance(const Json& signals)
{
    const Json* meta = GetMap(signals, "meta");
    std::string id = GetString(meta, "sessionId");
    if (id.empty())
        id = GetString(meta, "widgetId");
    if (id.size() > 64)
        id.resize(64);
    return id;
}

std::string DeviceFingerprint(const Json& signals)
{
    const Json* env = GetMap(signals, "environmental");
    const Json* automation = GetMap(env, "automationFlags");
    const std::string components =
        GetString(GetMap(env, "canvasHash"), "hash") + "|" +
        GetString(GetMap(env, "webglInfo"), "renderer") + "|" +
        GetString(automation, "platform") + "|" +
        GetString(automation, "hardwareConcurrency");
    return Sha256Hex(components).substr(0, 16);
}

std::vector<std::regex> CompileUaPatterns()
{
    const char* patterns[] = {
        "headless", "phantomjs", "selenium", "webdriver", "puppeteer",
        "playwright", "cypress", "nightwatch", "zombie", "electron",
        "chromium.*headless",
    };
    std::vector<std::regex> compiled;
    for (const char* pattern : patterns)
    {
        try
        {
            compiled.emplace_back(pattern, std::regex_constants::ECMAScript |
                                               std::regex_constants::icase);
        }
        catch (const std::regex_error&)
        {
        }
    }
    return compiled;
}

// ---------------------------------------------------------------------------
// Detectors that live in the scoring engine
// ---------------------------------------------------------------------------

std::vector<DetectionResult> DetectVisionAI(const Json& signals)
{
    std::vector<DetectionResult> results;
    const Json* behavioral = GetMap(signals, "behavioral");
    const Json* temporal = GetMap(signals, "temporal");

    const double totalPoints = GetFloat(behavioral, "totalPoints");
    const double trajectoryLen = GetFloat(behavioral, "trajectoryLength");
    const double approachPts = GetFloat(behavioral, "approachPoints");
    const bool isTouchUser = IsTouchModality(behavioral);
    const bool isKeyboardUser = KeyboardOnlyUser(signals, behavioral);
    const bool isWidget = HasWidgetInteraction(signals);

    if (isWidget && totalPoints < 5 && trajectoryLen < 10 && !isTouchUser && !isKeyboardUser)
    {
        results.push_back(MakeDetection(
            kCategoryVisionAI, 0.9, 0.85,
            "No mouse movement detected before click (AI agent pattern)",
            Json{{"totalPoints", totalPoints}, {"trajectoryLength", trajectoryLen}}));
    }

    if (isWidget && approachPts == 0 && !isTouchUser && !isKeyboardUser)
    {
        results.push_back(MakeDetection(
            kCategoryVisionAI, 0.7, 0.8, "No approach trajectory to target"));
    }

    if (const Json* pow = GetMap(temporal, "pow"))
    {
        const double duration = GetFloat(pow, "duration");
        const double iterations = GetFloat(pow, "iterations");
        if (iterations > 0)
        {
            const double expectedMin = (iterations / 500000.0) * 1000.0;
            const double expectedMax = (iterations / 50000.0) * 1000.0;
            if (duration < expectedMin * 0.5)
            {
                results.push_back(MakeDetection(
                    kCategoryVisionAI, 0.8, 0.7, "PoW completed impossibly fast",
                    Json{{"duration", duration}, {"expected_min", expectedMin}}));
            }
            else if (duration > expectedMax * 10)
            {
                results.push_back(MakeDetection(
                    kCategoryVisionAI, 0.6, 0.5,
                    "PoW timing suggests external processing",
                    Json{{"duration", duration}, {"expected_max", expectedMax}}));
            }
        }
    }

    const double microTremor = GetFloat(behavioral, "microTremorScore", 0.5);
    const bool hasMouseMovement = totalPoints >= 5;
    if (hasMouseMovement && !isTouchUser && !isKeyboardUser && microTremor < 0.15)
    {
        results.push_back(MakeDetection(
            kCategoryVisionAI, 0.7, 0.6, "Mouse movement lacks natural micro-tremor",
            Json{{"microTremorScore", microTremor}}));
    }

    const double approachDirectness = GetFloat(behavioral, "approachDirectness");
    const bool hasApproachPath = approachPts >= 5;
    if (hasApproachPath && !isTouchUser && !isKeyboardUser && approachDirectness > 0.95 &&
        !HasHumanMovementMarkers(behavioral))
    {
        results.push_back(MakeDetection(
            kCategoryVisionAI, 0.5, 0.5, "Mouse path to target is unnaturally direct",
            Json{{"approachDirectness", approachDirectness}}));
    }

    const double explorationRatio = GetFloat(behavioral, "explorationRatio", 0.3);
    const double trajectoryLength = GetFloat(behavioral, "trajectoryLength");
    if (isWidget && explorationRatio < 0.05 && trajectoryLength > 50)
    {
        results.push_back(MakeDetection(
            kCategoryVisionAI, 0.4, 0.4, "No exploratory mouse movement before click",
            Json{{"explorationRatio", explorationRatio}}));
    }

    if (const Json* fcs = GetMap(behavioral, "inputForensics"))
    {
        const double teleports = GetFloat(fcs, "teleportClicks");
        if (teleports >= 1 && !isTouchUser)
        {
            results.push_back(MakeDetection(
                kCategoryVisionAI, 0.7, 0.7,
                "Click injected with no pointer trajectory (" +
                    std::to_string(static_cast<int>(teleports)) + " teleport clicks)",
                Json{{"teleportClicks", teleports}}));
        }
        if (!isKeyboardUser && GetFloat(fcs, "cadenceEvents") >= 12 &&
            GetFloat(fcs, "cadenceSilentGaps") >= 3 &&
            GetFloat(fcs, "cadenceGapCV") > 2.5 &&
            GetFloat(fcs, "cadenceSilentRatio") > 0.6)
        {
            results.push_back(MakeDetection(
                kCategoryVisionAI, 0.6, 0.5,
                "Interaction cadence matches agent act/think loop (bursts + dead air)",
                Json{{"silentGaps", GetFloat(fcs, "cadenceSilentGaps")},
                     {"gapCV", GetFloat(fcs, "cadenceGapCV")}}));
        }
    }

    return results;
}

std::vector<DetectionResult> DetectHeadless(const Json& signals,
                                            const std::string& userAgent,
                                            const std::vector<std::regex>& uaPatterns)
{
    std::vector<DetectionResult> results;
    const Json* env = GetMap(signals, "environmental");
    const Json* headless = GetMap(env, "headlessIndicators");
    const Json* automation = GetMap(env, "automationFlags");

    if (GetBool(env, "webdriver"))
    {
        results.push_back(MakeDetection(
            kCategoryHeadless, 0.95, 0.95,
            "WebDriver detected (navigator.webdriver = true)", nullptr, true));
    }

    if (automation)
    {
        const double plugins = GetFloat(automation, "plugins");
        if (plugins == 0)
        {
            results.push_back(MakeDetection(
                kCategoryHeadless, 0.6, 0.6, "No browser plugins detected"));
        }
        bool languages = true;
        if (GetBoolValue(automation, "languages", languages) && !languages)
        {
            results.push_back(MakeDetection(
                kCategoryHeadless, 0.5, 0.5, "No navigator.languages"));
        }
    }

    if (headless)
    {
        bool hasOuterDimensions = true;
        if (GetBoolValue(headless, "hasOuterDimensions", hasOuterDimensions) &&
            !hasOuterDimensions)
        {
            results.push_back(MakeDetection(
                kCategoryHeadless, 0.7, 0.7, "Window lacks outer dimensions"));
        }
        if (GetBool(headless, "innerEqualsOuter"))
        {
            results.push_back(MakeDetection(
                kCategoryHeadless, 0.4, 0.5,
                "Viewport equals window size (no browser chrome)"));
        }
        if (GetString(headless, "notificationPermission") == "denied")
        {
            results.push_back(MakeDetection(
                kCategoryHeadless, 0.3, 0.4, "Notifications pre-denied"));
        }
    }

    for (const auto& pattern : uaPatterns)
    {
        if (std::regex_search(userAgent, pattern))
        {
            results.push_back(MakeDetection(
                kCategoryHeadless, 0.9, 0.9, "Automation pattern in User-Agent"));
            break;
        }
    }

    if (const Json* webgl = GetMap(env, "webglInfo"))
    {
        const std::string renderer = Lower(GetString(webgl, "renderer"));
        if (renderer.find("swiftshader") != std::string::npos ||
            renderer.find("llvmpipe") != std::string::npos)
        {
            results.push_back(MakeDetection(
                kCategoryHeadless, 0.8, 0.8,
                "Software WebGL renderer detected (SwiftShader/LLVMpipe)"));
        }
    }

    const Json* playwright = GetMap(env, "playwright");
    if (GetBool(playwright, "detected"))
    {
        const std::map<std::string, double> scoreMap = {
            {"playwright_globals", 0.95},
            {"webdriver_deleted", 0.8},
            {"webdriver_configurable", 0.7},
            {"chrome_runtime_missing", 0.6},
        };
        const std::set<std::string> inertSignals = {
            "webdriver_configurable",
            "chrome_runtime_missing",
        };
        if (const Json* sigs = GetArray(playwright, "signals"))
        {
            for (const auto& item : *sigs)
            {
                if (!item.is_string())
                    continue;
                const std::string sig = item.get<std::string>();
                if (inertSignals.count(sig))
                    continue;
                double sigScore = 0.7;
                const auto scoreIt = scoreMap.find(sig);
                if (scoreIt != scoreMap.end())
                    sigScore = scoreIt->second;
                results.push_back(MakeDetection(
                    kCategoryHeadless, sigScore, 0.8,
                    "Playwright artifact detected: " + sig));
            }
        }
    }

    return results;
}

std::vector<DetectionResult> DetectStealthArtifacts(const Json& signals)
{
    std::vector<DetectionResult> results;
    const Json* env = GetMap(signals, "environmental");
    if (!env)
        return results;

    if (const Json* artifacts = GetMap(env, "stealthArtifacts"))
    {
        if (const Json* list = GetArray(artifacts, "signals"))
        {
            for (const auto& item : *list)
            {
                if (item.is_string() && item.get<std::string>() == "tostring_proxied")
                {
                    results.push_back(MakeDetection(
                        kCategoryHeadless, 0.9, 0.85,
                        "Function.prototype.toString is proxied (stealth automation patch)"));
                    break;
                }
            }
        }
    }

    if (GetBool(GetMap(env, "permissionProbe"), "contradiction"))
    {
        results.push_back(MakeDetection(
            kCategoryHeadless, 0.85, 0.85,
            "Notification permission contradicts Permissions API (headless/stealth tell)"));
    }

    if (const Json* worker = GetMap(env, "workerConsistency"))
    {
        if (const Json* list = GetArray(worker, "mismatches"))
        {
            for (const auto& item : *list)
            {
                if (item.is_string() && item.get<std::string>() == "hardwareConcurrency")
                {
                    results.push_back(MakeDetection(
                        kCategoryBot, 0.45, 0.85,
                        "Page and Worker disagree on hardwareConcurrency"));
                    break;
                }
            }
        }
    }

    return results;
}

std::vector<DetectionResult> DetectAutomation(const Json& signals)
{
    std::vector<DetectionResult> results;
    const Json* env = GetMap(signals, "environmental");
    const Json* behavioral = GetMap(signals, "behavioral");

    const double jsTime = GetFloat(GetMap(env, "jsExecutionTime"), "mathOps");
    if (jsTime > 0 && jsTime > 50)
    {
        results.push_back(MakeDetection(
            kCategoryAutomation, 0.3, 0.3, "JS execution unusually slow",
            Json{{"jsExecutionTime", jsTime}}));
    }

    if (const Json* raf = GetMap(env, "rafConsistency"))
    {
        const double variance = GetFloat(raf, "frameTimeVariance");
        if (variance < 0.1)
        {
            results.push_back(MakeDetection(
                kCategoryAutomation, 0.5, 0.4,
                "RequestAnimationFrame timing too consistent"));
        }
    }

    const double eventVariance = GetFloat(behavioral, "eventDeltaVariance");
    const double totalPoints = GetFloat(behavioral, "totalPoints");
    if (eventVariance < 2 && totalPoints > 10)
    {
        results.push_back(MakeDetection(
            kCategoryAutomation, 0.6, 0.6, "Mouse event timing unnaturally consistent",
            Json{{"eventDeltaVariance", eventVariance}}));
    }

    return results;
}

std::vector<DetectionResult> DetectCDP(const Json& signals)
{
    std::vector<DetectionResult> results;
    const Json* env = GetMap(signals, "environmental");
    const Json* behavioral = GetMap(signals, "behavioral");
    const bool isTouchUser = IsTouchModality(behavioral);

    if (const Json* fcs = GetMap(behavioral, "inputForensics"))
    {
        if (!isTouchUser)
        {
            if (GetFloat(fcs, "coalescedSamples") >= 20 &&
                GetFloat(fcs, "coalescedMax") <= 1)
            {
                results.push_back(MakeDetection(
                    kCategoryCDP, 0.8, 0.6,
                    "Pointer moves never coalesced across many samples (synthetic/CDP input)",
                    Json{{"coalescedSamples", GetFloat(fcs, "coalescedSamples")}}));
            }
            if (GetFloat(fcs, "pointerMoveSamples") >= 20 &&
                GetFloat(fcs, "pointerMoveZeroRatio") > 0.9)
            {
                results.push_back(MakeDetection(
                    kCategoryCDP, 0.6, 0.5,
                    "Pointer movement deltas incoherent with position (synthetic input)",
                    Json{{"pointerMoveZeroRatio", GetFloat(fcs, "pointerMoveZeroRatio")}}));
            }
        }
    }

    const Json* cdp = GetMap(env, "cdp");
    if (!GetBool(cdp, "detected"))
        return results;

    const Json* signalList = GetArray(cdp, "signals");
    if (!signalList)
        return results;

    std::vector<std::string> signalStrs;
    for (const auto& item : *signalList)
    {
        if (item.is_string())
            signalStrs.push_back(item.get<std::string>());
    }
    if (signalStrs.empty())
        return results;

    const std::set<std::string> highConfSignals = {
        "chromedriver_cdc",
        "puppeteer_eval",
        "cdp_script_injection",
    };
    bool hasHighConf = false;
    for (const auto& signal : signalStrs)
    {
        if (highConfSignals.count(signal))
        {
            hasHighConf = true;
            break;
        }
    }

    std::string signalsJoined;
    for (std::size_t i = 0; i < signalStrs.size(); ++i)
    {
        if (i > 0)
            signalsJoined += ", ";
        signalsJoined += signalStrs[i];
    }

    if (hasHighConf)
    {
        results.push_back(MakeDetection(
            kCategoryCDP, 0.9, 0.95, "CDP automation detected: " + signalsJoined,
            Json{{"signals", signalStrs}}, true));
    }
    else if (signalStrs.size() >= 2)
    {
        results.push_back(MakeDetection(
            kCategoryCDP, 0.8, 0.85, "Multiple CDP indicators: " + signalsJoined,
            Json{{"signals", signalStrs}}));
    }
    else
    {
        results.push_back(MakeDetection(
            kCategoryCDP, 0.6, 0.7, "CDP indicator: " + signalsJoined,
            Json{{"signals", signalStrs}}));
    }

    return results;
}

std::vector<DetectionResult> DetectBehavioral(const Json& signals)
{
    std::vector<DetectionResult> results;
    const Json* behavioral = GetMap(signals, "behavioral");

    const double totalPoints = GetFloat(behavioral, "totalPoints");
    const double trajectoryLength = GetFloat(behavioral, "trajectoryLength");
    const bool isTouchUser = IsTouchModality(behavioral);
    const bool isKeyboardUser = KeyboardOnlyUser(signals, behavioral);
    const bool isWidget = HasWidgetInteraction(signals);

    if (totalPoints == 0 && !isTouchUser && !isKeyboardUser)
    {
        results.push_back(MakeDetection(
            kCategoryBehavioral, 0.8, 0.9,
            "Zero mouse, touch, or keyboard events recorded"));
    }
    else if (totalPoints < 10 && !isTouchUser && !isKeyboardUser && trajectoryLength < 30)
    {
        results.push_back(MakeDetection(
            kCategoryBehavioral, 0.6, 0.7,
            "Insufficient mouse movement before interaction",
            Json{{"totalPoints", totalPoints}, {"trajectoryLength", trajectoryLength}}));
    }

    const double velocityVariance = GetFloat(behavioral, "velocityVariance");
    if (velocityVariance < 0.02 && trajectoryLength > 50 &&
        !HasHumanMovementMarkers(behavioral))
    {
        results.push_back(MakeDetection(
            kCategoryBehavioral, 0.6, 0.6, "Mouse velocity too consistent",
            Json{{"velocityVariance", velocityVariance}}));
    }

    const double overshoots = GetFloat(behavioral, "overshootCorrections");
    if (isWidget && overshoots == 0 && trajectoryLength > 200 &&
        !HasHumanMovementMarkers(behavioral))
    {
        results.push_back(MakeDetection(
            kCategoryBehavioral, 0.4, 0.4,
            "No overshoot corrections on long trajectory"));
    }

    const double interactionTime = GetFloat(behavioral, "interactionDuration");
    if (interactionTime < 200 && interactionTime > 0)
    {
        results.push_back(MakeDetection(
            kCategoryBehavioral, 0.7, 0.7, "Interaction completed too quickly",
            Json{{"interactionDuration", interactionTime}}));
    }
    else if (isWidget && interactionTime > 60000)
    {
        results.push_back(MakeDetection(
            kCategoryCaptchaFarm, 0.3, 0.3, "Unusually long interaction time"));
    }

    const double eventRate = GetFloat(behavioral, "mouseEventRate");
    if (eventRate > 200)
    {
        results.push_back(MakeDetection(
            kCategoryBehavioral, 0.6, 0.5, "Mouse event rate abnormally high",
            Json{{"mouseEventRate", eventRate}}));
    }
    else if (eventRate > 0 && eventRate < 10 && !HasHumanMovementMarkers(behavioral))
    {
        results.push_back(MakeDetection(
            kCategoryBehavioral, 0.4, 0.4, "Mouse event rate abnormally low"));
    }

    const double straight = GetFloat(behavioral, "straightLineRatio");
    if (straight > 0.8 && trajectoryLength > 100)
    {
        results.push_back(MakeDetection(
            kCategoryBehavioral, 0.5, 0.5, "Mouse movements too straight",
            Json{{"straightLineRatio", straight}}));
    }

    const double dirChanges = GetFloat(behavioral, "directionChanges");
    if (totalPoints > 50 && dirChanges < 3)
    {
        results.push_back(MakeDetection(
            kCategoryBehavioral, 0.4, 0.4,
            "Too few direction changes in mouse movement"));
    }

    return results;
}

std::vector<DetectionResult> DetectTouchAuthenticity(const Json& signals,
                                                     const std::string& userAgent)
{
    std::vector<DetectionResult> results;
    if (!IsMobileUA(userAgent))
        return results;

    const Json* b = GetMap(signals, "behavioral");
    if (!b)
        return results;

    double touchPoints = GetFloat(b, "touchTotalPoints");
    if (touchPoints == 0)
        touchPoints = GetFloat(b, "touchEvents");
    if (touchPoints < 3)
        return results;

    const double forceVariance = GetFloat(b, "touchForceVariance");
    const double radiusVariance = GetFloat(b, "touchRadiusVariance");
    const bool forceAllOne = GetBool(b, "touchForceAllOne");
    const double uniqueIds = GetFloat(b, "touchUniqueIdentifiers");
    const double forceMax = GetFloat(b, "touchForceMax");
    const double radiusMax = GetFloat(b, "touchRadiusMax");

    if (forceVariance == 0 && forceMax > 0 && touchPoints >= 5)
    {
        results.push_back(MakeDetection(
            kCategoryBehavioral, 0.75, 0.85,
            "Touch force is identical across all events (synthetic touch)"));
    }
    if (forceAllOne && touchPoints >= 5)
    {
        results.push_back(MakeDetection(
            kCategoryBehavioral, 0.8, 0.9,
            "All touches report force=1.0 exactly (synthetic pattern)"));
    }
    if (radiusVariance == 0 && radiusMax > 0 && touchPoints >= 5)
    {
        results.push_back(MakeDetection(
            kCategoryBehavioral, 0.7, 0.8,
            "Touch contact radius identical across all events"));
    }
    if (touchPoints >= 5 && uniqueIds == 0)
    {
        results.push_back(MakeDetection(
            kCategoryBehavioral, 0.6, 0.7,
            "Mobile touches lack identifier tracking (synthetic injection)"));
    }

    return results;
}

std::vector<DetectionResult> DetectSensorEntropy(const Json& signals,
                                                 const std::string& userAgent)
{
    std::vector<DetectionResult> results;
    if (!IsMobileUA(userAgent))
        return results;

    const Json* env = GetMap(signals, "environmental");
    const Json* sensor = GetMap(env, "sensor");
    if (!sensor)
        return results;

    const double motionCount = GetFloat(sensor, "motionEventCount");
    const double motionVariance = GetFloat(sensor, "motionAccelVariance");
    const double orientationCount = GetFloat(sensor, "orientationEventCount");
    const double orientationVariance = GetFloat(sensor, "orientationVariance");

    if (motionCount >= 10 && motionVariance < 0.01)
    {
        char buffer[64];
        std::snprintf(buffer, sizeof(buffer), "%.4f", motionVariance);
        results.push_back(MakeDetection(
            kCategoryHeadless, 0.7, 0.8,
            std::string("Motion sensor active but flat (variance=") + buffer +
                ") — likely emulator"));
    }
    if (orientationCount >= 10 && orientationVariance < 0.01)
    {
        results.push_back(MakeDetection(
            kCategoryHeadless, 0.6, 0.7,
            "Orientation sensor active but completely flat — likely emulator"));
    }

    return results;
}

std::vector<DetectionResult> DetectTouchKinematics(const Json& signals)
{
    std::vector<DetectionResult> results;
    const Json* b = GetMap(signals, "behavioral");
    if (!b)
        return results;

    const double touchPoints = GetFloat(b, "touchTotalPoints");
    if (touchPoints < 10)
        return results;

    const double straightLine = GetFloat(b, "touchStraightLineRatio");
    const double tremor = GetFloat(b, "touchMicroTremorScore");
    const double dirChanges = GetFloat(b, "touchDirectionChanges");

    if (straightLine > 0.85 && touchPoints >= 20)
    {
        char buffer[64];
        std::snprintf(buffer, sizeof(buffer), "%.2f", straightLine);
        results.push_back(MakeDetection(
            kCategoryBehavioral, 0.65, 0.75,
            std::string("Touch path too straight (ratio=") + buffer +
                ") — automation pattern"));
    }
    if (tremor < 0.05 && touchPoints >= 30)
    {
        results.push_back(MakeDetection(
            kCategoryBehavioral, 0.55, 0.65,
            "Touch path has no micro-tremor (unnaturally smooth)"));
    }
    if (dirChanges == 0 && touchPoints >= 30)
    {
        results.push_back(MakeDetection(
            kCategoryBehavioral, 0.5, 0.6,
            "Touch path has zero direction changes over long trajectory"));
    }

    return results;
}

std::vector<DetectionResult> DetectCanvasStability(const Json& signals)
{
    const Json* canvas = GetMap(GetMap(signals, "environmental"), "canvasHash");
    bool stable = true;
    if (!GetBoolValue(canvas, "canvasStable", stable) || stable)
        return {};
    return {MakeDetection(
        kCategoryFingerprint, 0.35, 0.4,
        "Canvas readback changed between identical renders",
        Json{{"signal", "canvas_unstable"}})};
}

std::vector<DetectionResult> DetectFingerprint(const Json& signals, const std::string& ip,
                                               const std::string& siteKey,
                                               FingerprintStore& fingerprintStore)
{
    std::vector<DetectionResult> results;
    const Json* env = GetMap(signals, "environmental");
    const std::string fingerprint = DeviceFingerprint(signals);

    fingerprintStore.Record(fingerprint, ip, siteKey);

    const int ipFpCount = fingerprintStore.GetIPFingerprintCount(ip);
    if (ipFpCount > 5)
    {
        results.push_back(MakeDetection(
            kCategoryFingerprint, 0.6, 0.6, "IP has used many different fingerprints",
            Json{{"unique_fingerprints", ipFpCount}}));
    }

    const int fpIpCount = fingerprintStore.GetFingerprintIPCount(fingerprint, siteKey);
    if (fpIpCount > 10)
    {
        results.push_back(MakeDetection(
            kCategoryFingerprint, 0.5, 0.5, "Fingerprint seen from many IPs",
            Json{{"ip_count", fpIpCount}}));
    }

    const Json* canvas = GetMap(env, "canvasHash");
    bool supported = true;
    const bool supportDeclared = GetBoolValue(canvas, "supported", supported);
    if (GetBool(canvas, "error") || (supportDeclared && !supported))
    {
        results.push_back(MakeDetection(
            kCategoryFingerprint, 0.4, 0.4,
            "Canvas fingerprinting blocked or failed"));
    }

    if (GetString(env, "audioHash") == "unsupported")
    {
        results.push_back(MakeDetection(
            kCategoryFingerprint, 0.3, 0.3, "AudioContext not supported"));
    }

    return results;
}

std::vector<DetectionResult> DetectRateAbuse(const std::string& ip,
                                             const std::string& siteKey,
                                             RateLimiter& rateLimiter)
{
    std::vector<DetectionResult> results;
    const std::string key = siteKey + ":" + ip;
    int count = 0;
    const bool exceeded = rateLimiter.Check(key, 60, 10, count);
    if (exceeded)
    {
        results.push_back(MakeDetection(
            kCategoryRateLimit, 0.8, 0.9, "Rate limit exceeded (per-minute)",
            Json{{"count", count}, {"window", 60}}));
    }
    else if (count > 5)
    {
        results.push_back(MakeDetection(
            kCategoryRateLimit, 0.3, 0.5, "High request rate",
            Json{{"count", count}}));
    }
    return results;
}

// ---------------------------------------------------------------------------
// Aggregation
// ---------------------------------------------------------------------------

std::map<std::string, double> NoisyOrByCategory(
    const std::vector<DetectionResult>& detections)
{
    std::map<std::string, double> survives;
    for (const auto& detection : detections)
    {
        if (survives.find(detection.category) == survives.end())
            survives[detection.category] = 1.0;
        const double strength =
            std::max(0.0, std::min(1.0, detection.score * detection.confidence));
        survives[detection.category] *= 1.0 - strength;
    }
    std::map<std::string, double> result;
    for (const auto& [category, value] : survives)
        result[category] = std::min(1.0, 1.0 - value);
    return result;
}

std::map<std::string, double> CalculateCategoryScores(
    const std::vector<DetectionResult>& detections,
    const std::map<std::string, double>& weights)
{
    std::map<std::string, double> result = NoisyOrByCategory(detections);
    for (const auto& [category, weight] : weights)
    {
        (void)weight;
        if (result.find(category) == result.end())
            result[category] = 0.0;
    }
    return result;
}

double CalculateFinalScore(const std::map<std::string, double>& categoryScores,
                           const std::map<std::string, double>& weights)
{
    double total = 0.0;
    for (const auto& [category, weight] : weights)
    {
        const auto it = categoryScores.find(category);
        if (it != categoryScores.end())
            total += it->second * weight;
    }
    return std::min(1.0, total);
}

double ApplyDispositiveFloor(double score, const std::vector<DetectionResult>& detections)
{
    for (const auto& detection : detections)
    {
        if (detection.dispositive)
            return std::max(score, kDispositiveFloor);
    }
    return score;
}

double ApplyCorroborationFloor(double score, const std::vector<DetectionResult>& detections)
{
    std::vector<DetectionResult> corroborating;
    corroborating.reserve(detections.size());
    for (const auto& detection : detections)
    {
        if (!detection.nonCorroborating)
            corroborating.push_back(detection);
    }
    const auto categoryScores = NoisyOrByCategory(corroborating);
    const char* behaviouralCategories[] = {
        kCategoryVisionAI, kCategoryBehavioral, kCategoryAutomation, kCategoryCDP,
    };
    int agreeing = 0;
    for (const char* category : behaviouralCategories)
    {
        const auto it = categoryScores.find(category);
        if (it != categoryScores.end() &&
            it->second >= kCorroborationAgreeAt - kCorroborationEpsilon)
            ++agreeing;
    }
    if (agreeing >= kCorroborationMinAgree)
        return std::max(score, kCorroborationFloor);
    return score;
}

// ---------------------------------------------------------------------------
// Token helpers
// ---------------------------------------------------------------------------

std::string HmacSha256Raw(std::string_view key, std::string_view value)
{
    unsigned char output[EVP_MAX_MD_SIZE];
    unsigned int outputLength = 0;
    HMAC(EVP_sha256(), key.data(), static_cast<int>(key.size()),
         reinterpret_cast<const unsigned char*>(value.data()), value.size(),
         output, &outputLength);
    return std::string(reinterpret_cast<const char*>(output), outputLength);
}

std::string NormalizeIpText(const std::string& value)
{
    in_addr v4{};
    if (inet_pton(AF_INET, value.c_str(), &v4) == 1)
    {
        char buffer[INET_ADDRSTRLEN];
        if (inet_ntop(AF_INET, &v4, buffer, sizeof(buffer)))
            return std::string(buffer);
        return value;
    }
    in6_addr v6{};
    if (inet_pton(AF_INET6, value.c_str(), &v6) == 1)
    {
        if (IN6_IS_ADDR_V4MAPPED(&v6))
        {
            in_addr mapped{};
            std::memcpy(&mapped, &v6.s6_addr[12], 4);
            char buffer[INET_ADDRSTRLEN];
            if (inet_ntop(AF_INET, &mapped, buffer, sizeof(buffer)))
                return std::string(buffer);
            return value;
        }
        char buffer[INET6_ADDRSTRLEN];
        if (inet_ntop(AF_INET6, &v6, buffer, sizeof(buffer)))
            return std::string(buffer);
    }
    return value;
}

bool TokenV2(const Json& data)
{
    const auto it = data.find("v");
    return it != data.end() && it->is_number() && it->get<double>() == 2.0;
}

bool TokenInt64(const Json& value, std::int64_t& out)
{
    if (value.is_number_integer())
    {
        out = value.get<std::int64_t>();
        return true;
    }
    if (value.is_number_unsigned())
    {
        out = static_cast<std::int64_t>(value.get<std::uint64_t>());
        return true;
    }
    if (value.is_number_float())
    {
        const double number = value.get<double>();
        if (!std::isfinite(number) || number != std::trunc(number))
            return false;
        out = static_cast<std::int64_t>(number);
        return true;
    }
    return false;
}

bool TokenString(const Json& data, const char* key, std::string& encoded)
{
    const auto it = data.find(key);
    if (it == data.end() || !it->is_string())
        return false;
    encoded = Base64UrlEncode(it->get<std::string>());
    return true;
}

bool CanonicalTokenPayload(const Json& data, std::string& payload)
{
    if (!TokenV2(data))
    {
        payload = data.dump();
        return true;
    }
    std::int64_t timestamp = 0;
    const auto timestampIt = data.find("timestamp");
    if (timestampIt == data.end() || !TokenInt64(*timestampIt, timestamp))
        return false;

    const auto scoreIt = data.find("score");
    if (scoreIt == data.end() || !scoreIt->is_number())
        return false;
    const double score = scoreIt->get<double>();
    if (!std::isfinite(score))
        return false;

    std::vector<std::string> fields;
    fields.emplace_back("klyro-token-v2");
    std::string encoded;
    for (const char* key : {"site_key", "jti"})
    {
        if (!TokenString(data, key, encoded))
            return false;
        fields.push_back(encoded);
    }
    fields.push_back(std::to_string(timestamp));
    char scoreBuffer[64];
    std::snprintf(scoreBuffer, sizeof(scoreBuffer), "%.3f", score);
    fields.emplace_back(scoreBuffer);
    for (const char* key : {"ip_hash", "hostname", "action", "cdata"})
    {
        if (!TokenString(data, key, encoded))
            return false;
        fields.push_back(encoded);
    }

    payload.clear();
    for (std::size_t i = 0; i < fields.size(); ++i)
    {
        if (i > 0)
            payload += '\n';
        payload += fields[i];
    }
    return true;
}

std::string StringField(const Json& data, const char* key)
{
    const auto it = data.find(key);
    if (it == data.end() || !it->is_string())
        return "";
    return it->get<std::string>();
}

void AppendDetections(std::vector<DetectionResult>& target,
                      std::vector<DetectionResult> additions)
{
    target.insert(target.end(), std::make_move_iterator(additions.begin()),
                  std::make_move_iterator(additions.end()));
}

} // namespace

struct Engine::Impl
{
    EngineConfig config;
    std::string secretKey;
    RateLimiter rateLimiter;
    FingerprintStore fingerprintStore;
    PoWChallengeStore powStore;
    TokenStore tokenStore;
    SuspicionLedger suspicion;
    SiteKeyGuard siteKeys;
    HostnameAllowlist allowedHostnames;
    std::map<std::string, double> weights;
    std::vector<std::regex> uaPatterns;

    explicit Impl(EngineConfig cfg)
        : config(std::move(cfg)),
          secretKey(config.signingSecret),
          siteKeys(config.allowedSiteKeys, config.maxSiteKeysPerIp),
          allowedHostnames(config.allowedHostnames)
    {
        weights = {
            {kCategoryVisionAI, 0.15},
            {kCategoryHeadless, 0.15},
            {kCategoryAutomation, 0.08},
            {kCategoryCDP, 0.12},
            {kCategoryBehavioral, 0.18},
            {kCategoryFingerprint, 0.08},
            {kCategoryRateLimit, 0.01},
            {kCategoryDatacenter, 0.07},
            {kCategoryTorVPN, 0.01},
            {kCategoryBot, 0.13},
            {kCategoryDeclaredAI, 0.02},
        };
        uaPatterns = CompileUaPatterns();
    }
};

Engine::Engine(EngineConfig config)
    : impl_(std::make_unique<Impl>(std::move(config)))
{
}

Engine::~Engine() = default;

const EngineConfig& Engine::Config() const
{
    return impl_->config;
}

VerificationResult Engine::VerifyWithHeaders(
    const Json& signals, const std::string& ip, const std::string& siteKey,
    const std::string& userAgent, const std::map<std::string, std::string>& headers,
    const std::string& ja3Hash, const std::string& nativeJA4, bool peerTrusted,
    const std::vector<DetectionResult>& preDetections, const TokenBinding& binding,
    bool commitmentValid, const std::optional<PoWSolution>& powSolution)
{
    std::vector<DetectionResult> detections;
    detections.reserve(preDetections.size() + 8);
    detections.insert(detections.end(), preDetections.begin(), preDetections.end());
    if (!commitmentValid)
    {
        detections.push_back(MakeDetection(
            kCategoryBot, 0.95, 0.95,
            "Signals tampered after PoW (signalsHash mismatch)"));
    }

    const PoWSolution* pow = powSolution.has_value() ? &powSolution.value() : nullptr;
    bool powSatisfied = false;
    if (pow != nullptr && !pow->challengeId.empty())
    {
        const PoWVerifyResult powResult =
            VerifyPoWSolutionFromIP(*pow, siteKey, ip, pow->signalsHash);
        if (!powResult.valid)
        {
            detections.push_back(MakeDetection(
                kCategoryBot, 0.7, 0.8,
                "PoW verification failed: " + powResult.reason));
        }
        else
        {
            powSatisfied = commitmentValid &&
                           powResult.serverElapsed >=
                               std::max(impl_->config.baseMinAgeMs, powResult.minAgeMs);
        }

        if (powResult.valid && !powResult.nonce.empty())
        {
            const Json* meta = GetMap(signals, "meta");
            const std::string clientNonce = GetString(meta, "challengeNonce");
            if (clientNonce.empty() || clientNonce != powResult.nonce)
            {
                powSatisfied = false;
                detections.push_back(MakeDetection(
                    kCategoryBot, 0.9, 0.9,
                    "Challenge nonce mismatch (signals not bound to challenge)"));
            }
        }

        if (powResult.valid)
        {
            if (powResult.serverElapsed < impl_->config.baseMinAgeMs)
            {
                detections.push_back(MakeDetection(
                    kCategoryBot, 0.8, 0.85,
                    "Challenge solved too fast (" +
                        std::to_string(powResult.serverElapsed) + "ms server-side)"));
            }
            else if (powResult.serverElapsed < powResult.minAgeMs)
            {
                detections.push_back(MakeDetection(
                    kCategoryBot, 0.5, 0.5,
                    "Challenge submitted before the required delay for this source (" +
                        std::to_string(powResult.serverElapsed) + "ms of " +
                        std::to_string(powResult.minAgeMs) + "ms)"));
            }
        }
    }
    else
    {
        detections.push_back(MakeDetection(
            kCategoryBot, 0.9, 0.95, "No PoW solution provided"));
    }

    AppendDetections(detections, DetectVisionAI(signals));
    AppendDetections(detections, DetectHeadless(signals, userAgent, impl_->uaPatterns));
    AppendDetections(detections, DetectStealthArtifacts(signals));
    AppendDetections(detections, DetectAutomation(signals));
    AppendDetections(detections, DetectCDP(signals));
    AppendDetections(detections, DetectBehavioral(signals));
    AppendDetections(detections, DetectInputForensics(signals));
    AppendDetections(detections, DetectTouchAuthenticity(signals, userAgent));
    AppendDetections(detections, DetectSensorEntropy(signals, userAgent));
    AppendDetections(detections, DetectTouchKinematics(signals));
    AppendDetections(detections, DetectCanvasStability(signals));
    AppendDetections(detections,
                     DetectFingerprint(signals, ip, siteKey, impl_->fingerprintStore));
    AppendDetections(detections, DetectRateAbuse(ip, siteKey, impl_->rateLimiter));

    bool deviceRateExceeded = false;
    const std::string instance = WidgetInstance(signals);
    if (!instance.empty())
    {
        const std::string deviceKey = "device:" + siteKey + ":" + ip + ":" +
                                      DeviceFingerprint(signals) + ":" + instance;
        int count = 0;
        if (impl_->rateLimiter.Check(deviceKey, 60, kDeviceVerificationsPerMinute, count))
        {
            deviceRateExceeded = true;
            detections.push_back(MakeDetection(
                kCategoryRateLimit, 0.8, 0.9,
                "Verification rate exceeded for this device (per-minute)",
                Json{{"count", count}, {"window", 60}}));
        }
    }

    AppendDetections(detections, CheckIPReputation(ip));
    AppendDetections(detections, CheckBrowserConsistency(userAgent, signals));
    AppendDetections(detections, CheckDeclaredAIAgent(userAgent, headers));
    AppendDetections(detections, AnalyzeAdvancedSignals(signals, userAgent));
    AppendDetections(detections, AnalyzeHeaders(headers, peerTrusted));

    if (!ja3Hash.empty())
        AppendDetections(detections, CheckJA3Fingerprint(ja3Hash));

    std::string ja4 = nativeJA4;
    if (ja4.empty() && peerTrusted)
    {
        const std::vector<std::string> trusted = GetTrustedJA4HeaderNames();
        if (!trusted.empty())
            ja4 = ReadJA4FromHeaders(headers, trusted);
    }
    if (!ja4.empty())
        AppendDetections(detections, CheckJA4Fingerprint(ja4));

    if (const Json* formAnalysis = GetMap(signals, "formAnalysis"))
    {
        AppendDetections(detections,
                         AnalyzeFormInteraction(*formAnalysis,
                                                HasHumanPresence(GetMap(signals, "behavioral"))));
    }

    detections = AnnotateEvidenceFamilies(detections);

    const std::map<std::string, double> categoryScores =
        CalculateCategoryScores(detections, impl_->weights);
    double finalScore = ApplyDispositiveFloor(
        CalculateFinalScore(categoryScores, impl_->weights), detections);
    finalScore = ApplyCorroborationFloor(finalScore, detections);

    const ExperimentalResult experimental =
        EvaluateExperimental(signals, finalScore, detections,
                             impl_->config.experimentalBlocking, impl_->config.threshold, ja4);
    const bool experimentalBlocked =
        impl_->config.experimentalBlocking && experimental.wouldBlock &&
        finalScore < impl_->config.threshold;

    std::string recommendation;
    if (experimentalBlocked)
        recommendation = "block";
    else if (finalScore < 0.3)
        recommendation = "allow";
    else if (finalScore < 0.6)
        recommendation = "challenge";
    else
        recommendation = "block";

    const std::string hostname = RequestHostname(headers);
    const bool hostnameAllowed = impl_->allowedHostnames.Permits(hostname);

    const bool success = finalScore < impl_->config.threshold && hostnameAllowed &&
                         powSatisfied && !deviceRateExceeded && !experimentalBlocked;

    std::string withheldReason;
    if (deviceRateExceeded)
        withheldReason = "rate_limited";
    else if (!powSatisfied)
        withheldReason = "pow_not_satisfied";
    else if (!hostnameAllowed)
        withheldReason = "hostname_not_allowed";
    else if (experimentalBlocked)
        withheldReason = "experimental_detection";

    std::string token;
    if (success)
    {
        token = GenerateToken(
            ip, siteKey, finalScore,
            TokenBinding{hostname, SanitizeAction(binding.action),
                         SanitizeCData(binding.cdata)});
    }

    impl_->suspicion.Record(siteKey, ip, finalScore);

    VerificationResult result;
    result.success = success;
    result.score = finalScore;
    result.experimental = experimental;
    result.token = token;
    result.timestamp = NowSeconds();
    result.detections = std::move(detections);
    result.categoryScores = categoryScores;
    result.recommendation = recommendation;
    result.reason = withheldReason;
    return result;
}

VerificationResult Engine::Verify(const Json& signals, const std::string& ip,
                                  const std::string& siteKey, const std::string& userAgent)
{
    return VerifyWithHeaders(signals, ip, siteKey, userAgent,
                             std::map<std::string, std::string>{}, "", "", false, {},
                             TokenBinding{}, true, std::nullopt);
}

bool Engine::GeneratePoWChallenge(const std::string& siteKey, const std::string& ip,
                                  bool isDatacenter, PoWChallenge& out)
{
    const std::string id = RandomHex(16);
    const std::string nonce = RandomHex(16);
    const std::int64_t now = NowMillis();
    const std::int64_t expiresAt = now + (5 * 60 * 1000);

    const std::string rateKey = "pow:" + siteKey + ":" + ip;
    int count = 0;
    const bool exceeded = impl_->rateLimiter.Check(rateKey, 60, 20, count);
    const ChallengeCost cost = ComputeChallengeCost(
        impl_->suspicion.Count(siteKey, ip), isDatacenter, count, exceeded,
        impl_->config.baseDifficulty, impl_->config.baseMinAgeMs);

    PoWChallenge challenge;
    challenge.protocolVersion = 1;
    challenge.id = id;
    challenge.siteKey = siteKey;
    challenge.prefix = id + ":" + std::to_string(now) + ":" + std::to_string(cost.difficulty);
    challenge.difficulty = cost.difficulty;
    challenge.timestamp = now;
    challenge.expiresAt = expiresAt;
    challenge.nonce = nonce;
    challenge.minAgeMs = cost.minAgeMs;
    challenge.ip = ip;

    const Json sigData = {
        {"protocolVersion", challenge.protocolVersion},
        {"id", challenge.id},
        {"siteKey", challenge.siteKey},
        {"timestamp", challenge.timestamp},
        {"expiresAt", challenge.expiresAt},
        {"difficulty", challenge.difficulty},
        {"prefix", challenge.prefix},
        {"minAgeMs", challenge.minAgeMs},
    };
    challenge.sig = HmacSha256Hex(impl_->secretKey, sigData.dump());

    if (!impl_->powStore.PutChallenge(challenge))
        return false;

    out = std::move(challenge);
    return true;
}

PoWVerifyResult Engine::VerifyPoWSolution(const PoWSolution& solution,
                                          const std::string& siteKey,
                                          const std::string& signalsHash)
{
    return VerifyPoWSolutionFromIP(solution, siteKey, "", signalsHash);
}

PoWVerifyResult Engine::VerifyPoWSolutionFromIP(const PoWSolution& solution,
                                                const std::string& siteKey,
                                                const std::string& ip,
                                                const std::string& signalsHash)
{
    if (solution.challengeId.empty())
        return PoWVerifyResult{false, "no_solution", 0, 0, "", 0};

    PoWChallenge challenge;
    if (!impl_->powStore.GetChallenge(solution.challengeId, challenge))
        return PoWVerifyResult{false, "challenge_not_found", 0, 0, "", 0};

    const std::int64_t now = NowMillis();
    if (now > challenge.expiresAt)
    {
        impl_->powStore.DeleteChallenge(solution.challengeId);
        return PoWVerifyResult{false, "challenge_expired", 0, 0, "", 0};
    }

    if (challenge.siteKey != siteKey)
        return PoWVerifyResult{false, "site_key_mismatch", 0, 0, "", 0};

    if (!ip.empty() && NetworkIdentity(challenge.ip) != NetworkIdentity(ip))
        return PoWVerifyResult{false, "challenge_network_mismatch", 0, 0, "", 0};

    const std::string solutionKey =
        solution.challengeId + ":" + std::to_string(solution.nonce);
    if (impl_->powStore.IsSolutionUsed(solutionKey))
        return PoWVerifyResult{false, "solution_already_used", 0, 0, "", 0};

    std::string input = challenge.prefix + ":";
    if (!signalsHash.empty())
        input += signalsHash + ":";
    input += std::to_string(solution.nonce);
    const std::string expectedHash = Sha256Hex(input);
    if (solution.hash != expectedHash)
        return PoWVerifyResult{false, "invalid_hash", 0, 0, "", 0};

    const std::string target(static_cast<std::size_t>(challenge.difficulty), '0');
    if (solution.hash.rfind(target, 0) != 0)
        return PoWVerifyResult{false, "insufficient_difficulty", 0, 0, "", 0};

    std::string claimReason;
    bool stateOk = true;
    if (!impl_->powStore.ClaimChallenge(solution.challengeId, solutionKey, claimReason,
                                        stateOk))
    {
        if (!stateOk)
            return PoWVerifyResult{false, "state_unavailable", 0, 0, "", 0};
        return PoWVerifyResult{false, claimReason, 0, 0, "", 0};
    }

    const std::int64_t serverElapsed = now - challenge.timestamp;
    std::int64_t minAge = challenge.minAgeMs;
    if (minAge <= 0)
        minAge = impl_->config.baseMinAgeMs;

    PoWVerifyResult result;
    result.valid = true;
    result.difficulty = challenge.difficulty;
    result.serverElapsed = serverElapsed;
    result.nonce = challenge.nonce;
    result.minAgeMs = minAge;
    return result;
}

Json Engine::VerifyToken(const std::string& token)
{
    return VerifyTokenWithIP(token, "");
}

Json Engine::VerifyTokenWithIP(const std::string& token, const std::string& ip)
{
    auto invalid = [](const char* reason) {
        return Json{{"valid", false}, {"reason", reason}};
    };

    std::string trimmed = token;
    while (!trimmed.empty() && trimmed.back() == '=')
        trimmed.pop_back();
    std::string decoded;
    if (!Base64UrlDecode(trimmed, decoded))
        return invalid("invalid_encoding");

    Json parsed;
    try
    {
        parsed = Json::parse(decoded);
    }
    catch (const Json::exception&)
    {
        return invalid("invalid_json");
    }
    if (!parsed.is_object())
        return invalid("invalid_json");
    Json data = std::move(parsed);

    const auto timestampIt = data.find("timestamp");
    if (timestampIt == data.end() || !timestampIt->is_number())
        return invalid("expired");
    if (NowSeconds() - static_cast<std::int64_t>(timestampIt->get<double>()) > 300)
        return invalid("expired");

    const auto sigIt = data.find("sig");
    if (sigIt == data.end() || !sigIt->is_string())
        return invalid("missing_signature");
    const std::string sig = sigIt->get<std::string>();
    data.erase("sig");

    std::string payload;
    if (!CanonicalTokenPayload(data, payload))
        return invalid("invalid_token");
    const std::string expectedSig = HmacSha256Hex(impl_->secretKey, payload);
    if (!ConstantTimeEquals(sig, expectedSig))
        return invalid("invalid_signature");

    if (!ip.empty())
    {
        const std::string ipHash = StringField(data, "ip_hash");
        if (ipHash != IpBindingFor(ip))
            return invalid("ip_mismatch");
    }

    switch (impl_->tokenStore.Claim(sig))
    {
    case TokenStore::ClaimResult::AlreadyUsed:
        return invalid("token_already_used");
    case TokenStore::ClaimResult::Full:
        return invalid("state_unavailable");
    case TokenStore::ClaimResult::Claimed:
        break;
    }

    Json result = Json::object();
    result["valid"] = true;
    result["site_key"] = data.contains("site_key") ? data["site_key"] : Json(nullptr);
    result["timestamp"] = *timestampIt;
    result["score"] = data.contains("score") ? data["score"] : Json(nullptr);
    result["ip_hash"] = data.contains("ip_hash") ? data["ip_hash"] : Json(nullptr);
    result["hostname"] = StringField(data, "hostname");
    result["action"] = StringField(data, "action");
    result["cdata"] = StringField(data, "cdata");
    return result;
}

std::string Engine::GenerateToken(const std::string& ip, const std::string& siteKey,
                                  double score, const TokenBinding& binding)
{
    Json data = {
        {"v", 2},
        {"site_key", siteKey},
        {"jti", RandomHex(16)},
        {"timestamp", NowSeconds()},
        {"score", std::round(score * 1000.0) / 1000.0},
        {"ip_hash", IpBindingFor(ip)},
        {"hostname", binding.hostname},
        {"action", binding.action},
        {"cdata", binding.cdata},
    };

    std::string payload;
    if (!CanonicalTokenPayload(data, payload))
        return "";
    data["sig"] = HmacSha256Hex(impl_->secretKey, payload);
    return Base64UrlEncode(data.dump());
}

std::string Engine::NormalizeSiteKey(const std::string& siteKey, const std::string& ip)
{
    return impl_->siteKeys.Normalize(siteKey, ip);
}

std::string Engine::IpBindingFor(const std::string& ip) const
{
    const std::string normalized = NormalizeIpText(ip);
    const std::string derived = HmacSha256Raw(impl_->secretKey, "klyro:ip-binding:v2");
    const std::string mac = HmacSha256Raw(derived, normalized);
    return HexEncode(mac);
}

ChallengeCost Engine::ChallengeCostFor(int strongHits, bool isDatacenter,
                                       int requestCount, bool rateExceeded) const
{
    return ComputeChallengeCost(strongHits, isDatacenter, requestCount, rateExceeded,
                                impl_->config.baseDifficulty, impl_->config.baseMinAgeMs);
}
} // namespace Captcha::Port
