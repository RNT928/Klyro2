#include "CaptchaPort.h"

#include <arpa/inet.h>

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <optional>
#include <regex>
#include <string>
#include <utility>
#include <vector>

namespace Captcha::Port
{
namespace
{
// ---------------------------------------------------------------------------
// JSON access helpers. These follow the original accessor rules: floats only
// come from JSON numbers, strings only from strings, and bools only from bools.
// ---------------------------------------------------------------------------
const Json* MapAt(const Json* object, const char* key)
{
    if (object == nullptr || !object->is_object())
        return nullptr;
    const auto it = object->find(key);
    if (it == object->end() || !it->is_object())
        return nullptr;
    return &(*it);
}

const Json* MapAt(const Json& object, const char* key) { return MapAt(&object, key); }

double FloatAt(const Json* object, const char* key, double fallback = 0.0)
{
    if (object == nullptr || !object->is_object())
        return fallback;
    const auto it = object->find(key);
    if (it == object->end() || !it->is_number())
        return fallback;
    return it->get<double>();
}

double FloatAt(const Json& object, const char* key, double fallback = 0.0)
{
    return FloatAt(&object, key, fallback);
}

std::string StringAt(const Json* object, const char* key)
{
    if (object == nullptr || !object->is_object())
        return "";
    const auto it = object->find(key);
    if (it == object->end() || !it->is_string())
        return "";
    return it->get<std::string>();
}

std::string StringAt(const Json& object, const char* key) { return StringAt(&object, key); }

bool BoolAt(const Json* object, const char* key)
{
    if (object == nullptr || !object->is_object())
        return false;
    const auto it = object->find(key);
    if (it == object->end() || !it->is_boolean())
        return false;
    return it->get<bool>();
}

bool BoolAt(const Json& object, const char* key) { return BoolAt(&object, key); }

std::optional<double> NumberAt(const Json* object, const char* key)
{
    if (object == nullptr || !object->is_object())
        return std::nullopt;
    const auto it = object->find(key);
    if (it == object->end() || !it->is_number())
        return std::nullopt;
    return it->get<double>();
}

std::vector<double> FloatSliceAt(const Json* object, const char* key)
{
    std::vector<double> result;
    if (object == nullptr || !object->is_object())
        return result;
    const auto it = object->find(key);
    if (it == object->end() || !it->is_array())
        return result;
    for (const auto& value : *it)
    {
        if (value.is_number())
            result.push_back(value.get<double>());
    }
    return result;
}

DetectionResult MakeDetection(const char* category, double score, double confidence,
                              std::string reason)
{
    DetectionResult result;
    result.category = category;
    result.score = score;
    result.confidence = confidence;
    result.reason = std::move(reason);
    return result;
}

std::string FormatInt(int value) { return std::to_string(value); }

std::string FormatFixed0(double value)
{
    char buffer[64];
    std::snprintf(buffer, sizeof(buffer), "%.0f", value);
    return buffer;
}

std::string FormatFixed2(double value)
{
    char buffer[64];
    std::snprintf(buffer, sizeof(buffer), "%.2f", value);
    return buffer;
}

std::vector<std::regex> CompilePatterns(
    const std::vector<std::pair<std::string, bool>>& specs)
{
    std::vector<std::regex> compiled;
    for (const auto& [pattern, ignoreCase] : specs)
    {
        try
        {
            auto flags = std::regex::ECMAScript;
            if (ignoreCase)
                flags |= std::regex::icase;
            compiled.emplace_back(pattern, flags);
        }
        catch (const std::regex_error&)
        {
            // A pattern that does not compile is skipped, matching the original
            // compile-and-skip behavior.
        }
    }
    return compiled;
}

template <typename Fn>
double StatKSTestStatistic(std::vector<double> samples, Fn cdf)
{
    const std::size_t n = samples.size();
    if (n == 0)
        return 0.0;
    std::sort(samples.begin(), samples.end());
    double maxD = 0.0;
    for (std::size_t i = 0; i < n; ++i)
    {
        const double empirical = static_cast<double>(i + 1) / static_cast<double>(n);
        const double theoretical = cdf(samples[i]);
        const double d1 = std::fabs(empirical - theoretical);
        const double d2 = std::fabs(static_cast<double>(i) / static_cast<double>(n) - theoretical);
        if (d1 > maxD)
            maxD = d1;
        if (d2 > maxD)
            maxD = d2;
    }
    return maxD;
}

// ---------------------------------------------------------------------------
// IP parsing and datacenter ranges
// ---------------------------------------------------------------------------
const std::vector<std::string>& DatacenterCIDRs()
{
    static const std::vector<std::string> cidrs = {
        // AWS
        "3.0.0.0/8", "13.0.0.0/8", "18.0.0.0/8", "34.0.0.0/8", "35.0.0.0/8",
        "52.0.0.0/8", "54.0.0.0/8", "99.0.0.0/8",
        // Google Cloud
        "34.64.0.0/10", "35.184.0.0/13", "104.154.0.0/15", "104.196.0.0/14",
        // Azure
        "13.64.0.0/11", "20.0.0.0/8", "40.64.0.0/10", "52.224.0.0/11",
        // DigitalOcean
        "64.225.0.0/16", "68.183.0.0/16", "104.131.0.0/16", "134.209.0.0/16",
        "138.68.0.0/16", "139.59.0.0/16", "142.93.0.0/16", "157.245.0.0/16",
        "159.65.0.0/16", "159.89.0.0/16", "161.35.0.0/16", "164.90.0.0/16",
        "165.22.0.0/16", "165.227.0.0/16", "167.71.0.0/16", "167.99.0.0/16",
        "174.138.0.0/16", "178.128.0.0/16", "178.62.0.0/16", "188.166.0.0/16",
        "192.241.0.0/16", "198.199.0.0/16", "206.189.0.0/16", "207.154.0.0/16",
        // Linode
        "45.33.0.0/16", "45.56.0.0/16", "45.79.0.0/16", "50.116.0.0/16",
        "66.175.0.0/16", "69.164.0.0/16", "72.14.176.0/20", "74.207.224.0/19",
        "96.126.96.0/19", "97.107.128.0/17", "139.162.0.0/16", "172.104.0.0/15",
        "173.230.128.0/17", "173.255.192.0/18", "178.79.128.0/17", "192.155.80.0/20",
        // Vultr
        "45.32.0.0/16", "45.63.0.0/16", "45.76.0.0/16", "45.77.0.0/16",
        "66.42.0.0/16", "95.179.128.0/17", "104.156.224.0/19", "104.207.128.0/17",
        "108.61.0.0/16", "136.244.64.0/18", "140.82.0.0/16", "144.202.0.0/16",
        "149.28.0.0/16", "155.138.128.0/17", "207.148.0.0/17", "208.167.224.0/19",
        "209.250.224.0/19", "216.128.128.0/17",
        // Hetzner
        "5.9.0.0/16", "23.88.0.0/14", "46.4.0.0/14", "78.46.0.0/15",
        "88.99.0.0/16", "95.216.0.0/14", "116.202.0.0/15", "116.203.0.0/16",
        "135.181.0.0/16", "136.243.0.0/16", "138.201.0.0/16", "142.132.128.0/17",
        "144.76.0.0/16", "148.251.0.0/16", "157.90.0.0/16", "159.69.0.0/16",
        "162.55.0.0/16", "167.233.0.0/16", "168.119.0.0/16", "176.9.0.0/16",
        "178.63.0.0/16", "185.12.64.0/22", "188.40.0.0/16", "195.201.0.0/16",
        "213.133.96.0/19", "213.239.192.0/18",
        // OVH
        "51.38.0.0/16", "51.68.0.0/16", "51.75.0.0/16", "51.77.0.0/16",
        "51.79.0.0/16", "51.81.0.0/16", "51.83.0.0/16", "51.89.0.0/16",
        "51.91.0.0/16", "51.161.0.0/16", "54.36.0.0/16", "54.37.0.0/16",
        "54.38.0.0/16", "91.134.0.0/16", "92.222.0.0/16", "135.125.0.0/16",
        "137.74.0.0/16", "139.99.0.0/16", "141.94.0.0/16", "142.44.128.0/17",
        "144.217.0.0/16", "145.239.0.0/16", "147.135.0.0/16", "149.56.0.0/16",
        "151.80.0.0/16", "158.69.0.0/16", "164.132.0.0/16", "167.114.0.0/16",
        "176.31.0.0/16", "178.32.0.0/15", "188.165.0.0/16", "192.95.0.0/18",
        "192.99.0.0/16", "193.70.0.0/16", "198.27.64.0/18", "198.50.128.0/17",
        "198.100.144.0/20", "198.245.48.0/20", "213.32.0.0/17", "213.186.32.0/19",
        "213.251.128.0/18",
    };
    return cidrs;
}

struct Cidr4
{
    std::uint32_t network = 0;
    std::uint32_t mask = 0;
};

bool ParseIPv4Value(const std::string& text, std::uint32_t& value)
{
    in_addr address{};
    if (inet_pton(AF_INET, text.c_str(), &address) == 1)
    {
        std::uint32_t host = 0;
        std::memcpy(&host, &address, sizeof(host));
        value = ntohl(host);
        return true;
    }
    // IPv4-mapped IPv6 addresses keep their IPv4 range membership.
    in6_addr address6{};
    if (inet_pton(AF_INET6, text.c_str(), &address6) == 1)
    {
        bool mapped = true;
        for (int i = 0; i < 10; ++i)
        {
            if (address6.s6_addr[i] != 0)
            {
                mapped = false;
                break;
            }
        }
        if (mapped && address6.s6_addr[10] == 0xff && address6.s6_addr[11] == 0xff)
        {
            value = (static_cast<std::uint32_t>(address6.s6_addr[12]) << 24) |
                    (static_cast<std::uint32_t>(address6.s6_addr[13]) << 16) |
                    (static_cast<std::uint32_t>(address6.s6_addr[14]) << 8) |
                    static_cast<std::uint32_t>(address6.s6_addr[15]);
            return true;
        }
    }
    return false;
}

const std::vector<Cidr4>& DatacenterNets()
{
    static const std::vector<Cidr4> nets = [] {
        std::vector<Cidr4> parsed;
        for (const auto& cidr : DatacenterCIDRs())
        {
            const auto slash = cidr.find('/');
            if (slash == std::string::npos)
                continue;
            std::uint32_t base = 0;
            if (!ParseIPv4Value(cidr.substr(0, slash), base))
                continue;
            int prefix = 0;
            try
            {
                prefix = std::stoi(cidr.substr(slash + 1));
            }
            catch (...)
            {
                continue;
            }
            if (prefix < 0)
                prefix = 0;
            if (prefix > 32)
                prefix = 32;
            const std::uint32_t mask = prefix == 0 ? 0u : (0xFFFFFFFFu << (32 - prefix));
            parsed.push_back(Cidr4{base & mask, mask});
        }
        return parsed;
    }();
    return nets;
}

// Common VPN/proxy indicators kept for parity with the original list. The
// request path never issues reverse-DNS lookups, so these are not scored.
[[maybe_unused]] const std::vector<int> kKnownTorExitPorts = {9001, 9030, 9050, 9051, 9150};
[[maybe_unused]] const std::vector<std::string> kVpnProxyPatterns = {
    "vpn", "proxy", "tor-exit", "exit-?node", "anonymizer", "hide-?my", "tunnel", "relay"};

const std::vector<std::regex>& DeclaredAIAgentPatterns()
{
    static const std::vector<std::regex> patterns = CompilePatterns({
        {R"(\bClaudeBot\b)", true},
        {R"(\bClaude-User\b)", true},
        {R"(\bClaude-SearchBot\b)", true},
        {R"(\banthropic-ai\b)", true},
        {R"(\bGPTBot\b)", true},
        {R"(\bChatGPT-User\b)", true},
        {R"(\bOAI-SearchBot\b)", true},
        {R"(\bPerplexityBot\b)", true},
        {R"(\bPerplexity-User\b)", true},
        {R"(\bGoogle-Extended\b)", true},
        {R"(\bCCBot\b)", true},
        {R"(\bBytespider\b)", true},
        {R"(\bmeta-externalagent\b)", true},
        {R"(\bAmazonbot\b)", true},
        {R"(\bcohere-ai\b)", true},
        {R"(\bDiffbot\b)", true},
        {R"(\bYouBot\b)", true},
    });
    return patterns;
}

const std::vector<std::regex>& BotUAPatterns()
{
    static const std::vector<std::regex> patterns = CompilePatterns({
        {R"(bot)", true},
        {R"(spider)", true},
        {R"(crawler)", true},
        {R"(scraper)", true},
        {R"(curl)", true},
        {R"(wget)", true},
        {R"(python)", true},
        {R"(java/)", true},
        {R"(httpie)", true},
        {R"(postman)", true},
        {R"(insomnia)", true},
        {R"(axios)", true},
        {R"(node-fetch)", true},
        {R"(go-http)", true},
        {R"(okhttp)", true},
        {R"(libwww)", true},
        {R"(apache-httpclient)", true},
    });
    return patterns;
}

// ---------------------------------------------------------------------------
// Advanced fingerprint analyzers
// ---------------------------------------------------------------------------
std::vector<DetectionResult> AnalyzeWebRTC(const Json* webrtcInfo)
{
    std::vector<DetectionResult> detections;
    if (webrtcInfo == nullptr || !BoolAt(*webrtcInfo, "supported"))
        return detections;
    const Json* mediaDevices = MapAt(*webrtcInfo, "mediaDevices");
    if (mediaDevices != nullptr && BoolAt(*mediaDevices, "supported"))
    {
        const int videoInputs = static_cast<int>(FloatAt(*mediaDevices, "videoInputs"));
        const int audioInputs = static_cast<int>(FloatAt(*mediaDevices, "audioInputs"));
        if (videoInputs > 0 && audioInputs == 0)
        {
            detections.push_back(MakeDetection(
                "bot", 0.4, 0.5, "Has video devices but no audio devices (unusual configuration)"));
        }
    }
    return detections;
}

std::vector<DetectionResult> AnalyzeSpeechAPI(const Json* speechInfo)
{
    std::vector<DetectionResult> detections;
    if (speechInfo == nullptr || !BoolAt(*speechInfo, "supported"))
        return detections;
    const int totalVoices = static_cast<int>(FloatAt(*speechInfo, "totalVoices"));
    const int localVoices = static_cast<int>(FloatAt(*speechInfo, "localVoices"));
    if (totalVoices > 0 && totalVoices < 5)
    {
        detections.push_back(MakeDetection("headless", 0.3, 0.4,
                                           "Very few speech voices available (" +
                                               FormatInt(totalVoices) + ")"));
    }
    if (localVoices == 0 && totalVoices > 0)
    {
        detections.push_back(MakeDetection("bot", 0.3, 0.4, "No local speech synthesis voices"));
    }
    return detections;
}

std::vector<DetectionResult> AnalyzeWorkerConsistency(const Json* workerConsistency)
{
    std::vector<DetectionResult> detections;
    if (workerConsistency == nullptr || !BoolAt(*workerConsistency, "supported"))
        return detections;

    std::vector<std::string> mismatches;
    const auto it = workerConsistency->find("mismatches");
    if (it != workerConsistency->end() && it->is_array())
    {
        for (const auto& entry : *it)
        {
            if (entry.is_string())
            {
                const std::string value = entry.get<std::string>();
                if (value != "hardwareConcurrency")
                    mismatches.push_back(value);
            }
        }
    }
    if (!BoolAt(*workerConsistency, "consistent") && !mismatches.empty())
    {
        double score = 0.3 + (static_cast<double>(mismatches.size()) * 0.15);
        if (score > 0.9)
            score = 0.9;
        std::string joined;
        for (std::size_t i = 0; i < mismatches.size(); ++i)
        {
            if (i > 0)
                joined += ", ";
            joined += mismatches[i];
        }
        detections.push_back(MakeDetection("bot", score, 0.85,
                                           "Worker/main thread mismatch detected: " + joined));
    }
    return detections;
}

std::vector<DetectionResult> AnalyzeCSSMediaQueries(const Json* cssMedia, const Json& signals)
{
    std::vector<DetectionResult> detections;
    if (cssMedia == nullptr || !BoolAt(*cssMedia, "supported"))
        return detections;
    const Json* env = MapAt(signals, "environmental");
    const Json* nav = MapAt(env, "navigator");
    double maxTouch = 0.0;
    if (nav != nullptr)
        maxTouch = FloatAt(*nav, "maxTouchPoints");
    if (StringAt(*cssMedia, "pointer") == "coarse" && maxTouch == 0)
    {
        detections.push_back(
            MakeDetection("bot", 0.5, 0.6, "CSS reports coarse pointer but no touch support"));
    }
    if (!BoolAt(*cssMedia, "hover") && StringAt(*cssMedia, "pointer") == "fine")
    {
        detections.push_back(
            MakeDetection("bot", 0.3, 0.4, "Fine pointer reported but no hover capability"));
    }
    return detections;
}

std::vector<DetectionResult> AnalyzeFonts(const Json* fontsInfo, const std::string& userAgent)
{
    std::vector<DetectionResult> detections;
    if (fontsInfo == nullptr || !BoolAt(*fontsInfo, "supported"))
        return detections;
    const int count = static_cast<int>(FloatAt(*fontsInfo, "count"));
    if (count < 3)
    {
        detections.push_back(MakeDetection("headless", 0.5, 0.5,
                                           "Very few fonts detected (" + FormatInt(count) + ")"));
    }
    const std::string ua = Lower(userAgent);
    if (ua.find("windows") != std::string::npos && !BoolAt(*fontsInfo, "hasSegoeUI") && count > 5)
    {
        detections.push_back(
            MakeDetection("bot", 0.5, 0.6, "Windows UA but Segoe UI font not detected"));
    }
    if (ua.find("linux") != std::string::npos && ua.find("android") == std::string::npos &&
        !BoolAt(*fontsInfo, "hasDejaVuSans") && count > 5)
    {
        detections.push_back(
            MakeDetection("bot", 0.4, 0.5, "Linux UA but DejaVu Sans font not detected"));
    }
    return detections;
}

std::vector<DetectionResult> AnalyzePermissions(const Json* permissionsInfo)
{
    std::vector<DetectionResult> detections;
    if (permissionsInfo == nullptr || !BoolAt(*permissionsInfo, "supported"))
        return detections;
    static const char* const apiKeys[] = {
        "hasPermissionsAPI", "hasClipboard", "hasShare", "hasCredentials",
        "hasBluetooth",      "hasUsb",       "hasSerial", "hasHid",
        "hasXR",             "hasGeolocation", "hasMIDI",
    };
    int availableApis = 0;
    for (const char* key : apiKeys)
    {
        if (BoolAt(*permissionsInfo, key))
            ++availableApis;
    }
    if (availableApis < 3)
    {
        detections.push_back(MakeDetection("headless", 0.4, 0.5,
                                           "Very few navigator APIs available (" +
                                               FormatInt(availableApis) + ")"));
    }
    return detections;
}

std::vector<DetectionResult> AnalyzeDOMRect(const Json* domRectInfo)
{
    std::vector<DetectionResult> detections;
    if (domRectInfo == nullptr || !BoolAt(*domRectInfo, "supported"))
        return detections;
    const std::optional<double> rectAWidth = NumberAt(domRectInfo, "rectAWidth");
    const std::optional<double> rectBWidth = NumberAt(domRectInfo, "rectBWidth");
    const std::optional<double> rangeWidth = NumberAt(domRectInfo, "rangeWidth");
    if ((rectAWidth.has_value() && *rectAWidth == 0) ||
        (rectBWidth.has_value() && *rectBWidth == 0))
    {
        detections.push_back(
            MakeDetection("headless", 0.6, 0.7, "DOMRect rendering returned zero-width elements"));
    }
    if (rectAWidth.has_value() && rectBWidth.has_value() && rangeWidth.has_value() &&
        *rectAWidth == std::floor(*rectAWidth) && *rectBWidth == std::floor(*rectBWidth) &&
        *rangeWidth == std::floor(*rangeWidth))
    {
        detections.push_back(
            MakeDetection("bot", 0.3, 0.4, "DOMRect measurements are all exact integers (unusual)"));
    }
    return detections;
}

// ---------------------------------------------------------------------------
// Header analysis tables
// ---------------------------------------------------------------------------
const std::vector<std::string>& ExpectedBrowserHeaders()
{
    static const std::vector<std::string> headers = {
        "accept", "accept-language", "accept-encoding", "user-agent"};
    return headers;
}

bool IsSuspiciousHeader(const std::string& lower)
{
    return lower == "x-requested-with";
}

bool IsForwardingHeader(const std::string& lower)
{
    static const std::vector<std::string> headers = {
        "x-forwarded-for", "x-real-ip", "via", "forwarded",
        "x-originating-ip", "cf-connecting-ip", "true-client-ip", "x-cluster-client-ip"};
    return std::find(headers.begin(), headers.end(), lower) != headers.end();
}

// ---------------------------------------------------------------------------
// User-agent parsing
// ---------------------------------------------------------------------------
struct UABrowserInfo
{
    std::string browser;
    std::string version;
    std::string os;
    bool isMobile = false;
    bool isBot = false;
    std::string botName;
};

std::string FirstMatch(const std::string& value, const std::string& pattern, bool ignoreCase,
                       std::string* capture = nullptr)
{
    try
    {
        auto flags = std::regex::ECMAScript;
        if (ignoreCase)
            flags |= std::regex::icase;
        const std::regex re(pattern, flags);
        std::smatch match;
        if (std::regex_search(value, match, re))
        {
            if (capture != nullptr && match.size() > 1)
                *capture = match[1].str();
            return match[0].str();
        }
    }
    catch (const std::regex_error&)
    {
    }
    return "";
}

UABrowserInfo ParseUserAgent(const std::string& ua)
{
    UABrowserInfo info;

    for (const auto& pattern : BotUAPatterns())
    {
        std::smatch match;
        if (std::regex_search(ua, match, pattern))
        {
            info.isBot = true;
            info.botName = match[0].str();
            return info;
        }
    }

    std::string version;
    std::string matched;
    if (!(matched = FirstMatch(ua, R"(Edg/(\d+))", false, &version)).empty())
    {
        info.browser = "Edge";
        info.version = version;
    }
    else if (!(matched = FirstMatch(ua, R"(Chrome/(\d+))", false, &version)).empty())
    {
        info.browser = "Chrome";
        info.version = version;
    }
    else if (!(matched = FirstMatch(ua, R"(Firefox/(\d+))", false, &version)).empty())
    {
        info.browser = "Firefox";
        info.version = version;
    }
    else if (!(matched = FirstMatch(ua, R"(Safari/(\d+))", false, &version)).empty())
    {
        if (ua.find("Chrome") == std::string::npos)
        {
            info.browser = "Safari";
            info.version = version;
        }
    }
    (void)matched;

    if (ua.find("Windows") != std::string::npos)
    {
        info.os = "Windows";
    }
    else if (ua.find("Mac OS X") != std::string::npos || ua.find("Macintosh") != std::string::npos)
    {
        info.os = "macOS";
    }
    else if (ua.find("Linux") != std::string::npos)
    {
        info.os = "Linux";
    }
    else if (ua.find("Android") != std::string::npos)
    {
        info.os = "Android";
        info.isMobile = true;
    }
    else if (ua.find("iPhone") != std::string::npos || ua.find("iPad") != std::string::npos)
    {
        info.os = "iOS";
        info.isMobile = true;
    }

    if (ua.find("Mobile") != std::string::npos || ua.find("Android") != std::string::npos)
        info.isMobile = true;

    return info;
}

// ---------------------------------------------------------------------------
// Keystroke cadence statistics
// ---------------------------------------------------------------------------
double StatMean(const std::vector<double>& values)
{
    if (values.empty())
        return 0.0;
    double sum = 0.0;
    for (const double value : values)
        sum += value;
    return sum / static_cast<double>(values.size());
}

double StatStddev(const std::vector<double>& values)
{
    if (values.size() < 2)
        return 0.0;
    const double mean = StatMean(values);
    double variance = 0.0;
    for (const double value : values)
    {
        const double delta = value - mean;
        variance += delta * delta;
    }
    variance /= static_cast<double>(values.size());
    return std::sqrt(variance);
}

double StatErf(double x)
{
    const double sign = x < 0 ? -1.0 : 1.0;
    x = std::fabs(x);
    const double t = 1.0 / (1.0 + 0.3275911 * x);
    const double y = 1.0 - (((((1.061405429 * t - 1.453152027) * t) + 1.421413741) * t -
                             0.284496736) *
                                t +
                            0.254829592) *
                               t * std::exp(-x * x);
    return sign * y;
}

double StatNormalCDF(double x, double mu, double sigma)
{
    if (sigma <= 0)
        return x >= mu ? 1.0 : 0.0;
    return 0.5 * (1.0 + StatErf((x - mu) / (sigma * std::sqrt(2.0))));
}

double StatShannonEntropy(const std::vector<double>& values, int bins)
{
    if (values.empty() || bins <= 0)
        return 0.0;
    double minV = values[0];
    double maxV = values[0];
    for (const double value : values)
    {
        if (value < minV)
            minV = value;
        if (value > maxV)
            maxV = value;
    }
    if (maxV == minV)
        return 0.0;
    const double binWidth = (maxV - minV) / static_cast<double>(bins);
    std::vector<int> counts(static_cast<std::size_t>(bins), 0);
    for (const double value : values)
    {
        int index = static_cast<int>((value - minV) / binWidth);
        if (index >= bins)
            index = bins - 1;
        if (index < 0)
            index = 0;
        ++counts[static_cast<std::size_t>(index)];
    }
    const double n = static_cast<double>(values.size());
    double entropy = 0.0;
    for (const int count : counts)
    {
        if (count > 0)
        {
            const double p = static_cast<double>(count) / n;
            entropy -= p * std::log2(p);
        }
    }
    return entropy;
}

double StatLag1Autocorrelation(const std::vector<double>& values)
{
    if (values.size() < 3)
        return 0.0;
    const std::size_t n = values.size() - 1;
    std::vector<double> x(values.begin(), values.begin() + static_cast<std::ptrdiff_t>(n));
    std::vector<double> y(values.begin() + 1, values.end());
    const double mx = StatMean(x);
    const double my = StatMean(y);
    double numerator = 0.0;
    double dx2 = 0.0;
    double dy2 = 0.0;
    for (std::size_t i = 0; i < n; ++i)
    {
        const double dx = x[i] - mx;
        const double dy = y[i] - my;
        numerator += dx * dy;
        dx2 += dx * dx;
        dy2 += dy * dy;
    }
    const double denominator = std::sqrt(dx2 * dy2);
    if (denominator == 0)
        return 0.0;
    return numerator / denominator;
}

std::optional<DetectionResult> AnalyzeKeystrokeCadence(const Json& stats)
{
    const int keyCount = static_cast<int>(FloatAt(stats, "keyCount"));
    const std::vector<double> intervals = FloatSliceAt(&stats, "intervals");
    const std::vector<double> dwellTimes = FloatSliceAt(&stats, "dwellTimes");
    const int rollovers = static_cast<int>(FloatAt(stats, "rollovers"));

    if (keyCount < 20 || intervals.size() < 15)
        return std::nullopt;

    Json metrics = Json::object();
    double totalWeight = 0.0;
    double weightedSum = 0.0;
    int activeMetricCount = 0;

    // 1. Dwell variance.
    if (dwellTimes.size() >= 10)
    {
        const double dSd = StatStddev(dwellTimes);
        double score = 0.0;
        if (dSd < 3)
            score = 0.0;
        else if (dSd < 10)
            score = 0.35 * (dSd - 3) / 7;
        else if (dSd < 20)
            score = 0.35 + 0.65 * (dSd - 10) / 10;
        else
            score = 1.0;
        metrics["dwellVariance"] = score;
        totalWeight += 0.15;
        weightedSum += score * 0.15;
        ++activeMetricCount;
    }

    // 2. Log-normal fit.
    if (intervals.size() >= 15)
    {
        std::vector<double> logIntervals;
        for (const double value : intervals)
        {
            if (value > 0)
                logIntervals.push_back(std::log(value));
        }
        if (logIntervals.size() >= 10)
        {
            const double mu = StatMean(logIntervals);
            const double sigma = StatStddev(logIntervals);
            const double D = StatKSTestStatistic(
                logIntervals, [mu, sigma](double x) { return StatNormalCDF(x, mu, sigma); });
            const double critical = 1.22 / std::sqrt(static_cast<double>(logIntervals.size()));
            double score = 0.0;
            if (D <= critical * 0.8)
                score = 1.0;
            else if (D <= critical)
                score = 0.7;
            else if (D <= critical * 1.5)
                score = 0.3;
            else
                score = 0.0;
            metrics["logNormalFit"] = score;
            totalWeight += 0.20;
            weightedSum += score * 0.20;
            ++activeMetricCount;
        }
    }

    // 3. Uniformity.
    if (intervals.size() >= 15)
    {
        double minI = intervals[0];
        double maxI = intervals[0];
        for (const double value : intervals)
        {
            if (value < minI)
                minI = value;
            if (value > maxI)
                maxI = value;
        }
        if (maxI > minI)
        {
            const double rangeI = maxI - minI;
            const double D = StatKSTestStatistic(
                intervals, [minI, rangeI](double x) { return (x - minI) / rangeI; });
            double score = 0.0;
            if (D < 0.05)
                score = 0.0;
            else if (D < 0.1)
                score = 0.3;
            else if (D < 0.15)
                score = 0.6;
            else
                score = 1.0;
            metrics["uniformity"] = score;
            totalWeight += 0.15;
            weightedSum += score * 0.15;
            ++activeMetricCount;
        }
    }

    // 4. Lag-1 autocorrelation.
    if (intervals.size() >= 15)
    {
        const double r = std::fabs(StatLag1Autocorrelation(intervals));
        double score = 0.0;
        if (r < 0.02)
            score = 0.1;
        else if (r < 0.1)
            score = 0.1 + 0.4 * (r - 0.02) / 0.08;
        else if (r < 0.2)
            score = 0.5 + 0.4 * (r - 0.1) / 0.1;
        else if (r <= 0.4)
            score = 0.9;
        else if (r <= 0.6)
            score = 0.9 - 0.4 * (r - 0.4) / 0.2;
        else
            score = 0.5;
        metrics["autocorrelation"] = score;
        totalWeight += 0.15;
        weightedSum += score * 0.15;
        ++activeMetricCount;
    }

    // 5. Burst regularity.
    std::vector<double> burstGaps;
    for (const double value : intervals)
    {
        if (value > 300)
            burstGaps.push_back(value);
    }
    if (burstGaps.size() >= 3)
    {
        const double burstMean = StatMean(burstGaps);
        const double burstSd = StatStddev(burstGaps);
        double cv = 0.0;
        if (burstMean > 0)
            cv = burstSd / burstMean;
        double score = 0.0;
        if (cv < 0.1)
            score = 0.1;
        else if (cv < 0.3)
            score = 0.1 + 0.9 * (cv - 0.1) / 0.2;
        else
            score = 1.0;
        metrics["burstRegularity"] = score;
        totalWeight += 0.10;
        weightedSum += score * 0.10;
        ++activeMetricCount;
    }

    // 6. Shannon entropy.
    if (intervals.size() >= 15)
    {
        const double H = StatShannonEntropy(intervals, 10);
        double score = 0.0;
        if (H < 0.5)
            score = 0.1;
        else if (H < 1.5)
            score = 0.1 + 0.5 * (H - 0.5);
        else if (H < 2.0)
            score = 0.6 + 0.4 * (H - 1.5) / 0.5;
        else if (H <= 3.0)
            score = 1.0;
        else if (H <= 3.3)
            score = 0.7;
        else
            score = 0.4;
        metrics["entropy"] = score;
        totalWeight += 0.15;
        weightedSum += score * 0.15;
        ++activeMetricCount;
    }

    // 7. Rollover rate.
    if (keyCount >= 30)
    {
        const double rate = static_cast<double>(rollovers) / static_cast<double>(keyCount);
        double score = 0.0;
        if (rate == 0)
            score = 0.5;
        else if (rate < 0.05)
            score = 0.5 + 0.3 * (rate / 0.05);
        else if (rate < 0.15)
            score = 0.8 + 0.2 * ((rate - 0.05) / 0.1);
        else
            score = 1.0;
        metrics["rolloverRate"] = score;
        totalWeight += 0.10;
        weightedSum += score * 0.10;
        ++activeMetricCount;
    }

    if (totalWeight == 0)
        return std::nullopt;

    const double humanScore = weightedSum / totalWeight;
    const double botScore = 1.0 - humanScore;
    if (botScore <= 0.55)
        return std::nullopt;

    double confidence = static_cast<double>(activeMetricCount) / 7.0;
    if (confidence > 0.7)
        confidence = 0.7;

    DetectionResult result = MakeDetection(
        "bot", botScore * 0.7, confidence,
        "Keystroke cadence analysis indicates non-human typing pattern");
    Json details = Json::object();
    details["metrics"] = metrics;
    details["cadenceHumanScore"] = humanScore;
    result.details = details;
    return result;
}

// ---------------------------------------------------------------------------
// Input forensics v2 checks
// ---------------------------------------------------------------------------
constexpr double kMaxMachineInterkeyMS = 40.0;
constexpr double kMaxMachineIntervalVariance = 200.0;
constexpr double kMaxMachineDwellMS = 35.0;
constexpr double kMinKeysForCadence = 10.0;
constexpr double kMaxHumanScrollStepPx = 400.0;

bool IsMacPlatform(const std::string& platform)
{
    static const std::regex re(R"(^(mac|iphone|ipad|ipod))",
                               std::regex::ECMAScript | std::regex::icase);
    return std::regex_search(platform, re);
}

bool IsWindowsPlatform(const std::string& platform)
{
    static const std::regex re(R"(^win)", std::regex::ECMAScript | std::regex::icase);
    return std::regex_search(platform, re);
}

std::vector<DetectionResult> CheckTypingCadence(const Json* fields, const Json& typing)
{
    std::vector<DetectionResult> detections;
    if (fields == nullptr)
        return detections;
    if (FloatAt(typing, "pasteEvents") > 0 || FloatAt(typing, "pasteInputs") > 0)
        return detections;

    for (const auto& item : fields->items())
    {
        const Json& stats = item.value();
        if (!stats.is_object())
            continue;
        if (FloatAt(stats, "pasteCount") > 0)
            continue;
        if (FloatAt(stats, "keyCount") < kMinKeysForCadence)
            continue;

        const double interval = FloatAt(stats, "avgKeyInterval", 1e9);
        const double variance = FloatAt(stats, "keyIntervalVariance", 1e9);

        const std::vector<double> dwells = FloatSliceAt(&stats, "dwellTimes");
        double avgDwell = 1e9;
        if (!dwells.empty())
        {
            double sum = 0.0;
            for (const double dwell : dwells)
                sum += dwell;
            avgDwell = sum / static_cast<double>(dwells.size());
        }

        const bool machineRhythm =
            interval < kMaxMachineInterkeyMS && variance < kMaxMachineIntervalVariance;
        const bool machineHold = avgDwell < kMaxMachineDwellMS;
        if (machineRhythm && machineHold)
        {
            detections.push_back(MakeDetection(
                "behavioral", 0.6, 0.6,
                "Typing cadence is mechanical (inter-key and hold both below human range)"));
            return detections;
        }
    }
    return detections;
}

std::vector<DetectionResult> CheckPastePlatformCoherence(const Json& typing,
                                                        const std::string& platform)
{
    std::vector<DetectionResult> detections;
    if (platform.empty())
        return detections;
    if (FloatAt(typing, "pasteEvents") <= 0 && FloatAt(typing, "pasteInputs") <= 0)
        return detections;

    const double ctrl = FloatAt(typing, "pasteShortcutControl");
    const double meta = FloatAt(typing, "pasteShortcutMeta");
    if (IsMacPlatform(platform) && ctrl > 0 && meta == 0)
    {
        detections.push_back(MakeDetection(
            "automation", 0.7, 0.8,
            "Paste shortcut contradicts platform (Control+V while claiming " + platform + ")"));
    }
    else if (IsWindowsPlatform(platform) && meta > 0 && ctrl == 0)
    {
        detections.push_back(MakeDetection(
            "automation", 0.7, 0.8,
            "Paste shortcut contradicts platform (Meta+V while claiming " + platform + ")"));
    }
    return detections;
}

std::vector<DetectionResult> CheckProgrammaticFill(const Json& typing)
{
    std::vector<DetectionResult> detections;
    const bool pasted = FloatAt(typing, "pasteEvents") > 0 || FloatAt(typing, "pasteInputs") > 0;
    if (FloatAt(typing, "inputsWithoutInputType") > 0 &&
        FloatAt(typing, "inputsWithoutKeys") > 0 && !pasted)
    {
        detections.push_back(MakeDetection(
            "automation", 0.5, 0.4,
            "Field populated without keystrokes or paste (synthetic input event)"));
    }
    return detections;
}

std::vector<DetectionResult> CheckScrollMorphology(const Json* behavioral)
{
    std::vector<DetectionResult> detections;
    const Json* morphology = MapAt(behavioral, "scrollMorphology");
    if (morphology == nullptr)
        return detections;
    if (FloatAt(behavioral, "keyEvents") > 0)
        return detections;
    if (FloatAt(*morphology, "samples") < 2)
        return detections;
    if (FloatAt(*morphology, "maxStep") > kMaxHumanScrollStepPx)
    {
        detections.push_back(MakeDetection(
            "automation", 0.5, 0.5,
            "Page scrolled by API rather than by gesture (single-event jump)"));
    }
    return detections;
}

std::vector<DetectionResult> CheckFontPlatformCoherence(const Json* fonts,
                                                        const std::string& platform)
{
    std::vector<DetectionResult> detections;
    if (fonts == nullptr || platform.empty())
        return detections;
    const auto supportedIt = fonts->find("supported");
    if (supportedIt != fonts->end() && supportedIt->is_boolean() && !supportedIt->get<bool>())
        return detections;
    if (FloatAt(*fonts, "count") < 3)
        return detections;

    const bool macFonts = BoolAt(*fonts, "hasSFPro") || BoolAt(*fonts, "hasMenlo");
    const bool winFonts = BoolAt(*fonts, "hasSegoeUI") || BoolAt(*fonts, "hasCalibri");
    if (IsMacPlatform(platform) && winFonts && !macFonts)
    {
        detections.push_back(MakeDetection(
            "automation", 0.5, 0.5,
            "Font set contradicts platform (Windows faces while claiming " + platform + ")"));
    }
    else if (IsWindowsPlatform(platform) && macFonts && !winFonts)
    {
        detections.push_back(MakeDetection(
            "automation", 0.5, 0.5,
            "Font set contradicts platform (macOS faces while claiming " + platform + ")"));
    }
    return detections;
}
} // namespace

// ===========================================================================
// Public detector entry points
// ===========================================================================

bool IsDatacenterIP(const std::string& ip)
{
    std::uint32_t value = 0;
    if (!ParseIPv4Value(ip, value))
        return false;
    for (const auto& net : DatacenterNets())
    {
        if ((value & net.mask) == net.network)
            return true;
    }
    return false;
}

bool IsMobileUA(const std::string& userAgent)
{
    if (userAgent.empty())
        return false;
    static const std::regex re(R"(mobile|android|iphone|ipad|ipod)",
                               std::regex::ECMAScript | std::regex::icase);
    return std::regex_search(userAgent, re);
}

std::vector<DetectionResult> CheckDeclaredAIAgent(
    const std::string& userAgent, const std::map<std::string, std::string>& headers)
{
    (void)headers;
    std::vector<DetectionResult> detections;
    for (const auto& pattern : DeclaredAIAgentPatterns())
    {
        std::smatch match;
        if (std::regex_search(userAgent, match, pattern))
        {
            const std::string text = match[0].str();
            DetectionResult result =
                MakeDetection("declared_ai", 0.5, 0.99, "Declared AI agent user-agent: " + text);
            Json details = Json::object();
            details["matched"] = text;
            result.details = details;
            detections.push_back(result);
            break;
        }
    }
    return detections;
}

std::vector<DetectionResult> AnalyzeAdvancedSignals(const Json& signals,
                                                    const std::string& userAgent)
{
    std::vector<DetectionResult> detections;
    const Json* env = MapAt(signals, "environmental");
    if (env == nullptr)
        return detections;

    if (const Json* webrtcInfo = MapAt(*env, "webrtcInfo"); webrtcInfo != nullptr)
    {
        for (auto& item : AnalyzeWebRTC(webrtcInfo))
            detections.push_back(std::move(item));
    }
    if (const Json* speechInfo = MapAt(*env, "speechInfo"); speechInfo != nullptr)
    {
        for (auto& item : AnalyzeSpeechAPI(speechInfo))
            detections.push_back(std::move(item));
    }
    if (const Json* workerConsistency = MapAt(*env, "workerConsistency");
        workerConsistency != nullptr)
    {
        for (auto& item : AnalyzeWorkerConsistency(workerConsistency))
            detections.push_back(std::move(item));
    }
    if (const Json* cssMediaQueries = MapAt(*env, "cssMediaQueries"); cssMediaQueries != nullptr)
    {
        for (auto& item : AnalyzeCSSMediaQueries(cssMediaQueries, signals))
            detections.push_back(std::move(item));
    }
    if (const Json* fontsInfo = MapAt(*env, "fontsInfo"); fontsInfo != nullptr)
    {
        for (auto& item : AnalyzeFonts(fontsInfo, userAgent))
            detections.push_back(std::move(item));
    }
    if (const Json* permissionsInfo = MapAt(*env, "permissionsInfo"); permissionsInfo != nullptr)
    {
        for (auto& item : AnalyzePermissions(permissionsInfo))
            detections.push_back(std::move(item));
    }
    if (const Json* domRectInfo = MapAt(*env, "domRectFingerprint"); domRectInfo != nullptr)
    {
        for (auto& item : AnalyzeDOMRect(domRectInfo))
            detections.push_back(std::move(item));
    }
    return detections;
}

std::vector<DetectionResult> CheckIPReputation(const std::string& ip)
{
    std::vector<DetectionResult> detections;
    if (IsDatacenterIP(ip))
    {
        DetectionResult result =
            MakeDetection("datacenter", 0.6, 0.8, "Request from known datacenter IP range");
        Json details = Json::object();
        details["ip"] = ip;
        result.details = details;
        detections.push_back(std::move(result));
    }
    return detections;
}

std::vector<DetectionResult> AnalyzeHeaders(
    const std::map<std::string, std::string>& headers, bool peerTrusted)
{
    std::vector<DetectionResult> detections;

    int missingCount = 0;
    for (const auto& header : ExpectedBrowserHeaders())
    {
        if (headers.find(header) == headers.end())
            ++missingCount;
    }
    if (missingCount > 1)
    {
        DetectionResult result =
            MakeDetection("bot", 0.4, 0.5, "Missing expected browser headers");
        Json details = Json::object();
        details["missing_count"] = missingCount;
        result.details = details;
        detections.push_back(std::move(result));
    }

    for (const auto& [header, value] : headers)
    {
        (void)value;
        const std::string lower = Lower(header);
        if (IsSuspiciousHeader(lower) || (!peerTrusted && IsForwardingHeader(lower)))
        {
            DetectionResult result =
                MakeDetection("bot", 0.3, 0.4, "Suspicious header present: " + header);
            Json details = Json::object();
            details["header"] = header;
            result.details = details;
            detections.push_back(std::move(result));
        }
    }

    const auto acceptLanguage = headers.find("accept-language");
    if (acceptLanguage != headers.end())
    {
        if (acceptLanguage->second.empty() || acceptLanguage->second == "*")
            detections.push_back(MakeDetection("bot", 0.3, 0.4, "Invalid Accept-Language header"));
    }

    const auto acceptEncoding = headers.find("accept-encoding");
    if (acceptEncoding != headers.end())
    {
        const std::string& encoding = acceptEncoding->second;
        if (encoding.find("gzip") == std::string::npos &&
            encoding.find("deflate") == std::string::npos)
            detections.push_back(MakeDetection("bot", 0.2, 0.3, "Unusual Accept-Encoding"));
    }

    return detections;
}

std::vector<DetectionResult> CheckBrowserConsistency(const std::string& userAgent,
                                                     const Json& signals)
{
    std::vector<DetectionResult> detections;
    const UABrowserInfo uaInfo = ParseUserAgent(userAgent);

    if (uaInfo.isBot)
    {
        DetectionResult result =
            MakeDetection("bot", 0.9, 0.95, "User-Agent indicates bot: " + uaInfo.botName);
        Json details = Json::object();
        details["bot"] = uaInfo.botName;
        result.details = details;
        detections.push_back(std::move(result));
        return detections;
    }

    const Json* env = MapAt(signals, "environmental");
    if (env == nullptr)
        return detections;

    const Json* nav = MapAt(*env, "navigator");
    const Json* automation = MapAt(*env, "automationFlags");

    if (nav != nullptr)
    {
        const std::string platform = StringAt(*nav, "platform");
        auto mismatch = [&](const std::string& reason) {
            DetectionResult result = MakeDetection("bot", 0.6, 0.7, reason);
            Json details = Json::object();
            details["platform"] = platform;
            details["ua_os"] = uaInfo.os;
            result.details = details;
            detections.push_back(std::move(result));
        };
        if (uaInfo.os == "Windows" && platform.find("Win") == std::string::npos)
            mismatch("UA/platform mismatch: UA claims Windows");
        if (uaInfo.os == "macOS" && platform.find("Mac") == std::string::npos)
            mismatch("UA/platform mismatch: UA claims macOS");
        if (uaInfo.os == "Linux" && platform.find("Linux") == std::string::npos)
            mismatch("UA/platform mismatch: UA claims Linux");
    }

    double maxTouchPoints = 0.0;
    if (nav != nullptr)
        maxTouchPoints = FloatAt(*nav, "maxTouchPoints");
    if (maxTouchPoints == 0 && automation != nullptr)
        maxTouchPoints = FloatAt(*automation, "maxTouchPoints");

    if (uaInfo.isMobile && maxTouchPoints == 0)
        detections.push_back(MakeDetection("bot", 0.5, 0.6, "UA claims mobile but no touch support"));

    if (uaInfo.browser == "Chrome" && automation != nullptr)
    {
        if (!BoolAt(*automation, "chrome"))
            detections.push_back(MakeDetection("bot", 0.7, 0.8,
                                               "UA claims Chrome but window.chrome missing"));
    }

    return detections;
}

std::vector<DetectionResult> CheckJA3Fingerprint(const std::string& ja3Hash)
{
    std::vector<DetectionResult> detections;
    if (ja3Hash.empty())
        return detections;
    struct Entry
    {
        const char* hash;
        const char* tool;
    };
    static const Entry entries[] = {
        {"3b5074b1b5d032e5620f69f9f700ff0e", "Python requests"},
        {"b32309a26951912be7dba376398abc3b", "Python urllib"},
        {"9e10692f1b7f78228b2d4e424db3a98c", "Go net/http"},
        {"473cd7cb9faa642487833865d516e578", "curl"},
        {"c12f54a3f91dc7bafd92cb59fe009a35", "Wget"},
        {"2d1eb5817ece335c24904f516ad5da2f", "Java HttpClient"},
        {"fc54fe03db02a25e1be5bb5a7678b7a4", "Node.js axios"},
        {"579ccef312d18482fc42e2b822ca2430", "Node.js node-fetch"},
        {"5d7974c9fe7862e0f9a3eb35a6a5d9c8", "Puppeteer default"},
        {"b4e2b7ee69d3c0a3c2c6d0d0d0d0d0d0", "Headless Chrome"},
    };
    for (const auto& entry : entries)
    {
        if (ja3Hash == entry.hash)
        {
            DetectionResult result =
                MakeDetection("bot", 0.8, 0.9, "TLS fingerprint matches known automation tool");
            Json details = Json::object();
            details["ja3"] = ja3Hash;
            details["tool"] = entry.tool;
            result.details = details;
            detections.push_back(std::move(result));
            break;
        }
    }
    return detections;
}

std::vector<DetectionResult> CheckJA4Fingerprint(const std::string& ja4)
{
    (void)ja4;
    // The known-automation JA4 table is intentionally empty in the reference.
    return {};
}

std::vector<std::string> GetTrustedJA4HeaderNames()
{
    const char* env = std::getenv("TRUSTED_JA4_HEADERS");
    if (env == nullptr || *env == '\0')
        return {};
    std::vector<std::string> names;
    std::string current;
    const std::string raw(env);
    for (std::size_t i = 0; i <= raw.size(); ++i)
    {
        if (i == raw.size() || raw[i] == ',')
        {
            const std::string part = Lower(Trim(current));
            if (!part.empty())
                names.push_back(part);
            current.clear();
        }
        else
        {
            current.push_back(raw[i]);
        }
    }
    return names;
}

std::string ReadJA4FromHeaders(const std::map<std::string, std::string>& headers,
                               const std::vector<std::string>& trusted)
{
    if (trusted.empty())
        return "";
    std::map<std::string, std::string> lower;
    for (const auto& [key, value] : headers)
        lower[Lower(key)] = value;
    for (const auto& name : trusted)
    {
        const auto it = lower.find(name);
        if (it != lower.end())
        {
            const std::string value = Trim(it->second);
            if (!value.empty())
                return value;
        }
    }
    return "";
}

std::vector<DetectionResult> DetectInputForensics(const Json& signals)
{
    const Json* behavioral = MapAt(signals, "behavioral");
    const Json* form = MapAt(signals, "formAnalysis");
    const Json* env = MapAt(signals, "environmental");

    const Json* typing = MapAt(form, "typing");
    Json emptyTyping = Json::object();
    if (typing == nullptr)
        typing = &emptyTyping;

    const std::string platform = Trim(StringAt(MapAt(env, "navigator"), "platform"));

    std::vector<DetectionResult> results;
    auto append = [&results](std::vector<DetectionResult>&& part) {
        for (auto& item : part)
            results.push_back(std::move(item));
    };

    append(CheckTypingCadence(MapAt(form, "textareaKeyboard"), *typing));
    append(CheckPastePlatformCoherence(*typing, platform));
    append(CheckProgrammaticFill(*typing));
    append(CheckScrollMorphology(behavioral));
    append(CheckFontPlatformCoherence(MapAt(env, "fontsInfo"), platform));
    return results;
}

std::vector<DetectionResult> AnalyzeFormInteraction(const Json& formAnalysis,
                                                    bool humanPresent)
{
    std::vector<DetectionResult> detections;
    if (!formAnalysis.is_object())
        return detections;

    const Json* submit = MapAt(formAnalysis, "submit");

    const std::string method = StringAt(submit, "method");
    if (method == "programmatic" || method == "programmatic_click")
    {
        detections.push_back(MakeDetection("bot", 0.8, 0.85,
                                           "Form submitted programmatically (" + method + ")"));
    }

    const double timeSinceLoad = FloatAt(submit, "timeSincePageLoad");
    if (timeSinceLoad > 0 && timeSinceLoad < 800)
    {
        detections.push_back(MakeDetection(
            "bot", 0.7, 0.75,
            "Form submitted too quickly after page load (" + FormatFixed0(timeSinceLoad) + "ms)"));
    }

    const double pageToFirst = FloatAt(formAnalysis, "pageLoadToFirstInteraction");
    if (pageToFirst > 0 && pageToFirst < 300)
    {
        detections.push_back(MakeDetection(
            "bot", 0.6, 0.65,
            "First interaction too fast after page load (" + FormatFixed0(pageToFirst) + "ms)"));
    }

    const int eventsBeforeSubmit = static_cast<int>(FloatAt(submit, "eventsBeforeSubmit"));
    if (eventsBeforeSubmit == 0 && !method.empty() && method != "none")
    {
        detections.push_back(MakeDetection("bot", 0.9, 0.9,
                                           "Form submitted with no user interaction events"));
    }

    if (eventsBeforeSubmit > 0 && eventsBeforeSubmit < 3 && !method.empty() && method != "none")
    {
        detections.push_back(MakeDetection(
            "bot", 0.5, 0.6, "Very few events before submit (" + FormatInt(eventsBeforeSubmit) + ")"));
    }

    const Json* textareaData = MapAt(formAnalysis, "textareaKeyboard");
    if (textareaData != nullptr)
    {
        for (const auto& item : textareaData->items())
        {
            const std::string& fieldId = item.key();
            const Json& stats = item.value();
            if (!stats.is_object())
                continue;

            const int pasteCount = static_cast<int>(FloatAt(stats, "pasteCount"));
            const int keyCount = static_cast<int>(FloatAt(stats, "keyCount"));
            const double avgInterval = FloatAt(stats, "avgKeyInterval");
            const double intervalVariance = FloatAt(stats, "keyIntervalVariance");
            const double keydownUpRatio = FloatAt(stats, "keydownUpRatio");
            const int contentLength = static_cast<int>(FloatAt(stats, "contentLength"));

            if (contentLength > 8 && keyCount == 0 && pasteCount == 0)
            {
                detections.push_back(MakeDetection(
                    "automation", 0.8, 0.75,
                    "Textarea \"" + fieldId + "\" filled programmatically (" +
                        FormatInt(contentLength) + " chars, no keystrokes or paste)"));
            }

            if (pasteCount > 0 && keyCount < 5 && !humanPresent)
            {
                detections.push_back(MakeDetection(
                    "bot", 0.6, 0.6,
                    "Textarea \"" + fieldId + "\" filled mostly by paste (" +
                        FormatInt(pasteCount) + " pastes, " + FormatInt(keyCount) +
                        " keystrokes)"));
            }

            if (keyCount > 10 && intervalVariance < 100)
            {
                detections.push_back(MakeDetection(
                    "bot", 0.5, 0.55,
                    "Textarea \"" + fieldId + "\" has unnaturally consistent typing rhythm"));
            }

            if (keyCount > 10 && avgInterval > 0 && avgInterval < 50)
            {
                detections.push_back(MakeDetection(
                    "bot", 0.7, 0.7,
                    "Textarea \"" + fieldId + "\" typing speed impossibly fast (" +
                        FormatFixed0(avgInterval) + "ms/key)"));
            }

            if (keyCount > 10 && (keydownUpRatio < 0.8 || keydownUpRatio > 1.2))
            {
                detections.push_back(MakeDetection(
                    "bot", 0.4, 0.5,
                    "Textarea \"" + fieldId + "\" has abnormal keydown/keyup ratio (" +
                        FormatFixed2(keydownUpRatio) + ")"));
            }

            if (BoolAt(stats, "noKeyboardEvents") && contentLength > 0)
            {
                detections.push_back(MakeDetection(
                    "bot", 0.75, 0.8,
                    "Textarea \"" + fieldId + "\" has " + FormatInt(contentLength) +
                        " chars but no keyboard events (DOM manipulation)"));
            }

            if (const auto cadence = AnalyzeKeystrokeCadence(stats); cadence.has_value())
                detections.push_back(*cadence);
        }
    }

    return detections;
}
}
