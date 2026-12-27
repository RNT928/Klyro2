#include "CaptchaPort.h"

#include <openssl/crypto.h>
#include <openssl/evp.h>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <initializer_list>
#include <limits>
#include <map>
#include <mutex>
#include <regex>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace Captcha::Port
{
namespace
{
// ---------------------------------------------------------------------------
// Small JSON and string helpers
// ---------------------------------------------------------------------------
const Json* Field(const Json& object, const char* key)
{
    if (!object.is_object())
        return nullptr;
    auto it = object.find(key);
    return it == object.end() ? nullptr : &(*it);
}

const Json* Field(const Json* object, const char* key)
{
    return object == nullptr ? nullptr : Field(*object, key);
}

const Json* ObjectField(const Json* object, const char* key)
{
    const Json* value = Field(object, key);
    return value != nullptr && value->is_object() ? value : nullptr;
}

const Json* NestedObject(const Json& root, std::initializer_list<const char*> keys)
{
    const Json* current = &root;
    for (const char* key : keys)
    {
        current = ObjectField(current, key);
        if (current == nullptr)
            return nullptr;
    }
    return current;
}

bool NumberValue(const Json* value, double& out)
{
    if (value == nullptr || !value->is_number())
        return false;
    out = value->get<double>();
    return std::isfinite(out);
}

bool NumberField(const Json* object, const char* key, double& out)
{
    return NumberValue(Field(object, key), out);
}

double FloatField(const Json* object, const char* key, double fallback = 0.0)
{
    double value = 0.0;
    return NumberField(object, key, value) ? value : fallback;
}

std::string StringField(const Json* object, const char* key)
{
    const Json* value = Field(object, key);
    return value != nullptr && value->is_string() ? value->get<std::string>() : std::string();
}

bool BoolValue(const Json* value, bool& out)
{
    if (value == nullptr || !value->is_boolean())
        return false;
    out = value->get<bool>();
    return true;
}

bool BoolField(const Json* object, const char* key, bool& out)
{
    return BoolValue(Field(object, key), out);
}

bool IsExplicitFalse(const Json* object, const char* key)
{
    const Json* value = Field(object, key);
    return value != nullptr && value->is_boolean() && !value->get<bool>();
}

bool JsonInteger(const Json* value, long long& out)
{
    if (value == nullptr || !value->is_number())
        return false;
    if (value->is_number_unsigned())
    {
        const unsigned long long number = value->get<unsigned long long>();
        if (number > static_cast<unsigned long long>(std::numeric_limits<long long>::max()))
            return false;
        out = static_cast<long long>(number);
        return true;
    }
    if (value->is_number_integer())
    {
        out = value->get<long long>();
        return true;
    }
    const double number = value->get<double>();
    if (!std::isfinite(number) || number != std::trunc(number) || number < -9.0e15 ||
        number > 9.0e15)
        return false;
    out = static_cast<long long>(number);
    return true;
}

Json NumberJson(double value)
{
    if (std::isfinite(value) && value == std::trunc(value) && value >= -9007199254740992.0 &&
        value <= 9007199254740992.0)
        return Json(static_cast<long long>(value));
    return Json(value);
}

bool Contains(const std::string& text, const char* needle)
{
    return text.find(needle) != std::string::npos;
}

bool StartsWith(const std::string& text, const char* prefix)
{
    return text.rfind(prefix, 0) == 0;
}

std::string LocalLower(std::string value)
{
    for (char& ch : value)
        ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    return value;
}

std::string LocalTrim(std::string value)
{
    std::size_t start = 0;
    while (start < value.size() && std::isspace(static_cast<unsigned char>(value[start])))
        ++start;
    std::size_t end = value.size();
    while (end > start && std::isspace(static_cast<unsigned char>(value[end - 1])))
        --end;
    return value.substr(start, end - start);
}

std::string Sha256Bytes(std::string_view value)
{
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int length = 0;
    const char* data = value.data() != nullptr ? value.data() : "";
    if (EVP_Digest(data, value.size(), digest, &length, EVP_sha256(), nullptr) != 1 ||
        length != 32)
        return std::string(32, '\0');
    return std::string(reinterpret_cast<const char*>(digest), length);
}

std::string Sha256HexLocal(std::string_view value)
{
    static const char* hex = "0123456789abcdef";
    const std::string digest = Sha256Bytes(value);
    std::string out;
    out.reserve(digest.size() * 2);
    for (unsigned char byte : digest)
    {
        out.push_back(hex[byte >> 4]);
        out.push_back(hex[byte & 0x0f]);
    }
    return out;
}

std::int64_t LocalNowMillis()
{
    using namespace std::chrono;
    return duration_cast<milliseconds>(system_clock::now().time_since_epoch()).count();
}

// ---------------------------------------------------------------------------
// Evidence families
// ---------------------------------------------------------------------------
bool IsKnownEvidenceFamily(const std::string& family)
{
    static const std::set<std::string> known = {
        "pointer_absence",       "pointer_path",          "pointer_provenance",
        "typing_cadence",        "field_injection",       "interaction_speed",
        "interaction_cadence",   "execution_timing",      "notification_state",
        "platform_coherence",    "explicit_automation",   "proof_of_work",
        "agent_declaration",     "agent_authentication",  "network_origin",
        "request_headers",       "transport_fingerprint", "browser_surface",
        "graphics_surface",      "touch_provenance",      "touch_path",
        "device_sensors",        "form_submission",       "paste_behavior",
        "scroll_behavior",       "fingerprint_churn",     "rate_behavior",
        "media_surface",         "input_capability",
    };
    return known.find(family) != known.end();
}

std::string EvidenceFamilyForDetection(const DetectionResult& detection)
{
    if (IsKnownEvidenceFamily(detection.evidenceFamily))
        return detection.evidenceFamily;
    const std::string& reason = detection.reason;
    const std::string lower = LocalLower(reason);

    if (Contains(reason, "No mouse movement detected") ||
        Contains(reason, "No approach trajectory") ||
        Contains(reason, "No exploratory mouse movement") ||
        Contains(reason, "Zero mouse, touch, or keyboard events") ||
        Contains(reason, "Insufficient mouse movement"))
        return "pointer_absence";

    if (Contains(reason, "Mouse movement lacks natural micro-tremor") ||
        Contains(reason, "Mouse path to target is unnaturally direct") ||
        Contains(reason, "Mouse event timing unnaturally consistent") ||
        Contains(reason, "Mouse velocity too consistent") ||
        Contains(reason, "No overshoot corrections") ||
        Contains(reason, "Mouse movements too straight") ||
        Contains(reason, "Too few direction changes"))
        return "pointer_path";

    if (Contains(reason, "Pointer moves never coalesced") ||
        Contains(reason, "Pointer movement deltas incoherent") ||
        Contains(lower, "teleport click"))
        return "pointer_provenance";

    if (Contains(lower, "typing rhythm") || Contains(lower, "typing speed impossibly fast") ||
        Contains(lower, "keystroke cadence") || Contains(lower, "typing cadence is mechanical") ||
        Contains(lower, "keydown/keyup ratio") || Contains(lower, "short key holds"))
        return "typing_cadence";

    if (Contains(lower, "field populated without keystrokes") ||
        Contains(lower, "filled programmatically") ||
        Contains(lower, "chars but no keyboard events"))
        return "field_injection";

    if (Contains(reason, "Interaction completed too quickly") ||
        Contains(reason, "First interaction too fast") ||
        Contains(reason, "First interaction too soon"))
        return "interaction_speed";

    if (Contains(reason, "Interaction cadence matches agent act/think loop") ||
        Contains(reason, "Unusually long interaction time") ||
        Contains(reason, "Mouse event rate abnormally"))
        return "interaction_cadence";

    if (Contains(reason, "JS execution unusually") ||
        Contains(reason, "RequestAnimationFrame timing too consistent"))
        return "execution_timing";

    if (Contains(reason, "Notifications pre-denied") ||
        Contains(reason, "Notification permission contradicts"))
        return "notification_state";

    if (Contains(reason, "Paste shortcut contradicts platform") ||
        Contains(reason, "Font set contradicts platform") ||
        Contains(reason, "UA/platform mismatch") ||
        Contains(reason, "UA claims mobile but no touch") ||
        Contains(reason, "Worker/main thread mismatch") ||
        Contains(reason, "Page and Worker disagree") ||
        Contains(reason, "Windows UA but Segoe UI font not detected") ||
        Contains(reason, "Linux UA but DejaVu Sans font not detected"))
        return "platform_coherence";

    if (StartsWith(reason, "WebDriver detected") ||
        Contains(lower, "cdp automation detected") || Contains(lower, "cdp indicator") ||
        Contains(lower, "multiple cdp indicators") || Contains(lower, "playwright artifact") ||
        (Contains(lower, "native function") && Contains(lower, "patched")) ||
        Contains(reason, "Function.prototype.toString is proxied"))
        return "explicit_automation";

    if (Contains(reason, "PoW verification failed") ||
        Contains(reason, "PoW completed impossibly fast") ||
        Contains(reason, "PoW timing suggests external processing") ||
        Contains(reason, "Challenge nonce mismatch") ||
        Contains(reason, "Challenge solved too fast") ||
        Contains(reason, "Challenge submitted before the required delay") ||
        Contains(reason, "No PoW solution provided") ||
        Contains(reason, "Signals tampered after PoW"))
        return "proof_of_work";

    if (Contains(reason, "Declared AI agent user-agent") ||
        Contains(reason, "User-Agent indicates bot") ||
        Contains(reason, "Automation pattern in User-Agent"))
        return "agent_declaration";

    if (Contains(reason, "Web Bot Auth") || Contains(reason, "Signed agent request"))
        return "agent_authentication";

    if (Contains(reason, "known datacenter IP") ||
        Contains(reason, "Reverse DNS suggests VPN/proxy"))
        return "network_origin";

    if (Contains(reason, "expected browser headers") ||
        Contains(reason, "Suspicious header present") ||
        Contains(reason, "Invalid Accept-Language") ||
        Contains(reason, "Unusual Accept-Encoding"))
        return "request_headers";

    if (Contains(reason, "TLS fingerprint matches") ||
        Contains(reason, "TLS JA4 fingerprint matches"))
        return "transport_fingerprint";

    if (Contains(reason, "No browser plugins") || Contains(reason, "No navigator.languages") ||
        Contains(reason, "Window lacks outer dimensions") ||
        Contains(reason, "Viewport equals window size") ||
        Contains(reason, "window.chrome missing") || Contains(reason, "Very few navigator APIs") ||
        Contains(reason, "Very few fonts detected") ||
        Contains(reason, "No local IP addresses detected via WebRTC") ||
        Contains(reason, "DOMRect"))
        return "browser_surface";

    if (Contains(reason, "Software WebGL renderer") ||
        Contains(reason, "Software/virtualized WebGL renderer") ||
        Contains(reason, "Canvas fingerprinting blocked") ||
        Contains(reason, "Canvas readback changed"))
        return "graphics_surface";

    if (Contains(lower, "touch force is identical") || Contains(lower, "touches report force=1.0") ||
        Contains(lower, "touch contact radius identical") ||
        Contains(lower, "touches lack identifier tracking"))
        return "touch_provenance";

    if (Contains(reason, "Touch path too straight") ||
        Contains(reason, "Touch path has no micro-tremor") ||
        Contains(reason, "Touch path has zero direction changes"))
        return "touch_path";

    if (Contains(reason, "Motion sensor active but flat") ||
        Contains(reason, "Orientation sensor active but completely flat"))
        return "device_sensors";

    if (Contains(reason, "Form submitted programmatically") ||
        Contains(reason, "Form submitted too quickly") ||
        Contains(reason, "Form submitted with no user interaction") ||
        Contains(reason, "Very few events before submit"))
        return "form_submission";

    if (Contains(reason, "filled mostly by paste"))
        return "paste_behavior";

    if (Contains(reason, "Page scrolled by API rather than by gesture"))
        return "scroll_behavior";

    if (Contains(reason, "IP has used many different fingerprints") ||
        Contains(reason, "Fingerprint seen from many IPs"))
        return "fingerprint_churn";

    if (Contains(reason, "Verification rate exceeded") ||
        Contains(reason, "Rate limit exceeded") || Contains(reason, "High request rate"))
        return "rate_behavior";

    if (Contains(lower, "media devices") || Contains(lower, "speech voices") ||
        Contains(lower, "speech synthesis voices") || Contains(lower, "audiocontext"))
        return "media_surface";

    if (Contains(reason, "CSS reports coarse pointer") ||
        Contains(reason, "Fine pointer reported but no hover"))
        return "input_capability";

    return "unclassified";
}

// ---------------------------------------------------------------------------
// Experimental observation helpers
// ---------------------------------------------------------------------------
struct Observation
{
    std::string mode = "observe";
    std::string status = "unknown";
    std::vector<ExperimentalDetection> detections;
    Json details = nullptr;

    Json ToJson() const
    {
        Json out = Json::object();
        out["mode"] = mode;
        out["status"] = status;
        Json list = Json::array();
        for (const auto& detection : detections)
        {
            Json item = Json::object();
            item["id"] = detection.id;
            item["reason"] = detection.reason;
            list.push_back(std::move(item));
        }
        out["detections"] = std::move(list);
        if (!details.is_null())
            out["details"] = details;
        return out;
    }
};

ExperimentalDetection Detection(const char* id, const std::string& reason)
{
    ExperimentalDetection detection;
    detection.id = id;
    detection.reason = reason;
    return detection;
}

bool TimingCount(const Json* value, double low, double high, double& out)
{
    double number = 0.0;
    if (!NumberValue(value, number))
        return false;
    if (number != std::trunc(number) || number < low || number > high)
        return false;
    out = number;
    return true;
}

struct TimingSummary
{
    double samples = 0.0;
    double mean = 0.0;
    double variance = 0.0;
};

bool ReadTimingSummary(const Json* value, double maximum, TimingSummary& out)
{
    const Json* summary = value != nullptr && value->is_object() ? value : nullptr;
    double samples = 0.0;
    double mean = 0.0;
    double variance = 0.0;
    double low = 0.0;
    double high = 0.0;
    const bool samplesOk = TimingCount(Field(summary, "samples"), 20.0, maximum, samples);
    const bool meanOk = NumberField(summary, "mean", mean);
    const bool varianceOk = NumberField(summary, "variance", variance);
    const bool lowOk = NumberField(summary, "min", low);
    const bool highOk = NumberField(summary, "max", high);
    out.samples = samples;
    out.mean = mean;
    out.variance = variance;
    return samplesOk && meanOk && varianceOk && lowOk && highOk && low >= 20.0 && high <= 2000.0 &&
           low < high && mean > low && mean < high && variance > 0.0 &&
           variance <= (high - low) * (high - low) / 4.0;
}

Observation InputTimingObservation(const Json& signals)
{
    Observation result;
    const Json* behavioral = ObjectField(&signals, "behavioral");
    const Json* typing = NestedObject(signals, {"formAnalysis", "typing"});
    const Json* timing = NestedObject(signals, {"behavioral", "inputForensics", "keyTiming"});

    double version = 0.0;
    if (!NumberField(timing, "version", version) || version != 1.0)
        return result;
    double keys = 0.0;
    if (!TimingCount(Field(timing, "keydowns"), 21.0, 200.0, keys))
        return result;
    double points = 0.0;
    if (!TimingCount(Field(behavioral, "totalPoints"), 1.0, 1000000.0, points))
        return result;
    double input = 0.0;
    if (!NumberField(typing, "inputEvents", input) || input != keys)
        return result;
    bool pointerHasNonMouseType = false;
    if (!BoolField(behavioral, "pointerHasNonMouseType", pointerHasNonMouseType))
        return result;
    if (pointerHasNonMouseType)
        return result;

    const Json* zeroFields[] = {
        Field(behavioral, "touchEvents"),        Field(typing, "pasteEvents"),
        Field(typing, "pasteInputs"),            Field(typing, "inputsWithoutKeys"),
        Field(typing, "inputsWithoutInputType"),
    };
    for (const Json* field : zeroFields)
    {
        double value = 0.0;
        if (!NumberValue(field, value) || value != 0.0)
            return result;
    }

    TimingSummary intervals;
    TimingSummary holds;
    if (!ReadTimingSummary(Field(timing, "intervals"), 199.0, intervals) ||
        !ReadTimingSummary(Field(timing, "holds"), 200.0, holds))
        return result;
    if (intervals.samples != keys - 1.0 || holds.samples != keys)
        return result;

    result.status = "clear";
    const auto regular = [](const TimingSummary& summary) {
        const double limit = summary.mean * 0.08;
        return summary.variance < limit * limit;
    };
    if (regular(intervals) && regular(holds))
    {
        result.status = "detected";
        result.detections.push_back(Detection(
            "regular-input-timing",
            "Regular input timing; descriptive observation, not proof of automation"));
    }
    return result;
}

bool AnimationRealm(const Json* value, bool& match)
{
    match = false;
    if (value == nullptr || !value->is_object())
        return false;
    const Json* status = Field(*value, "status");
    if (status == nullptr || !status->is_string() || status->get<std::string>() != "ok")
        return false;
    const Json* specified = Field(*value, "specified");
    if (specified == nullptr || !specified->is_array() || specified->size() != 3)
        return false;
    for (const auto& raw : *specified)
    {
        double number = 0.0;
        if (!NumberValue(&raw, number) || number != 1000.0)
            return false;
    }
    const Json* durations = Field(*value, "durations");
    if (durations == nullptr || !durations->is_array() || durations->size() != 3)
        return false;
    bool allMatch = true;
    for (std::size_t rowIndex = 0; rowIndex < durations->size(); ++rowIndex)
    {
        const Json& rawRow = (*durations)[rowIndex];
        if (!rawRow.is_array() || rawRow.size() != 4)
            return false;
        const double want = rowIndex == 2 ? 1000.0 : 0.0;
        for (const auto& raw : rawRow)
        {
            double number = 0.0;
            if (!NumberValue(&raw, number) || number < 0.0 || number > 1e9)
                return false;
            allMatch = allMatch && number == want;
        }
    }
    match = allMatch;
    return true;
}

Observation AnimationObservation(const Json& signals)
{
    Observation result;
    const Json* probe =
        NestedObject(signals, {"environmental", "animationConsistency"});
    double version = 0.0;
    if (!NumberField(probe, "version", version) || version != 1.0)
        return result;
    bool mainMatch = false;
    bool frameMatch = false;
    const bool mainOk = AnimationRealm(Field(probe, "main"), mainMatch);
    const bool frameOk = AnimationRealm(Field(probe, "iframe"), frameMatch);
    if (!mainOk || !frameOk)
        return result;
    result.status = "clear";
    if (mainMatch && frameMatch)
    {
        result.status = "detected";
        result.detections.push_back(Detection(
            "animation-timing-inconsistency",
            "Browser API timing inconsistency; experimental observation, not proof of automation"));
    }
    return result;
}

Observation ExternalCDPInputObservation(const Json& signals)
{
    Observation result;
    const Json* typing = NestedObject(signals, {"formAnalysis", "typing"});
    const Json* scroll = NestedObject(signals, {"behavioral", "scrollMorphology"});
    double inputEvents = 0.0;
    double inputsWithoutKeys = 0.0;
    double inputsWithoutInputType = 0.0;
    double selectAllShortcuts = 0.0;
    double pasteEvents = 0.0;
    double pasteInputs = 0.0;
    double gestures = 0.0;
    double instantRatio = 0.0;
    if (!NumberField(typing, "inputEvents", inputEvents) ||
        !NumberField(typing, "inputsWithoutKeys", inputsWithoutKeys) ||
        !NumberField(typing, "inputsWithoutInputType", inputsWithoutInputType) ||
        !NumberField(typing, "selectAllShortcuts", selectAllShortcuts) ||
        !NumberField(typing, "pasteEvents", pasteEvents) ||
        !NumberField(typing, "pasteInputs", pasteInputs) ||
        !NumberField(scroll, "gestures", gestures) ||
        !NumberField(scroll, "instantRatio", instantRatio))
        return result;

    const bool syntheticFill = inputEvents > 0.0 && inputsWithoutKeys > 0.0 &&
                               inputsWithoutInputType > 0.0 && pasteEvents == 0.0 &&
                               pasteInputs == 0.0;
    const bool selectAll = selectAllShortcuts > 0.0;
    const bool repeatedInstantScroll = gestures >= 2.0 && instantRatio > 0.5;
    result.status = "clear";
    if (syntheticFill && selectAll && repeatedInstantScroll)
    {
        result.status = "detected";
        result.detections.push_back(Detection(
            "external-cdp-form-input-shape",
            "External-CDP form-input shape; observe only because assistive input, autofill, "
            "shortcuts, and navigation can overlap"));
    }
    return result;
}

bool HiddenActionKinds(const Json* value, std::vector<std::string>& kinds)
{
    kinds.clear();
    if (value == nullptr || !value->is_array())
        return false;
    for (const auto& item : *value)
    {
        if (!item.is_string())
            return false;
        kinds.push_back(item.get<std::string>());
    }
    if (kinds.empty() || kinds.size() > 2)
        return false;
    for (std::size_t i = 1; i < kinds.size(); ++i)
    {
        if (kinds[i] < kinds[i - 1])
            return false;
    }
    std::set<std::string> seen;
    for (const auto& kind : kinds)
    {
        if (kind != "keyboard" && kind != "pointer")
            return false;
        if (!seen.insert(kind).second)
            return false;
    }
    return true;
}

Observation PointerPressProvenanceObservation(const Json& signals)
{
    Observation result;
    const Json* summary =
        NestedObject(signals, {"behavioral", "inputForensics", "pressProvenance"});
    double version = 0.0;
    double maximum = 0.0;
    double presses = 0.0;
    double zero = 0.0;
    double samePoint = 0.0;
    double distinct = 0.0;
    bool supported = false;
    bool truncated = false;
    const bool versionOk = NumberField(summary, "version", version);
    const bool maximumOk = NumberField(summary, "maxPresses", maximum);
    const bool supportedOk = BoolField(summary, "supported", supported);
    const bool truncatedOk = BoolField(summary, "truncated", truncated);
    const bool pressesOk = TimingCount(Field(summary, "mousePresses"), 0.0, 64.0, presses);
    const bool zeroOk =
        TimingCount(Field(summary, "zeroPressurePresses"), 0.0, 64.0, zero);
    const bool samePointOk =
        TimingCount(Field(summary, "samePointMovePresses"), 0.0, 64.0, samePoint);
    const bool distinctOk =
        TimingCount(Field(summary, "distinctPressPlaces"), 0.0, 64.0, distinct);
    if (!versionOk || version != 1.0 || !maximumOk || maximum != 64.0 || !supportedOk ||
        !supported || !truncatedOk || truncated || !pressesOk || !zeroOk || !samePointOk ||
        !distinctOk || presses < 3.0 || zero > presses || samePoint > presses || distinct < 1.0 ||
        distinct > presses)
        return result;

    result.status = "observed";
    Json details = Json::object();
    details["version"] = 1;
    details["evidenceFamily"] = "pointer_provenance";
    details["mousePresses"] = NumberJson(presses);
    details["zeroPressurePresses"] = NumberJson(zero);
    details["samePointMovePresses"] = NumberJson(samePoint);
    details["distinctPressPlaces"] = NumberJson(distinct);
    details["zeroPressureRatio"] = NumberJson(zero / presses);
    details["samePointMoveRatio"] = NumberJson(samePoint / presses);
    details["repeatedPlacementRatio"] = NumberJson(1.0 - distinct / presses);
    result.details = std::move(details);
    return result;
}

Observation HiddenPageInputObservation(const Json& signals)
{
    Observation result;
    const Json* summary =
        NestedObject(signals, {"behavioral", "inputForensics", "hiddenPageInput"});
    double version = 0.0;
    double maximum = 0.0;
    double events = 0.0;
    double pointerDowns = 0.0;
    double focused = 0.0;
    bool supported = false;
    bool truncated = false;
    const bool versionOk = NumberField(summary, "version", version);
    const bool maximumOk = NumberField(summary, "maxEvents", maximum);
    const bool supportedOk = BoolField(summary, "supported", supported);
    const bool truncatedOk = BoolField(summary, "truncated", truncated);
    const bool eventsOk =
        TimingCount(Field(summary, "hiddenTrustedEvents"), 0.0, 64.0, events);
    const bool pointerOk =
        TimingCount(Field(summary, "hiddenTrustedPointerDowns"), 0.0, 64.0, pointerDowns);
    const bool focusedOk =
        TimingCount(Field(summary, "hiddenTrustedFocusedEvents"), 0.0, 64.0, focused);
    std::vector<std::string> kinds;
    const bool kindsOk = HiddenActionKinds(Field(summary, "actionKinds"), kinds);
    if (!versionOk || version != 1.0 || !maximumOk || maximum != 64.0 || !supportedOk ||
        !supported || !truncatedOk || !eventsOk || !pointerOk || !focusedOk || !kindsOk ||
        events == 0.0 || pointerDowns > events || focused > events ||
        (truncated && events != 64.0))
        return result;

    bool hasPointer = false;
    bool hasKeyboard = false;
    for (const auto& kind : kinds)
    {
        if (kind == "pointer")
            hasPointer = true;
        if (kind == "keyboard")
            hasKeyboard = true;
    }
    if (hasPointer != (pointerDowns > 0.0) || hasKeyboard != (events > pointerDowns))
        return result;

    result.status = "observed";
    Json details = Json::object();
    details["version"] = 1;
    details["evidenceFamily"] = "page_visibility_input";
    details["hiddenTrustedEvents"] = NumberJson(events);
    details["hiddenTrustedPointerDowns"] = NumberJson(pointerDowns);
    details["hiddenTrustedFocusedEvents"] = NumberJson(focused);
    details["actionKinds"] = kinds;
    details["truncated"] = truncated;
    result.details = std::move(details);
    return result;
}

// ---------------------------------------------------------------------------
// Identity coherence observation
// ---------------------------------------------------------------------------
struct IdentityAxis
{
    std::string id;
    std::string dimension;
    std::vector<std::string> observed;
    std::string subject;
};

const std::regex& Direct3DRegex()
{
    static const std::regex re("direct3d|\\bd3d(9|11|12)\\b", std::regex::icase);
    return re;
}

const std::regex& MetalRegex()
{
    static const std::regex re("\\bmetal\\b", std::regex::icase);
    return re;
}

const std::regex& BlinkUARegex()
{
    static const std::regex re("(?:Chrome|Chromium|CriOS|Edg|EdgiOS|OPR|SamsungBrowser)/");
    return re;
}

const std::regex& BlinkErrorRegex()
{
    static const std::regex re("Cannot read propert(?:y|ies) of null", std::regex::icase);
    return re;
}

const std::regex& GeckoErrorRegex()
{
    static const std::regex re("null has no properties|can't access property [\"']foo[\"'] of null",
                               std::regex::icase);
    return re;
}

const std::regex& WebKitErrorRegex()
{
    static const std::regex re("null is not an object", std::regex::icase);
    return re;
}

const std::regex& IdentityJa4Regex()
{
    static const std::regex re(
        "^[tqd](?:13|12|11|10|s[123])[di][0-9]{4}[A-Za-z0-9]{2}_([0-9a-f]{12})_[0-9a-f]{12}$");
    return re;
}

bool RegexMatch(const std::regex& re, const std::string& value)
{
    return std::regex_search(value, re);
}

std::vector<std::string> ClaimedOS(const std::string& ua, double maxTouchPoints)
{
    if (ua.empty())
        return {};
    if (Contains(ua, "iPhone") || Contains(ua, "iPad") || Contains(ua, "iPod"))
        return {"ios"};
    if (Contains(ua, "Android"))
        return {"android"};
    if (Contains(ua, "CrOS"))
        return {"chromeos"};
    if (Contains(ua, "Windows"))
        return {"windows"};
    if (Contains(ua, "Macintosh") || Contains(ua, "Mac OS X"))
    {
        if (maxTouchPoints > 1.0)
            return {"macos", "ios"};
        return {"macos"};
    }
    if (Contains(ua, "Linux") || Contains(ua, "X11"))
        return {"linux"};
    return {};
}

std::vector<std::string> ClaimedEngine(const std::string& ua, double maxTouchPoints)
{
    if (ua.empty())
        return {};
    if (Contains(ua, "iPhone") || Contains(ua, "iPad") || Contains(ua, "iPod"))
        return {"webkit"};
    if ((Contains(ua, "Macintosh") || Contains(ua, "Mac OS X")) && maxTouchPoints > 1.0)
        return {"webkit"};
    if (Contains(ua, "Firefox/"))
        return {"gecko"};
    if (RegexMatch(BlinkUARegex(), ua))
        return {"blink"};
    if (Contains(ua, "AppleWebKit/") && Contains(ua, "Safari/"))
        return {"webkit"};
    return {};
}

IdentityAxis GpuBackendAxis(const Json* env)
{
    IdentityAxis axis;
    axis.id = "gpu-backend-os-mismatch";
    axis.dimension = "os";
    const Json* webgl = ObjectField(env, "webglInfo");
    if (IsExplicitFalse(webgl, "supported"))
        return axis;
    const std::string renderer = StringField(webgl, "renderer");
    const bool d3d = RegexMatch(Direct3DRegex(), renderer);
    const bool metal = RegexMatch(MetalRegex(), renderer);
    if (d3d && !metal)
    {
        axis.observed = {"windows"};
        axis.subject = "WebGL Direct3D backend";
    }
    else if (metal && !d3d)
    {
        axis.observed = {"macos", "ios"};
        axis.subject = "WebGL Metal backend";
    }
    return axis;
}

IdentityAxis FontSetAxis(const Json* env)
{
    IdentityAxis axis;
    axis.id = "font-set-os-mismatch";
    axis.dimension = "os";
    const Json* fonts = ObjectField(env, "fontsInfo");
    if (fonts == nullptr || IsExplicitFalse(fonts, "supported") ||
        FloatField(fonts, "count", 0.0) < 3.0)
        return axis;
    const auto has = [&fonts](const char* key) {
        bool value = false;
        return BoolField(fonts, key, value) && value;
    };
    const bool mac = has("hasSFPro") || has("hasMenlo");
    const bool win = has("hasSegoeUI") || has("hasCalibri");
    if (win && !mac)
    {
        axis.observed = {"windows"};
        axis.subject = "Font set (Windows faces)";
    }
    else if (mac && !win)
    {
        axis.observed = {"macos", "ios"};
        axis.subject = "Font set (macOS faces)";
    }
    return axis;
}

std::string ErrorEngine(const Json* env)
{
    const Json* fingerprint = ObjectField(env, "errorFingerprint");
    if (fingerprint == nullptr || IsExplicitFalse(fingerprint, "supported"))
        return "";
    const std::string message = StringField(fingerprint, "typeError");
    if (RegexMatch(BlinkErrorRegex(), message))
        return "blink";
    if (RegexMatch(GeckoErrorRegex(), message))
        return "gecko";
    if (RegexMatch(WebKitErrorRegex(), message))
        return "webkit";
    return "";
}

std::string MathEngine(const Json* env)
{
    const Json* fingerprint = ObjectField(env, "mathFingerprint");
    if (fingerprint == nullptr || IsExplicitFalse(fingerprint, "supported"))
        return "";
    const std::string hash = StringField(fingerprint, "hash");
    if (hash == "6256c877")
        return "blink";
    if (hash == "97ad9")
        return "gecko";
    if (hash == "-1128d0aa")
        return "webkit";
    return "";
}

std::string ProbeEngine(const Json* env)
{
    const Json* probes = ObjectField(env, "engineProbes");
    if (probes == nullptr || IsExplicitFalse(probes, "supported"))
        return "";
    std::vector<std::string> candidates;
    const auto isTrue = [&probes](const char* key) {
        bool value = false;
        return BoolField(probes, key, value) && value;
    };
    if (isTrue("errorCaptureStackTrace"))
        candidates.push_back("blink");
    if (isTrue("mozAppearance"))
        candidates.push_back("gecko");
    if (isTrue("webkitTouchCallout"))
        candidates.push_back("webkit");
    if (candidates.size() == 1)
        return candidates[0];
    return "";
}

IdentityAxis JsEngineAxis(const Json* env)
{
    IdentityAxis axis;
    axis.id = "js-engine-mismatch";
    axis.dimension = "engine";
    std::vector<std::string> measured;
    for (const std::string& engine : {ErrorEngine(env), MathEngine(env), ProbeEngine(env)})
    {
        if (!engine.empty())
            measured.push_back(engine);
    }
    if (measured.size() < 2)
        return axis;
    for (std::size_t i = 1; i < measured.size(); ++i)
    {
        if (measured[i] != measured[0])
            return axis;
    }
    const std::string& engine = measured[0];
    std::string label = engine;
    if (engine == "blink")
        label = "Blink";
    else if (engine == "gecko")
        label = "Gecko";
    else if (engine == "webkit")
        label = "WebKit";
    axis.observed = {engine};
    axis.subject = "JavaScript engine (" + label + ")";
    return axis;
}

IdentityAxis TlsFamilyAxis(const std::string& ja4)
{
    IdentityAxis axis;
    axis.id = "tls-family-mismatch";
    axis.dimension = "engine";
    const std::string trimmed = LocalTrim(ja4);
    std::smatch match;
    if (!std::regex_match(trimmed, match, IdentityJa4Regex()) || match.size() != 2)
        return axis;
    const std::string cipherFamily = match[1].str();
    std::string engine;
    if (cipherFamily == "55b375c5d22e")
        engine = "blink";
    else if (cipherFamily == "5b57614c22b0")
        engine = "gecko";
    else if (cipherFamily == "a09f3c656075")
        engine = "webkit";
    if (engine.empty())
        return axis;
    std::string label = engine;
    if (engine == "blink")
        label = "Blink";
    else if (engine == "gecko")
        label = "Gecko";
    else if (engine == "webkit")
        label = "WebKit";
    axis.observed = {engine};
    axis.subject = "TLS client family (" + label + ")";
    return axis;
}

bool IdentityOverlap(const std::vector<std::string>& left,
                     const std::vector<std::string>& right)
{
    for (const auto& a : left)
    {
        for (const auto& b : right)
        {
            if (a == b)
                return true;
        }
    }
    return false;
}

std::string IdentityLabel(const std::string& dimension,
                          const std::vector<std::string>& values)
{
    std::vector<std::string> order;
    std::map<std::string, std::string> names;
    if (dimension == "engine")
    {
        order = {"blink", "gecko", "webkit"};
        names = {{"blink", "Blink"}, {"gecko", "Gecko"}, {"webkit", "WebKit"}};
    }
    else
    {
        order = {"windows", "macos", "ios", "android", "chromeos", "linux"};
        names = {{"windows", "Windows"}, {"macos", "macOS"}, {"ios", "iOS"},
                 {"android", "Android"}, {"chromeos", "ChromeOS"}, {"linux", "Linux"}};
    }
    std::vector<std::string> labels;
    for (const auto& entry : order)
    {
        for (const auto& value : values)
        {
            if (value == entry)
                labels.push_back(names[entry]);
        }
    }
    std::string joined;
    for (std::size_t i = 0; i < labels.size(); ++i)
    {
        if (i > 0)
            joined += "/";
        joined += labels[i];
    }
    return joined;
}

std::string IdentityContradictionsAgree(const std::vector<IdentityAxis>& axes)
{
    for (std::size_t i = 0; i < axes.size(); ++i)
    {
        for (std::size_t j = i + 1; j < axes.size(); ++j)
        {
            if (axes[i].dimension == axes[j].dimension &&
                IdentityOverlap(axes[i].observed, axes[j].observed))
                return axes[i].dimension;
        }
    }
    return "";
}

Observation IdentityObservation(const Json& signals, const std::string& ja4)
{
    Observation result;
    const Json* env = ObjectField(&signals, "environmental");
    const Json* navigator = ObjectField(env, "navigator");
    const std::string ua = StringField(navigator, "userAgent");
    const double touchPoints = FloatField(navigator, "maxTouchPoints", 0.0);
    const std::vector<std::string> claimedOs = ClaimedOS(ua, touchPoints);
    const std::vector<std::string> claimedEngine = ClaimedEngine(ua, touchPoints);

    const auto claimFor = [&](const std::string& dimension) {
        return dimension == "engine" ? claimedEngine : claimedOs;
    };

    std::vector<IdentityAxis> known;
    for (IdentityAxis axis : {GpuBackendAxis(env), FontSetAxis(env), JsEngineAxis(env),
                              TlsFamilyAxis(ja4)})
    {
        if (!axis.observed.empty() && !claimFor(axis.dimension).empty())
            known.push_back(std::move(axis));
    }
    if (known.empty())
        return result;

    std::vector<IdentityAxis> contradicting;
    for (const auto& axis : known)
    {
        const std::vector<std::string> claim = claimFor(axis.dimension);
        if (!IdentityOverlap(axis.observed, claim))
        {
            contradicting.push_back(axis);
            const std::string claimedSubject = axis.dimension == "engine" ? "browser engine" : "OS";
            result.detections.push_back(Detection(
                axis.id.c_str(),
                axis.subject + " contradicts claimed " + claimedSubject + " (" +
                    IdentityLabel(axis.dimension, claim) + ")"));
        }
    }

    bool disagree = false;
    for (std::size_t i = 0; i < known.size(); ++i)
    {
        for (std::size_t j = i + 1; j < known.size(); ++j)
        {
            if (known[i].dimension == known[j].dimension &&
                !IdentityOverlap(known[i].observed, known[j].observed))
                disagree = true;
        }
    }
    const std::string agreedDimension = IdentityContradictionsAgree(contradicting);
    if (disagree)
    {
        result.detections.push_back(
            Detection("identity-axes-disagree", "Measured properties disagree with each other"));
    }
    else if (!agreedDimension.empty())
    {
        const std::string claimedSubject =
            agreedDimension == "engine" ? "browser engine" : "OS";
        result.detections.push_back(Detection(
            "identity-claim-contradicted",
            "Several measured properties agree with each other and contradict the claimed " +
                claimedSubject));
    }

    result.status = result.detections.empty() ? "clear" : "detected";
    return result;
}

// ---------------------------------------------------------------------------
// Human-agent handoff observation
// ---------------------------------------------------------------------------
constexpr int ActionWindowQuantumMs = 250;
constexpr int ActionWindowLimit = 48;
constexpr std::size_t ActionWindowByteLimit = 8192;

bool IsActionKind(const std::string& kind)
{
    return kind == "click" || kind == "key" || kind == "scroll" || kind == "touch";
}

bool IsActionEvidenceFamily(const std::string& family)
{
    return family == "pointer_path" || family == "pointer_provenance" ||
           family == "typing_cadence" || family == "scroll_behavior" ||
           family == "touch_provenance" || family == "field_injection";
}

struct ActionWindow
{
    int t = 0;
    std::string kind;
    int events = 0;
    std::vector<std::string> humanEvidenceFamilies;
    std::vector<std::string> agentEvidenceFamilies;
};

struct ActionWindowSet
{
    int version = 0;
    int quantumMs = 0;
    int maxWindows = 0;
    bool truncated = false;
    std::vector<ActionWindow> windows;
};

struct ActorRun
{
    std::string actor;
    int startQ = 0;
    int endQ = 0;
    int windows = 0;
    int actions = 0;
    double confidence = 0.0;
    std::vector<std::string> evidenceFamilies;
};

struct ControlHandoff
{
    std::string direction;
    int atQ = 0;
    double confidence = 0.0;
    std::vector<std::string> beforeEvidenceFamilies;
    std::vector<std::string> afterEvidenceFamilies;
};

bool ValidActionFamilies(const Json* value, std::vector<std::string>& families)
{
    if (value == nullptr || !value->is_array() || value->size() > 4)
        return false;
    families.clear();
    std::set<std::string> seen;
    for (const auto& item : *value)
    {
        if (!item.is_string())
            return false;
        const std::string family = item.get<std::string>();
        if (!IsActionEvidenceFamily(family) || !seen.insert(family).second)
            return false;
        families.push_back(family);
    }
    return true;
}

bool ParseActionWindows(const Json* value, ActionWindowSet& set)
{
    if (value == nullptr || !value->is_object())
        return false;
    const Json* truncatedValue = Field(*value, "truncated");
    if (truncatedValue == nullptr || !truncatedValue->is_boolean())
        return false;
    try
    {
        if (value->dump().size() > ActionWindowByteLimit)
            return false;
    }
    catch (...)
    {
        return false;
    }

    long long version = 0;
    long long quantum = 0;
    long long maxWindows = 0;
    if (!JsonInteger(Field(*value, "version"), version) || version != 1)
        return false;
    if (!JsonInteger(Field(*value, "quantumMs"), quantum) || quantum != ActionWindowQuantumMs)
        return false;
    if (!JsonInteger(Field(*value, "maxWindows"), maxWindows) || maxWindows != ActionWindowLimit)
        return false;
    const Json* windows = Field(*value, "windows");
    if (windows == nullptr || !windows->is_array() ||
        windows->size() > static_cast<std::size_t>(ActionWindowLimit))
        return false;

    ActionWindowSet parsed;
    parsed.version = static_cast<int>(version);
    parsed.quantumMs = static_cast<int>(quantum);
    parsed.maxWindows = static_cast<int>(maxWindows);
    parsed.truncated = truncatedValue->get<bool>();

    int previous = -1;
    for (const auto& item : *windows)
    {
        if (!item.is_object())
            return false;
        ActionWindow window;
        long long t = 0;
        long long events = 0;
        if (const Json* tValue = Field(item, "t"); tValue != nullptr && !tValue->is_null())
        {
            if (!JsonInteger(tValue, t))
                return false;
        }
        const Json* kind = Field(item, "kind");
        if (kind != nullptr && !kind->is_null())
        {
            if (!kind->is_string())
                return false;
            window.kind = kind->get<std::string>();
        }
        if (const Json* eventsValue = Field(item, "events");
            eventsValue != nullptr && !eventsValue->is_null())
        {
            if (!JsonInteger(eventsValue, events))
                return false;
        }
        if (!ValidActionFamilies(Field(item, "humanEvidenceFamilies"),
                                 window.humanEvidenceFamilies) ||
            !ValidActionFamilies(Field(item, "agentEvidenceFamilies"),
                                 window.agentEvidenceFamilies))
            return false;
        if (t < previous || t < 0 || t > 65535 || !IsActionKind(window.kind) || events < 1 ||
            events > 255)
            return false;
        window.t = static_cast<int>(t);
        window.events = static_cast<int>(events);
        previous = static_cast<int>(t);
        parsed.windows.push_back(std::move(window));
    }
    set = std::move(parsed);
    return true;
}

std::string ActionActor(const ActionWindow& window)
{
    const bool human = !window.humanEvidenceFamilies.empty();
    const bool agent = !window.agentEvidenceFamilies.empty();
    if (human == agent)
        return "unknown";
    return human ? "human" : "agent";
}

std::vector<std::string> MergeFamilies(const std::vector<std::string>& current,
                                       const std::vector<std::string>& added)
{
    std::set<std::string> seen;
    std::vector<std::string> result;
    for (const auto& family : current)
    {
        if (seen.insert(family).second)
            result.push_back(family);
    }
    for (const auto& family : added)
    {
        if (seen.insert(family).second)
            result.push_back(family);
    }
    std::sort(result.begin(), result.end());
    return result;
}

double RunConfidence(const std::vector<std::string>& families)
{
    return families.size() > 1 ? 0.9 : 0.75;
}

std::vector<ActorRun> BuildActorRuns(const std::vector<ActionWindow>& windows)
{
    std::vector<ActorRun> runs;
    for (const auto& window : windows)
    {
        const std::string actor = ActionActor(window);
        std::vector<std::string> evidence;
        if (actor == "human")
            evidence = window.humanEvidenceFamilies;
        else if (actor == "agent")
            evidence = window.agentEvidenceFamilies;

        if (!runs.empty() && runs.back().actor == actor)
        {
            ActorRun& run = runs.back();
            run.endQ = window.t;
            run.windows += 1;
            run.actions += window.events;
            run.evidenceFamilies = MergeFamilies(run.evidenceFamilies, evidence);
            if (actor != "unknown")
                run.confidence = RunConfidence(run.evidenceFamilies);
            continue;
        }
        double confidence = 0.0;
        if (actor != "unknown")
            confidence = RunConfidence(evidence);
        ActorRun run;
        run.actor = actor;
        run.startQ = window.t;
        run.endQ = window.t;
        run.windows = 1;
        run.actions = window.events;
        run.confidence = confidence;
        run.evidenceFamilies = MergeFamilies({}, evidence);
        runs.push_back(std::move(run));
    }
    return runs;
}

std::vector<ActorRun> MergeActorSegments(const std::vector<ActorRun>& segments)
{
    std::vector<ActorRun> merged;
    for (const auto& source : segments)
    {
        if (merged.empty() || merged.back().actor != source.actor)
        {
            ActorRun copy = source;
            copy.evidenceFamilies = MergeFamilies({}, source.evidenceFamilies);
            merged.push_back(std::move(copy));
            continue;
        }
        ActorRun& segment = merged.back();
        segment.endQ = source.endQ;
        segment.windows += source.windows;
        segment.actions += source.actions;
        segment.evidenceFamilies =
            MergeFamilies(segment.evidenceFamilies, source.evidenceFamilies);
        segment.confidence = RunConfidence(segment.evidenceFamilies);
    }
    return merged;
}

bool SupportedActorSegment(const ActorRun& segment)
{
    return segment.windows >= 2 || segment.evidenceFamilies.size() >= 2;
}

std::vector<ActorRun> ConfirmedActorSegments(const std::vector<ActorRun>& runs)
{
    std::vector<ActorRun> decided;
    for (const auto& run : runs)
    {
        if (run.actor != "unknown")
            decided.push_back(run);
    }
    std::vector<ActorRun> segments = MergeActorSegments(decided);
    bool changed = true;
    while (changed)
    {
        changed = false;
        for (std::size_t i = 1; i + 1 < segments.size(); ++i)
        {
            if (!SupportedActorSegment(segments[i]) &&
                segments[i - 1].actor == segments[i + 1].actor)
            {
                segments.erase(segments.begin() + static_cast<std::ptrdiff_t>(i));
                segments = MergeActorSegments(segments);
                changed = true;
                break;
            }
        }
    }
    std::vector<ActorRun> supported;
    for (const auto& segment : segments)
    {
        if (SupportedActorSegment(segment))
            supported.push_back(segment);
    }
    return MergeActorSegments(supported);
}

Json ActorRunJson(const ActorRun& run)
{
    Json out = Json::object();
    out["actor"] = run.actor;
    out["startQ"] = run.startQ;
    out["endQ"] = run.endQ;
    out["windows"] = run.windows;
    out["actions"] = run.actions;
    out["confidence"] = NumberJson(run.confidence);
    out["evidenceFamilies"] = run.evidenceFamilies;
    return out;
}

Json ControlHandoffJson(const ControlHandoff& handoff)
{
    Json out = Json::object();
    out["direction"] = handoff.direction;
    out["atQ"] = handoff.atQ;
    out["confidence"] = NumberJson(handoff.confidence);
    out["beforeEvidenceFamilies"] = handoff.beforeEvidenceFamilies;
    out["afterEvidenceFamilies"] = handoff.afterEvidenceFamilies;
    return out;
}

Json HandoffDetailsJson(bool truncated, bool includeQuantumMs, const std::vector<ActorRun>& runs,
                        const std::vector<ControlHandoff>& handoffs)
{
    Json out = Json::object();
    out["version"] = 1;
    out["truncated"] = truncated;
    if (includeQuantumMs)
        out["quantumMs"] = ActionWindowQuantumMs;
    Json runList = Json::array();
    for (const auto& run : runs)
        runList.push_back(ActorRunJson(run));
    out["runs"] = std::move(runList);
    Json handoffList = Json::array();
    for (const auto& handoff : handoffs)
        handoffList.push_back(ControlHandoffJson(handoff));
    out["handoffs"] = std::move(handoffList);
    return out;
}

Observation HandoffObservation(const Json& signals)
{
    Observation result;
    result.details = HandoffDetailsJson(false, false, {}, {});
    ActionWindowSet set;
    if (!ParseActionWindows(NestedObject(signals, {"behavioral", "actionWindows"}), set))
        return result;

    const std::vector<ActorRun> runs = BuildActorRuns(set.windows);
    const std::vector<ActorRun> confirmed = ConfirmedActorSegments(runs);
    std::vector<ControlHandoff> handoffs;
    for (std::size_t i = 1; i < confirmed.size(); ++i)
    {
        const ActorRun& before = confirmed[i - 1];
        const ActorRun& after = confirmed[i];
        ControlHandoff handoff;
        handoff.direction = before.actor + "_to_" + after.actor;
        handoff.atQ = after.startQ;
        handoff.confidence = std::min(before.confidence, after.confidence);
        handoff.beforeEvidenceFamilies = before.evidenceFamilies;
        handoff.afterEvidenceFamilies = after.evidenceFamilies;
        handoffs.push_back(std::move(handoff));
    }

    result.status = "clear";
    if (!handoffs.empty())
    {
        result.status = "detected";
        result.detections.push_back(Detection(
            "human-agent-handoff",
            "A positively supported actor run changed control within one bounded browser session"));
    }
    else if (set.truncated)
    {
        result.status = "unknown";
    }
    else
    {
        bool decided = false;
        for (const auto& run : runs)
            decided = decided || run.actor != "unknown";
        if (!decided)
            result.status = "unknown";
    }
    result.details = HandoffDetailsJson(set.truncated, true, runs, handoffs);
    return result;
}

// ---------------------------------------------------------------------------
// Category aggregation helpers used by EvaluateExperimental
// ---------------------------------------------------------------------------
std::map<std::string, double> NoisyOrByCategory(
    const std::vector<DetectionResult>& detections)
{
    std::map<std::string, double> survives;
    for (const auto& detection : detections)
    {
        auto it = survives.find(detection.category);
        if (it == survives.end())
            it = survives.emplace(detection.category, 1.0).first;
        const double strength =
            std::max(0.0, std::min(1.0, detection.score * detection.confidence));
        it->second *= 1.0 - strength;
    }
    std::map<std::string, double> result;
    for (const auto& [category, remaining] : survives)
        result[category] = std::min(1.0, 1.0 - remaining);
    return result;
}

// ---------------------------------------------------------------------------
// Siteverify helpers
// ---------------------------------------------------------------------------
std::string SanitizeLabel(const std::string& value, std::size_t maxLength)
{
    std::string cleaned;
    cleaned.reserve(value.size());
    for (unsigned char ch : value)
    {
        if (ch < 0x20 || ch == 0x7f)
            continue;
        cleaned.push_back(static_cast<char>(ch));
    }
    if (cleaned.size() > maxLength)
        cleaned.resize(maxLength);
    return cleaned;
}

std::string HostFromURLLocal(const std::string& value)
{
    if (value.empty() || value == "null")
        return "";
    for (unsigned char ch : value)
    {
        if (ch < 0x20 || ch == 0x7f)
            return "";
    }
    std::string rest;
    const auto schemePos = value.find("://");
    if (schemePos != std::string::npos)
    {
        const std::string scheme = value.substr(0, schemePos);
        if (scheme.empty() || !std::isalpha(static_cast<unsigned char>(scheme[0])))
            return "";
        for (unsigned char ch : scheme)
        {
            if (!std::isalnum(ch) && ch != '+' && ch != '-' && ch != '.')
                return "";
        }
        rest = value.substr(schemePos + 3);
    }
    else if (value.rfind("//", 0) == 0)
    {
        rest = value.substr(2);
    }
    else
    {
        return "";
    }

    const auto terminator = rest.find_first_of("/?#");
    std::string authority =
        terminator == std::string::npos ? rest : rest.substr(0, terminator);
    const auto at = authority.rfind('@');
    if (at != std::string::npos)
        authority = authority.substr(at + 1);
    if (authority.empty())
        return "";

    std::string host;
    if (authority[0] == '[')
    {
        const auto close = authority.find(']');
        if (close == std::string::npos)
            return "";
        host = authority.substr(1, close - 1);
        if (close + 1 < authority.size())
        {
            if (authority[close + 1] != ':')
                return "";
            const std::string port = authority.substr(close + 2);
            for (unsigned char ch : port)
            {
                if (!std::isdigit(ch))
                    return "";
            }
        }
    }
    else
    {
        const auto colon = authority.find(':');
        if (colon != std::string::npos)
        {
            host = authority.substr(0, colon);
            const std::string port = authority.substr(colon + 1);
            for (unsigned char ch : port)
            {
                if (!std::isdigit(ch))
                    return "";
            }
        }
        else
        {
            host = authority;
        }
    }
    if (host.empty())
        return "";
    for (unsigned char ch : host)
    {
        if (ch == ' ' || ch == '\\' || ch == '/' || ch == '?' || ch == '#' || ch == '@' ||
            ch == '[' || ch == ']' || ch == '"' || ch == '<' || ch == '>' || ch == '{' ||
            ch == '}' || ch == '|' || ch == '^' || ch == '`')
            return "";
    }

    std::string decoded;
    decoded.reserve(host.size());
    const auto hexValue = [](char ch) -> int {
        if (ch >= '0' && ch <= '9')
            return ch - '0';
        return std::tolower(static_cast<unsigned char>(ch)) - 'a' + 10;
    };
    for (std::size_t i = 0; i < host.size(); ++i)
    {
        if (host[i] == '%')
        {
            if (i + 2 >= host.size() || !std::isxdigit(static_cast<unsigned char>(host[i + 1])) ||
                !std::isxdigit(static_cast<unsigned char>(host[i + 2])))
                return "";
            const int value = hexValue(host[i + 1]) * 16 + hexValue(host[i + 2]);
            decoded.push_back(static_cast<char>(value));
            i += 2;
        }
        else
        {
            decoded.push_back(host[i]);
        }
    }
    for (unsigned char ch : decoded)
    {
        if (ch <= 0x20 || ch == 0x7f)
            return "";
    }
    return LocalLower(decoded);
}
} // namespace

// ---------------------------------------------------------------------------
// Public: evidence families
// ---------------------------------------------------------------------------
std::vector<DetectionResult> AnnotateEvidenceFamilies(
    const std::vector<DetectionResult>& detections)
{
    std::vector<DetectionResult> result = detections;
    for (auto& detection : result)
        detection.evidenceFamily = EvidenceFamilyForDetection(detection);
    return result;
}

// ---------------------------------------------------------------------------
// Public: experimental evaluation
// ---------------------------------------------------------------------------
ExperimentalResult EvaluateExperimental(const Json& signals, double productionScore,
                                        const std::vector<DetectionResult>& detections,
                                        bool blocking, double threshold, const std::string& ja4)
{
    ExperimentalResult result;
    result.mode = "observe";
    result.policy = "stealth-corroboration-v1";
    result.score = productionScore;
    result.wouldBlock = false;
    result.detections.clear();
    result.corroboratingCategories.clear();
    result.observations = Json::object();
    result.observations["regular-input-timing-v1"] = InputTimingObservation(signals).ToJson();
    result.observations["animation-consistency-v1"] = AnimationObservation(signals).ToJson();
    result.observations["identity-coherence-v1"] = IdentityObservation(signals, ja4).ToJson();
    result.observations["external-cdp-input-shape-v1"] =
        ExternalCDPInputObservation(signals).ToJson();
    result.observations["human-agent-handoff-v1"] = HandoffObservation(signals).ToJson();

    const Json* inputForensics = NestedObject(signals, {"behavioral", "inputForensics"});
    if (inputForensics != nullptr)
    {
        if (Field(*inputForensics, "pressProvenance") != nullptr)
            result.observations["pointer-press-provenance-v1"] =
                PointerPressProvenanceObservation(signals).ToJson();
        if (Field(*inputForensics, "hiddenPageInput") != nullptr)
            result.observations["hidden-page-input-v1"] =
                HiddenPageInputObservation(signals).ToJson();
    }
    if (blocking)
        result.mode = "block";

    const Json* worker = NestedObject(signals, {"environmental", "workerConsistency"});
    bool supported = false;
    bool consistent = true;
    if (BoolField(worker, "supported", supported) && supported &&
        BoolField(worker, "consistent", consistent) && !consistent)
    {
        const Json* mismatches = Field(worker, "mismatches");
        if (mismatches != nullptr && mismatches->is_array())
        {
            for (const auto& value : *mismatches)
            {
                if (value.is_string() && value.get<std::string>() == "hardwareConcurrency")
                {
                    result.detections.push_back(Detection(
                        "worker-hardware-concurrency-mismatch",
                        "Page and Worker disagree on hardwareConcurrency; also possible with "
                        "DevTools or privacy tools"));
                    break;
                }
            }
        }
    }

    std::vector<DetectionResult> independent;
    independent.reserve(detections.size());
    for (const auto& detection : detections)
    {
        if (!detection.nonCorroborating)
            independent.push_back(detection);
    }
    const std::map<std::string, double> categoryScores = NoisyOrByCategory(independent);
    for (const char* category : {"vision_ai", "behavioral", "automation", "cdp"})
    {
        const auto it = categoryScores.find(category);
        if (it != categoryScores.end() && it->second >= 0.4 - 1e-9)
            result.corroboratingCategories.push_back(category);
    }
    if (!result.detections.empty() && !result.corroboratingCategories.empty())
        result.score = std::max(productionScore, 0.6);
    result.wouldBlock = result.score >= threshold;
    return result;
}

// ---------------------------------------------------------------------------
// Public: siteverify helpers
// ---------------------------------------------------------------------------
std::string SanitizeAction(const std::string& value)
{
    return SanitizeLabel(value, 32);
}

std::string SanitizeCData(const std::string& value)
{
    return SanitizeLabel(value, 255);
}

bool SecretMatches(const std::string& provided, const std::string& expected)
{
    const std::string left = Sha256Bytes(provided);
    const std::string right = Sha256Bytes(expected);
    return CRYPTO_memcmp(left.data(), right.data(), left.size()) == 0;
}

std::string HostFromURL(const std::string& value)
{
    return HostFromURLLocal(value);
}

std::string RequestHostname(const std::map<std::string, std::string>& headers)
{
    const auto origin = headers.find("origin");
    if (origin != headers.end())
    {
        const std::string host = HostFromURLLocal(origin->second);
        if (!host.empty())
            return host;
    }
    const auto referer = headers.find("referer");
    if (referer != headers.end())
        return HostFromURLLocal(referer->second);
    return "";
}

std::string ReasonToErrorCode(const std::string& reason)
{
    if (reason == "expired" || reason == "token_already_used")
        return "timeout-or-duplicate";
    return "invalid-input-response";
}

Json SiteverifyFailure(std::initializer_list<const char*> codes)
{
    Json out = Json::object();
    out["success"] = false;
    Json list = Json::array();
    for (const char* code : codes)
        list.push_back(code);
    out["error-codes"] = std::move(list);
    return out;
}

Json SiteverifyFailure(const std::vector<std::string>& codes)
{
    Json out = Json::object();
    out["success"] = false;
    out["error-codes"] = codes;
    return out;
}

Json SiteverifySuccess(const std::string& challengeTs, const std::string& hostname,
                       const std::string& action, const std::string& cdata, double score)
{
    Json out = Json::object();
    out["success"] = true;
    out["challenge_ts"] = challengeTs;
    out["hostname"] = hostname;
    out["action"] = action;
    out["cdata"] = cdata;
    out["error-codes"] = Json::array();
    out["score"] = NumberJson(score);
    return out;
}

Json AsRecaptchaScore(const Json& response)
{
    if (!response.is_object())
        return response;
    const auto it = response.find("score");
    if (it == response.end() || !it->is_number())
        return response;
    const double original = it->get<double>();
    if (!std::isfinite(original))
        return response;
    Json out = response;
    out["score"] = NumberJson(std::round((1.0 - original) * 10000.0) / 10000.0);
    out["klyro_score"] = NumberJson(original);
    return out;
}

// ---------------------------------------------------------------------------
// Public: hostname allowlist
// ---------------------------------------------------------------------------
struct HostnameAllowlist::Impl
{
    std::set<std::string> hostnames;
};

HostnameAllowlist::HostnameAllowlist(std::vector<std::string> hostnames)
    : impl_(std::make_unique<Impl>())
{
    for (auto& hostname : hostnames)
    {
        hostname = LocalLower(LocalTrim(hostname));
        if (!hostname.empty())
            impl_->hostnames.insert(hostname);
    }
}

HostnameAllowlist::~HostnameAllowlist() = default;

bool HostnameAllowlist::Enabled() const
{
    return !impl_->hostnames.empty();
}

bool HostnameAllowlist::Permits(const std::string& hostname) const
{
    if (!Enabled() || hostname.empty())
        return true;
    return impl_->hostnames.find(hostname) != impl_->hostnames.end();
}

std::string HostnameAllowlist::Describe() const
{
    if (!Enabled())
        return "any (unrestricted)";
    std::string out;
    bool first = true;
    for (const auto& hostname : impl_->hostnames)
    {
        if (!first)
            out += ", ";
        first = false;
        out += hostname;
    }
    return out;
}

// ---------------------------------------------------------------------------
// Public: idempotency store
// ---------------------------------------------------------------------------
struct IdempotencyStore::Impl
{
    struct Entry
    {
        std::int64_t expiresAt = 0;
        Json response;
    };

    std::mutex mutex;
    std::map<std::string, Entry> entries;

    static constexpr std::int64_t TtlMs = 300 * 1000;
    static constexpr std::size_t MaxEntries = 10000;

    static std::string KeyFor(const std::string& idempotencyKey, const std::string& token)
    {
        return idempotencyKey + ":" + Sha256HexLocal(token).substr(0, 32);
    }
};

IdempotencyStore::IdempotencyStore() : impl_(std::make_unique<Impl>()) {}

IdempotencyStore::~IdempotencyStore() = default;

bool IdempotencyStore::Get(const std::string& idempotencyKey, const std::string& token,
                           Json& out)
{
    if (idempotencyKey.empty())
        return false;
    const std::string key = Impl::KeyFor(idempotencyKey, token);
    std::lock_guard<std::mutex> lock(impl_->mutex);
    const auto it = impl_->entries.find(key);
    if (it == impl_->entries.end())
        return false;
    if (LocalNowMillis() >= it->second.expiresAt)
    {
        impl_->entries.erase(it);
        return false;
    }
    out = it->second.response;
    return true;
}

void IdempotencyStore::Set(const std::string& idempotencyKey, const std::string& token,
                           const Json& response)
{
    if (idempotencyKey.empty())
        return;
    const std::string key = Impl::KeyFor(idempotencyKey, token);
    const std::int64_t now = LocalNowMillis();
    std::lock_guard<std::mutex> lock(impl_->mutex);
    for (auto it = impl_->entries.begin(); it != impl_->entries.end();)
    {
        if (now >= it->second.expiresAt)
            it = impl_->entries.erase(it);
        else
            ++it;
    }
    auto existing = impl_->entries.find(key);
    if (existing == impl_->entries.end() && impl_->entries.size() >= Impl::MaxEntries)
    {
        auto oldest = impl_->entries.begin();
        for (auto it = impl_->entries.begin(); it != impl_->entries.end(); ++it)
        {
            if (it->second.expiresAt < oldest->second.expiresAt)
                oldest = it;
        }
        impl_->entries.erase(oldest);
    }
    Impl::Entry entry;
    entry.expiresAt = now + Impl::TtlMs;
    entry.response = response;
    impl_->entries[key] = std::move(entry);
}
} // namespace Captcha::Port
