#pragma once

#include <httplib.h>

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <string>

// Resolve the visitor address for a request. Railway and other reverse proxies
// overwrite X-Real-IP with the visitor address and connect from a proxy pool
// whose address can change between requests, so the socket peer is not stable.
// Set KLYRO_TRUST_PROXY_HEADERS=0 to ignore forwarded headers and use the peer.
inline bool TrustProxyHeaders()
{
    const char* raw = std::getenv("KLYRO_TRUST_PROXY_HEADERS");
    if (raw == nullptr)
        return true;
    std::string value(raw);
    std::transform(value.begin(), value.end(), value.begin(),
                   [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });
    return !(value == "0" || value == "false" || value == "off" || value == "no");
}

inline std::string NormalizeClientIp(std::string value)
{
    size_t start = 0;
    size_t end = value.size();
    while (start < end && std::isspace(static_cast<unsigned char>(value[start])))
        ++start;
    while (end > start && std::isspace(static_cast<unsigned char>(value[end - 1])))
        --end;
    value = value.substr(start, end - start);
    if (value.empty() || value.size() > 64)
        return "";
    if (value.front() == '[')
    {
        const auto close = value.find(']');
        if (close == std::string::npos)
            return "";
        value = value.substr(1, close - 1);
    }
    else
    {
        const auto colon = value.rfind(':');
        if (colon != std::string::npos && value.find(':') == colon)
            value = value.substr(0, colon);
    }
    if (value.empty())
        return "";
    bool hasDot = false;
    bool hasColon = false;
    for (unsigned char ch : value)
    {
        if (std::isxdigit(ch))
            continue;
        if (ch == '.')
        {
            hasDot = true;
            continue;
        }
        if (ch == ':')
        {
            hasColon = true;
            continue;
        }
        return "";
    }
    if (!hasDot && !hasColon)
        return "";
    std::transform(value.begin(), value.end(), value.begin(),
                   [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });
    return value;
}

inline std::string ClientIpAddress(const httplib::Request& request)
{
    if (TrustProxyHeaders())
    {
        const std::string realIp =
            NormalizeClientIp(request.get_header_value("X-Real-IP"));
        if (!realIp.empty())
            return realIp;
        const std::string cloudflareIp =
            NormalizeClientIp(request.get_header_value("CF-Connecting-IP"));
        if (!cloudflareIp.empty())
            return cloudflareIp;
        const std::string forwarded = request.get_header_value("X-Forwarded-For");
        if (!forwarded.empty())
        {
            const auto comma = forwarded.find(',');
            const std::string first = NormalizeClientIp(forwarded.substr(0, comma));
            if (!first.empty())
                return first;
        }
    }
    return request.remote_addr;
}
