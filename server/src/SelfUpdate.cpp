#include "SelfUpdate.h"

#include <httplib.h>

#include <algorithm>
#include <chrono>
#include <cctype>
#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string_view>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

namespace SelfUpdate
{
namespace
{
namespace fs = std::filesystem;

constexpr std::size_t kTarBlockSize = 512;
constexpr std::size_t kMaxCommitBytes = 4096;
constexpr std::size_t kMaxBundleBytes = 128u * 1024u * 1024u;
constexpr int kMaxRedirects = 5;
constexpr const char* kCommitAsset = "klyro-server-commit.txt";
constexpr const char* kBundleAsset = "klyro-server-linux-x64.tar";

struct UpdateUrl
{
    std::string scheme;
    std::string authority;
    std::string host;
    std::string path;
};

std::string TrimCopy(std::string value)
{
    std::size_t start = 0;
    std::size_t end = value.size();
    while (start < end && std::isspace(static_cast<unsigned char>(value[start])))
        ++start;
    while (end > start && std::isspace(static_cast<unsigned char>(value[end - 1])))
        --end;
    return value.substr(start, end - start);
}

std::string LowerCopy(std::string value)
{
    for (char& ch : value)
        ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    return value;
}

const char* EnvValue(const char* name)
{
    const char* value = std::getenv(name);
    return value == nullptr ? "" : value;
}

int EnvInt(const char* name, int fallback, int minimum, int maximum)
{
    const char* raw = std::getenv(name);
    if (raw == nullptr || *raw == '\0')
        return fallback;
    char* end = nullptr;
    errno = 0;
    const long value = std::strtol(raw, &end, 10);
    if (errno != 0 || end == raw || *end != '\0')
        return fallback;
    if (value < minimum || value > maximum)
        return fallback;
    return static_cast<int>(value);
}

bool EnvFlag(const char* name, bool fallback)
{
    const char* raw = std::getenv(name);
    if (raw == nullptr || *raw == '\0')
        return fallback;
    const std::string value = LowerCopy(TrimCopy(raw));
    if (value == "1" || value == "true" || value == "yes" || value == "on")
        return true;
    if (value == "0" || value == "false" || value == "no" || value == "off")
        return false;
    return fallback;
}

bool InsideContainer()
{
    std::error_code error;
    return fs::exists("/.dockerenv", error) || fs::exists("/.containerenv", error);
}

bool ValidPathToken(const std::string& value)
{
    if (value.empty() || value.size() > 128 || value.find("..") != std::string::npos)
        return false;
    for (unsigned char ch : value)
    {
        if (std::isalnum(ch) || ch == '-' || ch == '_' || ch == '.')
            continue;
        return false;
    }
    return true;
}

bool ValidRepository(const std::string& value)
{
    const std::size_t slash = value.find('/');
    if (slash == std::string::npos || value.find('/', slash + 1) != std::string::npos)
        return false;
    const std::string owner = value.substr(0, slash);
    const std::string name = value.substr(slash + 1);
    if (owner.empty() || name.empty() || owner.size() + name.size() > 120)
        return false;
    for (const std::string& part : {owner, name})
    {
        for (unsigned char ch : part)
        {
            if (std::isalnum(ch) || ch == '-' || ch == '_' || ch == '.')
                continue;
            return false;
        }
    }
    return true;
}

bool ValidCommit(const std::string& value)
{
    if (value.empty() || value.size() > 128)
        return false;
    for (unsigned char ch : value)
    {
        if (std::isalnum(ch) || ch == '-' || ch == '_' || ch == '.')
            continue;
        return false;
    }
    return true;
}

bool ParseUpdateUrl(const std::string& raw, UpdateUrl& out)
{
    const std::size_t schemeEnd = raw.find("://");
    if (schemeEnd == std::string::npos)
        return false;
    const std::string scheme = LowerCopy(raw.substr(0, schemeEnd));
    if (scheme != "https" && scheme != "http")
        return false;
    const std::size_t authorityStart = schemeEnd + 3;
    const std::size_t pathStart = raw.find_first_of("/?#", authorityStart);
    const std::string authority = raw.substr(
        authorityStart,
        pathStart == std::string::npos ? std::string::npos : pathStart - authorityStart);
    if (authority.empty() || authority.size() > 255 ||
        authority.find('@') != std::string::npos ||
        authority.find(' ') != std::string::npos ||
        authority.find('\\') != std::string::npos)
        return false;
    std::string path = pathStart == std::string::npos ? "/" : raw.substr(pathStart);
    if (!path.empty() && path.front() != '/')
        path.insert(path.begin(), '/');
    std::string host = LowerCopy(authority);
    if (host.front() == '[')
    {
        const std::size_t close = host.find(']');
        if (close == std::string::npos)
            return false;
        host = host.substr(0, close + 1);
    }
    else
    {
        const std::size_t colon = host.find(':');
        if (colon != std::string::npos)
        {
            if (host.find(':', colon + 1) != std::string::npos)
                return false;
            host = host.substr(0, colon);
        }
    }
    if (host.empty() || host.find(' ') != std::string::npos)
        return false;
    out = UpdateUrl{scheme, authority, host, path};
    return true;
}

bool IsLoopbackHost(const std::string& host)
{
    return host == "127.0.0.1" || host == "localhost" || host == "[::1]";
}

bool AllowedUpdateHost(const UpdateUrl& url, const std::string& baseHost)
{
    if (url.scheme == "http")
        return IsLoopbackHost(url.host);
    if (url.scheme != "https")
        return false;
    if (url.host == baseHost)
        return true;
    if (url.host == "github.com" || url.host == "api.github.com" ||
        url.host == "raw.githubusercontent.com" ||
        url.host == "objects.githubusercontent.com" ||
        url.host == "release-assets.githubusercontent.com")
        return true;
    static constexpr std::string_view kUserContent = ".githubusercontent.com";
    return url.host.size() > kUserContent.size() &&
           url.host.compare(url.host.size() - kUserContent.size(), kUserContent.size(),
                            kUserContent) == 0;
}

bool ResolveRedirect(const std::string& current, const std::string& location,
                     std::string& resolved)
{
    const std::string value = TrimCopy(location);
    if (value.empty() || value.find('\r') != std::string::npos ||
        value.find('\n') != std::string::npos)
        return false;
    if (value.rfind("https://", 0) == 0 || value.rfind("http://", 0) == 0)
    {
        resolved = value;
        return true;
    }
    UpdateUrl base;
    if (!ParseUpdateUrl(current, base))
        return false;
    if (value.front() == '/')
    {
        resolved = base.scheme + "://" + base.authority + value;
        return true;
    }
    const std::size_t query = base.path.find_first_of("?#");
    const std::string pathOnly =
        query == std::string::npos ? base.path : base.path.substr(0, query);
    const std::size_t slash = pathOnly.rfind('/');
    const std::string directory =
        slash == std::string::npos ? "/" : pathOnly.substr(0, slash + 1);
    resolved = base.scheme + "://" + base.authority + directory + value;
    return true;
}

bool FetchUrl(const std::string& url, const std::string& baseHost, std::size_t maxBytes,
              std::string& body, std::string& error)
{
    std::string current = url;
    for (int redirect = 0; redirect <= kMaxRedirects; ++redirect)
    {
        UpdateUrl parsed;
        if (!ParseUpdateUrl(current, parsed))
        {
            error = "Invalid update URL";
            return false;
        }
        if (!AllowedUpdateHost(parsed, baseHost))
        {
            error = "Update URL host is not allowed: " + parsed.host;
            return false;
        }
        try
        {
            httplib::Client client(parsed.scheme + "://" + parsed.authority);
            client.set_connection_timeout(5, 0);
            client.set_read_timeout(20, 0);
            client.set_write_timeout(5, 0);
            client.set_follow_location(false);
            if (parsed.scheme == "https")
                client.enable_server_certificate_verification(true);
            const httplib::Headers headers = {
                {"User-Agent", "Klyro-Server-Updater/1.0"},
                {"Accept", "application/octet-stream, text/plain"},
            };
            auto response = client.Get(parsed.path.c_str(), headers);
            if (!response)
            {
                error = "Could not reach " + parsed.host;
                return false;
            }
            if (response->status == 301 || response->status == 302 ||
                response->status == 303 || response->status == 307 ||
                response->status == 308)
            {
                std::string next;
                if (!ResolveRedirect(current, response->get_header_value("Location"), next))
                {
                    error = "Update server sent an invalid redirect";
                    return false;
                }
                current = std::move(next);
                continue;
            }
            if (response->status != 200)
            {
                error = "Update download returned HTTP " +
                        std::to_string(response->status);
                return false;
            }
            if (response->body.size() > maxBytes)
            {
                error = "Update response is too large";
                return false;
            }
            body = std::move(response->body);
            return true;
        }
        catch (const std::exception& exception)
        {
            error = exception.what();
            return false;
        }
    }
    error = "Too many update redirects";
    return false;
}

bool AllZero(const char* data, std::size_t size)
{
    for (std::size_t index = 0; index < size; ++index)
    {
        if (data[index] != '\0')
            return false;
    }
    return true;
}

std::string HeaderText(const char* field, std::size_t size)
{
    std::size_t length = 0;
    while (length < size && field[length] != '\0')
        ++length;
    return std::string(field, length);
}

bool ParseOctal(const char* field, std::size_t size, std::uint64_t& value)
{
    value = 0;
    std::size_t index = 0;
    while (index < size && (field[index] == ' ' || field[index] == '\0'))
        ++index;
    for (; index < size; ++index)
    {
        const unsigned char ch = static_cast<unsigned char>(field[index]);
        if (ch == '\0' || ch == ' ')
            break;
        if (ch < '0' || ch > '7')
            return false;
        if (value > (UINT64_MAX - 7u) / 8u)
            return false;
        value = value * 8u + static_cast<std::uint64_t>(ch - '0');
    }
    return true;
}

bool SafeBundlePath(const std::string& raw, std::string& out)
{
    std::string path = raw;
    while (path.rfind("./", 0) == 0)
        path.erase(0, 2);
    if (path.empty() || path.front() == '/' || path.find('\\') != std::string::npos)
        return false;
    std::vector<std::string> parts;
    std::size_t start = 0;
    while (start <= path.size())
    {
        const std::size_t slash = path.find('/', start);
        const std::string part = path.substr(
            start, slash == std::string::npos ? std::string::npos : slash - start);
        if (part.empty() || part == "." || part == "..")
            return false;
        parts.push_back(part);
        if (slash == std::string::npos)
            break;
        start = slash + 1;
    }
    if (parts.empty())
        return false;
    const std::string& top = parts.front();
    if (top != "klyro-backend" && top != "klyro-commit" && top != "web" &&
        top != "migrations")
        return false;
    if (top == "klyro-backend" || top == "klyro-commit")
    {
        if (parts.size() != 1)
            return false;
    }
    out = path;
    return true;
}

bool ExtractTar(const std::string& archive, const fs::path& destination, std::string& error)
{
    std::size_t offset = 0;
    while (offset <= archive.size() && archive.size() - offset >= kTarBlockSize)
    {
        const char* header = archive.data() + offset;
        if (AllZero(header, kTarBlockSize))
            break;
        std::string name = HeaderText(header, 100);
        const std::string prefix = HeaderText(header + 345, 155);
        if (!prefix.empty())
            name = prefix + "/" + name;
        while (!name.empty() && name.back() == '/')
            name.pop_back();
        std::uint64_t size = 0;
        if (!ParseOctal(header + 124, 12, size))
        {
            error = "Invalid tar entry size";
            return false;
        }
        const char type = header[156];
        const std::uint64_t dataOffset = static_cast<std::uint64_t>(offset) + kTarBlockSize;
        const std::uint64_t available =
            archive.size() > dataOffset ? archive.size() - dataOffset : 0;
        if (dataOffset > archive.size() || size > available)
        {
            error = "Tar entry is truncated";
            return false;
        }
        const std::uint64_t padded = (size + kTarBlockSize - 1) / kTarBlockSize * kTarBlockSize;
        if (type == 'x' || type == 'g')
        {
            if (padded > archive.size() - dataOffset)
            {
                error = "Tar metadata entry is truncated";
                return false;
            }
            offset = static_cast<std::size_t>(dataOffset + padded);
            continue;
        }
        std::string relative;
        if (!SafeBundlePath(name, relative))
        {
            error = "Update bundle contains an invalid path";
            return false;
        }
        const fs::path target = destination / relative;
        std::error_code ec;
        if (type == '5')
        {
            fs::create_directories(target, ec);
            if (ec)
            {
                error = "Could not create the update folder";
                return false;
            }
        }
        else if (type == '0' || type == '\0')
        {
            fs::create_directories(target.parent_path(), ec);
            if (ec)
            {
                error = "Could not create the update folder";
                return false;
            }
            std::ofstream file(target, std::ios::binary | std::ios::trunc);
            const bool written = file &&
                file.write(archive.data() + dataOffset, static_cast<std::streamsize>(size));
            file.close();
            if (!written || !file)
            {
                error = "Could not write an update file";
                return false;
            }
        }
        else
        {
            error = "Update bundle contains an unsupported entry type";
            return false;
        }
        if (padded > archive.size() - dataOffset)
        {
            error = "Tar entry is truncated";
            return false;
        }
        offset = static_cast<std::size_t>(dataOffset + padded);
    }
    return true;
}

bool ReadTextFile(const fs::path& path, std::string& text)
{
    std::ifstream file(path, std::ios::binary);
    if (!file)
        return false;
    std::ostringstream stream;
    stream << file.rdbuf();
    text = stream.str();
    return true;
}

std::string ReadCommit(const fs::path& path)
{
    std::string text;
    if (!ReadTextFile(path, text))
        return {};
    const std::string commit = TrimCopy(std::move(text));
    return ValidCommit(commit) ? commit : std::string();
}

bool NonEmptyFile(const fs::path& path)
{
    std::error_code ec;
    return fs::is_regular_file(path, ec) && fs::file_size(path, ec) > 0 && !ec;
}

bool PrepareBundle(const fs::path& staging, const std::string& commit, std::string& error)
{
    if (!NonEmptyFile(staging / "klyro-backend"))
    {
        error = "Update bundle does not contain the server binary";
        return false;
    }
    if (!NonEmptyFile(staging / "web" / "index.html"))
    {
        error = "Update bundle does not contain the website files";
        return false;
    }
    std::error_code ec;
    if (!fs::is_directory(staging / "migrations", ec))
    {
        error = "Update bundle does not contain database migrations";
        return false;
    }
    bool hasMigration = false;
    for (const auto& entry : fs::directory_iterator(staging / "migrations", ec))
    {
        (void)entry;
        hasMigration = true;
        break;
    }
    if (ec || !hasMigration)
    {
        error = "Update bundle does not contain database migrations";
        return false;
    }
    if (ReadCommit(staging / "klyro-commit") != commit)
    {
        error = "Update bundle commit does not match the release";
        return false;
    }
    return true;
}

void RestoreDirectory(const fs::path& target, const fs::path& backup)
{
    std::error_code ec;
    if (!fs::exists(backup, ec))
        return;
    fs::remove_all(target, ec);
    ec.clear();
    fs::rename(backup, target, ec);
}

bool SwapDirectory(const fs::path& source, const fs::path& target, const fs::path& backup,
                   std::string& error)
{
    std::error_code ec;
    fs::remove_all(backup, ec);
    ec.clear();
    const bool hadTarget = fs::exists(target, ec);
    if (hadTarget)
    {
        fs::rename(target, backup, ec);
        if (ec)
        {
            error = "Could not back up " + target.filename().string() + ": " + ec.message();
            return false;
        }
    }
    fs::rename(source, target, ec);
    if (ec)
    {
        error = "Could not replace " + target.filename().string() + ": " + ec.message();
        if (hadTarget)
            RestoreDirectory(target, backup);
        return false;
    }
    return true;
}

bool WriteTextFile(const fs::path& path, const std::string& text, std::string& error)
{
    std::error_code ec;
    fs::create_directories(path.parent_path(), ec);
    ec.clear();
    std::ofstream file(path, std::ios::binary | std::ios::trunc);
    const bool written = file && file.write(text.data(),
                                            static_cast<std::streamsize>(text.size()));
    file.close();
    if (!written || !file)
    {
        error = "Could not save the update version file";
        return false;
    }
    return true;
}

bool ApplyBundle(const Config& config, const fs::path& staging, const std::string& commit,
                 std::string& error)
{
    const fs::path root = config.executablePath.parent_path();
    if (root.empty())
    {
        error = "Could not find the server folder";
        return false;
    }
    const fs::path webBackup = root / ".klyro-update-old-web";
    const fs::path migrationsBackup = root / ".klyro-update-old-migrations";
    const fs::path stagedWeb = staging / "web";
    const fs::path stagedMigrations = staging / "migrations";
    if (!SwapDirectory(stagedWeb, config.webDirectory, webBackup, error))
        return false;
    if (!SwapDirectory(stagedMigrations, config.migrationsDirectory, migrationsBackup, error))
    {
        RestoreDirectory(config.webDirectory, webBackup);
        return false;
    }
    std::error_code ec;
    const fs::path newBinary = staging / "klyro-backend";
    fs::permissions(newBinary,
                    fs::perms::owner_read | fs::perms::owner_write | fs::perms::owner_exec |
                        fs::perms::group_read | fs::perms::group_exec |
                        fs::perms::others_read | fs::perms::others_exec,
                    fs::perm_options::replace, ec);
    ec.clear();
    fs::last_write_time(newBinary, fs::file_time_type::clock::now(), ec);
    ec.clear();
    fs::rename(newBinary, config.executablePath, ec);
    if (ec)
    {
        error = "Could not replace the server binary: " + ec.message();
        RestoreDirectory(config.webDirectory, webBackup);
        RestoreDirectory(config.migrationsDirectory, migrationsBackup);
        return false;
    }
    const fs::path commitTemporary =
        config.commitFile.parent_path() /
        (".klyro-update-commit-" +
         std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    if (!WriteTextFile(commitTemporary, commit + "\n", error))
    {
        fs::remove(commitTemporary, ec);
        return false;
    }
    fs::remove(config.commitFile, ec);
    ec.clear();
    fs::rename(commitTemporary, config.commitFile, ec);
    if (ec)
    {
        fs::remove(commitTemporary, ec);
        error = "Could not save the update version file";
        return false;
    }
    fs::remove_all(webBackup, ec);
    ec.clear();
    fs::remove_all(migrationsBackup, ec);
    ec.clear();
    return true;
}

bool ValidateConfig(const Config& config, UpdateUrl& base, std::string& error)
{
    if (config.executablePath.empty() || config.webDirectory.empty() ||
        config.migrationsDirectory.empty() || config.commitFile.empty())
    {
        error = "Server paths are not set";
        return false;
    }
    if (!ParseUpdateUrl(config.baseUrl, base) || base.path != "/" ||
        base.path.find('?') != std::string::npos)
    {
        error = "KLYRO_UPDATE_BASE_URL must be an origin such as https://github.com";
        return false;
    }
    if (base.scheme == "http" && !IsLoopbackHost(base.host))
    {
        error = "KLYRO_UPDATE_BASE_URL must use https";
        return false;
    }
    if (!ValidRepository(config.repository))
    {
        error = "KLYRO_UPDATE_REPOSITORY must look like owner/repository";
        return false;
    }
    if (!ValidPathToken(config.releaseTag))
    {
        error = "KLYRO_UPDATE_TAG is not valid";
        return false;
    }
    return true;
}

bool CheckForUpdate(const Config& config, const std::string& baseHost, std::string& error,
                    bool& updated)
{
    updated = false;
    const std::string prefix = config.baseUrl + "/" + config.repository +
                               "/releases/download/" + config.releaseTag + "/";
    std::string commitBody;
    if (!FetchUrl(prefix + kCommitAsset, baseHost, kMaxCommitBytes, commitBody, error))
        return false;
    const std::string latest = TrimCopy(std::move(commitBody));
    if (!ValidCommit(latest))
    {
        error = "The server update release has an invalid commit";
        return false;
    }
    const std::string current = ReadCommit(config.commitFile);
    if (current == latest)
        return true;
    std::string bundle;
    if (!FetchUrl(prefix + kBundleAsset, baseHost, kMaxBundleBytes, bundle, error))
        return false;
    const fs::path root = config.executablePath.parent_path();
    const fs::path staging =
        root / (".klyro-update-" +
                std::to_string(
                    std::chrono::steady_clock::now().time_since_epoch().count()));
    std::error_code ec;
    fs::remove_all(staging, ec);
    ec.clear();
    fs::create_directories(staging, ec);
    if (ec)
    {
        error = "Could not create the update folder: " + ec.message();
        return false;
    }
    const bool ok = ExtractTar(bundle, staging, error) &&
                    PrepareBundle(staging, latest, error) &&
                    ApplyBundle(config, staging, latest, error);
    ec.clear();
    fs::remove_all(staging, ec);
    if (!ok)
        return false;
    updated = true;
    return true;
}

void SleepFor(std::atomic<bool>& stop, int seconds)
{
    if (seconds <= 0)
        return;
    const auto end = std::chrono::steady_clock::now() + std::chrono::seconds(seconds);
    while (!stop.load())
    {
        const auto now = std::chrono::steady_clock::now();
        if (now >= end)
            break;
        const auto remaining = end - now;
        const auto slice = std::min(
            std::chrono::duration_cast<std::chrono::nanoseconds>(remaining),
            std::chrono::duration_cast<std::chrono::nanoseconds>(
                std::chrono::milliseconds(200)));
        std::this_thread::sleep_for(slice);
    }
}
} // namespace

Config LoadConfig(const std::filesystem::path& executablePath,
                  const std::filesystem::path& webDirectory,
                  const std::filesystem::path& migrationsDirectory)
{
    Config config;
    config.executablePath = executablePath;
    config.webDirectory = webDirectory;
    config.migrationsDirectory = migrationsDirectory;
    const std::string root = executablePath.parent_path().string();
    config.commitFile = fs::path(
        EnvValue("KLYRO_UPDATE_COMMIT_FILE")[0] == '\0'
            ? root + "/klyro-commit"
            : std::string(EnvValue("KLYRO_UPDATE_COMMIT_FILE")));
    config.repository = TrimCopy(EnvValue("KLYRO_UPDATE_REPOSITORY"));
    if (config.repository.empty())
        config.repository = "klyrox101010/Klyro";
    config.releaseTag = TrimCopy(EnvValue("KLYRO_UPDATE_TAG"));
    if (config.releaseTag.empty())
        config.releaseTag = "server-latest";
    config.baseUrl = TrimCopy(EnvValue("KLYRO_UPDATE_BASE_URL"));
    if (config.baseUrl.empty())
        config.baseUrl = "https://github.com";
    while (!config.baseUrl.empty() && config.baseUrl.back() == '/')
        config.baseUrl.pop_back();
    config.intervalSeconds = EnvInt("KLYRO_UPDATE_INTERVAL_SECONDS", 300, 1, 86400);
    config.startDelaySeconds = EnvInt("KLYRO_UPDATE_START_DELAY_SECONDS", 10, 0, 3600);
    // Updates are on by default inside a Linux container unless turned off.
    bool defaultEnabled = false;
#ifdef __linux__
    defaultEnabled = InsideContainer();
#endif
    config.enabled = EnvFlag("KLYRO_SELF_UPDATE", defaultEnabled);
#ifndef __linux__
    config.enabled = false;
#endif
    return config;
}

void RunWorker(std::atomic<bool>& stop, Config config)
{
    if (!config.enabled)
        return;
    UpdateUrl base;
    std::string error;
    if (!ValidateConfig(config, base, error))
    {
        std::cerr << "Klyro self-update is off: " << error << std::endl;
        return;
    }
    SleepFor(stop, config.startDelaySeconds);
    std::string lastError;
    while (!stop.load())
    {
        bool updated = false;
        error.clear();
        const bool ok = CheckForUpdate(config, base.host, error, updated);
        if (ok)
        {
            if (updated)
            {
                std::cout << "Klyro self-update: update applied, the server will reload"
                          << std::endl;
            }
            lastError.clear();
        }
        else if (error != lastError)
        {
            std::cerr << "Klyro self-update: " << error << std::endl;
            lastError = error;
        }
        SleepFor(stop, config.intervalSeconds);
    }
}
} // namespace SelfUpdate
