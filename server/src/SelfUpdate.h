#pragma once

#include <atomic>
#include <filesystem>
#include <string>

namespace SelfUpdate
{
struct Config
{
    bool enabled = false;
    std::string repository = "klyrox101010/Klyro";
    std::string releaseTag = "server-latest";
    std::string baseUrl = "https://github.com";
    int intervalSeconds = 300;
    int startDelaySeconds = 10;
    std::filesystem::path commitFile;
    std::filesystem::path executablePath;
    std::filesystem::path webDirectory;
    std::filesystem::path migrationsDirectory;
};

Config LoadConfig(const std::filesystem::path& executablePath,
                  const std::filesystem::path& webDirectory,
                  const std::filesystem::path& migrationsDirectory);

void RunWorker(std::atomic<bool>& stop, Config config);
}
