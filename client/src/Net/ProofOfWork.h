#pragma once

#include <cstdint>
#include <string>
#include <string_view>

namespace KlyroPoW
{
struct Solution
{
    std::uint64_t nonce = 0;
    std::string hash;
    int iterations = 0;
    double durationMs = 0.0;
};

struct SolveResult
{
    bool ok = false;
    Solution solution;
    std::string error;
};

std::string Sha256Hex(std::string_view input);

SolveResult Solve(const std::string& prefix, const std::string& signalsHash,
                  int difficulty, int maxThreads = 0);
}
