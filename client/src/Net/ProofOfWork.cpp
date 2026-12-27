#include "ProofOfWork.h"

#include <openssl/evp.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <mutex>
#include <thread>
#include <vector>

namespace KlyroPoW
{
namespace
{
std::string ToHex(const unsigned char* data, unsigned int length)
{
    static constexpr char digits[] = "0123456789abcdef";
    std::string out;
    out.resize(static_cast<std::size_t>(length) * 2);
    for (unsigned int i = 0; i < length; ++i)
    {
        out[i * 2] = digits[(data[i] >> 4) & 0x0F];
        out[i * 2 + 1] = digits[data[i] & 0x0F];
    }
    return out;
}

bool MatchesDifficulty(const unsigned char* digest, int difficulty)
{
    const int fullBytes = difficulty / 2;
    for (int i = 0; i < fullBytes; ++i)
    {
        if (digest[i] != 0)
            return false;
    }
    return (difficulty % 2) != 1 || (digest[fullBytes] & 0xF0) == 0;
}

int DefaultThreads()
{
    const unsigned int hardware = std::thread::hardware_concurrency();
    if (hardware <= 1)
        return 1;
    return static_cast<int>(std::min<unsigned int>(4, std::max<unsigned int>(1, hardware / 2)));
}
} // namespace

std::string Sha256Hex(std::string_view input)
{
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int length = 0;
    EVP_MD_CTX* context = EVP_MD_CTX_new();
    if (context == nullptr)
        return {};
    const bool ok = EVP_DigestInit_ex(context, EVP_sha256(), nullptr) == 1 &&
                    EVP_DigestUpdate(context, input.data(), input.size()) == 1 &&
                    EVP_DigestFinal_ex(context, digest, &length) == 1;
    EVP_MD_CTX_free(context);
    return ok ? ToHex(digest, length) : std::string();
}

SolveResult Solve(const std::string& prefix, const std::string& signalsHash,
                  int difficulty, int maxThreads)
{
    SolveResult result;
    if (difficulty < 1 || difficulty > 8)
    {
        result.error = "Invalid proof-of-work difficulty";
        return result;
    }

    int threads = maxThreads > 0 ? maxThreads : DefaultThreads();
    threads = std::clamp(threads, 1, 16);

    const std::string base = signalsHash.empty()
        ? prefix + ":" : prefix + ":" + signalsHash + ":";
    std::atomic<bool> found{false};
    std::atomic<bool> failed{false};
    Solution winner;
    std::mutex winnerMutex;

    const auto search = [&](int start, int stride)
    {
        EVP_MD_CTX* context = EVP_MD_CTX_new();
        if (context == nullptr)
        {
            failed.store(true);
            return;
        }
        const auto started = std::chrono::steady_clock::now();
        unsigned char digest[EVP_MAX_MD_SIZE];
        unsigned int length = 0;
        std::uint64_t nonce = static_cast<std::uint64_t>(start);
        int iterations = 0;
        std::string input;
        input.reserve(base.size() + 24);

        while (!found.load(std::memory_order_relaxed))
        {
            input.assign(base);
            input += std::to_string(nonce);
            if (EVP_DigestInit_ex(context, EVP_sha256(), nullptr) != 1 ||
                EVP_DigestUpdate(context, input.data(), input.size()) != 1 ||
                EVP_DigestFinal_ex(context, digest, &length) != 1)
            {
                failed.store(true);
                break;
            }
            ++iterations;
            if (MatchesDifficulty(digest, difficulty))
            {
                bool expected = false;
                if (found.compare_exchange_strong(expected, true))
                {
                    const double durationMs =
                        std::chrono::duration<double, std::milli>(
                            std::chrono::steady_clock::now() - started).count();
                    std::lock_guard<std::mutex> lock(winnerMutex);
                    winner.nonce = nonce;
                    winner.hash = ToHex(digest, length);
                    winner.iterations = iterations;
                    winner.durationMs = durationMs;
                }
                break;
            }
            nonce += static_cast<std::uint64_t>(stride);
        }
        EVP_MD_CTX_free(context);
    };

    if (threads == 1)
    {
        search(0, 1);
    }
    else
    {
        std::vector<std::thread> workers;
        workers.reserve(static_cast<std::size_t>(threads));
        for (int i = 0; i < threads; ++i)
        {
            try
            {
                workers.emplace_back(search, i, threads);
            }
            catch (...)
            {
                break;
            }
        }
        if (workers.empty())
            search(0, 1);
        for (auto& worker : workers)
            worker.join();
    }

    if (!found.load())
    {
        result.error = failed.load() ? "The proof-of-work hash failed"
                                     : "The proof-of-work search ended early";
        return result;
    }
    if (winner.iterations <= 0 || winner.hash.empty())
    {
        result.error = "The proof-of-work search returned no solution";
        return result;
    }
    result.ok = true;
    result.solution = std::move(winner);
    return result;
}
}
