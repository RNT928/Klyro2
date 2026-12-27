#pragma once

#include <nlohmann/json.hpp>

#include <cstdint>
#include <string>
#include <vector>

class Database;

namespace Roles
{
struct PermissionInfo
{
    std::string key;
    std::string label;
    std::string group;
    std::string description;
};

struct ApiResult
{
    int status = 200;
    nlohmann::json body;
};

const std::vector<PermissionInfo>& Catalog();
bool KnownPermission(const std::string& key);
std::string NormalizeName(std::string name);
std::vector<std::string> ForRole(Database& db, const std::string& role);
bool Has(Database& db, const std::string& role, const std::string& permission);
bool Exists(Database& db, const std::string& name);
nlohmann::json PermissionsJson();
nlohmann::json List(Database& db);
ApiResult Create(Database& db, const nlohmann::json& body,
                 const std::string& actorRole,
                 const std::vector<std::string>& actorPermissions);
ApiResult Update(Database& db, const std::string& name, const nlohmann::json& body,
                 const std::string& actorRole,
                 const std::vector<std::string>& actorPermissions);
ApiResult Remove(Database& db, const std::string& name);
ApiResult ListUsers(Database& db, const std::string& search, int limit);
ApiResult AssignRole(Database& db, std::int64_t actorId, const std::string& actorRole,
                     const std::vector<std::string>& actorPermissions,
                     std::int64_t targetId, const nlohmann::json& body);
}
