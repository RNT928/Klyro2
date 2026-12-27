#include "Roles.h"

#include "Database.h"

#include <algorithm>
#include <cctype>
#include <set>
#include <string>
#include <vector>

namespace Roles
{
namespace
{
using Json = nlohmann::json;

std::string TrimCopy(std::string value)
{
    size_t start = 0;
    size_t end = value.size();
    while (start < end && std::isspace(static_cast<unsigned char>(value[start])))
        ++start;
    while (end > start && std::isspace(static_cast<unsigned char>(value[end - 1])))
        --end;
    return value.substr(start, end - start);
}

std::string LowerCopy(std::string value)
{
    std::transform(value.begin(), value.end(), value.begin(),
                   [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });
    return value;
}

bool ValidName(const std::string& name)
{
    if (name.size() < 2 || name.size() > 32)
        return false;
    for (size_t index = 0; index < name.size(); ++index)
    {
        const unsigned char ch = static_cast<unsigned char>(name[index]);
        if (ch >= 'a' && ch <= 'z')
            continue;
        if (index > 0 && ((ch >= '0' && ch <= '9') || ch == '_' || ch == '-'))
            continue;
        return false;
    }
    return true;
}

bool FixedRole(const std::string& name)
{
    return name == "admin" || name == "user" || name == "shop";
}

bool ParsePermissions(const Json& value, std::vector<std::string>& out,
                      std::string& error)
{
    if (!value.is_array())
    {
        error = "permissions must be an array of permission keys";
        return false;
    }
    if (value.size() > 100)
    {
        error = "Too many permissions";
        return false;
    }
    std::set<std::string> seen;
    out.clear();
    for (const Json& item : value)
    {
        if (!item.is_string())
        {
            error = "permissions must be an array of permission keys";
            return false;
        }
        const std::string key = LowerCopy(TrimCopy(item.get<std::string>()));
        if (!KnownPermission(key))
        {
            error = "Unknown permission: " + key;
            return false;
        }
        if (seen.insert(key).second)
            out.push_back(key);
    }
    return true;
}

Json RoleJson(Database& db, const std::string& name)
{
    const Json row = db.One(
        "SELECT name, label, description, is_system, created_at, updated_at "
        "FROM roles WHERE name = ?", name);
    if (row.is_null())
        return nullptr;
    const std::string roleName = row.value("name", std::string());
    const Json count = db.One("SELECT COUNT(*) AS count FROM users WHERE role = ?", roleName);
    return {
        {"name", roleName},
        {"label", row.value("label", std::string())},
        {"description", row.value("description", std::string())},
        {"system", row.value("is_system", 0LL) != 0},
        {"editable", !FixedRole(roleName)},
        {"deletable", row.value("is_system", 0LL) == 0},
        {"permissions", ForRole(db, roleName)},
        {"userCount", count.is_null() ? 0LL : count.value("count", 0LL)},
        {"createdAt", row.value("created_at", std::string())},
        {"updatedAt", row.value("updated_at", std::string())},
    };
}

bool CanGrant(const std::string& actorRole, const std::vector<std::string>& actorPermissions,
              const std::vector<std::string>& requested)
{
    if (LowerCopy(actorRole) == "admin")
        return true;
    for (const std::string& permission : requested)
    {
        if (std::find(actorPermissions.begin(), actorPermissions.end(), permission) ==
            actorPermissions.end())
            return false;
    }
    return true;
}

bool ValidateText(const Json& value, size_t maxLength, const std::string& field,
                  std::string& out, std::string& error)
{
    if (!value.is_string())
    {
        error = field + " must be a string";
        return false;
    }
    out = TrimCopy(value.get<std::string>());
    if (out.size() > maxLength)
    {
        error = field + " must be at most " + std::to_string(maxLength) + " characters";
        return false;
    }
    for (unsigned char ch : out)
    {
        if (ch < 0x20 || ch == 0x7f)
        {
            error = field + " contains invalid characters";
            return false;
        }
    }
    return true;
}
} // namespace

const std::vector<PermissionInfo>& Catalog()
{
    static const std::vector<PermissionInfo> catalog = {
        {"decoys.view", "View decoys", "Protection",
         "Read decoys, decoy detections, and decoy domains."},
        {"decoys.manage", "Manage decoys", "Protection",
         "Create, edit, and delete decoys and decoy domains."},
        {"verified_agents.view", "View verified agents", "Protection",
         "Read verified agent reports and trusted keys."},
        {"verified_agents.manage", "Manage verified agents", "Protection",
         "Import trusted agent keys."},
        {"edge.view", "View edge sensor", "Protection",
         "Read edge sensor settings, requests, and summary."},
        {"edge.manage", "Manage edge sensor", "Protection",
         "Change edge sensor settings."},
        {"bot.view", "View bot detection", "Protection",
         "Read bot detections, heartbeats, and summary."},
        {"ai.view", "View AI detections", "Protection",
         "Read AI scraper, referral, and traffic reports."},
        {"captcha.view", "View captcha", "Protection",
         "Read captcha settings, statistics, and verdicts."},
        {"captcha.manage", "Manage captcha", "Protection",
         "Change captcha settings and rotate the verify secret."},
        {"enforcement.view", "View enforcement", "Respond",
         "Read enforcement settings, response actions, WAF integrations, blocks, and history."},
        {"enforcement.manage", "Manage enforcement", "Respond",
         "Change enforcement settings, response actions, WAF integrations, and blocks."},
        {"actors.view", "View actors", "Respond",
         "Read actor identities and timelines."},
        {"moderation.view", "View moderation", "Respond",
         "Read moderation actions and anti-cheat events."},
        {"moderation.manage", "Manage moderation", "Respond",
         "Create and revoke moderation actions and review anti-cheat events."},
        {"reports.view", "View reports", "Respond",
         "Read player reports."},
        {"reports.manage", "Manage reports", "Respond",
         "Resolve player reports."},
        {"crash_reports.view", "View crash reports", "Respond",
         "Read client crash reports."},
        {"settings.view", "View settings", "Administration",
         "Read properties and API keys."},
        {"settings.manage", "Manage settings", "Administration",
         "Create and delete properties and API keys."},
        {"users.view", "View admin users", "Administration",
         "Read the user list and assigned roles."},
        {"users.manage", "Manage user roles", "Administration",
         "Change the role of another user."},
        {"roles.view", "View roles", "Administration",
         "Read roles and their permissions."},
        {"roles.manage", "Manage roles", "Administration",
         "Create, change, and delete roles."},
    };
    return catalog;
}

bool KnownPermission(const std::string& key)
{
    for (const PermissionInfo& permission : Catalog())
    {
        if (permission.key == key)
            return true;
    }
    return false;
}

std::string NormalizeName(std::string name)
{
    return LowerCopy(TrimCopy(std::move(name)));
}

std::vector<std::string> ForRole(Database& db, const std::string& role)
{
    std::vector<std::string> permissions;
    const std::string name = NormalizeName(role);
    if (name == "admin")
    {
        for (const PermissionInfo& permission : Catalog())
            permissions.push_back(permission.key);
        return permissions;
    }
    if (name.empty() || name == "user" || name == "shop")
        return permissions;
    std::set<std::string> granted;
    for (const Json& row : db.Rows(
             "SELECT permission FROM role_permissions WHERE role = ?", name))
        granted.insert(row.value("permission", std::string()));
    for (const PermissionInfo& permission : Catalog())
    {
        if (granted.count(permission.key))
            permissions.push_back(permission.key);
    }
    return permissions;
}

bool Has(Database& db, const std::string& role, const std::string& permission)
{
    if (LowerCopy(role) == "admin")
        return true;
    const std::vector<std::string> permissions = ForRole(db, role);
    return std::find(permissions.begin(), permissions.end(), permission) != permissions.end();
}

bool Exists(Database& db, const std::string& name)
{
    return !db.One("SELECT name FROM roles WHERE name = ?", NormalizeName(name)).is_null();
}

Json PermissionsJson()
{
    Json items = Json::array();
    for (const PermissionInfo& permission : Catalog())
    {
        items.push_back({
            {"key", permission.key},
            {"label", permission.label},
            {"group", permission.group},
            {"description", permission.description},
        });
    }
    return items;
}

Json List(Database& db)
{
    Json roles = Json::array();
    for (const Json& row : db.Rows(
             "SELECT name FROM roles ORDER BY CASE name "
             "WHEN 'admin' THEN 0 WHEN 'moderator' THEN 1 WHEN 'user' THEN 2 "
             "WHEN 'shop' THEN 3 ELSE 4 END, name"))
    {
        const Json role = RoleJson(db, row.value("name", std::string()));
        if (!role.is_null())
            roles.push_back(role);
    }
    return {{"roles", roles}, {"permissions", PermissionsJson()}};
}

ApiResult Create(Database& db, const Json& body, const std::string& actorRole,
                 const std::vector<std::string>& actorPermissions)
{
    if (!body.is_object())
        return {400, {{"error", "Request body must be a JSON object"}}};
    if (!body.contains("name") || !body["name"].is_string())
        return {400, {{"error", "name is required"}}};
    const std::string name = NormalizeName(body["name"].get<std::string>());
    if (!ValidName(name))
        return {400, {{"error",
                       "Role name must be 2-32 lowercase letters, numbers, _ or -, and start with a letter"}}};
    if (Exists(db, name))
        return {409, {{"error", "Role already exists"}}};

    std::string label = name;
    std::string error;
    if (body.contains("label") && !ValidateText(body["label"], 60, "label", label, error))
        return {400, {{"error", error}}};
    if (label.empty())
        return {400, {{"error", "label must not be empty"}}};
    std::string description;
    if (body.contains("description") &&
        !ValidateText(body["description"], 240, "description", description, error))
        return {400, {{"error", error}}};

    std::vector<std::string> permissions;
    if (body.contains("permissions") &&
        !ParsePermissions(body["permissions"], permissions, error))
        return {400, {{"error", error}}};
    if (!CanGrant(actorRole, actorPermissions, permissions))
        return {403, {{"error", "You cannot grant permissions you do not have"}}};

    db.Execute(
        "INSERT INTO roles(name, label, description, is_system, created_at, updated_at) "
        "VALUES(?, ?, ?, 0, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'), "
        "strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))",
        name, label, description);
    for (const std::string& permission : permissions)
        db.Execute("INSERT OR IGNORE INTO role_permissions(role, permission) VALUES(?, ?)",
                   name, permission);
    return {201, RoleJson(db, name)};
}

ApiResult Update(Database& db, const std::string& name, const Json& body,
                 const std::string& actorRole,
                 const std::vector<std::string>& actorPermissions)
{
    if (!body.is_object())
        return {400, {{"error", "Request body must be a JSON object"}}};
    const std::string roleName = NormalizeName(name);
    const Json row = db.One(
        "SELECT name, label, description, is_system FROM roles WHERE name = ?", roleName);
    if (row.is_null())
        return {404, {{"error", "Role not found"}}};
    if (roleName == "admin")
        return {403, {{"error", "The admin role always has all permissions"}}};
    if (roleName == "user" || roleName == "shop")
        return {403, {{"error", "This role cannot be changed"}}};
    static const std::set<std::string> allowed = {"label", "description", "permissions"};
    for (auto it = body.begin(); it != body.end(); ++it)
    {
        if (!allowed.count(it.key()))
            return {400, {{"error", "Unknown field: " + it.key()}}};
    }
    if (LowerCopy(actorRole) != "admin")
    {
        const std::vector<std::string> current = ForRole(db, roleName);
        if (!CanGrant(actorRole, actorPermissions, current))
            return {403, {{"error", "You cannot change a role with permissions you do not have"}}};
    }

    std::string label = row.value("label", std::string());
    std::string description = row.value("description", std::string());
    std::string error;
    if (body.contains("label") && !ValidateText(body["label"], 60, "label", label, error))
        return {400, {{"error", error}}};
    if (label.empty())
        return {400, {{"error", "label must not be empty"}}};
    if (body.contains("description") &&
        !ValidateText(body["description"], 240, "description", description, error))
        return {400, {{"error", error}}};

    std::vector<std::string> permissions = ForRole(db, roleName);
    const bool replacePermissions = body.contains("permissions");
    if (replacePermissions && !ParsePermissions(body["permissions"], permissions, error))
        return {400, {{"error", error}}};
    if (replacePermissions && !CanGrant(actorRole, actorPermissions, permissions))
        return {403, {{"error", "You cannot grant permissions you do not have"}}};

    db.Execute(
        "UPDATE roles SET label = ?, description = ?, "
        "updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now') WHERE name = ?",
        label, description, roleName);
    if (replacePermissions)
    {
        db.Execute("DELETE FROM role_permissions WHERE role = ?", roleName);
        for (const std::string& permission : permissions)
            db.Execute("INSERT OR IGNORE INTO role_permissions(role, permission) VALUES(?, ?)",
                       roleName, permission);
    }
    return {200, RoleJson(db, roleName)};
}

ApiResult Remove(Database& db, const std::string& name)
{
    const std::string roleName = NormalizeName(name);
    const Json row = db.One("SELECT name, is_system FROM roles WHERE name = ?", roleName);
    if (row.is_null())
        return {404, {{"error", "Role not found"}}};
    if (row.value("is_system", 0LL) != 0)
        return {403, {{"error", "System roles cannot be deleted"}}};
    const Json count = db.One("SELECT COUNT(*) AS count FROM users WHERE role = ?", roleName);
    const std::int64_t users = count.is_null() ? 0 : count.value("count", 0LL);
    if (users > 0)
        return {409, {{"error", "Role is still assigned to " + std::to_string(users) + " user" +
                                (users == 1 ? "" : "s")}}};
    db.Execute("DELETE FROM role_permissions WHERE role = ?", roleName);
    db.Execute("DELETE FROM roles WHERE name = ?", roleName);
    return {200, {{"deleted", roleName}}};
}

ApiResult ListUsers(Database& db, const std::string& search, int limit)
{
    limit = std::clamp(limit, 1, 100);
    Json users = Json::array();
    for (const Json& row : db.Rows(
             "SELECT id, username, display_name, role, created_at FROM users "
             "WHERE role != 'shop' AND (username LIKE ? OR display_name LIKE ?) "
             "ORDER BY id LIMIT ?",
             "%" + search + "%", "%" + search + "%", limit))
    {
        users.push_back({
            {"id", row["id"]},
            {"username", row["username"]},
            {"displayName", row["display_name"]},
            {"role", row["role"]},
            {"createdAt", row["created_at"]},
        });
    }
    Json roles = Json::array();
    for (const Json& row : db.Rows(
             "SELECT name, label FROM roles WHERE name != 'shop' ORDER BY CASE name "
             "WHEN 'admin' THEN 0 WHEN 'moderator' THEN 1 WHEN 'user' THEN 2 "
             "ELSE 3 END, name"))
        roles.push_back({{"name", row["name"]}, {"label", row["label"]}});
    return {200, {{"users", users}, {"roles", roles}}};
}

ApiResult AssignRole(Database& db, std::int64_t actorId, const std::string& actorRole,
                     const std::vector<std::string>& actorPermissions,
                     std::int64_t targetId, const Json& body)
{
    if (!body.is_object() || !body.contains("role") || !body["role"].is_string())
        return {400, {{"error", "role is required"}}};
    const std::string roleName = NormalizeName(body["role"].get<std::string>());
    if (targetId == actorId)
        return {403, {{"error", "You cannot change your own role"}}};
    const Json target = db.One("SELECT id, username, role FROM users WHERE id = ?", targetId);
    if (target.is_null())
        return {404, {{"error", "User not found"}}};
    const std::string currentRole = LowerCopy(target.value("role", std::string()));
    if (currentRole == "shop")
        return {403, {{"error", "The shop account role cannot be changed"}}};
    if (roleName.empty() || !Exists(db, roleName) || roleName == "shop")
        return {400, {{"error", "Unknown role"}}};

    const std::vector<std::string> newPermissions = ForRole(db, roleName);
    if (LowerCopy(actorRole) != "admin")
    {
        if (currentRole == "admin")
            return {403, {{"error", "You cannot change an admin account"}}};
        if (!CanGrant(actorRole, actorPermissions, newPermissions))
            return {403, {{"error", "You cannot assign permissions you do not have"}}};
    }
    if (currentRole == "admin" && roleName != "admin")
    {
        const Json count = db.One("SELECT COUNT(*) AS count FROM users WHERE role = 'admin'");
        if (count.is_null() || count.value("count", 0LL) <= 1)
            return {409, {{"error", "At least one admin must remain"}}};
    }
    db.Execute("UPDATE users SET role = ? WHERE id = ?", roleName, targetId);
    return {200, {{"id", targetId},
                  {"username", target.value("username", std::string())},
                  {"role", roleName},
                  {"permissions", newPermissions}}};
}
}
