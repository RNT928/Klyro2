#pragma once
// Shared look for every Klyro screen: deep navy surfaces, soft borders, one
// blue accent, rounded controls, and small line icons drawn with Hud shapes.
#include <algorithm>
#include <chrono>
#include <cmath>
#include <string>
#include <unordered_map>

#include "../Rendering/Hud.h"

namespace ui
{
    // ---- Palette -----------------------------------------------------------
    inline const glm::vec3 bg(0.067f, 0.071f, 0.082f);            // page background
    inline const glm::vec3 bgSoft(0.086f, 0.090f, 0.106f);
    inline const glm::vec3 topbar(0.098f, 0.102f, 0.118f);
    inline const glm::vec3 sidebar(0.082f, 0.086f, 0.100f);
    inline const glm::vec3 surface(0.122f, 0.129f, 0.149f);       // cards
    inline const glm::vec3 surfaceRaised(0.165f, 0.173f, 0.196f); // inputs, buttons
    inline const glm::vec3 surfaceHover(0.225f, 0.235f, 0.265f);
    inline const glm::vec3 field(0.090f, 0.094f, 0.110f);
    inline const glm::vec3 border(0.215f, 0.225f, 0.255f);
    inline const glm::vec3 borderSoft(0.165f, 0.173f, 0.196f);
    inline const glm::vec3 accent(0.200f, 0.370f, 1.000f);
    inline const glm::vec3 accentHover(0.310f, 0.470f, 1.000f);
    inline const glm::vec3 accentSoft(0.150f, 0.210f, 0.420f);
    inline const glm::vec3 accentInk(0.065f, 0.095f, 0.165f);
    inline const glm::vec3 text(0.930f, 0.950f, 0.980f);
    inline const glm::vec3 textSoft(0.740f, 0.780f, 0.850f);
    inline const glm::vec3 muted(0.610f, 0.630f, 0.680f);
    inline const glm::vec3 faint(0.440f, 0.460f, 0.510f);
    inline const glm::vec3 success(0.310f, 0.820f, 0.570f);
    inline const glm::vec3 successSoft(0.100f, 0.235f, 0.175f);
    inline const glm::vec3 warning(0.960f, 0.730f, 0.370f);
    inline const glm::vec3 danger(0.940f, 0.380f, 0.400f);
    inline const glm::vec3 dangerHover(0.420f, 0.155f, 0.185f);
    inline const glm::vec3 dangerSoft(0.240f, 0.105f, 0.130f);
    inline const glm::vec3 dangerEdge(0.430f, 0.190f, 0.220f);
    inline const glm::vec3 gold(0.960f, 0.760f, 0.330f);
    inline const glm::vec3 ink(0.045f, 0.055f, 0.075f);

    inline bool Hot(const glm::vec2& mouse, float x, float y, float w, float h)
    {
        return mouse.x >= x && mouse.x <= x + w && mouse.y >= y && mouse.y <= y + h;
    }

    // ---- Animation ---------------------------------------------------------
    inline double Now()
    {
        using namespace std::chrono;
        return duration<double>(steady_clock::now().time_since_epoch()).count();
    }

    // 0..1 hover amount that eases in and out, remembered by screen position.
    inline float HoverAmount(float x, float y, bool hovered)
    {
        struct Fade { float amount; double seen; };
        static std::unordered_map<long long, Fade> fades;
        Fade& f = fades[static_cast<long long>(x) * 100000LL + static_cast<long long>(y)];
        const double now = Now();
        const float step = static_cast<float>(std::min(now - f.seen, 0.05)) * 9.0f;
        if (now - f.seen > 0.2) f.amount = 0.0f;
        f.amount = std::clamp(f.amount + (hovered ? step : -step), 0.0f, 1.0f);
        f.seen = now;
        return f.amount;
    }

    // Covers a freshly opened page and fades away, so tabs ease in.
    inline void PageFade(Hud& hud, int page, float x, float y, float w, float h)
    {
        static int shown = -1;
        static double since = 0.0;
        if (page != shown) { shown = page; since = Now(); }
        const float left = 1.0f - static_cast<float>((Now() - since) / 0.28);
        if (left > 0.0f) hud.Rect(x, y, w, h, bg, left * left);
    }

    // ---- Surfaces ----------------------------------------------------------
    // A 1 px border with a rounded fill inside it.
    inline void Card(Hud& hud, float x, float y, float w, float h,
                     const glm::vec3& fill = surface, float radius = 14.0f,
                     const glm::vec3& edge = border)
    {
        hud.Rect(x, y + 4.0f, w, h, glm::vec3(0.0f), 0.22f, radius); // soft shadow
        hud.Rect(x, y, w, h, edge, 1.0f, radius);
        hud.Rect(x + 1.0f, y + 1.0f, w - 2.0f, h - 2.0f, fill, 1.0f,
                 std::max(0.0f, radius - 1.0f));
    }

    inline void Divider(Hud& hud, float x, float y, float w)
    {
        hud.Rect(x, y, w, 1.0f, borderSoft);
    }

    inline void Badge(Hud& hud, const std::string& label, float x, float y,
                      const glm::vec3& fill, const glm::vec3& glyph,
                      float fontSize = 10.0f, float height = 18.0f, float padX = 8.0f)
    {
        const float width = hud.TextWidth(label, fontSize) + padX * 2.0f;
        hud.Rect(x, y, width, height, fill, 1.0f, height * 0.5f);
        hud.DrawText(label, x + padX, y + (height - fontSize) * 0.5f - 0.5f,
                     fontSize, glyph);
    }

    // Small square tile with a letter, used for game, user and item icons.
    inline void Monogram(Hud& hud, float x, float y, float size, const glm::vec3& fill,
                         const std::string& name, const glm::vec3& glyph, float radius = 7.0f)
    {
        hud.Rect(x, y, size, size, fill, 1.0f, radius);
        std::string letter = "?";
        for (char c : name)
        {
            if (c > ' ')
            {
                letter.assign(1, static_cast<char>(c >= 'a' && c <= 'z' ? c - 'a' + 'A' : c));
                break;
            }
        }
        hud.DrawTextCentered(letter, x + size * 0.5f, y + size * 0.5f - size * 0.30f,
                             size * 0.58f, glyph);
    }

    inline void Avatar(Hud& hud, float cx, float cy, float radius, const glm::vec3& fill,
                       const std::string& name)
    {
        hud.Rect(cx - radius, cy - radius, radius * 2.0f, radius * 2.0f, fill, 1.0f, radius);
        std::string letter = "?";
        for (char c : name)
        {
            if (c > ' ')
            {
                letter.assign(1, static_cast<char>(c >= 'a' && c <= 'z' ? c - 'a' + 'A' : c));
                break;
            }
        }
        hud.DrawTextCentered(letter, cx, cy - radius * 0.55f, radius * 1.20f, text);
    }

    // ---- Buttons -----------------------------------------------------------
    enum class Tone { Normal, Primary, Danger, Ghost };

    inline void Button(Hud& hud, float x, float y, float w, float h,
                       const std::string& label, bool hovered, Tone tone = Tone::Normal,
                       bool selected = false, float fontSize = 13.0f, float radius = 9.0f)
    {
        glm::vec3 fill = surfaceRaised;
        glm::vec3 hot = surfaceHover;
        glm::vec3 edge = border;
        glm::vec3 glyph = textSoft;

        if (tone == Tone::Primary)
        {
            fill = accent;
            hot = accentHover;
            edge = accent;
            glyph = glm::vec3(1.0f);
        }
        else if (tone == Tone::Danger)
        {
            fill = dangerSoft;
            hot = dangerHover;
            edge = dangerEdge;
            glyph = glm::vec3(1.0f, 0.82f, 0.82f);
        }
        else if (tone == Tone::Ghost)
        {
            fill = surface;
            hot = surfaceRaised;
            edge = borderSoft;
            glyph = textSoft;
        }
        if (selected)
        {
            fill = accentSoft;
            hot = accentSoft * 1.25f;
            edge = accent;
            glyph = text;
        }
        const float t = HoverAmount(x, y, hovered);
        fill = glm::mix(fill, hot, t);
        glyph = glm::mix(glyph, tone == Tone::Danger ? glyph : text, t);
        const float top = y - 2.0f * t; // lifts on hover; the click area stays put

        if (t > 0.0f)
            hud.Rect(x, y + 3.0f, w, h, glm::vec3(0.0f), 0.30f * t, radius);
        hud.Rect(x, top, w, h, edge, 1.0f, radius);
        hud.Rect(x + 1.0f, top + 1.0f, w - 2.0f, h - 2.0f, fill, 1.0f,
                 std::max(0.0f, radius - 1.0f));
        hud.DrawTextCentered(label, x + w * 0.5f, top + (h - fontSize) * 0.5f,
                             fontSize, glyph);
    }

    inline void Button(Hud& hud, const glm::vec2& mouse, float x, float y, float w, float h,
                       const std::string& label, Tone tone = Tone::Normal,
                       bool selected = false, float fontSize = 13.0f, float radius = 9.0f)
    {
        Button(hud, x, y, w, h, label, Hot(mouse, x, y, w, h), tone, selected, fontSize, radius);
    }

    // Text field with a soft focus ring.
    inline void Field(Hud& hud, float x, float y, float w, float h,
                      const std::string& value, const std::string& hint,
                      bool focused, float fontSize = 14.0f, float radius = 9.0f)
    {
        if (focused)
            hud.Rect(x - 3.0f, y - 3.0f, w + 6.0f, h + 6.0f, accent, 0.22f, radius + 3.0f);
        hud.Rect(x, y, w, h, focused ? accent : border, 1.0f, radius);
        hud.Rect(x + 1.0f, y + 1.0f, w - 2.0f, h - 2.0f, field, 1.0f,
                 std::max(0.0f, radius - 1.0f));
        hud.DrawText(value.empty() ? hint : value, x + 12.0f,
                     y + (h - fontSize) * 0.5f, fontSize,
                     value.empty() ? muted : text);
    }

    // Pill-shaped on/off switch matching a 120 x 32 click area.
    inline void Toggle(Hud& hud, float x, float y, float w, float h, bool on,
                       bool hovered, float fontSize = 12.0f)
    {
        const glm::vec3 fill = on ? accentSoft : surfaceRaised;
        const glm::vec3 edge = on ? accent : border;
        hud.Rect(x, y, w, h, edge, 1.0f, h * 0.5f);
        hud.Rect(x + 1.0f, y + 1.0f, w - 2.0f, h - 2.0f,
                 hovered ? (on ? accentSoft * 1.25f : surfaceHover) : fill,
                 1.0f, std::max(0.0f, h * 0.5f - 1.0f));
        hud.DrawTextCentered(on ? "On" : "Off", x + w * 0.5f, y + (h - fontSize) * 0.5f,
                             fontSize, on ? text : muted);
    }

    // ---- Icons -------------------------------------------------------------
    enum class Icon { Home, Store, Plus, Sliders, User, Chat, Friends, Shirt, Bag,
                      Group, Search, Bell, Menu, Close, Check, Download, LogOut,
                      Play, Shield, Info, ChevronRight, TrendUp, Coin };

    // Draws a simple line icon in the square centered at (cx, cy). `clear`
    // must match the surface behind the icon and is used for cut-outs.
    inline void DrawIcon(Hud& hud, Icon icon, float cx, float cy, float size,
                         const glm::vec3& color, const glm::vec3& clear)
    {
        const float left = cx - size * 0.5f;
        const float top = cy - size * 0.5f;
        auto R = [&](float nx, float ny, float nw, float nh, float rad = 0.0f)
        {
            hud.Rect(left + nx * size, top + ny * size, nw * size, nh * size, color,
                     1.0f, rad * size);
        };
        auto C = [&](float nx, float ny, float nw, float nh, float rad = 0.0f)
        {
            hud.Rect(left + nx * size, top + ny * size, nw * size, nh * size, clear,
                     1.0f, rad * size);
        };
        auto L = [&](float x1, float y1, float x2, float y2, float thick = 0.095f)
        {
            hud.DrawLine(glm::vec2(left + x1 * size, top + y1 * size),
                         glm::vec2(left + x2 * size, top + y2 * size),
                         std::max(1.0f, thick * size), color);
        };

        switch (icon)
        {
        case Icon::Home:
            L(0.08f, 0.46f, 0.50f, 0.10f); L(0.50f, 0.10f, 0.92f, 0.46f);
            L(0.22f, 0.42f, 0.22f, 0.88f); L(0.78f, 0.42f, 0.78f, 0.88f);
            L(0.22f, 0.88f, 0.78f, 0.88f);
            L(0.42f, 0.88f, 0.42f, 0.62f); L(0.58f, 0.88f, 0.58f, 0.62f);
            L(0.42f, 0.62f, 0.58f, 0.62f);
            break;
        case Icon::Store:
            R(0.12f, 0.20f, 0.76f, 0.14f, 0.05f);
            L(0.22f, 0.34f, 0.22f, 0.86f); L(0.78f, 0.34f, 0.78f, 0.86f);
            L(0.22f, 0.86f, 0.78f, 0.86f);
            R(0.40f, 0.58f, 0.20f, 0.28f, 0.03f);
            break;
        case Icon::Plus:
            R(0.43f, 0.12f, 0.14f, 0.76f, 0.06f);
            R(0.12f, 0.43f, 0.76f, 0.14f, 0.06f);
            break;
        case Icon::Sliders:
            L(0.12f, 0.24f, 0.88f, 0.24f); R(0.26f, 0.15f, 0.15f, 0.18f, 0.07f);
            L(0.12f, 0.50f, 0.88f, 0.50f); R(0.58f, 0.41f, 0.15f, 0.18f, 0.07f);
            L(0.12f, 0.76f, 0.88f, 0.76f); R(0.38f, 0.67f, 0.15f, 0.18f, 0.07f);
            break;
        case Icon::User:
            R(0.32f, 0.08f, 0.36f, 0.36f, 0.5f);
            R(0.14f, 0.52f, 0.72f, 0.38f, 0.20f);
            break;
        case Icon::Chat:
            R(0.08f, 0.12f, 0.84f, 0.58f, 0.18f);
            R(0.22f, 0.62f, 0.18f, 0.26f, 0.03f);
            C(0.20f, 0.34f, 0.12f, 0.12f, 0.5f);
            C(0.44f, 0.34f, 0.12f, 0.12f, 0.5f);
            C(0.68f, 0.34f, 0.12f, 0.12f, 0.5f);
            break;
        case Icon::Friends:
            R(0.10f, 0.14f, 0.28f, 0.28f, 0.5f);
            R(0.02f, 0.50f, 0.44f, 0.34f, 0.17f);
            R(0.56f, 0.20f, 0.30f, 0.30f, 0.5f);
            R(0.46f, 0.58f, 0.48f, 0.32f, 0.16f);
            break;
        case Icon::Shirt:
            R(0.34f, 0.10f, 0.32f, 0.22f, 0.10f);
            R(0.26f, 0.30f, 0.48f, 0.58f, 0.10f);
            R(0.06f, 0.30f, 0.24f, 0.24f, 0.10f);
            R(0.70f, 0.30f, 0.24f, 0.24f, 0.10f);
            break;
        case Icon::Bag:
            R(0.10f, 0.32f, 0.80f, 0.56f, 0.14f);
            L(0.32f, 0.34f, 0.32f, 0.22f); L(0.32f, 0.22f, 0.68f, 0.22f);
            L(0.68f, 0.22f, 0.68f, 0.34f);
            break;
        case Icon::Group:
            R(0.38f, 0.14f, 0.24f, 0.24f, 0.5f);
            R(0.26f, 0.42f, 0.48f, 0.40f, 0.18f);
            R(0.08f, 0.22f, 0.18f, 0.18f, 0.5f);
            R(0.74f, 0.22f, 0.18f, 0.18f, 0.5f);
            R(0.00f, 0.46f, 0.28f, 0.28f, 0.13f);
            R(0.72f, 0.46f, 0.28f, 0.28f, 0.13f);
            break;
        case Icon::Search:
            hud.Rect(left + 0.10f * size, top + 0.08f * size, 0.56f * size, 0.56f * size,
                     color, 1.0f, 0.28f * size);
            hud.Rect(left + 0.21f * size, top + 0.19f * size, 0.34f * size, 0.34f * size,
                     clear, 1.0f, 0.17f * size);
            L(0.58f, 0.58f, 0.90f, 0.90f, 0.13f);
            break;
        case Icon::Bell:
            R(0.22f, 0.16f, 0.56f, 0.52f, 0.28f);
            R(0.10f, 0.62f, 0.80f, 0.12f, 0.06f);
            R(0.42f, 0.78f, 0.16f, 0.14f, 0.07f);
            R(0.44f, 0.04f, 0.12f, 0.12f, 0.06f);
            break;
        case Icon::Menu:
            R(0.12f, 0.22f, 0.76f, 0.12f, 0.06f);
            R(0.12f, 0.44f, 0.76f, 0.12f, 0.06f);
            R(0.12f, 0.66f, 0.76f, 0.12f, 0.06f);
            break;
        case Icon::Close:
            L(0.20f, 0.20f, 0.80f, 0.80f, 0.12f);
            L(0.80f, 0.20f, 0.20f, 0.80f, 0.12f);
            break;
        case Icon::Check:
            L(0.14f, 0.52f, 0.40f, 0.78f, 0.12f);
            L(0.40f, 0.78f, 0.86f, 0.24f, 0.12f);
            break;
        case Icon::Download:
            L(0.50f, 0.08f, 0.50f, 0.62f, 0.12f);
            L(0.28f, 0.42f, 0.50f, 0.66f, 0.12f);
            L(0.72f, 0.42f, 0.50f, 0.66f, 0.12f);
            R(0.14f, 0.80f, 0.72f, 0.12f, 0.06f);
            break;
        case Icon::LogOut:
            L(0.14f, 0.12f, 0.14f, 0.88f); L(0.14f, 0.12f, 0.46f, 0.12f);
            L(0.14f, 0.88f, 0.46f, 0.88f);
            L(0.46f, 0.50f, 0.88f, 0.50f);
            L(0.70f, 0.32f, 0.88f, 0.50f); L(0.70f, 0.68f, 0.88f, 0.50f);
            break;
        case Icon::Play:
            L(0.28f, 0.16f, 0.82f, 0.50f); L(0.82f, 0.50f, 0.28f, 0.84f);
            L(0.28f, 0.84f, 0.28f, 0.16f);
            break;
        case Icon::Shield:
            R(0.16f, 0.10f, 0.68f, 0.48f, 0.18f);
            R(0.32f, 0.52f, 0.36f, 0.34f, 0.14f);
            break;
        case Icon::Info:
            R(0.12f, 0.12f, 0.76f, 0.76f, 0.5f);
            C(0.45f, 0.22f, 0.10f, 0.10f, 0.5f);
            C(0.44f, 0.42f, 0.12f, 0.36f, 0.06f);
            break;
        case Icon::ChevronRight:
            L(0.34f, 0.20f, 0.66f, 0.50f); L(0.66f, 0.50f, 0.34f, 0.80f, 0.11f);
            break;
        case Icon::TrendUp:
            L(0.10f, 0.74f, 0.38f, 0.48f); L(0.38f, 0.48f, 0.58f, 0.64f);
            L(0.58f, 0.64f, 0.88f, 0.26f);
            L(0.68f, 0.26f, 0.90f, 0.26f); L(0.90f, 0.26f, 0.90f, 0.48f);
            break;
        case Icon::Coin:
            hud.Rect(left + 0.08f * size, top + 0.08f * size,
                     0.84f * size, 0.84f * size, color, 1.0f, 0.42f * size);
            hud.Rect(left + 0.19f * size, top + 0.19f * size,
                     0.62f * size, 0.62f * size, clear, 1.0f, 0.31f * size);
            hud.Rect(left + 0.36f * size, top + 0.36f * size,
                     0.28f * size, 0.28f * size, color, 1.0f, 0.14f * size);
            break;
        }
    }
}
