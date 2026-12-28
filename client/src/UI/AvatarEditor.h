#pragma once
// Right-hand side of the Avatar page: Body, Clothing and Accessories tabs.
#include "UiKit.h"
#include <nlohmann/json.hpp>
#include <algorithm>
#include <string>
#include <vector>

namespace avatar
{
    struct State { int tab = 0, page = 0; };
    struct Pick { int skin = -2; const char* shirt = nullptr; }; // skin -1 = original

    inline constexpr unsigned int skinTones[25] = {
        0x55433A, 0x66432E, 0xB89C66, 0xC4AD7E, 0xD6C69F,
        0x907A78, 0x99514F, 0xD18A7E, 0xF5CBCB, 0xF09FD9,
        0x76859C, 0x5B7BAB, 0x8DBAD9, 0xB0A7F8, 0x9F6299,
        0x3F8D9A, 0x699A55, 0x839C70, 0xA8C490, 0xDA9F52,
        0xF0CD55, 0xF3DB7F, 0x645F62, 0xCDCDCD, 0xF8F8F8};
    inline constexpr const char* shirtKeys[4] = {"blue", "purple", "green", "red"};

    inline glm::vec3 Rgb(unsigned int c)
    {
        return glm::vec3((c >> 16) & 255, (c >> 8) & 255, c & 255) / 255.0f;
    }
    inline glm::vec3 SkinColor(int tone)
    {
        return tone >= 0 && tone < 25 ? Rgb(skinTones[tone]) : glm::vec3(0.94f, 0.68f, 0.43f);
    }

    struct Layout { float x, width, bottom, cell; };
    inline Layout Measure(float startX, float contentWidth, float bottom)
    {
        const float x = startX + contentWidth * 0.56f;
        const float width = std::max(200.0f, startX + contentWidth - 20.0f - x);
        // Five circles per row, shrunk if the window is short.
        const float cell = std::clamp(std::min(width / 5.0f, (bottom - 260.0f) / 5.0f), 30.0f, 64.0f);
        return {x, width, bottom, cell};
    }
    inline bool IsClothing(const nlohmann::json& item)
    {
        const std::string type = item.value("assetType", "");
        for (const char* t : {"Shirt", "Pants", "Shoes", "Hat", "Clothing"})
            if (type == t) return true;
        return false;
    }

    inline void Circle(Hud& hud, float x, float y, float size, const glm::vec3& color, bool selected)
    {
        if (selected)
        {
            hud.Rect(x - 4.0f, y - 4.0f, size + 8.0f, size + 8.0f, ui::accent, 1.0f, size);
            hud.Rect(x - 2.0f, y - 2.0f, size + 4.0f, size + 4.0f, ui::surface, 1.0f, size);
        }
        hud.Rect(x, y, size, size, color, 1.0f, size * 0.5f);
    }

    inline void Draw(Hud& hud, const glm::vec2& mouse, const Layout& l, State& s, int skinTone,
                     const std::string& shirt, const nlohmann::json& inventory)
    {
        const char* tabs[] = {"Body", "Clothing", "Accessories"};
        const float tabW = l.width / 3.0f;
        for (int i = 0; i < 3; ++i)
            ui::Button(hud, mouse, l.x + i * tabW, 150.0f, tabW - 6.0f, 34.0f, tabs[i],
                       ui::Tone::Ghost, s.tab == i, 13.0f, 8.0f);

        const float size = l.cell - 12.0f;
        if (s.tab == 0)
        {
            hud.DrawText("Skin tone", l.x, 200.0f, 16.0f, ui::text);
            for (int i = 0; i < 25; ++i)
                Circle(hud, l.x + (i % 5) * l.cell + 4.0f, 232.0f + (i / 5) * l.cell, size,
                       Rgb(skinTones[i]), skinTone == i);
            ui::Button(hud, mouse, l.x, 232.0f + 5.0f * l.cell, 150.0f, 30.0f, "Original tone",
                       ui::Tone::Normal, skinTone < 0, 12.0f, 8.0f);
            return;
        }

        float top = 200.0f;
        if (s.tab == 1)
        {
            hud.DrawText("Shirt color", l.x, top, 16.0f, ui::text);
            const glm::vec3 colors[] = {{0.28f, 0.48f, 0.90f}, {0.60f, 0.34f, 0.83f},
                                        {0.26f, 0.68f, 0.42f}, {0.84f, 0.30f, 0.30f}};
            for (int i = 0; i < 4; ++i)
                Circle(hud, l.x + i * 56.0f + 4.0f, 232.0f, 40.0f, colors[i], shirt == shirtKeys[i]);
            top = 292.0f;
        }
        hud.DrawText(s.tab == 1 ? "Clothing you own" : "Accessories you own", l.x, top, 16.0f, ui::text);

        std::vector<const nlohmann::json*> owned;
        for (const auto& item : inventory)
            if (IsClothing(item) == (s.tab == 1)) owned.push_back(&item);
        if (owned.empty())
        {
            hud.DrawText("Nothing here yet. Visit the marketplace.", l.x, top + 34.0f, 12.5f, ui::muted);
            return;
        }
        const int perPage = std::max(1, static_cast<int>((l.bottom - top - 110.0f) / 46.0f));
        const int pages = (static_cast<int>(owned.size()) + perPage - 1) / perPage;
        s.page = std::clamp(s.page, 0, pages - 1);
        float y = top + 30.0f;
        for (int n = s.page * perPage;
             n < static_cast<int>(owned.size()) && n < (s.page + 1) * perPage; ++n)
        {
            const std::string name = owned[n]->value("name", "Item");
            hud.Rect(l.x, y, l.width, 40.0f, ui::surfaceRaised, 1.0f, 8.0f);
            ui::Monogram(hud, l.x + 6.0f, y + 5.0f, 30.0f, glm::vec3(0.22f, 0.34f, 0.56f),
                         name, glm::vec3(1.0f), 13.0f);
            hud.DrawText(name, l.x + 46.0f, y + 5.0f, 13.0f, ui::text);
            hud.DrawText(owned[n]->value("assetType", "Item"), l.x + 46.0f, y + 23.0f, 11.0f, ui::muted);
            y += 46.0f;
        }
        hud.DrawText("Owned items can't be worn yet.", l.x, l.bottom - 64.0f, 11.0f, ui::muted);
        if (pages > 1)
        {
            ui::Button(hud, mouse, l.x, l.bottom - 42.0f, 90.0f, 28.0f, "Previous");
            ui::Button(hud, mouse, l.x + 98.0f, l.bottom - 42.0f, 90.0f, 28.0f, "Next");
        }
    }

    inline Pick Click(const glm::vec2& mouse, const Layout& l, State& s)
    {
        Pick pick;
        const float tabW = l.width / 3.0f;
        for (int i = 0; i < 3; ++i)
            if (ui::Hot(mouse, l.x + i * tabW, 150.0f, tabW - 6.0f, 34.0f))
            {
                s = {i, 0};
                return pick;
            }
        if (s.tab == 0)
        {
            for (int i = 0; i < 25; ++i)
                if (ui::Hot(mouse, l.x + (i % 5) * l.cell + 4.0f, 232.0f + (i / 5) * l.cell,
                            l.cell - 12.0f, l.cell - 12.0f))
                    pick.skin = i;
            if (ui::Hot(mouse, l.x, 232.0f + 5.0f * l.cell, 150.0f, 30.0f)) pick.skin = -1;
            return pick;
        }
        if (s.tab == 1)
            for (int i = 0; i < 4; ++i)
                if (ui::Hot(mouse, l.x + i * 56.0f + 4.0f, 232.0f, 40.0f, 40.0f))
                    pick.shirt = shirtKeys[i];
        // Draw() clamps the page to what exists.
        if (ui::Hot(mouse, l.x, l.bottom - 42.0f, 90.0f, 28.0f)) --s.page;
        if (ui::Hot(mouse, l.x + 98.0f, l.bottom - 42.0f, 90.0f, 28.0f)) ++s.page;
        return pick;
    }
}
