import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { messages } from "../src/i18n.ts";

// Theme identifiers must stay aligned with the stored values accepted by the
// backend settings registry and with the CSS palette blocks.
const themeIds = ["light", "medium", "dark", "nord", "sand"];
const paletteTokens = [
  "color-scheme", "--canvas", "--shell", "--panel", "--subtle", "--ink", "--muted", "--quiet",
  "--line", "--hover", "--focus", "--accent", "--accent-soft", "--accent-solid", "--accent-hover",
  "--on-accent", "--good", "--good-soft", "--warn", "--warn-soft", "--bad", "--bad-soft",
];

test("every theme has a localized label in English and Russian", () => {
  for (const theme of themeIds) {
    for (const language of ["en", "ru"]) {
      const label = messages[language][theme];
      assert.equal(typeof label, "string", `${language} label for ${theme}`);
      assert.ok(label.length > 0, `empty ${language} label for ${theme}`);
    }
  }
});

test("every theme defines the complete palette through shared tokens", () => {
  const css = readFileSync(new URL("../src/styles.css", import.meta.url), "utf8");
  for (const theme of themeIds) {
    const block = css.match(new RegExp(`:root\\[data-theme="${theme}"\\]\\s*\\{([^}]*)\\}`));
    assert.ok(block, `missing palette block for ${theme}`);
    for (const token of paletteTokens) {
      assert.ok(block[1].includes(`${token}:`), `${theme} palette lacks ${token}`);
    }
  }
});

test("light themes override the dialog backdrop", () => {
  const css = readFileSync(new URL("../src/styles.css", import.meta.url), "utf8");
  for (const theme of ["light", "sand"]) {
    assert.ok(
      css.includes(`:root[data-theme="${theme}"] { --backdrop:`),
      `${theme} does not override --backdrop`,
    );
  }
});

test("theme picker shows a schematic preview for every theme", () => {
  const tsx = readFileSync(new URL("../src/settings.tsx", import.meta.url), "utf8");
  for (const theme of themeIds) {
    assert.match(tsx, new RegExp(`${theme}: \\{ canvas: "#[0-9a-f]{6}", shell: "#[0-9a-f]{6}", panel: "#[0-9a-f]{6}", line: "#[0-9a-f]{6}", accent: "#[0-9a-f]{6}" \\}`),
      `preview palette missing for ${theme}`);
  }
  assert.match(tsx, /<ThemePreview theme=\{theme\} \/>/);
  assert.ok(!tsx.includes("theme-swatch"), "old palette-chip buttons were removed");
});

test("theme picker is a vertical block of equal-size cards with a marked active theme", () => {
  const tsx = readFileSync(new URL("../src/settings.tsx", import.meta.url), "utf8");
  const css = readFileSync(new URL("../src/styles.css", import.meta.url), "utf8");
  assert.match(tsx, /className="settings-row settings-theme-row"/);
  assert.match(tsx, /className="theme-grid" role="group" aria-label=\{text\.theme\}/);
  assert.match(tsx, /className="theme-card"/);
  assert.match(tsx, /aria-pressed=\{prefs\.theme === theme\}/);
  assert.match(tsx, /className="theme-check"/);
  // The heading sits above the grid: the row stacks instead of splitting left/right.
  assert.match(css, /\.settings-theme-row \{ display: flex; flex-direction: column/);
  // Wide screens keep five cards in one row; narrow screens reflow without scrolling.
  assert.match(css, /\.theme-grid \{ display: grid; grid-template-columns: repeat\(auto-fill, minmax\(84px, 1fr\)\)/);
  // The active theme gains an accent border and a check badge without resizing.
  assert.match(css, /\.theme-card\[aria-pressed="true"\] \{ border-color: var\(--accent\); \}/);
  assert.match(css, /\.theme-check \{[^}]*position: absolute/);
  assert.ok(!css.includes(".theme-swatch"), "palette-chip styles were removed");
});

test("Sand keeps the decorative accent for surfaces and a readable accent for text", () => {
  const css = readFileSync(new URL("../src/styles.css", import.meta.url), "utf8");
  const block = css.match(/:root\[data-theme="sand"\]\s*\{([^}]*)\}/);
  assert.ok(block, "missing sand palette block");
  assert.match(block[1], /--accent: #6f5a37;/);
  assert.match(block[1], /--focus: #6f5a37;/);
  assert.match(block[1], /--accent-solid: #a68b60;/);
  assert.match(block[1], /--on-accent: #2b2114;/);
});
