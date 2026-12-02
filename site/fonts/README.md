# Site fonts

The site serves its own fonts, so pages make no requests to Google Fonts or any other host. The `@font-face` rules are at the top of `site/site.css`.

| File | Font | Weights used | Source |
|---|---|---|---|
| `inter-latin.woff2`, `inter-latin-ext.woff2` | Inter (variable) | 400 to 600 | [rsms/inter](https://github.com/rsms/inter), via Google Fonts (v20) |
| `jetbrains-mono-latin.woff2`, `jetbrains-mono-latin-ext.woff2` | JetBrains Mono (variable) | 400 to 500 | [JetBrains/JetBrainsMono](https://github.com/JetBrains/JetBrainsMono), via Google Fonts (v24) |
| `space-grotesk-latin.woff2`, `space-grotesk-latin-ext.woff2` | Space Grotesk (variable) | 500 to 700 | [floriankarsten/space-grotesk](https://github.com/floriankarsten/space-grotesk), via Google Fonts (v22) |

Downloaded on December 1, 2026 from Google Fonts' CSS API, the `latin` and `latin-ext` subsets of `family=Inter:wght@400;500;600&family=JetBrains+Mono:wght@400;500&family=Space+Grotesk:wght@500;600;700` (requested with a current browser User-Agent to get woff2). Browsers fetch a `latin-ext` file only for characters outside `latin`.

All three fonts are under the SIL Open Font License 1.1: see [OFL.txt](OFL.txt), which carries each font's copyright notice. The files are unmodified.
