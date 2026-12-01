# Brand assets

- `og.html` is the source of `site/og.png`, the 1200x630 social preview image
  (Open Graph / Twitter card) linked from every page of the site. It is
  self-contained: the mark is inline and the fonts (Space Grotesk, Inter,
  JetBrains Mono) load from Google Fonts, so rendering needs network access.
- The logo files live in `docs/logo/`.

## Colours

The app (`web/assets/css/theme.*.css`) and the website (`site/site.css`) use the same values; the website names down `--bad`.

| Token | Dark | Light | Means |
| --- | --- | --- | --- |
| accent | `#4493F8` | `#0969DA` | actions, links, the mark |
| up | `#3FB950` | `#1A7F37` | up / healthy only |
| warn | `#F0883E` | `#B45309` | warning |
| down | `#F85149` | `#CF222E` | down |
| pending | `#A371F7` | `#8250DF` | waiting for your decision (to approve) |
| info | `#39C5CF` | `#0C6A7E` | information |

The mark is `#4493F8` with a `#04172E` stroke in both themes.

## Re-rendering og.png

From the repository root, with Google Chrome installed (macOS path shown; on
Linux use `google-chrome` or `chromium`):

```sh
"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" \
  --headless=new --disable-gpu --hide-scrollbars \
  --force-device-scale-factor=1 --window-size=1200,630 \
  --virtual-time-budget=10000 \
  --user-data-dir="$(mktemp -d)" \
  --screenshot="$PWD/site/og.png" \
  "file://$PWD/docs/brand/og.html"
```

`--virtual-time-budget` gives the web fonts time to load before the capture
(the page uses `display=block`, so text never renders in a fallback font).
Check the result is 1200x630 (`sips -g pixelWidth -g pixelHeight site/og.png`
on macOS, `file site/og.png` elsewhere) and looks right before committing.
