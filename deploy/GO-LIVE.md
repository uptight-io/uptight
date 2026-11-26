# Going live: uptight.io and demo.uptight.io

The website and docs are static files on Cloudflare Pages; the live demo is
a small app on Fly.io. uptight.io is registered with Cloudflare, so its DNS
is already there. Run everything from the repository root.

## 1. Website on Cloudflare Pages (free)

```sh
npx wrangler login                          # once: opens the browser, pick the account that owns uptight.io
deploy/cloudflare-pages/deploy.sh           # publishes site/ to the Pages project "uptight"
```

It prints `https://uptight.pages.dev`. Then in the Cloudflare dashboard:
Workers & Pages → uptight → Custom domains → Set up a domain → `uptight.io`,
and again for `www.uptight.io`. Cloudflare creates the DNS records and the
certificate itself; it takes a few minutes.

To publish changes later: run `deploy/cloudflare-pages/deploy.sh` again.

## 2. Live demo on Fly.io (about $3-4 a month)

The public demo runs the Pro build (Security, staged upgrades, every data
source), so it is deployed from the private Pro repository's
`deploy/fly-demo-pro`, which builds this tree with the Pro overlay and
reuses `deploy/fly-demo` here (Dockerfile, entrypoint, feeder, config). Its
README ("Public demo") has the steps; in short, from the Pro repository:

```sh
fly auth login                              # once; Fly asks for a card
fly apps create uptight-demo                # once
LICENSE_KEY_FILE=demo.key deploy/fly-demo-pro/deploy.sh   # checks the key, stores it as the app's secret, builds and deploys
fly certs add demo.uptight.io --app uptight-demo
```

The demo's licence key expires (90 days as the Pro README issues it): put
a reminder in the calendar a month before. `deploy.sh` refuses a key with
fewer than 30 days left.

`deploy/fly-demo/deploy.sh APP-NAME` here deploys the Community edition to
an app of your own. It needs the app name, and refuses `uptight-demo` and
any app that holds a licence key, so it cannot replace the Pro demo by
accident (`FORCE_PUBLIC_DEMO=1` overrides).

In the Cloudflare dashboard → uptight.io → DNS, add a record:

| Type | Name | Target | Proxy |
|---|---|---|---|
| CNAME | `demo` | `uptight-demo.fly.dev` | **DNS only** (grey cloud) |

Keep it DNS only so Fly can issue the certificate (`fly certs show
demo.uptight.io --app uptight-demo` says when it is ready). To redeploy after
changes: run `deploy/fly-demo-pro/deploy.sh` again; the demo restarts fresh.

## 3. Before announcing

- The website says "open source" and links to github.com/uptight-io/uptight;
  that repository must be public, or those links show a 404.
- The Go module path is `uptight.io/uptight`, served by `site/uptight/index.html`
  (a go-import meta tag) and the rewrite in `site/_redirects`. After a deploy,
  `curl -s 'https://uptight.io/uptight/cmd/uptight-agent?go-get=1' | grep go-import`
  must print the tag; `go install` works once the GitHub repository is public.
- The Pro "Buy" buttons in `site/index.html` (`data-buy`) need Stripe
  Payment Links.
- The CLA check (`.github/workflows/cla.yml`) stores signatures in
  `signatures/cla.json` on the `cla-signatures` branch. Its first step
  creates that branch (one file, no history) when it is missing; to have it
  in place before the first outside pull request, create it by hand: a
  branch `cla-signatures` holding `signatures/cla.json` with
  `{"signedContributors": []}`. Leave that branch unprotected, or the action
  cannot commit signatures.
- Check `https://uptight.io`, `https://uptight.io/docs/` and
  `https://demo.uptight.io` on a phone.
