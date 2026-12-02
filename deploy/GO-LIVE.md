# Going live: releases, uptight.io and demo.uptight.io

The one-time steps, in order. The website and docs are static files on
Cloudflare Pages; packages and downloads are in Cloudflare R2
(apt.uptight.io, downloads.uptight.io); images are on ghcr.io; the live demo
is a small app on Fly.io. uptight.io is registered with Cloudflare, so its
DNS is already there. Run everything from the repository root unless a step
says otherwise.

Signing stays with you: the release keys and the apt key live on an
encrypted volume on your Mac and on offline USB sticks, never in CI, never
in a repository. CI builds; you rebuild, compare and sign
(`scripts/release-sign.sh`, which wants the volume detached while it
rebuilds and asks for it only to sign). README "Releasing" describes a release.

## 1. Before going public

```sh
brew install gitleaks gnupg crane gh
gitleaks git --log-opts="--all" .                 # in uptight
(cd ../uptight-pro && gitleaks git --log-opts="--all" .)
```

A license key leaked into history before: fix anything gitleaks finds
before the repository is public (rotate the key; rewriting history alone is
not enough once it was pushed). Delete the remote branches you do not want
public (`git ls-remote --heads origin`; origin has feature/local-signin,
site/sso-split and others): `git push origin --delete <branch>`. Then
GitHub → uptight-io/uptight → Settings → Danger zone → Change visibility →
Public.

## 2. Tools on the Mac

- Go 1.27.1 exactly: `scripts/build.sh` caches it in `~/.cache/uptight`;
  `scripts/release-sign.sh` refuses any other Go, because a different
  toolchain builds different bytes.
- `gh` (`gh auth login`), colima with Docker (`colima start`), `crane`,
  GnuPG 2.2 or later (`gpg`, `gpgv`).

## 3. The key volume

```sh
hdiutil create -encryption AES-256 -size 100m -fs APFS -volname UptightKeys ~/UptightKeys.dmg
hdiutil attach ~/UptightKeys.dmg          # mounts /Volumes/UptightKeys; detach it after each release
```

Use a passphrase different from your Mac login, and do not let Keychain
remember it. Keep two offline copies of everything this section and the
next two create (two USB sticks, stored apart). Never put these files in
`~/.config/uptight/` (the old `signing.key` there is not a release key).

## 4. Agent release keys (Ed25519)

```sh
go run ./cmd/uptight-release keygen -out /Volumes/UptightKeys/release-1.key   # prints PUB1
# On an offline USB stick (better: on a machine that is never online):
go run ./cmd/uptight-release keygen -out /Volumes/USB/release-2.key          # prints PUB2
printf '%s,%s\n' "PUB1" "PUB2" > dist/keys/release-ed25519.pub              # the printed keys, current first
```

Commit `dist/keys/release-ed25519.pub` (one line, no spaces). Every agent
of every release carries this list and accepts a release signed with either
key; release-2 is the spare for a lost or compromised release-1. Copy
`release-1.key` to both USB sticks; keep `release-2.key` only offline.

## 5. The apt and SHA256SUMS key (OpenPGP)

```sh
export GNUPGHOME=/Volumes/UptightKeys/gnupg
mkdir -m 0700 "$GNUPGHOME"
gpg --quick-generate-key "Uptight Archive Signing Key <packages@uptight.io>" ed25519 cert 10y
FPR=$(gpg --with-colons --list-keys packages@uptight.io | awk -F: '$1 == "fpr" { print $10; exit }')
gpg --quick-add-key "$FPR" ed25519 sign 5y
gpg --export "$FPR" > dist/keys/uptight-archive-keyring.gpg
gpg --armor --export "$FPR" > dist/keys/uptight-archive-keyring.asc
gpg --armor --export-secret-keys "$FPR" > /Volumes/USB/uptight-archive-secret.asc   # to both sticks
cp "$GNUPGHOME"/openpgp-revocs.d/"$FPR".rev /Volumes/USB/                             # the revocation certificate
gpg --fingerprint "$FPR"
```

Then, as `dist/keys/README` says: add the first entry to
`dist/keyring/debian/changelog` (release builds make every package depend
on that keyring version; `dist/*/debian/control` stays without it, for
`make ubuntu` packages). Publish the fingerprint: replace "published with the first release"
in `site/docs/downloads.html` (`id="archive-fpr"`) with the output of
`gpg --fingerprint`. Commit it all in one pull request.

Optional, stronger: keep only the signing subkey on the volume and the
primary key on the USB sticks only, or move the subkey to a YubiKey
(`gpg --edit-key "$FPR"`, then `key 1` and `keytocard`). The subkey expires in 5 years: a year before,
extend it (`gpg --quick-set-expire "$FPR" 5y '*'`), export the keyring
again and bump the keyring package (dist/keys/README).

## 6. Cloudflare R2

In the Cloudflare dashboard (R2 needs a card on file; the free tier covers
about 100 releases):

1. R2 → Create bucket: `uptight-apt`, `uptight-downloads`,
   `uptight-pro-staging`, `uptight-test`.
2. `uptight-apt` → Settings → Custom Domains → Connect `apt.uptight.io`;
   `uptight-downloads` → Connect `downloads.uptight.io`. DNS and the
   certificate are automatic.
3. `uptight-test` → Settings → Public access → turn on the r2.dev URL (only
   this bucket).
4. R2 → Manage API tokens → Create API token, four times; note the account
   ID (the endpoint is `https://<account-id>.r2.cloudflarestorage.com`):
   - T1 "uptight publish": Object Read & Write on `uptight-apt` and
     `uptight-downloads` only (publish.yml, after your signatures verify);
   - T2 "uptight-pro staging": Object Read & Write on `uptight-pro-staging`
     only;
   - T3 "uptight test": Object Read & Write on `uptight-test` only;
   - T4 "uptight release read": Object Read only, on `uptight-pro-staging`
     and `uptight-apt` (release.yml reads the Pro handoff and the live index
     before you have verified anything, so it gets no write).
5. Note `uptight-test`'s public r2.dev URL (`https://pub-<id>.r2.dev`, from
   step 3): rehearsals need it as a repository variable (step 7).

The page after "Create API Token" shows three values, once: the **Token
value** (not used here), the **Access Key ID** (32 hex characters) and the
**Secret Access Key** (64 hex characters). Save the last two; those go into
the `*_ACCESS_KEY_ID` and `*_SECRET_ACCESS_KEY` secrets below. `gh secret
set` prints one `*` per character pasted, so count them: 32, then 64. A
Token value in the key ID secret fails only at publish time, with
"Credential access key has length 53, should be 32". Lost the secret?
Delete the token and create it again with the same buckets.

## 7. GitHub: uptight (public)

```sh
gh api -X PUT repos/uptight-io/uptight/environments/release --input - <<EOF
{"reviewers": [{"type": "User", "id": $(gh api user -q .id)}],
 "deployment_branch_policy": {"protected_branches": false, "custom_branch_policies": true}}
EOF
gh api -X POST repos/uptight-io/uptight/environments/release/deployment-branch-policies \
  -f name='[0-9]*.[0-9]*.[0-9]*' -f type=tag
gh secret set R2_ACCESS_KEY_ID --env release          # T1 (publish.yml), then:
gh secret set R2_SECRET_ACCESS_KEY --env release
gh secret set R2_ENDPOINT --env release               # https://<account-id>.r2.cloudflarestorage.com
gh secret set R2_READ_ACCESS_KEY_ID --env release     # T4, read-only (release.yml)
gh secret set R2_READ_SECRET_ACCESS_KEY --env release
gh secret set R2_TEST_ACCESS_KEY_ID                   # T3, repository secrets (dry runs)
gh secret set R2_TEST_SECRET_ACCESS_KEY
gh secret set R2_TEST_ENDPOINT
gh variable set R2_TEST_PUBLIC_URL --body https://pub-<id>.r2.dev   # uptight-test's r2.dev URL (step 6)
gh secret set DOCKERHUB_USER                          # a read-only Docker Hub token: avoids pull limits
gh secret set DOCKERHUB_TOKEN
```

In the web UI:

- Settings → Rules → Rulesets → New tag ruleset "release tags": target
  `[0-9]*`, restrict creations, updates and deletions; bypass: repository
  admins only (you). Only you can then make an `x.y.z` tag, which is what
  the `release` environment, publish.yml's run and the cosign identity in
  the docs (`publish.yml@refs/tags/x.y.z`) rely on.
- Settings → Actions → General: Workflow permissions "Read repository
  contents"; "Require approval for all outside collaborators" for fork pull
  requests.
- The R2 secrets live only in the `release` environment, never as
  repository secrets, so the CLA workflow's token cannot reach them.
- After the first release has pushed images: github.com/orgs/uptight-io →
  Packages → `uptight` and `uptight-web` → Package settings → Change
  visibility → Public. If that says "Setting is disabled by organization
  administrators", first allow public packages: organization Settings →
  Packages → Package creation → tick Public → Save. There, "Manage
  Actions access" should list only
  uptight-io/uptight (role Write). Know that any workflow of this
  repository, on any branch, can still move a tag of these packages (a
  GITHUB_TOKEN with `packages: write`): image tags are not a trust anchor.
  The published compose.yaml pins the signed digests (deploy.sh checks the
  index each tag names against SHA256SUMS), and the docs tell users to
  pin `@sha256:` too.

## 8. GitHub: uptight-pro (private)

```sh
cd ../uptight-pro
gh secret set R2_ACCESS_KEY_ID          # T2
gh secret set R2_SECRET_ACCESS_KEY
gh secret set R2_ENDPOINT
gh secret set R2_TEST_ACCESS_KEY_ID     # T3 (rehearsals upload to uptight-test/pro-staging/)
gh secret set R2_TEST_SECRET_ACCESS_KEY
gh secret set R2_TEST_ENDPOINT
```

**Rehearsing a release** (no tag, throwaway keys, nothing public): first
run uptight-pro's release workflow by hand with the version in uptight's
Makefile (`gh workflow run release.yml --repo uptight-io/uptight-pro -f
version=<Makefile VERSION>`), then uptight's (`gh workflow run release.yml
--repo uptight-io/uptight -f dry_run=true`); uptight's waits up to 45
minutes for the Pro build. Each rehearsal publishes under its own
`apt/<run id>/` and `downloads/<run id>/` in uptight-test (always the
first-release path, with its own throwaway keys); empty the bucket now and
then.

While uptight is still private: `ssh-keygen -t ed25519 -N '' -f /tmp/uptight-deploy`,
add `/tmp/uptight-deploy.pub` to uptight → Settings → Deploy keys (read
only), store the private half as uptight-pro's secret `UPTIGHT_DEPLOY_KEY`,
then delete both files. Delete the deploy key once uptight is public.

The Pro license: `EULA.md` in uptight-pro is a **draft**. Have a lawyer
review it, then save the final text as `EULA` (plain text, no draft
banner) in uptight-pro. `scripts/release-build.sh` ships that file in every
Pro package, image and tarball, and a release without it fails.

## 9. The website (Cloudflare Pages, free)

```sh
npx wrangler login                          # once: opens the browser, pick the account that owns uptight.io
deploy/cloudflare-pages/deploy.sh           # publishes site/ to the Pages project "uptight"
```

It prints `https://uptight.pages.dev`. Then in the Cloudflare dashboard:
Workers & Pages → uptight → Custom domains → Set up a domain → `uptight.io`,
and again for `www.uptight.io`. Cloudflare creates the DNS records and the
certificate itself; it takes a few minutes.

Until `dist/keys/uptight-archive-keyring.gpg` holds the real key, deploy.sh
publishes the site only. After that, it publishes the installers too, so it
needs the release published first: before the first release, run it with
`--no-release`.

After every release (README "Releasing", step 5):

```sh
deploy/cloudflare-pages/deploy.sh           # the release in the Makefile's VERSION; --release X.Y.Z for another
```

It downloads that release's `SHA256SUMS` and `SHA256SUMS.asc`, checks them
with `gpgv` and `dist/keys/uptight-archive-keyring.gpg`, fills the agent
checksums into `install-agent.sh` and `install-agent.ps1`, pins
compose.yaml's images (both editions) to the indexes that hold exactly the
signed digests, and adds the keyring and `release-ed25519.pub`. Without
gpgv, with a bad signature, or with an image tag that names anything else,
it stops. It reads ghcr.io anonymously (or with `crane`), so the packages
must be public first (step 7).
`--build-only DIR` writes the result without deploying, to look at first.

deploy.sh also stamps every page's `site.css`, `docs.css` and `docs.js`
URL with the file's hash (`site.css?v=…`). Cloudflare's zone setting
Caching → Configuration → Browser Cache TTL keeps CSS and JS in browsers
for 4 hours by default whatever `_headers` says, while pages are fetched
again within minutes; without the stamp a returning visitor sees new HTML
with old CSS. Setting Browser Cache TTL to "Respect Existing Headers"
makes `_headers` apply as written.

Check after the first such deploy:

```sh
curl -sI https://uptight.io/install-agent.sh | grep -i -e cache-control -e content-type   # no-cache, text/plain
curl -fsSL https://uptight.io/install-agent.sh | sh -s -- --dry-run --central https://example.com --token 0123456789abcdef
curl -fsSL https://uptight.io/uptight-archive-keyring.gpg | gpg --show-keys      # your fingerprint
```

## 10. The first release

Follow README "Releasing": bump the version (it is 0.13.0 already for the
first one), tag uptight-pro `0.13.0` and push, tag uptight `0.13.0` and push,
approve `release`, then, with the key volume NOT mounted (release-sign.sh
refuses to start while it is: the rebuild runs npm build tooling):

```sh
scripts/release-sign.sh --first-release 0.13.0   # the first release only: apt.uptight.io has no index yet
```

Before running it, in the same terminal (each of these stopped the first
release once):

```sh
node --version && npm --version     # Node 22 on the PATH: the web rebuild needs npm
gh auth refresh -h github.com -s read:packages                    # once: lets gh read the CI images on ghcr.io
gh auth token | crane auth login ghcr.io -u <your GitHub login> --password-stdin
```

When every check has passed it asks for the volume: `hdiutil attach
~/UptightKeys.dmg`, and it signs. Detach the volume afterwards; gpg-agent
keeps it busy ("Resource busy") until it is stopped:

```sh
gpgconf --homedir /Volumes/UptightKeys/gnupg --kill all
hdiutil detach /Volumes/UptightKeys
```

If publish fails, nothing is lost: the signed files stay on the draft
release, so fix the cause (a secret, say) and re-run only the failed job
with `gh run rerun <run id> --failed`, then approve `release` again. No
need to sign again. Later
releases drop `--first-release` (release-sign.sh then checks the live
index first, and says so at once if there is none).

Approve `publish`, make the ghcr packages public (step 7), then run
`deploy/cloudflare-pages/deploy.sh`. Check:

```sh
curl -fsSL https://uptight.io/install-agent.sh | sudo sh -s -- --dry-run --central https://example.com --token 0123456789abcdef
curl -fsSL https://uptight.io/compose.yaml | grep '@sha256:'                       # pinned images
docker run --rm ghcr.io/uptight-io/uptight:0.13.0 version                    # signed out of ghcr: proves the packages are public
cosign verify ghcr.io/uptight-io/uptight:0.13.0 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github.com/uptight-io/uptight/\.github/workflows/publish\.yml@refs/tags/[0-9]+\.[0-9]+\.[0-9]+$'
```

cosign must be 3.0 or later: publish.yml's cosign 3 stores Sigstore
bundles (the `sha256-<digest>` tags on ghcr), and cosign 2 reports "no
signatures found" for them.

The site no longer has the "Coming soon" banner, so deploy it only once the
release is published (as above): until then its install commands point at
downloads that do not exist yet.

## 11. Live demo on Fly.io (about $3-4 a month)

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

The demo's license key expires (90 days as the Pro README issues it): put
a reminder in the calendar a month before. `deploy.sh` refuses a key with
fewer than 30 days left.

`deploy/fly-demo/deploy.sh APP-NAME` here deploys the Community edition to
an app of your own. It needs the app name, and refuses `uptight-demo` and
any app that holds a license key, so it cannot replace the Pro demo by
accident (`FORCE_PUBLIC_DEMO=1` overrides).

In the Cloudflare dashboard → uptight.io → DNS, add a record:

| Type | Name | Target | Proxy |
|---|---|---|---|
| CNAME | `demo` | `uptight-demo.fly.dev` | **DNS only** (grey cloud) |

Keep it DNS only so Fly can issue the certificate (`fly certs show
demo.uptight.io --app uptight-demo` says when it is ready). To redeploy after
changes: run `deploy/fly-demo-pro/deploy.sh` again; the demo restarts fresh.

## 12. Before announcing

- The website says "open source" and links to github.com/uptight-io/uptight;
  that repository must be public, or those links show a 404.
- The Go module path is `uptight.io/uptight`, served by `site/uptight/index.html`
  (a go-import meta tag) and the rewrite in `site/_redirects`. After a deploy,
  `curl -s 'https://uptight.io/uptight/cmd/uptight-agent?go-get=1' | grep go-import`
  must print the tag. Release tags are bare (`0.13.0`), which Go does not
  read as module versions: to make `go install uptight.io/uptight/...@v0.13.0`
  work, also push a `v0.13.0` tag on the same commit.
- The pricing buttons say "Contact sales" (sales@uptight.io). Once Stripe
  Payment Links exist, swap each `data-buy` link for its Payment Link (the
  comment above them in `site/index.html` says how).
- The CLA check (`.github/workflows/cla.yml`) stores signatures in
  `signatures/cla.json` on the `cla-signatures` branch. Its first step
  creates that branch (one file, no history) when it is missing; to have it
  in place before the first outside pull request, create it by hand: a
  branch `cla-signatures` holding `signatures/cla.json` with
  `{"signedContributors": []}`. Leave that branch unprotected, or the action
  cannot commit signatures.
- Check `https://uptight.io`, `https://uptight.io/docs/` and
  `https://demo.uptight.io` on a phone.
