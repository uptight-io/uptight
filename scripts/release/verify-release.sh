#!/usr/bin/env bash
# Compares and checks release files without ever running them. Used by the
# owner's scripts/release-sign.sh (P2) and by publish.yml (P3).
#
#   verify-release.sh compare --version V --local DIR --remote DIR
#                             [--pro-local DIR] [--images-dir DIR]
#                             [--tag-tree DIR] [--repo-prefix P] [--allow-sig]
#       P2: every file CI put in the draft release (--remote, a fresh
#       `gh release download`) must equal the owner's local rebuild
#       (--local, laid out as build-binaries.sh -o leaves it, with the
#       debs added): binaries byte for byte, tarballs member by member
#       (path, type, mode, owner, link target, sha256) and debs as a whole
#       (reltool manifest: control fields, every control.tar and data.tar
#       entry). The Pro bundle is unpacked and compared with --pro-local
#       (scripts/release-build.sh's output, with the Pro debs added) the
#       same way. Nothing may be missing on either side, and the draft may
#       hold nothing else but manifest.json, SHA256SUMS, IMAGES,
#       apt-index-V.tar and uptight-pro-bundle-V.tar. With --images-dir
#       (from `images`), the images are checked as well: the binary or web
#       tree, the other files the release Dockerfiles copy, every file
#       `apk add` wrote against the Alpine packages `images` verified, the
#       uptight account, every other file against the digest-pinned base
#       image, and the image config. --tag-tree is the tag's checkout the
#       Dockerfiles, templates and docker-init.sh come from (default: this
#       script's checkout).
#
#   verify-release.sh images --images FILE --out DIR [--context TAGTREE] [--repo-prefix P]
#       First, every digest in IMAGES must be one single-platform image
#       manifest (not an index) of its line's platform (`manifests`).
#       Then exports, without running anything, the root filesystem and
#       config of every image digest, and of the pinned base images the
#       tag's deploy/release/Dockerfile.* name, into DIR, with crane if it
#       is installed, else docker (pull, create, export; never run). For
#       the central images it fetches the Alpine packages their apk
#       database names beyond the base image's and checks them with `apk
#       verify` and the base image's own keys, in the pinned base image.
#
#   verify-release.sh manifests --images FILE --dir DIR [--repo-prefix P]
#       P3, before tagging: the same manifest check as `images` (needs
#       crane or docker buildx).
#
#   verify-release.sh scan PATH...
#       reltool scan: fails when a file, or a member of a deb or tarball,
#       looks like a secret (a release private key, a PGP or PEM private
#       key, a whole license key, a *.key file).
#
#   verify-release.sh public-names --sums FILE --version V
#       The names of the release's public files (downloads.uptight.io/
#       uptight/ and the GitHub release): the signed files outside pro/,
#       each signed agent's .sig, SHA256SUMS and SHA256SUMS.asc.
#
#   verify-release.sh sums --out FILE [--dir DIR] [--pro-dir DIR] [--images FILE]
#       Writes SHA256SUMS: every release file of --dir by name, every file
#       of --pro-dir as pro/<name>, and one "image:<edition>:<platform>:<repo>"
#       line per image digest.
#
#   verify-release.sh signed --version V --dir DIR [--pro-dir DIR] --pub LIST
#                            --keyring FILE --uptight-release CMD [--plan OUT]
#                            [--images-out OUT]
#       P3, before anything is uploaded: SHA256SUMS.asc, every file against
#       SHA256SUMS (no unsigned file in --pro-dir, and in --dir nothing but
#       the signed files, the agents' .sig, SHA256SUMS(.asc), IMAGES,
#       manifest.json and V's apt-index, apt-signatures and Pro bundle),
#       every agent against its .sig
#       (uptight-release verify), InRelease and Release.gpg, and every deb
#       against the index (verify-index.sh --signed). --images-out writes
#       the signed image digests in the IMAGES format.
#
# Needs bash, python3 (3.8 or later, standard library only), go (for
# reltool, unless RELTOOL names a built one), for `signed` gpgv, and for
# `images` docker (and crane or docker buildx).
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)

die() { echo "verify-release: $*" >&2; exit 1; }

# ensure_reltool builds scripts/release/reltool.go of this checkout (the
# tag's) once, unless RELTOOL names a built one.
ensure_reltool() {
	if [ -z "${RELTOOL:-}" ]; then
		local go
		go=${GO:-$(command -v go || true)}
		[ -n "$go" ] || die "go is needed for reltool (or set RELTOOL)"
		RELTOOL_DIR=$(mktemp -d)
		RELTOOL=$RELTOOL_DIR/reltool
		(cd "$repo" && GOTOOLCHAIN=local GOFLAGS='' CGO_ENABLED=0 "$go" build -o "$RELTOOL" scripts/release/reltool.go) ||
			die "cannot build reltool"
	fi
	export RELTOOL
}

PYCORE=$(cat <<'PY'
import argparse, fnmatch, gzip, hashlib, json, os, re, shlex, stat, subprocess, sys, tarfile, tempfile

class Bad(Exception):
    pass

def log(msg):
    print("verify-release: " + msg, file=sys.stderr)

def sha256_path(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

def norm(name):
    n = name
    while n.startswith("./"):
        n = n[2:]
    n = n.lstrip("/").rstrip("/")
    return n or "."

def kind(m):
    for t, f in (("f", m.isreg), ("d", m.isdir), ("l", m.issym), ("h", m.islnk),
                 ("c", m.ischr), ("b", m.isblk), ("p", m.isfifo)):
        if f():
            return t
    return "?"

def tar_entries(path):
    """Every entry of a tar file (any compression): (path, type, mode, uid,
    gid, size, sha256, link). Content is hashed, never extracted."""
    out = []
    try:
        with tarfile.open(path, mode="r|*") as tf:
            for m in tf:
                t = kind(m)
                h = ""
                if t == "f":
                    f = tf.extractfile(m)
                    d = hashlib.sha256()
                    for chunk in iter(lambda: f.read(1 << 20), b""):
                        d.update(chunk)
                    h = d.hexdigest()
                link = m.linkname if t == "l" else norm(m.linkname) if t == "h" else ""
                out.append((norm(m.name), t, m.mode & 0o7777, m.uid, m.gid, m.size if t == "f" else 0, h, link))
    except (tarfile.TarError, EOFError, OSError) as e:
        raise Bad("%s: not a readable tar: %s" % (os.path.basename(path), e))
    return out

def fmt(e):
    p, t, mode, uid, gid, size, h, link = e
    s = "%s %s %04o %d:%d" % (t, p, mode, uid, gid)
    if t == "f":
        s += " %d %s" % (size, h[:16])
    if link:
        s += " -> " + link
    return s

def diff_maps(a, b, label, show, limit=8):
    """a: local, b: CI's; {key: value}. Returns difference lines."""
    out = []
    for k in sorted(set(a) | set(b)):
        x, y = a.get(k), b.get(k)
        if x == y:
            continue
        if x is None:
            out.append("%s: extra in CI's: %s" % (label, show(y)))
        elif y is None:
            out.append("%s: missing from CI's: %s" % (label, show(x)))
        else:
            out.append("%s: differs: local %s | CI %s" % (label, show(x), show(y)))
        if len(out) >= limit:
            out.append("%s: (more differences not shown)" % label)
            break
    return out

def entry_map(entries, label):
    m = {}
    for e in entries:
        if e[0] in m:
            raise Bad("%s: %s appears twice" % (label, e[0]))
        m[e[0]] = e
    return m

def deb_manifest(path):
    r = subprocess.run([os.environ["RELTOOL"], "manifest", path], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if r.returncode != 0:
        raise Bad("%s: %s" % (os.path.basename(path), r.stderr.decode("utf-8", "replace").strip()))
    return r.stdout.decode("utf-8", "replace").splitlines()

def compare_deb(local, remote):
    label = os.path.basename(remote)
    a, b = deb_manifest(local), deb_manifest(remote)
    if a == b:
        return []
    sa, sb = set(a), set(b)
    out = ["%s: the deb differs from the local rebuild:" % label]
    out += ["  local only: " + l for l in a if l not in sb][:6]
    out += ["  CI only:    " + l for l in b if l not in sa][:6]
    if len(out) == 1:
        out.append("  (the same lines in a different order)")
    return out

def is_tar_name(n):
    return n.endswith((".tar", ".tar.gz", ".tgz", ".tar.xz"))

def same_bytes(a, b):
    if os.path.getsize(a) != os.path.getsize(b):
        return False
    with open(a, "rb") as f1, open(b, "rb") as f2:
        while True:
            x, y = f1.read(1 << 20), f2.read(1 << 20)
            if x != y:
                return False
            if not x:
                return True

def compare_file(local, remote):
    if same_bytes(local, remote):
        return []
    n = os.path.basename(remote)
    if n.endswith(".deb"):
        return compare_deb(local, remote)
    if is_tar_name(n):
        a = entry_map(tar_entries(local), n + " (local)")
        b = entry_map(tar_entries(remote), n)
        return diff_maps(a, b, n, fmt)
    return ["%s: differs from the local rebuild (sha256 local %s, CI %s)" % (n, sha256_path(local), sha256_path(remote))]

def list_flat(d, label):
    """The regular files directly in d (subdirectories, such as stage/, are
    not release files). A link or special file is refused."""
    out = {}
    for n in sorted(os.listdir(d)):
        p = os.path.join(d, n)
        st = os.lstat(p)
        if stat.S_ISREG(st.st_mode):
            out[n] = p
        elif not stat.S_ISDIR(st.st_mode):
            raise Bad("%s: %s is not a regular file" % (label, n))
    return out

# CI's draft holds these besides the release files (exactly these names:
# compare_dirs refuses any other file the rebuild does not have); none is
# trusted. The Pro bundle holds release files only.
def draft_extras(version):
    return ["manifest.json", "SHA256SUMS", "IMAGES", "apt-index-%s.tar" % version, "uptight-pro-bundle-%s.tar" % version]
SIGS = ["*.sig", "*.asc", "apt-signatures-*.tar"]

def compare_dirs(local, remote, label, allow_sig=False, extras=()):
    errs = []
    L = list_flat(local, "local " + label)
    R = list_flat(remote, label)
    skip = lambda n: n in extras
    for n, p in R.items():
        if skip(n):
            continue
        if any(fnmatch.fnmatch(n, s) for s in SIGS):
            if not allow_sig:
                errs.append("%s: %s is in CI's release, but only the owner signs" % (label, n))
            continue
        if n not in L:
            errs.append("%s: %s is in CI's release but not in the local rebuild" % (label, n))
            continue
        try:
            errs += compare_file(L[n], p)
        except Bad as e:
            errs.append(str(e))
    for n in L:
        if n not in R and not skip(n) and not any(fnmatch.fnmatch(n, s) for s in SIGS):
            errs.append("%s: %s from the local rebuild is missing from CI's release" % (label, n))
    return errs

def unpack_bundle(path, dest):
    """Unpacks the Pro bundle, which must be a flat tar of regular files."""
    label = os.path.basename(path)
    with tarfile.open(path, mode="r:") as tf:
        for m in tf.getmembers():
            n = norm(m.name)
            if m.isdir() and n == ".":
                continue
            if not m.isreg() or "/" in n or n in (".", "..") or n.startswith("."):
                raise Bad("%s: member %r is not a plain top-level file" % (label, m.name))
            out = os.path.join(dest, n)
            if os.path.exists(out):
                raise Bad("%s: %s appears twice" % (label, n))
            src = tf.extractfile(m)
            with open(out, "wb") as f:
                for chunk in iter(lambda: src.read(1 << 20), b""):
                    f.write(chunk)
            os.chmod(out, 0o644)

# ---------------------------------------------------------------- images

def image_lines(path):
    """IMAGES: one "<repository> <edition> <os/arch> <sha256:digest>" per line."""
    out = []
    with open(path) as f:
        for i, line in enumerate(f, 1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split()
            if len(parts) != 4 or parts[1] not in ("community", "pro") or not re.fullmatch(r"linux/(amd64|arm64)", parts[2]) \
                    or not re.fullmatch(r"sha256:[0-9a-f]{64}", parts[3]) or not re.fullmatch(r"[a-z0-9.:/_-]+", parts[0]):
                raise Bad("IMAGES line %d is not '<repository> <community|pro> linux/<arch> sha256:<digest>': %r" % (i, line))
            out.append(tuple(parts))
    return out

def image_kind(repo):
    last = repo.rsplit("/", 1)[-1]
    if last in ("uptight", "uptight-test"):
        return "uptight"
    if last in ("uptight-web", "uptight-web-test"):
        return "uptight-web"
    raise Bad("IMAGES: unknown repository %s" % repo)

def rootfs(path):
    """An exported root filesystem: {path: entry}; hard links take their
    target's content. A path twice (later layers win in an export) keeps
    the last."""
    m = {}
    for e in tar_entries(path):
        m[e[0]] = e
    for p, e in list(m.items()):
        if e[1] == "h" and e[7] in m:
            t = m[e[7]]
            m[p] = (p, "f", e[2], e[3], e[4], t[5], t[6], "")
    return m

def ckey(e):
    # Type, content, link and "executable": owners and other mode bits
    # follow how the Dockerfile copies.
    p, t, mode, uid, gid, size, h, link = e
    return (t, h, link, bool(mode & 0o111) if t == "f" else False)

def local_tree(d):
    """A local directory as {relative path: entry}."""
    out = {}
    for root, dirs, files in os.walk(d):
        for n in dirs + files:
            p = os.path.join(root, n)
            rel = os.path.relpath(p, d).replace(os.sep, "/")
            st = os.lstat(p)
            if stat.S_ISLNK(st.st_mode):
                out[rel] = (rel, "l", 0, 0, 0, 0, "", os.readlink(p))
            elif stat.S_ISDIR(st.st_mode):
                out[rel] = (rel, "d", 0, 0, 0, 0, "", "")
            elif stat.S_ISREG(st.st_mode):
                out[rel] = (rel, "f", st.st_mode & 0o7777, 0, 0, st.st_size, sha256_path(p), "")
    return out

def postinst_blocks(postinst, names):
    """What Dockerfile.uptight's awk writes to postinst-blocks.sh."""
    lines = open(postinst).read().split("\n")
    out = []
    for b in names:
        on, n, block = False, 0, []
        for l in lines:
            if re.match(r"^# BEGIN " + re.escape(b) + r"( |$)", l):
                on = True
            if on:
                block.append(l)
            if l == "# END " + b:
                on = False
                n += 1
        if n != 1:
            raise Bad("uptight.postinst has no single block %s" % b)
        out += block
    return ("\n".join(out) + "\n").encode()

def dockerfile_config(path):
    """The last ENTRYPOINT, CMD, USER, WORKDIR and HEALTHCHECK, the ENV
    settings and the postinst block names of a release Dockerfile."""
    text = open(path).read()
    logical, cur = [], ""
    for l in text.split("\n"):
        if l.lstrip().startswith("#") and not cur:
            continue
        if l.endswith("\\"):
            cur += l[:-1] + " "
            continue
        cur += l
        if cur.strip():
            logical.append(cur.strip())
        cur = ""
    cfg = {"env": {}}
    for l in logical:
        word, _, rest = l.partition(" ")
        word = word.upper()
        rest = rest.strip()
        if word in ("ENTRYPOINT", "CMD"):
            cfg[word] = json.loads(rest)
        elif word in ("USER", "WORKDIR"):
            cfg[word] = rest
        elif word == "ENV":
            for kv in shlex.split(rest):
                k, _, v = kv.partition("=")
                cfg["env"][k] = v
        elif word == "HEALTHCHECK":
            toks = rest.split()
            i = 0
            while i < len(toks) and toks[i].startswith("--"):
                i += 1
            if toks[i].upper() != "CMD":
                raise Bad("%s: HEALTHCHECK is not CMD" % path)
            cfg["HEALTHCHECK"] = ["CMD-SHELL", " ".join(toks[i + 1:])]
    m = re.search(r"for b in ([a-z_ ]+); do", text)
    cfg["blocks"] = m.group(1).split() if m else []
    return cfg

def load_config(path):
    c = json.load(open(path))
    if isinstance(c, dict) and "config" in c and isinstance(c["config"], dict):
        c = c["config"]
    return c or {}

def env_map(lst):
    out = {}
    for kv in lst or []:
        k, _, v = kv.partition("=")
        out[k] = v
    return out

def check_config(name, img, base, want):
    errs = []
    def exp(key, cfgkey):
        return want[key] if key in want else base.get(cfgkey)
    for key, ck in (("ENTRYPOINT", "Entrypoint"), ("CMD", "Cmd"), ("USER", "User"), ("WORKDIR", "WorkingDir")):
        if (img.get(ck) or None) != (exp(key, ck) or None):
            errs.append("%s: config %s is %r, the Dockerfile at the tag gives %r" % (name, ck, img.get(ck), exp(key, ck)))
    env = env_map(base.get("Env"))
    env.update(want["env"])
    if env_map(img.get("Env")) != env:
        errs.append("%s: config Env is %r, want %r" % (name, img.get("Env"), sorted("%s=%s" % kv for kv in env.items())))
    hc = (img.get("Healthcheck") or {}).get("Test")
    if hc != want.get("HEALTHCHECK", (base.get("Healthcheck") or {}).get("Test")):
        errs.append("%s: config Healthcheck is %r" % (name, hc))
    for k in ("OnBuild", "Shell", "Volumes"):
        if img.get(k) and img.get(k) != base.get(k):
            errs.append("%s: config %s is set: %r" % (name, k, img.get(k)))
    return errs

# What the release Dockerfiles change on top of the base image, besides
# the files compared above, and how each change is checked:
#   - Dockerfile.uptight's `apk add git tini`: every file it adds or
#     changes must be the file of an Alpine package that `images` fetched
#     and checked with `apk verify` and the pinned base image's own keys
#     (same content, type, link, mode and owner);
#   - its addgroup and adduser: /etc/passwd, /etc/group and /etc/shadow are
#     the base image's with exactly the one uptight line below appended
#     (their "-" backups: the base image's file, or the state between
#     addgroup and adduser, ACCOUNT_BACKUPS);
#   - apk's own records (APK_META): data nothing in the image runs;
#   - new directories (install -d).
# Anything else that is new or differs from the base image is refused.
APK_META = {"lib/apk/db/installed", "lib/apk/db/scripts.tar", "lib/apk/db/scripts.tar.gz", "lib/apk/db/triggers",
            "lib/apk/db/lock", "etc/apk/world", "var/log/apk.log"}
ACCOUNTS = {
    "uptight": {"etc/passwd": r"uptight:x:10001:10001::/var/lib/uptight:/sbin/nologin",
                "etc/group": r"uptight:x:10001:uptight",
                "etc/shadow": r"uptight:!:[0-9]+:0:99999:7:::"},
    "uptight-web": {},
}
ACCOUNT_BACKUPS = {"etc/group": r"uptight:x:10001:"}

def account_lines(data):
    lines = data.decode("utf-8", "replace").split("\n")
    return lines[:-1] if lines and lines[-1] == "" else lines

def tar_read(path, names):
    """The contents of the regular files NAMES of a tar (the last copy)."""
    out = {}
    with tarfile.open(path, mode="r|*") as tf:
        for m in tf:
            n = norm(m.name)
            if n in names and m.isreg():
                out[n] = tf.extractfile(m).read()
    return out

def check_accounts(name, k, imgfs, basefs, img, base):
    """/etc/passwd, group, shadow (and their - backups) of an image."""
    errs = []
    want = ACCOUNTS[k]
    names = set(want) | {p + "-" for p in want}
    a, b = tar_read(imgfs, names), tar_read(basefs, names)
    for p, pat in want.items():
        if p not in a or p not in b:
            errs.append("%s: /%s is missing" % (name, p))
            continue
        base_lines, lines = account_lines(b[p]), account_lines(a[p])
        if lines[:len(base_lines)] != base_lines or len(lines) != len(base_lines) + 1 or not re.fullmatch(pat, lines[-1]):
            errs.append("%s: /%s is not the base image's with only the uptight account added" % (name, p))
        if img[p][2:5] != base[p][2:5]:
            errs.append("%s: /%s has another mode or owner than in the base image" % (name, p))
        bk = p + "-"
        if bk in img and img.get(bk) != base.get(bk):
            bl = account_lines(a.get(bk, b""))
            mid = ACCOUNT_BACKUPS.get(p)
            ok = bl == base_lines or mid and len(bl) == len(base_lines) + 1 and bl[:-1] == base_lines and re.fullmatch(mid, bl[-1])
            if not ok or img[bk][1] != "f" or img[bk][2:5] != base[p][2:5]:
                errs.append("%s: /%s is neither the base image's %s nor that file between addgroup and adduser" % (name, bk, p))
    return errs

def apk_files(d):
    """{path: entry} of the Alpine packages `images` fetched into D/pkgs and
    checked with apk verify (D/verified lists their sha256)."""
    sums = {}
    try:
        for line in open(os.path.join(d, "verified")):
            h, n = line.split()
            sums[os.path.basename(n)] = h
    except (OSError, ValueError):
        raise Bad("the image's Alpine packages were not verified")
    out = {}
    pdir = os.path.join(d, "pkgs")
    names = sorted(os.listdir(pdir))
    if sorted(sums) != names:
        raise Bad("the Alpine packages are not the ones apk verify checked")
    for n in names:
        p = os.path.join(pdir, n)
        if sha256_path(p) != sums[n]:
            raise Bad("%s changed after apk verify" % n)
        ents = {}
        try:
            with gzip.open(p, "rb") as g, tarfile.open(fileobj=g, mode="r|") as tf:
                for m in tf:
                    name = norm(m.name)
                    if name.startswith("."):
                        continue  # .SIGN.*, .PKGINFO and the install scripts
                    t = kind(m)
                    h, size = "", 0
                    if t == "f":
                        dg = hashlib.sha256()
                        f = tf.extractfile(m)
                        for chunk in iter(lambda: f.read(1 << 20), b""):
                            dg.update(chunk)
                        h, size = dg.hexdigest(), m.size
                    link = m.linkname if t == "l" else norm(m.linkname) if t == "h" else ""
                    ents[name] = (name, t, m.mode & 0o7777, m.uid, m.gid, size, h, link, n)
        except (OSError, EOFError, tarfile.TarError) as e:
            raise Bad("%s: not a readable package: %s" % (n, e))
        for q, e in list(ents.items()):
            if e[1] == "h":
                t = ents.get(e[7])
                if t is None or t[1] != "f":
                    raise Bad("%s: hard link %s to %s" % (n, q, e[7]))
                ents[q] = (q, "f", e[2], e[3], e[4], t[5], t[6], "", n)
        for q, e in ents.items():
            if q in out and e[1] != "d" and out[q][1:8] != e[1:8]:
                raise Bad("%s and %s hold different /%s" % (out[q][8], n, q))
            out.setdefault(q, e)
    return out

def same_as_package(pe, e):
    if pe[1] != e[1]:
        return False
    if e[1] == "l":
        return pe[7] == e[7]
    if e[1] == "f":
        return pe[6] == e[6] and pe[2:5] == e[2:5]
    return e[1] == "d"

def compare_images(args):
    errs = []
    d = args.images_dir
    meta = json.load(open(os.path.join(d, "exports.json")))
    lines = image_lines(os.path.join(d, "IMAGES"))
    prefix = args.repo_prefix.rstrip("/") + "/"
    # Rehearsals on a host that cannot build the other architecture narrow
    # this; release-sign.sh unsets it outside --test-keys.
    plats = os.environ.get("UPTIGHT_IMAGE_PLATFORMS", "linux/amd64 linux/arm64").split()
    want = {(k, e, p) for k in ("uptight", "uptight-web") for e in ("community", "pro") for p in plats}
    got = []
    for repo, ed, plat, dig in lines:
        if not repo.startswith(prefix) or "/" in repo[len(prefix):]:
            raise Bad("IMAGES: %s is not under %s" % (repo, prefix))
        got.append((image_kind(repo), ed, plat))
    for k in sorted(set(got)):
        if got.count(k) > 1:
            errs.append("IMAGES: %s %s %s is listed twice" % k)
    errs += ["IMAGES: no %s %s %s image" % k for k in sorted(want - set(got))]
    errs += ["IMAGES: unexpected image %s %s %s" % k for k in sorted(set(got) - want)]
    tag = args.tag_tree
    dfs = {"uptight": dockerfile_config(os.path.join(tag, "deploy/release/Dockerfile.uptight")),
           "uptight-web": dockerfile_config(os.path.join(tag, "deploy/release/Dockerfile.uptight-web"))}
    for repo, ed, plat, dig in lines:
        k = image_kind(repo)
        arch = plat.split("/")[1]
        name = "%s@%s (%s %s)" % (repo.rsplit("/", 1)[-1], dig[:19], ed, plat)
        ex = meta["images"].get(dig)
        bx = meta["bases"].get("%s %s" % (k, plat))
        if not ex or not bx:
            errs.append("%s: not exported" % name)
            continue
        img, base = rootfs(os.path.join(d, ex["fs"])), rootfs(os.path.join(d, bx["fs"]))
        errs += check_config(name, load_config(os.path.join(d, ex["config"])), load_config(os.path.join(d, bx["config"])), dfs[k])
        src = args.pro_local if ed == "pro" else args.local
        if not src:
            errs.append("%s: no local rebuild of the %s edition" % (name, ed))
            continue
        # What the Dockerfile copies: {image path prefix: local tree}.
        trees = {}
        files = {}
        doc = {"LICENSE": os.path.join(src, "EULA") if ed == "pro" else os.path.join(tag, "LICENSE"),
               "THIRD_PARTY_NOTICES": os.path.join(src, "THIRD_PARTY_NOTICES")}
        if k == "uptight":
            files["usr/local/bin/uptight"] = os.path.join(src, "stage", "uptight-linux-" + arch)
            files["usr/local/bin/docker-init.sh"] = os.path.join(tag, "deploy/release/docker-init.sh")
            for n, p in doc.items():
                files["usr/share/doc/uptight/" + n] = p
            share = local_tree(os.path.join(tag, "dist/templates"))
            for rel, e in local_tree(os.path.join(tag, "examples/config")).items():
                share["examples/config/" + rel] = ("examples/config/" + rel,) + e[1:]
            share["examples"] = ("examples", "d", 0, 0, 0, 0, "", "")
            blocks = postinst_blocks(os.path.join(tag, "dist/ubuntu-18.04/debian/uptight.postinst"), dfs[k]["blocks"])
            share["postinst-blocks.sh"] = ("postinst-blocks.sh", "f", 0o644, 0, 0, len(blocks), hashlib.sha256(blocks).hexdigest(), "")
            trees["usr/share/uptight"] = share
        else:
            trees["app"] = local_tree(os.path.join(src, "stage", "uptight-web"))
            for n, p in doc.items():
                files["usr/share/doc/uptight-web/" + n] = p
        covered = set()
        for ip, lp in files.items():
            e = img.get(ip)
            covered.add(ip)
            if not os.path.isfile(lp):
                errs.append("%s: no local %s to compare /%s with" % (name, lp, ip))
            elif not e or e[1] != "f" or e[6] != sha256_path(lp):
                errs.append("%s: /%s is not the local %s" % (name, ip, os.path.relpath(lp, os.path.dirname(src) if lp.startswith(src) else tag)))
        for ip, tree in trees.items():
            sub = {p[len(ip) + 1:]: e for p, e in img.items() if p.startswith(ip + "/")}
            covered.update(ip + "/" + p for p in sub)
            covered.add(ip)
            for p in sorted(set(sub) | set(tree)):
                a, b = tree.get(p), sub.get(p)
                if (a and a[1] == "d") and (b is None or b[1] == "d") or (b and b[1] == "d" and a is None):
                    continue
                if b is None:
                    errs.append("%s: /%s/%s from the local rebuild is not in the image" % (name, ip, p))
                elif a is None:
                    errs.append("%s: /%s/%s is in the image but not in the local rebuild" % (name, ip, p))
                elif ckey(a) != ckey(b):
                    errs.append("%s: /%s/%s differs from the local rebuild" % (name, ip, p))
        pk = {}
        if k == "uptight":
            try:
                pk = apk_files(os.path.join(d, ex.get("apk", "-")))
            except Bad as e:
                errs.append("%s: %s" % (name, e))
                continue
            errs += check_accounts(name, k, os.path.join(d, ex["fs"]), os.path.join(d, bx["fs"]), img, base)
        n = 0
        for p, e in sorted(img.items()):
            if p in covered or p == "." or p in ACCOUNTS[k] or p[:-1] in ACCOUNTS[k] and p.endswith("-"):
                continue
            b = base.get(p)
            if b is not None and (b == e or e[1] == "d" and b[1] == "d"):
                continue
            pe = pk.get(p)
            if pe is not None:
                if same_as_package(pe, e):
                    continue
                why = "/%s is not the file of the verified Alpine package %s" % (p, pe[8])
            elif k == "uptight" and p in APK_META:
                if e[1] == "f" and not e[2] & 0o7111:
                    continue
                why = "/%s is not a plain data file" % p
            elif b is None and e[1] == "d":
                continue
            elif b is not None:
                why = "/%s differs from the pinned base image and is in no verified package" % p
            else:
                why = "/%s is neither in the base image, nor copied by the Dockerfile, nor in a verified Alpine package" % p
            errs.append("%s: %s" % (name, why))
            n += 1
            if n >= 8:
                errs.append("%s: (more differences not shown)" % name)
                break
    return errs

# ---------------------------------------------------------------- manifests

SINGLE = ("application/vnd.oci.image.manifest.v1+json", "application/vnd.docker.distribution.manifest.v2+json")

def cmd_manifests(args):
    """Every IMAGES digest must name one single-platform image manifest
    (never an index, whose other platforms nobody verified) whose config
    is the line's platform. DIR/<n>.manifest.json and DIR/<n>.config.json
    are what `fetch_manifest` got for the n-th line."""
    errs = []
    for i, (repo, ed, plat, dig) in enumerate(image_lines(args.images), 1):
        name = "%s@%s (%s %s)" % (repo, dig[:19], ed, plat)
        base = os.path.join(args.dir, str(i))
        try:
            raw = open(base + ".manifest.json", "rb").read()
            cfg_raw = open(base + ".config.json", "rb").read()
        except OSError as e:
            errs.append("%s: %s" % (name, e))
            continue
        if "sha256:" + hashlib.sha256(raw).hexdigest() != dig:
            errs.append("%s: the registry's manifest does not hash to the digest" % name)
            continue
        try:
            m = json.loads(raw)
        except ValueError:
            errs.append("%s: the manifest is not JSON" % name)
            continue
        if not isinstance(m, dict) or m.get("mediaType") not in SINGLE or "manifests" in m \
                or not isinstance(m.get("config"), dict) or not isinstance(m.get("layers"), list):
            errs.append("%s: not a single-platform image manifest (mediaType %r): an index or list would publish "
                        "platforms nobody verified" % (name, m.get("mediaType") if isinstance(m, dict) else None))
            continue
        if os.path.exists(base + ".config.raw") and "sha256:" + hashlib.sha256(cfg_raw).hexdigest() != m["config"].get("digest"):
            errs.append("%s: the image config is not the manifest's" % name)
            continue
        try:
            c = json.loads(cfg_raw or b"null")
        except ValueError:
            c = None
        if not isinstance(c, dict):
            errs.append("%s: no image config" % name)
            continue
        want_os, want_arch = plat.split("/")
        variants = (None, "v8") if want_arch == "arm64" else (None,)
        if c.get("os") != want_os or c.get("architecture") != want_arch or c.get("variant") not in variants:
            errs.append("%s: the image is %s/%s%s" % (name, c.get("os"), c.get("architecture"),
                                                     "/" + c["variant"] if c.get("variant") else ""))
    for e in errs:
        log(e)
    return 1 if errs else 0

APK_WORD = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]*")

def apk_db(path):
    """{(name, version, arch)} of an exported root filesystem's apk database."""
    data = tar_read(path, {"lib/apk/db/installed"}).get("lib/apk/db/installed")
    if data is None:
        raise Bad("%s has no lib/apk/db/installed" % os.path.basename(path))
    out = set()
    for para in data.decode("utf-8", "replace").split("\n\n"):
        f = {}
        for l in para.split("\n"):
            if len(l) > 2 and l[1] == ":" and l[0] in "PVA" and l[0] not in f:
                f[l[0]] = l[2:]
        if f:
            if set(f) != {"P", "V", "A"} or not all(APK_WORD.fullmatch(v) for v in f.values()):
                raise Bad("%s: an apk database entry has no plain name, version and arch: %r" % (os.path.basename(path), f))
            out.add((f["P"], f["V"], f["A"]))
    return out

def cmd_apk_plan(args):
    """What `apk_verify` fetches: the packages the image's apk database has
    beyond the base image's (OUT/packages), and the base image's
    repositories and keys (OUT/repositories, OUT/keys/)."""
    img, base = apk_db(args.image), apk_db(args.base)
    with open(os.path.join(args.out, "packages"), "w") as f:
        for n, v, a in sorted(img - base):
            f.write("%s %s %s\n" % (n, v, a))
    # The base image's repositories and keys, following a symlinked key
    # inside the base file system.
    fs = {}
    links = {}
    with tarfile.open(args.base, mode="r|*") as tf:
        for m in tf:
            n = norm(m.name)
            if n == "etc/apk/repositories" or n.startswith(("etc/apk/keys/", "usr/share/apk/keys/")):
                if m.isreg():
                    fs[n] = tf.extractfile(m).read()
                elif m.issym():
                    links[n] = m.linkname
    repos = [l.strip() for l in fs.get("etc/apk/repositories", b"").decode().split("\n") if l.strip() and not l.startswith("#")]
    if not repos or not all(re.fullmatch(r"https://[A-Za-z0-9.-]+(/[A-Za-z0-9._+-]+)+", r) for r in repos):
        raise Bad("the base image's /etc/apk/repositories is not a list of https URLs: %r" % repos)
    with open(os.path.join(args.out, "repositories"), "w") as f:
        f.write("\n".join(repos) + "\n")
    kd = os.path.join(args.out, "keys")
    os.makedirs(kd, exist_ok=True)
    nkeys = 0
    for n in sorted(set(fs) | set(links)):
        if not n.startswith("etc/apk/keys/") or "/" in n[len("etc/apk/keys/"):]:
            continue
        q = n
        for _ in range(8):
            if q not in links:
                break
            t = links[q]
            q = norm(t if t.startswith("/") else os.path.normpath(os.path.join(os.path.dirname(q), t)))
        key = fs.get(q)
        if key is None or not n.endswith(".pub"):
            raise Bad("the base image's /%s is not a key file" % n)
        with open(os.path.join(kd, os.path.basename(n)), "wb") as f:
            f.write(key)
        nkeys += 1
    if not nkeys:
        raise Bad("the base image has no /etc/apk/keys")
    return 0

# ---------------------------------------------------------------- commands

def cmd_compare(args):
    errs = []
    try:
        errs += compare_dirs(args.local, args.remote, "release", allow_sig=args.allow_sig, extras=draft_extras(args.version))
        bundle = os.path.join(args.remote, "uptight-pro-bundle-%s.tar" % args.version)
        if args.pro_local:
            if not os.path.isfile(bundle):
                errs.append("release: uptight-pro-bundle-%s.tar is missing" % args.version)
            else:
                with tempfile.TemporaryDirectory() as tmp:
                    unpack_bundle(bundle, tmp)
                    errs += compare_dirs(args.pro_local, tmp, "pro bundle")
        elif os.path.isfile(bundle):
            errs.append("release: the Pro bundle is there but no --pro-local rebuild was given")
        if args.images_dir:
            errs += compare_images(args)
    except Bad as e:
        errs.append(str(e))
    for e in errs:
        log(e)
    if errs:
        log("FAILED: CI's release does not match the local rebuild")
        return 1
    log("OK: CI's release matches the local rebuild")
    return 0

NOT_SUMMED = ("SHA256SUMS", "manifest.json", "IMAGES")
NOT_SUMMED_PREFIX = ("apt-index-", "apt-signatures-", "uptight-pro-bundle-")

def summed(n):
    return not (n.endswith((".sig", ".asc")) or n in NOT_SUMMED or n.startswith(NOT_SUMMED_PREFIX))

def cmd_sums(args):
    lines = []
    for d, prefix in ((args.dir, ""), (args.pro_dir, "pro/")):
        if d:
            for n, p in list_flat(d, d).items():
                if summed(n):
                    lines.append("%s  %s%s" % (sha256_path(p), prefix, n))
    if args.images:
        for repo, ed, plat, dig in image_lines(args.images):
            lines.append("%s  image:%s:%s:%s" % (dig.split(":", 1)[1], ed, plat, repo))
    with open(args.out, "w") as f:
        f.write("\n".join(lines) + "\n")
    return 0

def read_sums(path):
    """SHA256SUMS: ({name: sha256}, [(sha256, image line)], [errors])."""
    errs, listed, images = [], {}, []
    with open(path) as f:
        for i, line in enumerate(f, 1):
            m = re.fullmatch(r"([0-9a-f]{64})  (\S+)\n?", line)
            if not m:
                errs.append("SHA256SUMS line %d is malformed" % i)
                continue
            h, n = m.groups()
            if n.startswith("image:"):
                images.append((h, n))
                continue
            if n in listed:
                errs.append("SHA256SUMS lists %s twice" % n)
            listed[n] = h
    return listed, images, errs

def public_names(listed, version):
    """The files of the release as published (downloads and the GitHub
    release): the signed files outside pro/, each signed agent's .sig, and
    SHA256SUMS with its signature."""
    out = {"SHA256SUMS", "SHA256SUMS.asc"}
    for n in listed:
        if n.startswith("pro/"):
            continue
        out.add(n)
        if n.startswith("uptight-agent-%s-" % version):
            out.add(n + ".sig")
    return out

def cmd_public_names(args):
    listed, _, errs = read_sums(args.sums)
    for e in errs:
        log(e)
    if errs:
        return 1
    for n in sorted(public_names(listed, args.version)):
        print(n)
    return 0

def cmd_checksums(args):
    listed, images, errs = read_sums(os.path.join(args.dir, "SHA256SUMS"))
    for n, h in listed.items():
        base = n[4:] if n.startswith("pro/") else n
        d = args.pro_dir if n.startswith("pro/") else args.dir
        p = os.path.join(d, base) if d else None
        if "/" in base or not p or not os.path.isfile(p):
            errs.append("%s is in SHA256SUMS but missing" % n)
        elif sha256_path(p) != h:
            errs.append("%s does not match SHA256SUMS" % n)
    # Nothing else may be there: publish uploads from these directories, and
    # the GitHub release keeps only the signed files (public_names).
    allowed = public_names(listed, args.version)
    allowed |= {"IMAGES", "manifest.json", "apt-index-%s.tar" % args.version, "apt-signatures-%s.tar" % args.version,
                "uptight-pro-bundle-%s.tar" % args.version}
    for n in list_flat(args.dir, args.dir):
        if n not in allowed:
            errs.append("%s is not in SHA256SUMS: the owner did not sign it" % n if summed(n) else
                        "%s is not a file of this release (signed files, their .sig, SHA256SUMS and .asc, "
                        "IMAGES, manifest.json, apt-index, apt-signatures and the Pro bundle of %s only)" % (n, args.version))
    if args.pro_dir:
        for n in list_flat(args.pro_dir, args.pro_dir):
            if "pro/" + n not in listed:
                errs.append("pro/%s is not in SHA256SUMS: the owner did not sign it" % n)
    if args.images_out:
        with open(args.images_out, "w") as f:
            for h, n in images:
                _, ed, plat, repo = n.split(":", 3)
                f.write("%s %s %s sha256:%s\n" % (repo, ed, plat, h))
    for e in errs:
        log(e)
    return 1 if errs else 0

def main():
    ap = argparse.ArgumentParser(prog="verify-release.sh")
    sub = ap.add_subparsers(dest="cmd")
    c = sub.add_parser("compare")
    c.add_argument("--local", required=True)
    c.add_argument("--remote", required=True)
    c.add_argument("--version", required=True)
    c.add_argument("--pro-local")
    c.add_argument("--images-dir")
    c.add_argument("--tag-tree", required=True)
    c.add_argument("--repo-prefix", default="ghcr.io/uptight-io")
    c.add_argument("--allow-sig", action="store_true")
    u = sub.add_parser("sums")
    u.add_argument("--out", required=True)
    u.add_argument("--dir")
    u.add_argument("--pro-dir")
    u.add_argument("--images")
    k = sub.add_parser("checksums")
    k.add_argument("--dir", required=True)
    k.add_argument("--pro-dir")
    k.add_argument("--images-out")
    k.add_argument("--version", required=True)
    pn = sub.add_parser("public-names")
    pn.add_argument("--sums", required=True)
    pn.add_argument("--version", required=True)
    mf = sub.add_parser("manifests")
    mf.add_argument("--images", required=True)
    mf.add_argument("--dir", required=True)
    pl = sub.add_parser("apk-plan")
    pl.add_argument("--image", required=True)
    pl.add_argument("--base", required=True)
    pl.add_argument("--out", required=True)
    a = ap.parse_args()
    try:
        return {"compare": cmd_compare, "sums": cmd_sums, "checksums": cmd_checksums, "manifests": cmd_manifests,
                "apk-plan": cmd_apk_plan, "public-names": cmd_public_names}[a.cmd](a)
    except Bad as e:
        log(str(e))
        return 1

sys.exit(main())
PY
)

py() { python3 -I -c "$PYCORE" "$@"; }

# image_line_check REPO PLAT DIG PREFIX: the shapes `images` and
# `manifests` accept (the Python side checks them again).
image_line_check() {
	case $1 in "$4"/*) ;; *) die "IMAGES: $1 is not under $4" ;; esac
	echo "$3" | grep -Eqx 'sha256:[0-9a-f]{64}' || die "IMAGES: bad digest $3"
	echo "$2" | grep -Eqx 'linux/(amd64|arm64)' || die "IMAGES: bad platform $2"
}

# check_manifests LIST DIR PREFIX: every digest of IMAGES must be one
# single-platform image manifest of its line's platform (py manifests).
check_manifests() {
	local list=$1 dir=$2 prefix=$3 n=0 repo plat dig
	mkdir -p "$dir"
	while read -r repo _ plat dig; do
		case $repo in ''|'#'*) continue ;; esac
		image_line_check "$repo" "$plat" "$dig" "$prefix"
		n=$((n + 1))
		fetch_manifest "$repo@$dig" "$dir/$n"
	done <"$list"
	py manifests --images "$list" --dir "$dir" || die "IMAGES names something other than single-platform images of its platforms"
}

# fetch_manifest REF OUT: the raw manifest (OUT.manifest.json) and the
# image config (OUT.config.json; OUT.config.raw marks it as the raw blob),
# with crane, else docker buildx imagetools.
fetch_manifest() {
	local ref=$1 out=$2
	rm -f "$out.config.raw"
	if command -v crane >/dev/null 2>&1; then
		crane manifest "$ref" >"$out.manifest.json" || die "cannot fetch the manifest of $ref"
		crane config "$ref" >"$out.config.json" 2>/dev/null || : >"$out.config.json"
		: >"$out.config.raw"
	elif docker buildx version >/dev/null 2>&1; then
		docker buildx imagetools inspect --raw "$ref" >"$out.manifest.json" || die "cannot fetch the manifest of $ref"
		docker buildx imagetools inspect --format '{{json .Image}}' "$ref" >"$out.config.json" 2>/dev/null || : >"$out.config.json"
	else
		die "checking the image manifests needs crane (brew install crane) or docker buildx"
	fi
}

# apk_verify IMAGE.tar BASE.tar DIR BASEREF: fetches the Alpine packages
# the image's apk database holds beyond the base image's, at exactly those
# versions, and checks them with `apk verify` and the base image's own
# keys, inside the digest-pinned base image (BASEREF, for this host's
# platform). Nothing from CI runs: the database only names what to fetch,
# and compare checks every file against the verified packages.
apk_verify() {
	local img=$1 basefs=$2 dir=$3 ref=$4
	command -v docker >/dev/null 2>&1 || die "checking the image's Alpine packages needs docker"
	rm -rf "$dir"
	mkdir -p "$dir/pkgs"
	py apk-plan --image "$img" --base "$basefs" --out "$dir" || die "cannot read the image's apk database"
	sed 's/^/verify-release:   apk /' "$dir/packages" >&2
	local hplat
	hplat=linux/$(docker version --format '{{.Server.Arch}}')
	docker pull -q --platform "$hplat" "$ref" >/dev/null
	docker run --rm --platform "$hplat" --user "$(id -u):$(id -g)" -v "$dir:/apk" -w /apk "$ref" sh -ec '
		while read -r name ver arch; do
			f=$name-$ver.apk
			ok=0
			while read -r r; do
				if wget -q -O "pkgs/$f" "$r/$arch/$f" 2>/dev/null; then ok=1; break; fi
				rm -f "pkgs/$f"
			done <repositories
			[ "$ok" = 1 ] || { echo "verify-release: cannot fetch $f from the base image'"'"'s repositories" >&2; exit 1; }
		done <packages
		: >verified.new
		if [ -s packages ]; then
			apk verify --keys-dir /apk/keys pkgs/*.apk >&2
			sha256sum pkgs/*.apk >verified.new
		fi
		mv verified.new verified
	' || die "the image's Alpine packages do not verify with the base image's keys"
}

# images: export every IMAGES digest and the pinned base images.
images() {
	local list="" out="" context=$repo prefix="ghcr.io/uptight-io"
	while [ $# -gt 0 ]; do
		case $1 in
		--images) list=$2; shift 2 ;;
		--out) out=$2; shift 2 ;;
		--context) context=$2; shift 2 ;;
		--repo-prefix) prefix=$2; shift 2 ;;
		*) die "images: unknown argument $1" ;;
		esac
	done
	[ -n "$list" ] && [ -n "$out" ] || die "usage: verify-release.sh images --images FILE --out DIR [--context TAGTREE]"
	mkdir -p "$out"
	out=$(cd "$out" && pwd)
	cp "$list" "$out/IMAGES"
	check_manifests "$list" "$out/manifests" "$prefix"
	local base_uptight base_web
	base_uptight=$(base_of "$context/deploy/release/Dockerfile.uptight")
	base_web=$(base_of "$context/deploy/release/Dockerfile.uptight-web")
	local n=0 ji="" jb="" seen=" " repo plat dig k base key f b apk
	while read -r repo _ plat dig; do
		case $repo in ''|'#'*) continue ;; esac
		image_line_check "$repo" "$plat" "$dig" "$prefix"
		case ${repo##*/} in
		uptight|uptight-test) k=uptight; base=$base_uptight ;;
		uptight-web|uptight-web-test) k=uptight-web; base=$base_web ;;
		*) die "IMAGES: unknown repository $repo" ;;
		esac
		n=$((n + 1))
		f=image-$n
		echo "verify-release: exporting $repo@$dig ($plat)" >&2
		export_ref "$repo@$dig" "$plat" "$out/$f"
		key="$k $plat"
		b=base-$k-${plat//\//-}
		case $seen in
		*" ${key// /_} "*) ;;
		*)
			seen="$seen${key// /_} "
			echo "verify-release: exporting the base image $base ($plat)" >&2
			export_ref "$base" "$plat" "$out/$b"
			jb="$jb\"$key\": {\"fs\": \"$b.tar\", \"config\": \"$b.config.json\"},"
			;;
		esac
		apk=""
		if [ "$k" = uptight ]; then
			echo "verify-release: checking the Alpine packages of $repo@$dig ($plat)" >&2
			apk_verify "$out/$f.tar" "$out/$b.tar" "$out/apk-$n" "$base"
			apk=", \"apk\": \"apk-$n\""
		fi
		ji="$ji\"$dig\": {\"fs\": \"$f.tar\", \"config\": \"$f.config.json\"$apk},"
	done <"$list"
	printf '{"images": {%s}, "bases": {%s}}\n' "${ji%,}" "${jb%,}" >"$out/exports.json"
}

# manifests: publish.yml's check before it tags the signed digests.
manifests() {
	local list="" dir="" prefix="ghcr.io/uptight-io"
	while [ $# -gt 0 ]; do
		case $1 in
		--images) list=$2; shift 2 ;;
		--dir) dir=$2; shift 2 ;;
		--repo-prefix) prefix=$2; shift 2 ;;
		*) die "manifests: unknown argument $1" ;;
		esac
	done
	[ -n "$list" ] && [ -n "$dir" ] || die "usage: verify-release.sh manifests --images FILE --dir DIR [--repo-prefix P]"
	check_manifests "$list" "$dir" "$prefix"
	echo "verify-release: OK: every image is one single-platform manifest of its platform" >&2
}

# base_of prints the digest-pinned image of a Dockerfile's last FROM that
# is not scratch or an earlier stage.
base_of() {
	[ -f "$1" ] || die "no $1 at the tag"
	local ref
	ref=$(awk 'toupper($1) == "FROM" { for (i = 2; i <= NF; i++) if ($i !~ /^--/) { if ($i ~ /@sha256:/) r = $i; break } } END { print r }' "$1")
	case $ref in
	*@sha256:*) printf '%s\n' "$ref" ;;
	*) die "$1: no FROM pinned by digest" ;;
	esac
}

# platform_ref prints REF pinned to PLAT's single-platform manifest when REF
# (name@sha256:…) names a multi-platform index, else REF itself. The index
# is fetched by digest and its bytes must hash to that digest, so the child
# digest it names is as trustworthy as REF.
platform_ref() {
	local ref=$1 plat=$2 raw
	case $ref in *@sha256:*) ;; *) printf '%s\n' "$ref"; return ;; esac
	raw=$(docker buildx imagetools inspect --raw "$ref") || die "cannot fetch the manifest of $ref"
	printf '%s' "$raw" | REF=$ref PLAT=$plat python3 -c '
import hashlib, json, os, sys
raw = sys.stdin.buffer.read()
ref, plat = os.environ["REF"], os.environ["PLAT"]
want = ref.rsplit("@", 1)[1]
if "sha256:" + hashlib.sha256(raw).hexdigest() != want:
    sys.exit("the manifest of %s does not hash to its digest" % ref)
m = json.loads(raw)
if "manifests" not in m:
    print(ref)
    sys.exit(0)
osname, arch = plat.split("/")[:2]
variant = plat.split("/")[2] if plat.count("/") == 2 else None
hits = [d["digest"] for d in m["manifests"]
        if d.get("platform", {}).get("os") == osname
        and d.get("platform", {}).get("architecture") == arch
        and (variant is None or d.get("platform", {}).get("variant") == variant)]
if len(hits) != 1:
    sys.exit("%s lists %d manifests for %s" % (ref, len(hits), plat))
print(ref.rsplit("@", 1)[0] + "@" + hits[0])
' || die "cannot pick the $plat manifest of $ref"
}

# export_ref writes an image's root filesystem (OUT.tar) and config
# (OUT.config.json) without running it.
export_ref() {
	local ref=$1 plat=$2 out=$3 cid
	if command -v crane >/dev/null 2>&1; then
		crane export --platform "$plat" "$ref" "$out.tar"
		crane config --platform "$plat" "$ref" >"$out.config.json"
	elif command -v docker >/dev/null 2>&1; then
		# A base image's digest names a multi-platform index. Pull the
		# platform's own manifest by its digest: pulling the index for a
		# second platform fails on engines with the containerd image store
		# ("cannot overwrite digest"), and one reference per platform is
		# exact anyway.
		ref=$(platform_ref "$ref" "$plat")
		docker pull -q --platform "$plat" "$ref" >/dev/null
		[ "$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$ref")" = "$plat" ] ||
			die "docker did not give the $plat image of $ref"
		docker image inspect --format '{{json .Config}}' "$ref" >"$out.config.json"
		cid=$(docker create --platform "$plat" "$ref" /nonexistent)
		docker export "$cid" >"$out.tar" || { docker rm "$cid" >/dev/null; return 1; }
		docker rm "$cid" >/dev/null
	else
		die "neither crane nor docker is installed; cannot check $ref"
	fi
}

# signed: P3's checks of a signed release, before anything is uploaded.
signed() {
	local dir="" pro="" pub="" keyring="" ur="" plan="" images_out="" version=""
	while [ $# -gt 0 ]; do
		case $1 in
		--version) version=$2; shift 2 ;;
		--dir) dir=$2; shift 2 ;;
		--pro-dir) pro=$2; shift 2 ;;
		--pub) pub=$2; shift 2 ;;
		--keyring) keyring=$2; shift 2 ;;
		--uptight-release) ur=$2; shift 2 ;;
		--plan) plan=$2; shift 2 ;;
		--images-out) images_out=$2; shift 2 ;;
		*) die "signed: unknown argument $1" ;;
		esac
	done
	[ -n "$version" ] && [ -n "$dir" ] && [ -n "$pub" ] && [ -n "$keyring" ] && [ -n "$ur" ] ||
		die "usage: verify-release.sh signed --version V --dir DIR [--pro-dir DIR] --pub LIST --keyring FILE --uptight-release CMD [--plan OUT] [--images-out OUT]"
	echo "$version" | grep -Eqx '(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)' || die "--version $version is not x.y.z"
	command -v gpgv >/dev/null 2>&1 || die "gpgv is not installed"
	keyring=$(cd "$(dirname "$keyring")" && pwd)/$(basename "$keyring")

	echo "verify-release: SHA256SUMS.asc" >&2
	gpgv --keyring "$keyring" "$dir/SHA256SUMS.asc" "$dir/SHA256SUMS" || die "SHA256SUMS.asc does not verify"
	if [ -n "$pro" ]; then
		py checksums --version "$version" --dir "$dir" --pro-dir "$pro" ${images_out:+--images-out "$images_out"}
	else
		py checksums --version "$version" --dir "$dir" ${images_out:+--images-out "$images_out"}
	fi || die "the files do not match the signed SHA256SUMS"

	echo "verify-release: agent signatures" >&2
	local f agents=()
	for f in "$dir"/uptight-agent-"$version"-*; do
		case $f in *.sig) continue ;; esac
		[ -f "$f" ] || continue
		[ -f "$f.sig" ] || die "${f##*/} has no .sig"
		agents+=("$f")
	done
	[ ${#agents[@]} -gt 0 ] || die "no agent binaries in $dir"
	"$ur" verify -pub "$pub" "${agents[@]}" >&2 || die "an agent signature does not verify"

	local v=$version idx tmp rc=0
	tmp=$(mktemp -d)
	idx=$dir/apt-index-$v.tar
	[ -f "$idx" ] || die "no apt-index-$v.tar"
	[ -f "$dir/apt-signatures-$v.tar" ] || die "no apt-signatures-$v.tar"
	safe_untar "$idx" "$tmp/index" && safe_untar "$dir/apt-signatures-$v.tar" "$tmp/index" || rc=1
	if [ $rc = 0 ]; then
		if [ -n "$pro" ]; then
			"$here/verify-index.sh" --index "$tmp/index" --signed --keyring "$keyring" --debs "main=$dir" --debs "pro=$pro" ${plan:+--plan "$plan"} || rc=1
		else
			"$here/verify-index.sh" --index "$tmp/index" --signed --keyring "$keyring" --debs "main=$dir" ${plan:+--plan "$plan"} || rc=1
		fi
	fi
	[ -z "${INDEX_OUT:-}" ] || { [ $rc != 0 ] || cp -R "$tmp/index/." "$INDEX_OUT/"; }
	rm -rf "$tmp"
	[ $rc = 0 ] || die "the apt index does not verify"
	echo "verify-release: OK: the signed release verifies" >&2
}

# safe_untar extracts a CI-made tar of plain files and directories.
safe_untar() {
	mkdir -p "$2"
	python3 -I - "$1" "$2" <<'PY'
import os, sys, tarfile
src, dest = sys.argv[1], sys.argv[2]
with tarfile.open(src, "r:*") as tf:
    for m in tf.getmembers():
        n = m.name
        while n.startswith("./"):
            n = n[2:]
        parts = [p for p in n.split("/") if p]
        if not parts:
            continue
        if n.startswith("/") or ".." in parts or not (m.isreg() or m.isdir()):
            sys.exit("verify-release: %s: refusing member %r" % (os.path.basename(src), m.name))
        out = os.path.join(dest, *parts)
        if m.isdir():
            os.makedirs(out, exist_ok=True)
            continue
        os.makedirs(os.path.dirname(out), exist_ok=True)
        if os.path.lexists(out):
            sys.exit("verify-release: %s: %s appears twice" % (os.path.basename(src), n))
        with open(out, "wb") as f:
            f.write(tf.extractfile(m).read())
PY
}

cleanup() { [ -z "${RELTOOL_DIR:-}" ] || rm -rf "$RELTOOL_DIR"; }
trap cleanup EXIT

cmd=${1:-}
[ $# -gt 0 ] && shift
case $cmd in
compare)
	ensure_reltool
	# The tag's tree: release-sign.sh passes its tag worktree; the default
	# is this script's own checkout.
	case " $* " in
	*" --tag-tree "*) py compare "$@" ;;
	*) py compare --tag-tree "$repo" "$@" ;;
	esac
	;;
sums|checksums|public-names) py "$cmd" "$@" ;;
scan) ensure_reltool && "$RELTOOL" scan "$@" ;;
images) images "$@" ;;
manifests) manifests "$@" ;;
signed) signed "$@" ;;
untar) safe_untar "$@" ;;
*) sed -n '2,/^set -e/p' "$0" | sed '$d; s/^# \{0,1\}//' >&2; exit 2 ;;
esac
