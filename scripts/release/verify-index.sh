#!/usr/bin/env bash
# Checks an apt index (dists/<suite>/) before it is signed (P2) or
# uploaded (P3). Never trusts CI's index: every Packages stanza must be a
# deb verified in this release, or a stanza carried over unchanged from the
# previous, gpgv-verified index.
#
#   verify-index.sh --index DIR --debs main=DIR [--debs pro=DIR]
#                   (--previous DIR --keyring FILE | --first-release)
#                   [--signed --keyring FILE] [--plan FILE] [--suite stable]
#
#   --index DIR      the unpacked apt-index-<v>.tar (holds dists/<suite>/)
#   --debs C=DIR     the debs verified in this release for component C
#                    (main: Community; pro: the Pro bundle's debs)
#   --previous DIR   the live index before this release (dists/<suite>/
#                    InRelease and the Packages files it names), checked
#                    with gpgv against --keyring; its stanzas may be
#                    carried over
#   --first-release  there is no previous index: every stanza must be new
#   --signed         P3: also check InRelease and Release.gpg in --index
#                    against --keyring, and that InRelease signs Release
#   --plan FILE      writes "<deb path> <pool path>" for every new deb
#
# Checks, each fatal:
#   - Release: exactly the fields apt-index.sh writes, with its values:
#     Origin and Label "Uptight", Suite and Codename, Components (main pro)
#     and Architectures (amd64 arm64 armhf) exactly, Acquire-By-Hash: yes,
#     a Date within the last week (P2; not in the future), an optional
#     Description of apt-index.sh's text, and the hash sections. Anything
#     else the owner would sign (Valid-Until, NotAutomatic,
#     ButAutomaticUpgrades, Signed-By, another Origin, ...) is refused, and
#     so is any listed file but <component>/binary-<arch>/Packages(.gz|.xz),
#     each of which must be present; every hash
#     section (MD5Sum, SHA1, SHA256, SHA512; apt trusts the strongest) and
#     size of every index file it lists; no unlisted file in dists/;
#     by-hash files are named by their own hash and listed in Release
#   - Packages (and its .gz and .xz, which must decompress to the same
#     bytes): every stanza either equals a previous stanza of the same
#     component, or is a deb from this release with every hash field and
#     Size matching, its control fields unchanged (Depends, Conflicts and
#     the rest), Filename under pool/<component>/ and named as the deb
#   - no package version twice in one Packages, no pool path with two
#     different hashes, and every new deb is in the index
# Needs python3 and, with --previous or --signed, gpgv.
set -euo pipefail

PYCORE=$(cat <<'PY'
import argparse, bz2, email.utils, gzip, hashlib, io, lzma, os, re, subprocess, sys, tarfile, tempfile, time

class Bad(Exception):
    pass

def log(m):
    print("verify-index: " + m, file=sys.stderr)

ALGOS = {"MD5Sum": "md5", "SHA1": "sha1", "SHA256": "sha256", "SHA512": "sha512"}
PKG_HASH = {"MD5sum": "md5", "SHA1": "sha1", "SHA256": "sha256", "SHA512": "sha512"}
GENERATED = {"Filename", "Size", "MD5sum", "SHA1", "SHA256", "SHA512", "Description-md5"}

def hashes(data):
    return {a: hashlib.new(a, data).hexdigest() for a in ("md5", "sha1", "sha256", "sha512")}

def parse_paragraphs(text, label):
    """deb822: a list of ordered dicts {field: value}; continuation lines
    are kept verbatim (with their leading space)."""
    paras, cur, last = [], {}, None
    for i, line in enumerate(text.split("\n"), 1):
        if line == "":
            if cur:
                paras.append(cur)
            cur, last = {}, None
            continue
        if line[0] in " \t":
            if last is None:
                raise Bad("%s line %d: continuation without a field" % (label, i))
            cur[last] += "\n" + line
            continue
        m = re.match(r"([!-9;-~][!-9;-~]*):(.*)$", line)
        if not m:
            raise Bad("%s line %d: not a field: %r" % (label, i, line[:60]))
        k = m.group(1)
        if any(k.lower() == x.lower() for x in cur):
            raise Bad("%s line %d: field %s twice in one stanza" % (label, i, k))
        cur[k] = m.group(2).strip(" \t")
        last = k
    if cur:
        paras.append(cur)
    return paras

def field(p, name):
    for k, v in p.items():
        if k.lower() == name.lower():
            return v
    return None

def gpgv(keyring, *args):
    r = subprocess.run(["gpgv", "--keyring", keyring] + list(args), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    sys.stderr.write("".join("  " + l + "\n" for l in r.stderr.decode("utf-8", "replace").splitlines()))
    return r.returncode == 0

def signed_release(dists, keyring, label):
    """The Release contents that InRelease signs, as gpgv outputs them."""
    inrel = os.path.join(dists, "InRelease")
    if not os.path.isfile(inrel):
        raise Bad("%s: no InRelease" % label)
    # --output - (stdout): GnuPG 2.5 writes "--output FILE" to FILE.part,
    # so a file name is not portable across gpgv versions.
    r = subprocess.run(["gpgv", "--keyring", keyring, "--output", "-", inrel], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    sys.stderr.write("".join("  " + l + "\n" for l in r.stderr.decode("utf-8", "replace").splitlines()))
    if r.returncode != 0:
        raise Bad("%s: InRelease does not verify with %s" % (label, keyring))
    return r.stdout

def parse_release(data, label):
    paras = parse_paragraphs(data.decode("utf-8"), label + " Release")
    if len(paras) != 1:
        raise Bad("%s: Release has %d paragraphs" % (label, len(paras)))
    rel = paras[0]
    files = {}
    for fname, algo in ALGOS.items():
        v = field(rel, fname)
        if v is None:
            continue
        for line in v.split("\n"):
            line = line.strip()
            if not line:
                continue
            parts = line.split()
            if len(parts) != 3 or not re.fullmatch(r"[0-9a-f]+", parts[0]) or not parts[1].isdigit():
                raise Bad("%s: bad %s line in Release: %r" % (label, fname, line))
            h, size, path = parts[0], int(parts[1]), parts[2]
            if path.startswith("/") or ".." in path.split("/"):
                raise Bad("%s: Release names %s" % (label, path))
            e = files.setdefault(path, {"size": size})
            if e["size"] != size:
                raise Bad("%s: Release gives %s two sizes" % (label, path))
            if algo in e:
                raise Bad("%s: Release lists %s twice under %s" % (label, path, fname))
            e[algo] = h
    if "sha256" not in {a for e in files.values() for a in e}:
        raise Bad("%s: Release has no SHA256 section" % label)
    return rel, files

def decompress(name, data):
    if name.endswith(".gz"):
        return gzip.decompress(data)
    if name.endswith(".xz"):
        return lzma.decompress(data)
    if name.endswith(".bz2"):
        return bz2.decompress(data)
    return data

def check_release_files(dists, rel, files, label, need_all=True):
    """Every file Release lists that is present must match all its hashes;
    returns {path: bytes} of the present ones."""
    present = {}
    for path, e in files.items():
        p = os.path.join(dists, path)
        if not os.path.isfile(p):
            continue
        data = open(p, "rb").read()
        if len(data) != e["size"]:
            raise Bad("%s: %s is %d bytes, Release says %d" % (label, path, len(data), e["size"]))
        hs = hashes(data)
        for algo in ("md5", "sha1", "sha256", "sha512"):
            if algo in e and hs[algo] != e[algo]:
                raise Bad("%s: %s does not match its %s in Release" % (label, path, algo.upper()))
        present[path] = data
    return present

def packages_by_dir(present, label):
    """{(component, arch): Packages bytes}, checking that every compressed
    variant decompresses to the same bytes."""
    out = {}
    for path, data in sorted(present.items()):
        m = re.fullmatch(r"([a-z0-9-]+)/binary-([a-z0-9]+)/Packages(\.gz|\.xz|\.bz2)?", path)
        if not m:
            continue
        key = (m.group(1), m.group(2))
        try:
            plain = decompress(path, data)
        except Exception as e:
            raise Bad("%s: %s does not decompress: %s" % (label, path, e))
        if key in out and out[key] != plain:
            raise Bad("%s: %s differs from the other Packages files of %s/binary-%s" % (label, path, key[0], key[1]))
        out[key] = plain
    return out

def read_ar(path):
    members = []
    with open(path, "rb") as f:
        if f.read(8) != b"!<arch>\n":
            raise Bad("%s: not a deb" % path)
        while True:
            hdr = f.read(60)
            if not hdr:
                break
            if len(hdr) != 60 or hdr[58:60] != b"\x60\n":
                raise Bad("%s: bad ar header" % path)
            name = hdr[0:16].decode("ascii", "replace").rstrip(" ").rstrip("/")
            size = int(hdr[48:58].decode("ascii").strip())
            body = f.read(size)
            if size % 2:
                f.read(1)
            members.append((name, body))
    return members

def deb_control(path):
    for name, body in read_ar(path):
        if name.startswith("control.tar"):
            with tarfile.open(fileobj=io.BytesIO(body), mode="r:*") as tf:
                for m in tf.getmembers():
                    n = m.name
                    while n.startswith("./"):
                        n = n[2:]
                    if n == "control" and m.isreg():
                        paras = parse_paragraphs(tf.extractfile(m).read().decode("utf-8"), path + " control")
                        if len(paras) != 1:
                            raise Bad("%s: control has %d paragraphs" % (path, len(paras)))
                        return paras[0]
    raise Bad("%s: no control file" % path)

def norm_value(v):
    return "\n".join(l.rstrip() for l in v.strip().split("\n"))

def control_matches(stanza, control):
    """The stanza's fields, apart from the ones apt-ftparchive adds, must be
    exactly the deb's control fields."""
    s = {k.lower(): norm_value(v) for k, v in stanza.items() if k not in GENERATED}
    c = {k.lower(): norm_value(v) for k, v in control.items()}
    diffs = sorted(k for k in set(s) | set(c) if s.get(k) != c.get(k))
    return diffs

def stanza_key(p):
    return tuple(sorted((k.lower(), norm_value(v)) for k, v in p.items()))

def load_previous(prev, keyring, suite):
    """{(component, arch): set(stanza_key)} from the previous verified index."""
    dists = os.path.join(prev, "dists", suite)
    data = signed_release(dists, keyring, "previous index")
    rel, files = parse_release(data, "previous index")
    present = check_release_files(dists, rel, files, "previous index")
    out = {}
    for (comp, arch), plain in packages_by_dir(present, "previous index").items():
        for p in parse_paragraphs(plain.decode("utf-8"), "previous %s/%s Packages" % (comp, arch)):
            out.setdefault((comp, arch), set()).add(stanza_key(p))
    return out

def canonical_name(pkg, ver, arch):
    if ":" in ver:
        ver = ver.split(":", 1)[1]
    return "%s_%s_%s.deb" % (pkg, ver, arch)

# What apt-index.sh writes into Release, and nothing else.
RELEASE_FIXED = {"Origin": "Uptight", "Label": "Uptight", "Acquire-By-Hash": "yes"}
RELEASE_OPTIONAL = {"Description": "Uptight monitoring (https://uptight.io)"}
RELEASE_HASHES = {"MD5Sum", "SHA1", "SHA256", "SHA512"}
MAX_AGE = 7 * 86400

def check_release_fields(rel, suite, comps, archs, check_date):
    """Refuses every Release field, or field value, apt-index.sh does not
    write: the owner signs Release as it is."""
    errs = []
    known = set(RELEASE_FIXED) | set(RELEASE_OPTIONAL) | RELEASE_HASHES | {"Suite", "Codename", "Date", "Components", "Architectures"}
    for k in rel:
        if k not in known:
            errs.append("Release has a field %s, which apt-index.sh never writes" % k)
    want = dict(RELEASE_FIXED, Suite=suite, Codename=suite, Components=" ".join(comps), Architectures=" ".join(archs))
    for k, v in want.items():
        if rel.get(k) != v:
            errs.append("Release: %s is %r, want %r" % (k, rel.get(k), v))
    for k, v in RELEASE_OPTIONAL.items():
        if k in rel and rel[k] != v:
            errs.append("Release: %s is %r, want %r or none" % (k, rel[k], v))
    if "SHA256" not in rel:
        errs.append("Release has no SHA256 section")
    try:
        when = email.utils.parsedate_to_datetime(rel.get("Date") or "").timestamp()
    except (TypeError, ValueError):
        when = None
    if when is None:
        errs.append("Release: Date %r is not a date" % rel.get("Date"))
    elif when > time.time() + 3600:
        errs.append("Release: Date %s is in the future" % rel.get("Date"))
    elif check_date and when < time.time() - MAX_AGE:
        errs.append("Release: Date %s is more than a week old; rebuild the index" % rel.get("Date"))
    return errs

def main():
    ap = argparse.ArgumentParser(prog="verify-index.sh")
    ap.add_argument("--index", required=True)
    ap.add_argument("--debs", action="append", default=[])
    ap.add_argument("--previous")
    ap.add_argument("--first-release", action="store_true")
    ap.add_argument("--signed", action="store_true")
    ap.add_argument("--keyring")
    ap.add_argument("--plan")
    ap.add_argument("--suite", default="stable")
    ap.add_argument("--components", default="main pro")
    ap.add_argument("--architectures", default="amd64 arm64 armhf")
    a = ap.parse_args()
    if a.previous and a.first_release:
        raise Bad("--previous and --first-release are exclusive")
    if (a.previous or a.signed) and not a.keyring:
        raise Bad("--previous and --signed need --keyring")
    if not a.previous and not a.first_release and not a.signed:
        raise Bad("give --previous DIR (the live index) or --first-release")
    keyring = os.path.abspath(a.keyring) if a.keyring else None
    comps = a.components.split()
    dists = os.path.join(a.index, "dists", a.suite)
    if not os.path.isdir(dists):
        raise Bad("no dists/%s in %s" % (a.suite, a.index))

    release_bytes = open(os.path.join(dists, "Release"), "rb").read()
    if a.signed:
        if signed_release(dists, keyring, "index") != release_bytes:
            raise Bad("InRelease does not sign this Release")
        if not gpgv(keyring, os.path.join(dists, "Release.gpg"), os.path.join(dists, "Release")):
            raise Bad("Release.gpg does not verify")
    rel, files = parse_release(release_bytes, "index")
    archs = a.architectures.split()
    ferrs = check_release_fields(rel, a.suite, comps, archs, check_date=not a.signed)
    for e in ferrs:
        log(e)
    if ferrs:
        raise Bad("FAILED: Release is not what apt-index.sh writes; nothing was signed")
    rc = comps
    for path in files:
        m = re.fullmatch(r"([a-z0-9-]+)/binary-([a-z0-9]+)/Packages(\.gz|\.xz)?", path)
        if not m or m.group(1) not in comps or m.group(2) not in archs:
            raise Bad("Release lists %s: only <component>/binary-<arch>/Packages(.gz|.xz) of %s and %s may be signed"
                      % (path, " ".join(comps), " ".join(archs)))
        if not os.path.isfile(os.path.join(dists, path)):
            raise Bad("Release lists %s, which the index does not hold" % path)
    present = check_release_files(dists, rel, files, "index")

    # No file in dists/ that Release does not vouch for.
    for root, _, names in os.walk(dists):
        for n in names:
            rp = os.path.relpath(os.path.join(root, n), dists).replace(os.sep, "/")
            if rp in ("Release", "InRelease", "Release.gpg") or rp in present:
                continue
            m = re.fullmatch(r"(.+)/by-hash/(MD5Sum|SHA1|SHA256|SHA512)/([0-9a-f]+)", rp)
            if m:
                algo = ALGOS[m.group(2)]
                data = open(os.path.join(root, n), "rb").read()
                if hashlib.new(algo, data).hexdigest() != m.group(3):
                    raise Bad("%s is not named by its own %s" % (rp, m.group(2)))
                ok = any(path.rsplit("/", 1)[0] == m.group(1) and e.get(algo) == m.group(3) and e["size"] == len(data)
                         for path, e in files.items() if "/" in path)
                if not ok:
                    raise Bad("%s is not a file Release lists" % rp)
                continue
            raise Bad("dists/%s/%s is not listed in Release" % (a.suite, rp))

    pk = packages_by_dir(present, "index")
    for c in rc:
        for x in archs:
            if (c, x) not in pk:
                raise Bad("Release lists %s and %s, but %s/binary-%s/Packages is missing or not in Release" % (c, x, c, x))
    for (c, x) in pk:
        if c not in rc or x not in archs:
            raise Bad("%s/binary-%s is not in Release's Components and Architectures" % (c, x))

    # The verified debs of this release.
    debs = {}
    for spec in a.debs:
        comp, _, d = spec.partition("=")
        if comp not in comps or not d:
            raise Bad("--debs %s: want <component>=<dir>" % spec)
        for n in sorted(os.listdir(d)):
            if not n.endswith(".deb"):
                continue
            p = os.path.join(d, n)
            data = open(p, "rb").read()
            hs = hashes(data)
            ctl = deb_control(p)
            name = canonical_name(field(ctl, "Package"), field(ctl, "Version"), field(ctl, "Architecture"))
            if name != n:
                raise Bad("%s: its control fields name it %s" % (n, name))
            if hs["sha256"] in debs:
                raise Bad("%s and %s are the same file" % (n, debs[hs["sha256"]]["name"]))
            debs[hs["sha256"]] = {"comp": comp, "path": p, "name": n, "size": len(data), "hashes": hs,
                                  "control": ctl, "arch": field(ctl, "Architecture"), "seen": set()}

    previous = {}
    if a.previous:
        previous = load_previous(a.previous, keyring, a.suite)
    prev_by_comp = {}
    for (c, _), keys in previous.items():
        prev_by_comp.setdefault(c, set()).update(keys)
    kept = {}

    pool = {}
    errs = []
    for (comp, arch), plain in sorted(pk.items()):
        label = "%s/binary-%s/Packages" % (comp, arch)
        versions = set()
        for st in parse_paragraphs(plain.decode("utf-8"), label):
            kept.setdefault((comp, arch), set()).add(stanza_key(st))
            pkg, ver, sarch = field(st, "Package"), field(st, "Version"), field(st, "Architecture")
            fn, size, sha = field(st, "Filename"), field(st, "Size"), field(st, "SHA256")
            what = "%s: %s %s %s" % (label, pkg, ver, sarch)
            if not (pkg and ver and sarch and fn and size and sha):
                errs.append("%s: a stanza lacks Package, Version, Architecture, Filename, Size or SHA256" % label)
                continue
            if (pkg, ver, sarch) in versions:
                errs.append("%s is listed twice" % what)
            versions.add((pkg, ver, sarch))
            if sarch not in (arch, "all"):
                errs.append("%s is in binary-%s" % (what, arch))
            parts = fn.split("/")
            if fn.startswith("/") or ".." in parts or "" in parts or parts[0] != "pool" or len(parts) < 3 or parts[1] != comp:
                errs.append("%s: Filename %s is not under pool/%s/" % (what, fn, comp))
            if parts[-1] != canonical_name(pkg, ver, sarch):
                errs.append("%s: Filename %s does not name this package" % (what, fn))
            if pool.setdefault(fn, sha) != sha:
                errs.append("%s: %s has two different SHA256s in the index" % (what, fn))
            d = debs.get(sha)
            if d is not None:
                bad = []
                if d["comp"] != comp:
                    bad.append("it is a %s deb in component %s" % (d["comp"], comp))
                if str(d["size"]) != size:
                    bad.append("Size")
                for f, algo in PKG_HASH.items():
                    v = field(st, f)
                    if v is not None and v != d["hashes"][algo]:
                        bad.append(f)
                diffs = control_matches(st, d["control"])
                if diffs:
                    bad.append("control fields " + ", ".join(diffs))
                if parts[-1] != d["name"]:
                    bad.append("Filename")
                if bad:
                    errs.append("%s: does not match %s: %s" % (what, d["name"], "; ".join(bad)))
                else:
                    d["seen"].add((arch, fn))
                continue
            if stanza_key(st) in prev_by_comp.get(comp, set()):
                continue
            if a.signed and not a.previous:
                # P3: InRelease is the owner's signature over this index,
                # made after verify-index.sh checked these carried-over
                # stanzas against the previous index.
                continue
            errs.append("%s (%s) is neither a deb verified in this release nor in the previous signed index" % (what, fn))
    # Old versions stay: rings and pinned installs ask for exact versions.
    for (c, x), keys in sorted(previous.items()):
        n = len(keys - kept.get((c, x), set()))
        if n:
            errs.append("%s/binary-%s/Packages drops or changes %d stanza(s) of the previous index" % (c, x, n))
    for d in debs.values():
        want = archs if d["arch"] == "all" else [d["arch"]]
        have = {x for x, _ in d["seen"]}
        for x in want:
            if x not in have:
                errs.append("%s is not in %s/binary-%s/Packages" % (d["name"], d["comp"], x))
        if len({fn for _, fn in d["seen"]}) > 1:
            errs.append("%s has more than one pool path" % d["name"])
    for e in errs[:40]:
        log(e)
    if errs:
        raise Bad("FAILED: %d problem(s) in the apt index" % len(errs))
    if a.plan:
        with open(a.plan, "w") as f:
            for d in sorted(debs.values(), key=lambda d: d["name"]):
                for _, fn in sorted(d["seen"])[:1]:
                    f.write("%s %s\n" % (d["path"], fn))
    log("OK: the apt index holds only verified debs (%d new) and previous stanzas" % len(debs))
    return 0

try:
    sys.exit(main())
except Bad as e:
    log(str(e))
    sys.exit(1)
except (OSError, UnicodeDecodeError, ValueError) as e:
    log("error: %s" % e)
    sys.exit(1)
PY
)

exec python3 -I -c "$PYCORE" "$@"
