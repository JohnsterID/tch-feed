#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 JohnsterID
"""Fetch every pinned build input of this repository into one directory, without hosting any of them.

The pins live in the build scripts (build-kmod.py, build-wireguard-tools.py, build-dnsmasq.py, build-strongswan.py,
build-wpa-supplicant.py, build-usign.py, build-odhcpd.py, build-dropbear.py, build-easymesh.py); this script reads them
from there. Each input is tried from its origins in order, GitHub first where a GitHub repository holds the same pinned
content, then the upstream origin, and for inputs pinned by their sha256, last from the Software Heritage archive
(https://archive.softwareheritage.org, by content hash). A download is kept only when it matches its pin:
  sha256   the file's own sha256 (the tarballs the build scripts check byte for byte);
  tar      the sha256 of the uncompressed tar (wireguard-tools: what the upstream signature covers; GitHub's tag
           archive decompresses to the same bytes);
  tree     the tree digest of the extracted archive and its top directory (as build-kmod.py and
           build-wireguard-tools.py check them; GitHub's generated archive bytes may change, the tree doesn't);
  none     not pinned here, checked by the build itself (the wireguard-tools signature and signer key).
  git      a git commit (build-easymesh.py's IOPSYS repositories and uci): cloned without a checkout into
           DIR/git/NAME from the first origin that has the commit, which build-easymesh.py exports and checks against
           its tree digest. GitHub first where it has the repository (uci); Software Heritage is not tried for these
           (it serves commits only through its vault).
The Broadcom BSP has one origin, and the archive holds its unpacked tree, not the tarball. When the origin fails, the
archive's vault is asked to pack that directory (it may take an hour or more the first time; --swh-wait sets the limit
in minutes) and the result is saved as NAME.swh.tar.gz, checked by its git tree id. build-kmod.py prepare takes either.

Usage:
  fetch-sources.py list                         every input, its pin and its origins
  fetch-sources.py fetch --dl DIR [NAME ...]    download what is missing or wrong (all inputs by default)
  fetch-sources.py check --dl DIR               verify what DIR holds; exit 1 if an input is missing or wrong
Options: --no-swh (skip the Software Heritage fallback). Environment: TCH_FEED_SWH_URL overrides the archive's base
URL (tests).
"""
import argparse, gzip, hashlib, importlib.util, io, json, lzma, os, re, shutil, sys, tarfile, tempfile, time, urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SWH = os.environ.get("TCH_FEED_SWH_URL", "https://archive.softwareheritage.org")
AGENT = "tch-feed-fetch-sources"


def load(name):
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), REPO / "scripts" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def easymesh_entries():
    """build-easymesh.py's inputs: its git commits, its archives and its OpenSSL release asset
    (build-kmod.py's ghash-arm uses the same one; strongswan-static pins a later release of the fork)."""
    be = load("build-easymesh")
    # uci's pinned origin is GitHub's openwrt/uci; git.openwrt.org holds the same repository
    fallback = {"uci": ["https://git.openwrt.org/project/uci.git"]}
    out = [{"name": be.OPENSSL["file"], "kind": "sha256", "pin": be.OPENSSL["sha256"], "origins": [be.OPENSSL["url"]]}]
    for name, (kind, origin, pin, fname, _lic, _tree) in be.SOURCES.items():
        if kind == "git":
            out.append({"name": "git/" + name, "kind": "git", "pin": pin, "origins": [origin] + fallback.get(name, [])})
        else:
            out.append({"name": fname, "kind": "sha256", "pin": pin, "origins": [origin]})
    return out


# further public copies of the same bytes, tried first
MIRRORS = {
    "linux-headers-4.19.88-1.tar.xz": ["https://github.com/sabotage-linux/kernel-headers/releases/download/"
                                       "v4.19.88-1/linux-headers-4.19.88-1.tar.xz"],
}


def entries():
    """[{name, kind, pin, top, origins}] from the build scripts' own pins."""
    bk, bwt, bd, bs = load("build-kmod"), load("build-wireguard-tools"), load("build-dnsmasq"), load("build-strongswan")
    wg_top, wgc_top = bwt.WG_TOOLS["top"], bk.WIREGUARD["top"]
    out = [
        # Broadcom's GPL BSP as IOPSYS publishes it (no GitHub copy exists)
        {"name": bk.BSP["url"].rsplit("/", 1)[1], "kind": "sha256", "pin": bk.BSP["sha256"], "origins": [bk.BSP["url"]],
         "swh_dir": bk.BSP["git_tree"]},
        # GitHub's tag archive has the pinned tree under the same top directory
        {"name": wgc_top + ".tar.gz", "kind": "tree", "pin": bk.WIREGUARD["tree"], "top": wgc_top,
         "origins": ["https://github.com/WireGuard/wireguard-linux-compat/archive/refs/tags/v"
                     + wgc_top.rsplit("-", 1)[1] + ".tar.gz"],
         "alt": {"name": wgc_top + ".tar.xz", "origins": [bk.WIREGUARD["url"]]}},
        # GitHub's tag archive decompresses to the very tar the upstream signature covers
        {"name": wg_top + ".tar.gz", "kind": "tar", "pin": bwt.WG_TOOLS["tar_sha256"],
         "origins": ["https://github.com/WireGuard/wireguard-tools/archive/refs/tags/v" + bwt.WG_TOOLS["version"]
                     + ".tar.gz"],
         "alt": {"name": wg_top + ".tar.xz", "origins": [bwt.WG_TOOLS["url"]]}},
        {"name": wg_top + ".tar.asc", "kind": "none", "pin": None, "origins": [bwt.WG_TOOLS["signature_url"]]},
        {"name": bwt.WG_TOOLS["signer"] + ".asc", "kind": "none", "pin": None,
         "origins": [bwt.WG_TOOLS["signer_key_url"]]},
        {"name": bwt.MCM["top"] + ".tar.gz", "kind": "tree", "pin": bwt.MCM["tree"], "top": bwt.MCM["top"],
         "origins": [bwt.MCM["url"]]},
    ]
    for name, (url, want) in bwt.SOURCES.items():
        out.append({"name": name, "kind": "sha256", "pin": want, "origins": MIRRORS.get(name, []) + [url]})
    # tch-feed-keyring's usign: GitHub's archive of the pinned commit (git.openwrt.org serves no snapshots; a
    # `git archive --prefix=TOP/` of its repository gives the same tree, see build-usign.py)
    us = load("build-usign").USIGN
    out.append({"name": us["top"] + ".tar.gz", "kind": "tree", "pin": us["tree"], "top": us["top"],
                "origins": [us["url"]]})
    # strongswan-static: the signed release (GitHub's release asset is the same file as download.strongswan.org's),
    # its signature, the release key (checked by fingerprint in the build), and the OpenSSL fork's release asset
    ss = bs.STRONGSWAN
    out.append({"name": ss["tarball"], "kind": "sha256", "pin": ss["sha256"], "origins": [ss["url"], ss["origin_url"]]})
    out.append({"name": ss["tarball"] + ".sig", "kind": "sha256", "pin": ss["sig_sha256"],
                "origins": [ss["url"] + ".sig", ss["origin_url"] + ".sig"]})
    out.append({"name": ss["key"], "kind": "none", "pin": None, "origins": [ss["key_url"]]})
    out.append({"name": bs.OPENSSL["tarball"], "kind": "sha256", "pin": bs.OPENSSL["sha256"], "origins": [bs.OPENSSL["url"]]})
    # wpa-supplicant-wl: the release tarball from w1.fi and the OpenSSL fork's release asset
    bw = load("build-wpa-supplicant")
    for x in (bw.WPA, bw.OPENSSL):
        out.append({"name": x["tarball"], "kind": "sha256", "pin": x["sha256"], "origins": [x["url"]]})
    # odhcpd-upgrade: GitHub's archive of the stock commit, and the stock libraries' snapshots (libubox and ubus come
    # with the dnsmasq recipe's sources too)
    bo = load("build-odhcpd")
    out.append({"name": bo.ODHCPD["top"] + ".tar.gz", "kind": "tree", "pin": bo.ODHCPD["tree"], "top": bo.ODHCPD["top"],
                "origins": [bo.ODHCPD["url"]]})
    out += [{"name": n, "kind": "sha256", "pin": want, "origins": [bo.ORIGIN + n]} for n, want in bo.LIBS.items()]
    bdb = load("build-dropbear")
    out.append({"name": bdb.DROPBEAR["tarball"], "kind": "sha256", "pin": bdb.DROPBEAR["tarball_sha256"],
                "origins": [bdb.DROPBEAR["url"]]})
    recipe = "scripts-dnsmasq-" + bd.DNSMASQ["recipe_commit"][:7]
    out.append({"name": recipe, "kind": "sha256", "pin": bd.DNSMASQ["recipe_sha256"],
                "origins": [bd.DNSMASQ["recipe_url"]], "recipe": True})
    have = {e["name"] for e in out}
    out += [e for e in easymesh_entries() if e["name"] not in have]
    return out


def recipe_sources(text):
    """The (url, sha256) pairs of a tch-static recipe's dnsmasq_sources block."""
    m = re.search(r'^dnsmasq_sources="\n(.*?)^"', text, re.M | re.S)
    if not m:
        raise SystemExit("recipe: no dnsmasq_sources block")
    return [tuple(line.split()) for line in m.group(1).splitlines() if line.strip()]


def decompress(name, data):
    if name.endswith(".gz"):
        return gzip.decompress(data)
    if name.endswith(".xz"):
        return lzma.decompress(data)
    return data


def verify(entry, name, data):
    """None when DATA (the bytes of file NAME) matches ENTRY's pin, else the reason."""
    kind, pin = entry["kind"], entry["pin"]
    if kind == "none":
        return None if data else "empty"
    if kind == "sha256":
        got = sha256_bytes(data)
        return None if got == pin else f"sha256 {got[:12]} != {pin[:12]}"
    try:
        tar = decompress(name, data)
    except (OSError, lzma.LZMAError, EOFError) as e:
        return f"not a compressed archive ({e})"
    if kind == "tar":
        got = sha256_bytes(tar)
        return None if got == pin else f"tar sha256 {got[:12]} != {pin[:12]}"
    bk = load("build-kmod")
    with tempfile.TemporaryDirectory() as tmp:
        with tarfile.open(fileobj=io.BytesIO(tar)) as tf:
            members = tf.getmembers()
            if any(m.name.startswith("/") or ".." in Path(m.name).parts for m in members):
                return "unsafe member path"
            tops = {Path(m.name).parts[0] for m in members if Path(m.name).parts and m.name != "pax_global_header"}
            if tops != {entry["top"]}:
                return f"top directory {sorted(tops)[:2]} != {entry['top']}"
            tf.extractall(tmp, members=[m for m in members if m.isfile() or m.isdir() or m.issym()],
                          filter="tar" if hasattr(tarfile, "tar_filter") else None)
        got = bk.tree_digest(Path(tmp) / entry["top"])
        return None if got == pin else f"tree {got[:12]} != {pin[:12]}"


def get(url, post=None):
    req = urllib.request.Request(url, data=post, headers={"User-Agent": AGENT})
    with urllib.request.urlopen(req, timeout=300) as r:
        return r.read()


def candidates(entry, swh=True):
    """(file name, url, source label) in the order they are tried."""
    out = [(entry["name"], u, "origin") for u in entry["origins"]]
    if "alt" in entry:
        out += [(entry["alt"]["name"], u, "origin") for u in entry["alt"]["origins"]]
    if swh and entry["kind"] == "sha256":   # (a git entry has no Software Heritage candidate)
        out.append((entry["name"], f"{SWH}/api/1/content/sha256:{entry['pin']}/raw/", "software heritage"))
    return out


def git_has(repo, commit):
    import subprocess
    return (repo.is_dir() and subprocess.run(["git", "-C", str(repo), "cat-file", "-e", commit + "^{commit}"],
                                             capture_output=True).returncode == 0)


def fetch_git(entry, dl, log=print):
    """Clone (no checkout) into DL/git/NAME from the first origin that has the pinned commit."""
    import subprocess
    dest = dl / entry["name"]
    if git_has(dest, entry["pin"]):
        log(f"ok      {entry['name']} (present)")
        return dest
    for url in entry["origins"]:
        tmp = dest.with_name(dest.name + ".part")
        shutil.rmtree(tmp, ignore_errors=True)
        tmp.parent.mkdir(parents=True, exist_ok=True)
        r = subprocess.run(["git", "clone", "--quiet", "--no-checkout", url, str(tmp)], capture_output=True, text=True)
        if r.returncode == 0 and not git_has(tmp, entry["pin"]):   # a shallow history or a branch without it
            subprocess.run(["git", "-C", str(tmp), "fetch", "--quiet", "origin", entry["pin"]], capture_output=True)
        if r.returncode or not git_has(tmp, entry["pin"]):
            log(f"miss    {entry['name']} from origin {url}: " + (r.stderr.strip().splitlines() or ["no such commit"])[-1])
            shutil.rmtree(tmp, ignore_errors=True)
            continue
        shutil.rmtree(dest, ignore_errors=True)
        os.replace(tmp, dest)
        log(f"fetched {entry['name']} from origin {url}")
        return dest
    log(f"FAILED  {entry['name']}: no origin has commit {entry['pin']}")
    return None


def bundle_name(entry):
    return entry["name"].removesuffix(".tar.gz") + ".swh.tar.gz"


def bundle_ok(entry, path):
    bk = load("build-kmod")
    try:
        return path.is_file() and bk.git_tree_id(path, "swh:1:dir:" + entry["swh_dir"]) == entry["swh_dir"]
    except (bk.BuildError, tarfile.TarError, OSError, EOFError):
        return False


def fetch_bundle(entry, dl, wait_min, log=print, pause=30):
    """The directory entry["swh_dir"] as a tarball from Software Heritage's vault, or None."""
    dest = dl / bundle_name(entry)
    url = f"{SWH}/api/1/vault/flat/swh:1:dir:{entry['swh_dir']}/"
    log(f"asking  {dest.name} from the software heritage vault {url}")
    end = time.time() + wait_min * 60
    try:
        st = json.loads(get(url, b""))
        while st["status"] not in ("done", "failed") and time.time() < end:
            time.sleep(pause)
            st = json.loads(get(url))
        if st["status"] != "done":
            log(f"miss    {dest.name}: the vault says {st['status']} ({st.get('progress_message')}); try again later")
            return None
        tmp = dest.with_name(dest.name + ".part")
        with open(tmp, "wb") as f:
            f.write(get(url + "raw/"))
    except Exception as e:  # network errors, HTTP errors, an unexpected answer
        log(f"miss    {dest.name} from the software heritage vault: {e}")
        return None
    if not bundle_ok(entry, tmp):
        log(f"refused {dest.name}: not the pinned git tree")
        tmp.unlink()
        return None
    os.replace(tmp, dest)
    log(f"fetched {dest.name} from the software heritage vault")
    return dest


def present(entry, dl):
    """The file in DL that satisfies ENTRY, or None."""
    if entry["kind"] == "git":
        return dl / entry["name"] if git_has(dl / entry["name"], entry["pin"]) else None
    if "swh_dir" in entry and bundle_ok(entry, dl / bundle_name(entry)):
        return dl / bundle_name(entry)
    names = [entry["name"]] + ([entry["alt"]["name"]] if "alt" in entry else [])
    for n in names:
        p = dl / n
        if p.is_file() and verify(entry, n, p.read_bytes()) is None:
            return p
    return None


def fetch_one(entry, dl, swh=True, log=print, wait_min=120, pause=30):
    if entry["kind"] == "git":
        return fetch_git(entry, dl, log)
    have = present(entry, dl)
    if have:
        log(f"ok      {have.name} (present)")
        return have
    for name, url, label in candidates(entry, swh):
        try:
            data = get(url)
        except Exception as e:  # network errors, HTTP errors: try the next origin
            log(f"miss    {name} from {label} {url}: {e}")
            continue
        why = verify(entry, name, data)
        if why:
            log(f"refused {name} from {label} {url}: {why}")
            continue
        tmp = dl / (name + ".part")
        tmp.write_bytes(data)
        os.replace(tmp, dl / name)
        log(f"fetched {name} from {label} {url}")
        return dl / name
    if swh and "swh_dir" in entry:
        got = fetch_bundle(entry, dl, wait_min, log, pause)
        if got:
            return got
    log(f"FAILED  {entry['name']}: no origin gave the pinned content")
    return None


def all_entries(dl, swh=True, log=print, fetch=True):
    """entries() plus the recipe's own sources (the recipe is fetched or read first)."""
    out = []
    for e in entries():
        out.append(e)
        if e.get("recipe"):
            p = fetch_one(e, dl, swh, log) if fetch else present(e, dl)
            if p is None:
                raise SystemExit(f"recipe {e['name']} unavailable; its sources can't be listed")
            for url, want in recipe_sources(p.read_text()):
                out.append({"name": url.rsplit("/", 1)[1], "kind": "sha256", "pin": want, "origins": [url]})
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=["list", "fetch", "check"])
    ap.add_argument("names", nargs="*")
    ap.add_argument("--dl", type=Path)
    ap.add_argument("--no-swh", action="store_true")
    ap.add_argument("--swh-wait", type=int, default=120, metavar="MINUTES")
    a = ap.parse_intermixed_args()
    if a.cmd == "list":
        for e in entries():
            print(f"{e['name']}\t{e['kind']}\t{(e['pin'] or '-')[:16]}")
            for name, url, label in candidates(e, not a.no_swh):
                print(f"\t{label}: {url}" + (f" (as {name})" if name != e["name"] else ""))
            if "swh_dir" in e and not a.no_swh:
                print(f"\tsoftware heritage vault: swh:1:dir:{e['swh_dir']} (as {bundle_name(e)})")
        print("(plus the six sources the dnsmasq recipe lists, sha256-pinned, with the same fallback)")
        return 0
    if not a.dl:
        ap.error("--dl is required")
    a.dl.mkdir(parents=True, exist_ok=True)
    want = set(a.names)
    bad = 0
    for e in all_entries(a.dl, not a.no_swh, fetch=a.cmd == "fetch"):
        if want and e["name"] not in want and not e.get("recipe"):
            continue
        if a.cmd == "fetch":
            bad += fetch_one(e, a.dl, not a.no_swh, wait_min=a.swh_wait) is None
        else:
            p = present(e, a.dl)
            print(f"{'ok' if p else 'MISSING'}\t{e['name']}")
            bad += p is None
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
