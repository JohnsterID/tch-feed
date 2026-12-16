#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 JohnsterID
"""Offline test of scripts/fetch-sources.py with a local HTTP server standing in for the origins and for Software
Heritage: the origin order, the fallback after a failed or wrong download, the three pin kinds (sha256, tar, tree),
an unsafe archive member, `present`, and that every real entry has a pin and an https origin. Nothing outside a
temporary directory is written and no network is used.
"""
import functools, gzip, hashlib, http.server, importlib.util, io, json, os, sys, tarfile, tempfile, threading
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
fails = 0


def check(name, ok, detail=""):
    global fails
    print(f"{'PASS' if ok else 'FAIL'} {name}{': ' + detail if detail and not ok else ''}")
    fails += not ok


def targz(top, files, extra=None):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for rel, data in files.items():
            ti = tarfile.TarInfo(f"{top}/{rel}")
            ti.size, ti.mode, ti.mtime = len(data), 0o644, 0
            tf.addfile(ti, io.BytesIO(data))
        if extra:
            ti = tarfile.TarInfo(extra)
            ti.size = 1
            tf.addfile(ti, io.BytesIO(b"x"))
    return buf.getvalue(), gzip.compress(buf.getvalue(), mtime=0)


def main():
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        www, dl = tmp / "www", tmp / "dl"
        www.mkdir()
        dl.mkdir()
        class Quiet(http.server.SimpleHTTPRequestHandler):
            def log_message(self, *args):
                pass
        handler = functools.partial(Quiet, directory=str(www))
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        base = f"http://127.0.0.1:{srv.server_port}"
        os.environ["TCH_FEED_SWH_URL"] = base + "/swh"
        spec = importlib.util.spec_from_file_location("fs", REPO / "scripts/fetch-sources.py")
        fs = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(fs)
        logs = []
        log = logs.append

        # sha256: the first origin is missing, the second serves wrong bytes, Software Heritage has the pinned ones
        good = b"pinned bytes\n"
        pin = hashlib.sha256(good).hexdigest()
        (www / "wrong").write_bytes(b"other bytes\n")
        (www / f"swh/api/1/content/sha256:{pin}/raw").mkdir(parents=True)
        (www / f"swh/api/1/content/sha256:{pin}/raw/index.html").write_bytes(good)
        e = {"name": "a.txt", "kind": "sha256", "pin": pin, "origins": [base + "/missing", base + "/wrong"]}
        p = fs.fetch_one(e, dl, True, log)
        check("sha256 falls back to Software Heritage", p is not None and p.read_bytes() == good, "\n".join(logs))
        check("sha256 wrong bytes refused", any(l.startswith("refused a.txt") for l in logs))
        check("sha256 present afterwards", fs.present(e, dl) is not None)
        logs.clear()
        (dl / "b.txt").write_bytes(b"x")
        e2 = dict(e, name="b.txt")
        check("no Software Heritage with --no-swh", fs.fetch_one(e2, dl, False, log) is None)
        check("a wrong local file is not 'present'", fs.present(e2, dl) is None)

        # tar: the pin is the uncompressed tar's sha256, whatever the compression
        tar, tgz = targz("pkg-1", {"README": b"hello\n"})
        (www / "pkg.tar.gz").write_bytes(tgz)
        et = {"name": "pkg-1.tar.gz", "kind": "tar", "pin": hashlib.sha256(tar).hexdigest(),
              "origins": [base + "/missing", base + "/pkg.tar.gz"]}
        check("tar pin across compression", fs.fetch_one(et, dl, True, log) is not None)

        # tree: digest and top directory as build-kmod.py's tree_digest
        tree_dir = tmp / "t" / "src-2"
        tree_dir.mkdir(parents=True)
        (tree_dir / "f.c").write_bytes(b"int x;\n")
        digest = fs.load("build-kmod").tree_digest(tree_dir)
        _, good_tgz = targz("src-2", {"f.c": b"int x;\n"})
        _, other_top = targz("src-2-abcdef", {"f.c": b"int x;\n"})
        _, unsafe = targz("src-2", {"f.c": b"int x;\n"}, extra="../escape")
        (www / "other.tar.gz").write_bytes(other_top)
        (www / "unsafe.tar.gz").write_bytes(unsafe)
        (www / "good.tar.gz").write_bytes(good_tgz)
        logs.clear()
        er = {"name": "src-2.tar.gz", "kind": "tree", "pin": digest, "top": "src-2",
              "origins": [base + "/other.tar.gz", base + "/unsafe.tar.gz", base + "/good.tar.gz"]}
        check("tree pin after a wrong top directory and an unsafe member",
              fs.fetch_one(er, dl, True, log) is not None, "\n".join(logs))
        check("tree: wrong top refused", any("top directory" in l for l in logs))
        check("tree: unsafe member refused", any("unsafe member" in l for l in logs))
        check("no Software Heritage candidate for a tree pin", all(lbl == "origin" for _, _, lbl in fs.candidates(er)))

        # a directory bundle from Software Heritage's vault: asked for, waited for, checked by its git tree id
        import subprocess
        bk = fs.load("build-kmod")
        bdir = tmp / "bsp"
        (bdir / "kernel").mkdir(parents=True)
        (bdir / "kernel/x.sh").write_bytes(b"#!/bin/sh\n")
        (bdir / "kernel/x.sh").chmod(0o755)
        (bdir / "kernel.c").write_bytes(b"int y;\n")
        (bdir / "link").symlink_to("kernel.c")
        benv = dict(os.environ, GIT_DIR=str(tmp / "b.git"), GIT_WORK_TREE=str(bdir), GIT_CONFIG_GLOBAL="/dev/null")
        for cmd in (["init", "-q"], ["add", "."]):
            subprocess.run(["git"] + cmd, check=True, env=benv)
        tid = subprocess.run(["git", "write-tree"], check=True, env=benv, capture_output=True, text=True).stdout.strip()

        def bundle(top):
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode="w:gz") as tf:
                tf.add(bdir, arcname=top)
            return buf.getvalue()
        plain = tmp / "plain.tar.gz"
        plain.write_bytes(bundle("."))
        check("git_tree_id equals git write-tree", bk.git_tree_id(plain) == tid)
        # members that GNU tar would extract over the checked tree while the tree id stays the pinned one
        for what, kind, name in (("an unknown member type (GNU tar: a file)", b"Z", "./kernel.c"),
                                 ("a fifo", tarfile.FIFOTYPE, "./kernel.c"),
                                 ("a second ./kernel.c", tarfile.REGTYPE, "./kernel/../kernel.c"),
                                 ("a member below a symlink", tarfile.REGTYPE, "./link/x")):
            raw = io.BytesIO()
            with tarfile.open(fileobj=raw, mode="w:gz") as tf:
                tf.add(bdir, arcname=".")
                ti = tarfile.TarInfo(name)
                ti.type, ti.size = kind, 1 if kind != tarfile.FIFOTYPE else 0
                tf.addfile(ti, io.BytesIO(b"x") if ti.size else None)
            (tmp / "odd.tar.gz").write_bytes(raw.getvalue())
            try:
                bk.git_tree_id(tmp / "odd.tar.gz")
                refused = False
            except bk.BuildError:
                refused = True
            check(f"git_tree_id refuses {what}", refused)
        vault, asked = www / f"swh/api/1/vault/flat/swh:1:dir:{tid}", []
        (vault / "raw").mkdir(parents=True)
        (vault / "raw/index.html").write_bytes(bundle(f"swh:1:dir:{tid}"))
        answers = ["new", "pending", "done"]

        def status(self):
            asked.append(self.command)
            body = json.dumps({"status": answers[min(len(asked), 3) - 1]}).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        plain_get = Quiet.do_GET
        Quiet.do_POST = status
        Quiet.do_GET = lambda self: status(self) if self.path.endswith(f"{tid}/") else plain_get(self)
        eb = {"name": "bsp.tar.gz", "kind": "sha256", "pin": "0" * 64, "origins": [base + "/missing"], "swh_dir": tid}
        logs.clear()
        got = fs.fetch_one(eb, dl, True, log, 1, 0)
        check("a missing BSP comes from the vault", got == dl / "bsp.swh.tar.gz" and asked == ["POST", "GET", "GET"],
              str(asked) + "\n".join(logs))
        check("the bundle is 'present' and not asked for again", fs.fetch_one(eb, dl, True, log, 1, 0) == got and len(asked) == 3)
        bk.BSP = dict(bk.BSP, git_tree=tid)
        check("build-kmod accepts the bundle by its tree id", bk.bsp_top(got) == f"swh:1:dir:{tid}")
        got.unlink()
        (bdir / "kernel.c").write_bytes(b"int z;\n")
        (vault / "raw/index.html").write_bytes(bundle(f"swh:1:dir:{tid}"))
        check("a bundle with other content is refused", fs.fetch_one(eb, dl, True, log, 1, 0) is None
              and any("not the pinned git tree" in l for l in logs) and not list(dl.glob("bsp*")), "\n".join(logs))
        check("no vault with --no-swh", fs.fetch_one(eb, dl, False, log) is None)

        # the alternative file name (the upstream .tar.xz) satisfies the entry too
        ea = dict(et, name="pkg-1.tar.gz", origins=[base + "/missing"],
                  alt={"name": "pkg-1.tar", "origins": [base + "/raw.tar"]})
        (www / "raw.tar").write_bytes(tar)
        (dl / "pkg-1.tar.gz").unlink()
        check("alternative origin and name", fs.fetch_one(ea, dl, True, log) == dl / "pkg-1.tar")

        # git entries: the first origin that has the commit, cloned without a checkout into DL/git/NAME
        import subprocess
        genv = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid", GIT_COMMITTER_NAME="t",
                    GIT_COMMITTER_EMAIL="t@example.invalid", GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_SYSTEM="/dev/null")
        src = Path(tmp) / "src.git"
        src.mkdir()
        (src / "f").write_text("one\n")
        for cmd in (["init", "-q"], ["add", "."], ["commit", "-q", "-m", "one"]):
            subprocess.run(["git", "-C", str(src)] + cmd, check=True, env=genv)
        commit = subprocess.run(["git", "-C", str(src), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
        other = Path(tmp) / "other.git"
        other.mkdir()
        (other / "f").write_text("two\n")
        for cmd in (["init", "-q"], ["add", "."], ["commit", "-q", "-m", "two"]):
            subprocess.run(["git", "-C", str(other)] + cmd, check=True, env=genv)
        eg = {"name": "git/lib", "kind": "git", "pin": commit,
              "origins": [str(Path(tmp) / "absent.git"), str(other), str(src)]}
        lines = []
        got = fs.fetch_one(eg, dl, True, lines.append)
        check("git: a missing origin and one without the commit are skipped", got == dl / "git/lib"
              and sum(l.startswith("miss") for l in lines) == 2 and lines[-1].startswith("fetched"), str(lines))
        check("git: the clone has the commit and no checkout", fs.git_has(dl / "git/lib", commit)
              and not (dl / "git/lib/f").exists())
        check("git: present", fs.present(eg, dl) == dl / "git/lib")
        lines = []
        check("git: present again is not fetched", fs.fetch_one(eg, dl, True, lines.append) == dl / "git/lib"
              and lines[0].startswith("ok"), str(lines))
        lines = []
        bad = dict(eg, name="git/bad", pin="0" * 40, origins=[str(src)])
        check("git: no origin with the commit fails and leaves nothing", fs.fetch_one(bad, dl, True, lines.append) is None
              and not (dl / "git/bad").exists() and not (dl / "git/bad.part").exists(), str(lines))
        check("git: no Software Heritage candidate", [c[2] for c in fs.candidates(eg)] == ["origin"] * 3)

        # the real table: every entry pinned (except the signature and key) with https origins, GitHub first where set
        real = fs.entries()
        check("real entries load", len(real) >= 14, str(len(real)))
        check("real pins", all(x["pin"] or x["kind"] == "none" for x in real))
        check("real origins https", all(u.startswith("https://") for x in real for _, u, _ in fs.candidates(x)
                                         if not u.startswith(os.environ["TCH_FEED_SWH_URL"])))
        gh = [x["name"] for x in real if x["origins"][0].startswith("https://github.com/")]
        check("GitHub first for wireguard-linux-compat, wireguard-tools, musl-cross-make, usign, odhcpd, strongSwan (+ .sig), OpenSSL, libnl, uci and the kernel headers",
              sorted(gh) == sorted(["wireguard-linux-compat-1.0.20220627.tar.gz", "wireguard-tools-1.0.20260223.tar.gz",
                                    "musl-cross-make-227df8b99103f9c59f6570babf892978e293082f.tar.gz",
                                    "usign-c4c72b1b07945ee192361dc751291a7c98d6adcd.tar.gz",
                                    "odhcpd-6594c6b182a9065570316cf3a7a6a72a7afda150.tar.gz",
                                    "strongswan-6.2.0.tar.bz2", "strongswan-6.2.0.tar.bz2.sig",
                                    "openssl-1.1.1zj-jz1.tar.gz", "openssl-1.1.1zj-jz2.tar.gz",
                                    "openssl-1.1.1zj-jz3.tar.gz", "libnl-3.11.0.tar.gz", "git/uci",
                                    "linux-headers-4.19.88-1.tar.xz"]), str(gh))
        em = {x["name"]: x for x in real}
        check("the EasyMesh inputs: seven git commits and four archives, the OpenSSL releases once each",
              sum(x["kind"] == "git" for x in real) == 7
              and all(n in em for n in ("json-c-0.18.tar.gz", "libnl-3.11.0.tar.gz", "libubox-2020-02-27-7da66430.tar.xz",
                                        "ubus-2020-01-05-d35df8ad.tar.xz"))
              and [x["name"] for x in real].count("openssl-1.1.1zj-jz1.tar.gz") == 1
              and [x["name"] for x in real].count("openssl-1.1.1zj-jz3.tar.gz") == 1
              and em["git/uci"]["origins"][1] == "https://git.openwrt.org/project/uci.git"
              and all(len(x["pin"]) == 40 for x in real if x["kind"] == "git"))
        check("the wpa-supplicant-wl inputs: w1.fi's release tarball and the OpenSSL release it links",
              em["wpa_supplicant-2.11.tar.gz"]["origins"] == ["https://w1.fi/releases/wpa_supplicant-2.11.tar.gz"]
              and [x["name"] for x in real].count("openssl-1.1.1zj-jz2.tar.gz") == 1)
        recipe = next(x for x in real if x.get("recipe"))
        text = 'x\ndnsmasq_sources="\nhttps://h/a-1.tar.xz ' + "0" * 64 + '\nhttps://h/b.tar.bz2 ' + "1" * 64 + '\n"\n'
        check("recipe sources parsed", fs.recipe_sources(text) == [("https://h/a-1.tar.xz", "0" * 64),
                                                                  ("https://h/b.tar.bz2", "1" * 64)])
        check("recipe entry pinned", len(recipe["pin"]) == 64)
        srv.shutdown()
    print(f"{'OK' if not fails else 'FAILED'}: {fails} failure(s)")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
