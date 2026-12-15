# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 JohnsterID
"""Shared harness for offline package tests that run the maintainer scripts (dnsmasq-upgrade, libopenssl1.1-upgrade,
lag).

A writable copy of a stock root filesystem is the root (/) of a bubblewrap sandbox, so the firmware's own /bin/opkg
and BusyBox ash (ARM, qemu-arm through the host binfmt handler with the F flag) install, upgrade and remove a package
as on the router: maintainer scripts run with IPKG_INSTROOT unset against /etc, /usr, ... of the copy. Commands that
would touch the running system (mount, umount, service restarts) are replaced by stubs on PATH or by the scripts'
environment overrides. Offline-root mode (opkg -o with IPKG_INSTROOT set, as an image build) runs over another copy.
No network and no host path outside the work directory.
"""
import atexit, hashlib, io, os, shutil, signal, stat, subprocess, tarfile, tempfile

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
IPKG_BUILD = os.path.join(REPO, "scripts", "ipkg-build.py")
# paths that change by themselves or are opkg's own bookkeeping
SKIP = ("usr/lib/opkg/", "tmp/", "var/", "overlay/", "proc/", "dev/", "sys/")
OPKG_CONF = "dest root /\nlists_dir ext /tmp/w/lists\noption overlay_root /overlay\narch all 1\narch noarch 1\narch arm_cortex-a9 10\n"


def _own_tmpdir():
    """Put every temporary directory of this process under one, and remove it at exit (PKGROOT_KEEP=1 keeps it)."""
    base, pid = tempfile.mkdtemp(prefix="pr-"), os.getpid()
    tempfile.tempdir = base

    def clean():
        if os.getpid() != pid:
            return
        if os.environ.get("PKGROOT_KEEP"):
            print("kept " + base)
            return
        subprocess.run(["chmod", "-R", "u+rwX", base], capture_output=True)
        shutil.rmtree(base, ignore_errors=True)
    atexit.register(clean)

    def stopped(*_):        # clean up, then end for real: unittest would swallow a SystemExit and go on
        clean()
        signal.signal(signal.SIGTERM, signal.SIG_DFL)
        os.kill(os.getpid(), signal.SIGTERM)
    signal.signal(signal.SIGTERM, stopped)


_own_tmpdir()


def licence_names(name):
    """The licence files scripts/licence-notices.py puts under /usr/share/licenses/NAME/."""
    import importlib.util
    spec = importlib.util.spec_from_file_location("licence_notices", os.path.join(REPO, "scripts", "licence-notices.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.expected_names(name)


def licence_members(name):
    """ipk members of NAME's licence files, with their mode."""
    return {f"./usr/share/licenses/{name}/{n}": 0o644 for n in licence_names(name)}


def licence_paths(name):
    """Root paths an install of NAME adds for its licence files (the directories included)."""
    return {"usr/share/licenses", f"usr/share/licenses/{name}"} | {f"usr/share/licenses/{name}/{n}"
                                                                    for n in licence_names(name)}


def sha(path):
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


def build_ipk(pkgdir, outdir, version=None):
    """Pack PKGDIR twice with ipkg-build.py (SOURCE_DATE_EPOCH from the control file) and require equal bytes;
    with VERSION, pack a copy with that Version. Returns the ipk path."""
    if version:
        tmp = os.path.join(outdir, "src-" + version)
        shutil.copytree(pkgdir, tmp, symlinks=True)
        ctl = os.path.join(tmp, "control")
        text = open(ctl).read()
        old = [l for l in text.splitlines() if l.startswith("Version: ")][0]
        open(ctl, "w").write(text.replace(old, "Version: " + version))
        pkgdir = tmp
    epoch = [l.split(": ", 1)[1] for l in open(os.path.join(pkgdir, "control")).read().splitlines()
             if l.startswith("SourceDateEpoch: ")][0]
    env = dict(os.environ, SOURCE_DATE_EPOCH=epoch)
    paths = []
    for sub in ("a", "b"):
        out = subprocess.run(["python3", IPKG_BUILD, pkgdir, os.path.join(outdir, sub)], capture_output=True,
                             text=True, env=env)
        if out.returncode:
            raise RuntimeError(out.stdout + out.stderr)
        paths.append(out.stdout.split()[-1])
    if open(paths[0], "rb").read() != open(paths[1], "rb").read():
        raise RuntimeError("not reproducible: " + paths[0])
    return paths[0]


def ipk_members(ipk):
    """{name: TarInfo} of data.tar.gz, the control file text and the control member names."""
    outer = tarfile.open(ipk, "r:gz")
    data = tarfile.open(fileobj=io.BytesIO(outer.extractfile("./data.tar.gz").read()), mode="r:gz")
    ctl = tarfile.open(fileobj=io.BytesIO(outer.extractfile("./control.tar.gz").read()), mode="r:gz")
    return ({m.name: m for m in data.getmembers()}, ctl.extractfile("./control").read().decode(),
            sorted(m.name for m in ctl.getmembers()))


class Root:
    """A writable stock root in a temporary directory; /tmp/w inside is WORK (ipks, stubs, fixtures)."""

    def __init__(self, rootfs, status_edit=None):
        self.base = tempfile.mkdtemp(prefix="pkgroot-")
        self.root = os.path.join(self.base, "root")
        self.work = os.path.join(self.base, "w")
        os.makedirs(self.work)
        shutil.copytree(rootfs, self.root, symlinks=True)
        os.makedirs(os.path.join(self.root, "tmp"), exist_ok=True)
        if status_edit:
            p = self.path("usr/lib/opkg/status")
            text = status_edit(open(p).read())   # read before the open for writing truncates the file
            open(p, "w").write(text)
        self.env = {}

    def put(self, src, name=None):
        dst = os.path.join(self.work, name or os.path.basename(src))
        shutil.copy2(src, dst)
        return "/tmp/w/" + (name or os.path.basename(src))

    def path(self, rel):
        return os.path.join(self.root, rel.lstrip("/"))

    def write(self, rel, text, mode=None):
        p = os.path.join(self.work, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        open(p, "w").write(text)
        if mode:
            os.chmod(p, mode)
        return "/tmp/w/" + rel

    def sh(self, script, env=None, timeout=300, extra=()):
        """Run SCRIPT with the stock /bin/sh inside the root (self.env, then ENV); returns (rc, combined output).
        EXTRA: more bwrap arguments after the standard ones (e.g. --tmpfs /sys --dir /sys/class/net/br-lan/bridge)."""
        cmd = ["bwrap", "--unshare-all", "--uid", "0", "--gid", "0", "--die-with-parent", "--new-session",
               "--bind", self.root, "/", "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
               "--bind", self.work, "/tmp/w", "--clearenv", "--setenv", "PATH", "/usr/sbin:/usr/bin:/sbin:/bin"]
        cmd += list(extra)
        for k, v in dict(self.env, **(env or {})).items():
            cmd += ["--setenv", k, v]
        cmd += ["--", "/bin/sh", "-c", "mkdir -p /var/lock /var/run; " + script]
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout + p.stderr

    def opkg(self, args, env=None):
        return self.sh("/bin/opkg " + args, env=env)

    def offline_opkg(self, rootfs, args):
        """opkg -o over the copy, as an image build: the sandbox root is the read-only stock rootfs, the copy is
        /tmp/w/off, and IPKG_INSTROOT points at it."""
        off = os.path.join(self.work, "off")
        if not os.path.exists(off):
            os.rename(self.root, off)
            os.makedirs(self.root)
        open(os.path.join(self.work, "o.conf"), "w").write(OPKG_CONF)
        os.makedirs(os.path.join(off, "tmp/lock"), exist_ok=True)
        cmd = ["bwrap", "--unshare-all", "--uid", "0", "--gid", "0", "--die-with-parent", "--new-session",
               "--ro-bind", rootfs, "/", "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
               "--bind", self.work, "/tmp/w", "--clearenv", "--setenv", "PATH", "/usr/sbin:/usr/bin:/sbin:/bin",
               "--setenv", "IPKG_INSTROOT", "/tmp/w/off", "--", "/bin/opkg", "-f", "/tmp/w/o.conf",
               "-o", "/tmp/w/off"] + args.split()
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
        return p.returncode, p.stdout + p.stderr

    def snapshot(self, top=None):
        """{relpath: (kind, mode, sha256 or link target)} without opkg's database and the tmpfs paths."""
        top = top or self.root
        snap = {}
        for d, dirs, files in os.walk(top):
            rel_d = os.path.relpath(d, top)
            for n in dirs + files:
                p = os.path.join(d, n)
                rel = os.path.normpath(os.path.join(rel_d, n))
                if (rel + "/").startswith(SKIP) or rel.startswith(SKIP):
                    continue
                st = os.lstat(p)
                if stat.S_ISLNK(st.st_mode):
                    snap[rel] = ("l", 0o777, os.readlink(p))
                elif stat.S_ISDIR(st.st_mode):
                    snap[rel] = ("d", stat.S_IMODE(st.st_mode), None)
                else:
                    snap[rel] = ("f", stat.S_IMODE(st.st_mode), sha(p))
            dirs[:] = [x for x in dirs if not os.path.islink(os.path.join(d, x))]
        return snap

    def close(self):
        subprocess.run(["chmod", "-R", "u+rwX", self.base], capture_output=True)
        shutil.rmtree(self.base, ignore_errors=True)


def diff(a, b):
    """Changes from snapshot A to snapshot B: {path: (before, after)}."""
    return {k: (a.get(k), b.get(k)) for k in sorted(set(a) | set(b)) if a.get(k) != b.get(k)}


def kernel_version(status):
    import re
    m = re.search(r"^Package: kernel\nVersion: (\S+)", status, re.M)
    return m.group(1) if m else None


class Report:
    def __init__(self, name):
        self.name, self.results = name, []

    def check(self, label, ok, detail=""):
        self.results.append((bool(ok), label, detail))
        print("%s %s%s" % ("ok  " if ok else "FAIL", label, (": " + detail[-1500:]) if detail and not ok else ""))
        return ok

    def done(self):
        fails = sum(1 for r in self.results if not r[0])
        print("%s: %d/%d passed" % (self.name, len(self.results) - fails, len(self.results)))
        return 1 if fails else 0
