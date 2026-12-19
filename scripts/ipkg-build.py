#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 JohnsterID
"""Build a reproducible OpenWrt-style .ipk from a package directory.

Layout of PKGDIR:
  control            the control file (Package, Version, Architecture, ... ; no Installed-Size: it is computed)
  root/              files installed under /  (modes are taken from the working tree)
  conffiles, preinst, postinst, prerm, postrm   optional control members
Usage: ipkg-build.py PKGDIR OUTDIR   (SOURCE_DATE_EPOCH sets every timestamp; default 0)
The .ipk is a gzip'd tar of ./debian-binary, ./control.tar.gz and ./data.tar.gz, owner root:root,
entries sorted, so the same inputs give the same bytes.
"""
import gzip, io, os, re, sys, tarfile

EPOCH = int(os.environ.get("SOURCE_DATE_EPOCH", "0"))


def tar_gz(entries):
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.GNU_FORMAT) as t:
        for info, data in entries:
            t.addfile(info, io.BytesIO(data) if data is not None else None)
    out = io.BytesIO()
    with gzip.GzipFile(fileobj=out, mode="wb", mtime=EPOCH, compresslevel=9) as g:
        g.write(raw.getvalue())
    return out.getvalue()


def info(name, mode, size=0, kind=tarfile.REGTYPE, link=""):
    i = tarfile.TarInfo(name)
    i.mode, i.size, i.type, i.linkname = mode, size, kind, link
    i.uid = i.gid = 0
    i.uname = i.gname = "root"
    i.mtime = EPOCH
    return i


def walk(root):
    entries, total = [info("./", 0o755, kind=tarfile.DIRTYPE)], 0
    for d, dirs, files in os.walk(root):
        dirs.sort()
        rel = os.path.relpath(d, root)
        for n in sorted(dirs):
            p = os.path.join(d, n)
            entries.append((info("./" + os.path.normpath(os.path.join(rel, n)) + "/", os.stat(p).st_mode & 0o7777,
                                 kind=tarfile.DIRTYPE), None))
        for n in sorted(files):
            p = os.path.join(d, n)
            name = "./" + os.path.normpath(os.path.join(rel, n))
            if os.path.islink(p):
                entries.append((info(name, 0o777, kind=tarfile.SYMTYPE, link=os.readlink(p)), None))
            else:
                data = open(p, "rb").read()
                total += len(data)
                entries.append((info(name, os.stat(p).st_mode & 0o7777, len(data)), data))
    entries[0] = (entries[0], None)
    return entries, total


def main(pkgdir, outdir):
    control = open(os.path.join(pkgdir, "control")).read().rstrip("\n") + "\n"
    fields = dict(l.split(": ", 1) for l in control.splitlines() if ": " in l and not l.startswith(" "))
    for f in ("Package", "Version", "Architecture"):
        if f not in fields:
            sys.exit(f"control lacks {f}")
        # the three make the file name: one plain component each (Version may carry an epoch)
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+~" + (":" if f == "Version" else "") + "-]*", fields[f]):
            sys.exit(f"control: {f} {fields[f]!r} is not a plain name")
    data_entries, size = walk(os.path.join(pkgdir, "root"))
    control += f"Installed-Size: {size}\n"
    centries = [(info("./", 0o755, kind=tarfile.DIRTYPE), None)]
    members = {"control": control.encode()}
    for m in ("conffiles", "preinst", "postinst", "prerm", "postrm"):
        p = os.path.join(pkgdir, m)
        if os.path.exists(p):
            members[m] = open(p, "rb").read()
    for m in sorted(members):
        mode = 0o755 if m.endswith(("inst", "rm")) else 0o644
        centries.append((info("./" + m, mode, len(members[m])), members[m]))
    outer = [(info("./debian-binary", 0o644, 4), b"2.0\n")]
    for n, blob in (("./control.tar.gz", tar_gz(centries)), ("./data.tar.gz", tar_gz(data_entries))):
        outer.append((info(n, 0o644, len(blob)), blob))
    name = f"{fields['Package']}_{fields['Version']}_{fields['Architecture']}.ipk"
    os.makedirs(outdir, exist_ok=True)
    with open(os.path.join(outdir, name), "wb") as f:
        f.write(tar_gz(outer))
    print(os.path.join(outdir, name))


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    main(sys.argv[1], sys.argv[2])
