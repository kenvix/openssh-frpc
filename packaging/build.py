"""Build a native Debian or Ubuntu package from a staged MoeNetSSH installation."""
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

stage, tag = Path(sys.argv[1]).resolve(), sys.argv[2]
if not re.fullmatch(r"v[0-9]+\.[0-9]+p[0-9]+-moenet\.[0-9]+", tag):
    raise SystemExit("Expected vX.YpZ-moenet.N")
arch = subprocess.check_output(["dpkg", "--print-architecture"], text=True).strip()
os_info = dict(line.split("=", 1) for line in Path("/etc/os-release").read_text().splitlines()
               if "=" in line and not line.startswith("#"))
dist = os_info["ID"].strip('"')
release = os_info["VERSION_ID"].strip('"')
version = tag[1:] + "+" + dist + release
here = Path(__file__).resolve().parent
build = Path("moenetssh-deb").resolve()
build.mkdir()
meta = build / "DEBIAN"
meta.mkdir()
prefix = build / "opt/moenetssh"
shutil.copytree(stage / "opt/moenetssh", prefix, symlinks=True)
units = build / "usr/lib/systemd/system"
units.mkdir(parents=True)
for unit in ("moenetssh-direct.service", "moenetssh.service"):
    shutil.copyfile(here / unit, units / unit)
doc = build / "usr/share/doc/moenetssh"
doc.mkdir(parents=True)
shutil.copyfile(stage / "LICENCE", doc / "copyright")
shutil.copyfile(here.parent / "FRPX.md", doc / "FRPX.md")
examples = doc / "examples"
shutil.copytree(stage / "etc/moenetssh", examples)
if any(examples.glob("*_key")):
    raise SystemExit("Unexpected host key in build tree")
for name in ("sshd", "sshd-auth", "sshd-session", "sftp-server"):
    binary = prefix / ("sbin" if name == "sshd" else "libexec") / name
    if not os.access(binary, os.X_OK):
        raise SystemExit(f"Missing {name}")
control = """Source: moenetssh
Section: net
Priority: optional
Maintainer: MoeNetSSH Maintainers <kenvix@users.noreply.github.com>

Package: moenetssh
Architecture: any
Description: SSH client and server with authenticated FrpX integration
"""
work = Path("moenetssh-deb-work").resolve()
(work / "debian").mkdir(parents=True)
(work / "debian/control").write_text(control)
binaries = []
for directory in ("sbin", "bin", "libexec"):
    for binary in sorted((prefix / directory).iterdir()):
        if binary.is_file() and not binary.is_symlink():
            with binary.open("rb") as stream:
                if stream.read(4) == b"\x7fELF":
                    binaries.append("-e" + str(binary))
fields = subprocess.check_output(["dpkg-shlibdeps", "-O", *binaries], cwd=work, text=True)
depends = next(line.split("=", 1)[1] for line in fields.splitlines()
               if line.startswith("shlibs:Depends="))
(meta / "control").write_text(f"""Package: moenetssh
Version: {version}
Architecture: {arch}
Section: net
Priority: optional
Maintainer: MoeNetSSH Maintainers <kenvix@users.noreply.github.com>
Homepage: https://github.com/kenvix/openssh-frpc
Depends: openssh-server, openssh-sftp-server, init-system-helpers, {depends}
Description: SSH client and server with authenticated FrpX integration
 Includes the direct listener and an optional FrpX-aware listener.
 Both use administrator-managed configuration in /etc/moenetssh.
""")
for name in ("postinst", "prerm", "postrm"):
    shutil.copyfile(here / name, meta / name)
    (meta / name).chmod(0o755)
out = Path(f"moenetssh_{version}_{arch}.deb")
subprocess.run(["dpkg-deb", "--root-owner-group", "--build", build, out], check=True)
subprocess.run(["dpkg-deb", "--info", out], check=True)
