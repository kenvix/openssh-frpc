"""Compile the selected release inside the target distribution."""
import shutil
import subprocess
import sys
from pathlib import Path

stage = Path.cwd() / "package"
options = [
    "--prefix=/opt/moenetssh", "--sysconfdir=/etc/moenetssh",
    "--with-privsep-path=/run/sshd", "--with-pam", "--with-libedit",
    "--with-ldns", "--enable-pkcs11", "--enable-security-key",
    "--with-security-key-builtin", "--with-security-key-standalone",
    "--with-zlib", "--with-hardening", "--with-kerberos5=/usr",
    "--with-selinux", "--with-audit=linux",
]
subprocess.run(["autoreconf"], check=True)
subprocess.run(["./configure", *options], check=True)
subprocess.run(["make", "-j3"], check=True)
subprocess.run(["make", "install-nokeys", f"DESTDIR={stage}"], check=True)
shutil.copy2("sk-libfido2.so", stage / "opt/moenetssh/libexec")
shutil.copy2("LICENCE", stage)
subprocess.run([sys.executable, Path(__file__).with_name("build.py"), stage, sys.argv[1]], check=True)
