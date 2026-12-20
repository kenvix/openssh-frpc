ARG DIST
FROM ${DIST}
ENV DEBIAN_FRONTEND=noninteractive
RUN ["apt-get", "update", "-q"]
RUN ["apt-get", "install", "-y", "--no-install-recommends", "build-essential", "dpkg-dev", "python3", "autoconf", "automake", "pkg-config", "libssl-dev", "zlib1g-dev", "libpam0g-dev", "libkrb5-dev", "libfido2-dev", "libselinux1-dev", "libaudit-dev", "libedit-dev", "libldns-dev", "libcrypt-dev"]
