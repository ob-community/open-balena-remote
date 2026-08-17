FROM debian:bullseye AS build

# Build ttyd from source
RUN apt-get update && apt-get install -y build-essential cmake git libjson-c-dev libwebsockets-dev && \
  git clone --quiet https://github.com/tsl0922/ttyd.git && \
  mkdir -p ttyd/build && \
  cd ttyd/build && \
  cmake .. && \
  make && \
  make install

FROM debian:bullseye

ARG DEBIAN_FRONTEND=noninteractive

# Node.js 20 LTS via NodeSource (new repo format). The old setup_17.x pipe-to-bash
# script is deprecated and its baked-in keyring no longer matches NodeSource's
# rotated signing key (NO_PUBKEY 1655A0AB68576280) which broke apt-get update;
# Node 17 is EOL anyway.
RUN apt-get update && apt-get install -y curl gnupg && \
  curl -fsSL https://deb.nodesource.com/gpgkey/nodesource-repo.gpg.key | gpg --dearmor -o /usr/share/keyrings/nodesource.gpg && \
  echo "deb [signed-by=/usr/share/keyrings/nodesource.gpg] https://deb.nodesource.com/node_20.x nodistro main" > /etc/apt/sources.list.d/nodesource.list && \
  apt-get update

# Install dependencies
RUN apt-get update && apt-get install -y \
  nano \
  unzip \
  git \
  netbase \
  nodejs \
  libjson-c-dev \
  libwebsockets-dev \
  net-tools \
  procps \
  cron \
  python3 \
  python3-venv \
  python3-setuptools \
  python3-numpy \
  libaugeas0 && \
  rm -rf /var/lib/apt/lists/*

# Install balena-cli
ENV BALENA_CLI_VERSION=15.2.3
RUN curl -sSL https://github.com/balena-io/balena-cli/releases/download/v$BALENA_CLI_VERSION/balena-cli-v$BALENA_CLI_VERSION-linux-x64-standalone.zip > balena-cli.zip && \
  unzip balena-cli.zip && \
  mv balena-cli/* /usr/bin && \
  rm -rf balena-cli.zip balena-cli

# Install websockify from PyPI. The old git-clone + `python3 setup.py install`
# easy-installs numpy/cffi from source and needs a C compiler this stage doesn't
# have (upstream rot: worked when PyPI still served compatible prebuilt eggs).
# The app only invokes the console script /usr/local/bin/websockify.
RUN apt-get update && apt-get install -y python3-pip && \
  pip3 install --no-cache-dir websockify

# Install novnc
RUN mkdir -p /usr/share/novnc_root/novnc && \
  git clone --quiet https://github.com/novnc/noVNC /usr/share/novnc_root/novnc && \
  cd /usr/share/novnc_root/novnc && \
  npm install --silent && \
  sed -i 's/color:yellow;/color:yellow; display: none; /g' /usr/share/novnc_root/novnc/app/styles/base.css && \
  sed -i '/icons\/novnc/d' /usr/share/novnc_root/novnc/vnc.html && \
  sed -i 's/<title>noVNC/<title>Open Balena Remote VNC/g' /usr/share/novnc_root/novnc/vnc.html && \
  sed -i 's/PAGE_TITLE = "noVNC"/PAGE_TITLE = "Open Balena Remote VNC"/g' /usr/share/novnc_root/novnc/app/ui.js && \
  sed -i '/e.detail.name +/d' /usr/share/novnc_root/novnc/app/ui.js

WORKDIR /usr/src/app

# Install ttyd
COPY --from=build /usr/local/bin/ttyd /usr/local/bin
COPY --from=build /usr/local/share/man/man1/ttyd.1 /usr/local/share/man/man1

COPY open-balena-remote.js ./
COPY package.json package-lock.json ./
COPY html ./html
COPY views ./views

# reproducible install from the committed lockfile (no semver drift at build time)
RUN npm ci --omit=dev --silent && npm cache clean --force

COPY scripts ./scripts

RUN chmod +x scripts/*
COPY start.sh ./

# dedicated unprivileged user (debian has no 'node' user)
RUN useradd --system --create-home --uid 1000 appuser && chown -R appuser:appuser /usr/src/app

# drop privileges: nothing here needs root (session dirs live in /tmp, CLI state
# is redirected via BALENARC_DATA_DIRECTORY, all ports >1024)
USER appuser
ENV NODE_ENV=production

CMD ["bash", "start.sh"]
