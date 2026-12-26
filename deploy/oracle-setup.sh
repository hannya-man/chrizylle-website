#!/usr/bin/env bash
# Run on a fresh Oracle Cloud Ubuntu VM as root (or with sudo).
# Sets up Node, Caddy (auto HTTPS), clones the repo, installs deps, starts the service.
set -e

APP_DIR=/opt/angel-inlace
REPO=https://github.com/hannya-man/chrizylle-website.git

# 1) System packages
apt-get update
apt-get install -y curl git

# 2) Node 20
curl -fsSL https://deb.nodesource.com/setup_20.x | bash -
apt-get install -y nodejs

# 3) Caddy (auto HTTPS)
apt-get install -y debian-keyring debian-archive-keyring apt-transport-https
curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' | gpg --dearmor -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg
curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt' | tee /etc/apt/sources.list.d/caddy-stable.list
apt-get update
apt-get install -y caddy

# 4) App
rm -rf "$APP_DIR"
git clone "$REPO" "$APP_DIR"
cd "$APP_DIR/server" && npm install

# 5) Service
cp "$APP_DIR/deploy/angel-inlace.service" /etc/systemd/system/angel-inlace.service
systemctl daemon-reload
systemctl enable --now angel-inlace

# 6) Caddy config
cp "$APP_DIR/deploy/Caddyfile" /etc/caddy/Caddyfile
# Replace example.com with your domain before running caddy:
echo "Edit /etc/caddy/Caddyfile to set your domain, then: systemctl reload caddy"
systemctl enable --now caddy

echo "Done. Set SITE_ORIGIN env in /etc/systemd/system/angel-inlace.service.d/override.conf if needed."