#!/bin/sh
# Install pathprobe-scheduler as a systemd service. Run with sudo from
# a checkout:  sudo deploy/install.sh
#
# Idempotent: safe to re-run to upgrade. It never overwrites an
# existing /etc/pathprobe/pathprobe.env and never enables or starts
# the service; it prints the commands for that instead.
set -eu

PREFIX=/opt/pathprobe
CONF_DIR=/etc/pathprobe
UNIT=pathprobe-scheduler.service
SERVER_UNIT=pathprobe-server.service
DISCOVERY_UNIT=pathprobe-discovery.service
ASN_UNIT=pathprobe-asn-update.service
ASN_TIMER=pathprobe-asn-update.timer
USER_NAME=pathprobe
REPO_DIR=$(cd "$(dirname "$0")/.." && pwd)

if [ "$(id -u)" -ne 0 ]; then
    echo "error: run as root: sudo $0" >&2
    exit 1
fi
command -v python3 >/dev/null || { echo "error: python3 not found" >&2; exit 1; }
python3 -c 'import sys; sys.exit(sys.version_info < (3, 10))' \
    || { echo "error: Python >= 3.10 required" >&2; exit 1; }

echo "==> system user $USER_NAME"
if ! getent group "$USER_NAME" >/dev/null; then
    groupadd --system "$USER_NAME"
fi
if ! getent passwd "$USER_NAME" >/dev/null; then
    NOLOGIN=$(command -v nologin || echo /usr/sbin/nologin)
    useradd --system --gid "$USER_NAME" --home-dir /var/lib/pathprobe \
        --no-create-home --shell "$NOLOGIN" "$USER_NAME"
fi

# The working tree is copied as is, not a commit, so say what's in it.
# safe.directory: git refuses a repo owned by another user when run as
# root, and this script runs under sudo.
if command -v git >/dev/null && git -c safe.directory="$REPO_DIR" -C "$REPO_DIR" rev-parse --git-dir >/dev/null 2>&1; then
    rgit() { git -c safe.directory="$REPO_DIR" -C "$REPO_DIR" "$@"; }
    echo "==> source: $REPO_DIR at commit $(rgit rev-parse --short HEAD)"
    DIRTY=$(rgit status --porcelain)
    if [ -n "$DIRTY" ]; then
        echo "WARNING: the working tree has uncommitted changes or untracked files." >&2
        echo "WARNING: they are installed too (the working tree is copied, not the commit):" >&2
        echo "$DIRTY" | sed 's/^/    /' >&2
    fi
else
    echo "==> source: $REPO_DIR (not a git checkout, can't check for uncommitted changes)"
fi

echo "==> copy $REPO_DIR to $PREFIX"
if [ "$REPO_DIR" != "$PREFIX" ]; then
    mkdir -p "$PREFIX"
    if command -v rsync >/dev/null; then
        # --delete removes files dropped from the repo; excluded paths
        # (the venv in particular) are left alone.
        rsync -a --delete --chown=root:root \
            --exclude=/.git --exclude=/.venv --exclude=/data --exclude=/log \
            --exclude=__pycache__ --exclude=.pytest_cache --exclude='*.egg-info' \
            --exclude=build --exclude='*.db' \
            "$REPO_DIR/" "$PREFIX/"
    else
        (cd "$REPO_DIR" && tar -cf - \
            --exclude=./.git --exclude=./.venv --exclude=./data --exclude=./log \
            --exclude=__pycache__ --exclude=.pytest_cache --exclude='*.egg-info' \
            --exclude=build --exclude='*.db' .) \
            | (cd "$PREFIX" && tar -xf - --no-same-owner)
    fi
fi

echo "==> venv $PREFIX/.venv"
if [ ! -x "$PREFIX/.venv/bin/python" ]; then
    python3 -m venv "$PREFIX/.venv"
fi
"$PREFIX/.venv/bin/pip" install --quiet --upgrade pip
# Non-editable install, so the service runs code from site-packages.
# First pass installs/upgrades the dependencies. pip may skip our
# package when its version is unchanged (it usually is: 0.1.0), so the
# second pass force-reinstalls just pathprobe to always get the copied
# code.
# [server] adds the web UI (fastapi, uvicorn); the scheduler doesn't use it.
"$PREFIX/.venv/bin/pip" install --quiet --upgrade "$PREFIX[server]"
"$PREFIX/.venv/bin/pip" install --quiet --force-reinstall --no-deps "$PREFIX"
rm -rf "$PREFIX/build" "$PREFIX"/*.egg-info

echo "==> config $CONF_DIR"
install -d -m 750 -o root -g "$USER_NAME" "$CONF_DIR"
install -m 640 -o root -g "$USER_NAME" "$REPO_DIR/deploy/pathprobe.env.example" "$CONF_DIR/pathprobe.env.example"
if [ -e "$CONF_DIR/pathprobe.env" ]; then
    echo "    keeping existing $CONF_DIR/pathprobe.env"
else
    install -m 640 -o root -g "$USER_NAME" "$REPO_DIR/deploy/pathprobe.env.example" "$CONF_DIR/pathprobe.env"
    echo "    created $CONF_DIR/pathprobe.env from the example"
fi

echo "==> unit /etc/systemd/system/$UNIT"
install -m 644 -o root -g root "$REPO_DIR/deploy/$UNIT" "/etc/systemd/system/$UNIT"
install -m 644 -o root -g root "$REPO_DIR/deploy/$SERVER_UNIT" "/etc/systemd/system/$SERVER_UNIT"
install -m 644 -o root -g root "$REPO_DIR/deploy/$DISCOVERY_UNIT" "/etc/systemd/system/$DISCOVERY_UNIT"
install -m 644 -o root -g root "$REPO_DIR/deploy/$ASN_UNIT" "/etc/systemd/system/$ASN_UNIT"
install -m 644 -o root -g root "$REPO_DIR/deploy/$ASN_TIMER" "/etc/systemd/system/$ASN_TIMER"
systemctl daemon-reload

# An env file from before the web UI lacks its settings (this script
# never overwrites it), and the server unit can't start without them.
if ! grep -q '^PATHPROBE_SERVER_HOST=' "$CONF_DIR/pathprobe.env"; then
    echo "NOTE: $CONF_DIR/pathprobe.env has no PATHPROBE_SERVER_* settings yet."
    echo "      Copy them from $CONF_DIR/pathprobe.env.example before starting pathprobe-server."
fi

cat <<EOF

Installed. The service is NOT enabled or started. Next:

  sudoedit $CONF_DIR/pathprobe.env          # targets, interval, DB URL
  sudo systemctl enable --now pathprobe-scheduler
  systemctl status pathprobe-scheduler
  journalctl -u pathprobe-scheduler -f

Web UI (optional; read PATHPROBE_SERVER_* in the env file first):

  sudo systemctl enable --now pathprobe-server
  journalctl -u pathprobe-server -f

Group hops by network (ISP) in the UI (optional; downloads a public
IP-to-network table now, then weekly):

  sudo systemctl enable --now pathprobe-asn-update.timer
  sudo systemctl start pathprobe-asn-update     # first download right away

Full discovery (optional; runs "Discover" from the UI and Full-mode
targets daily):

  sudo systemctl enable --now pathprobe-discovery
  journalctl -u pathprobe-discovery -f

After upgrading (re-running this script) on a running service:

  sudo systemctl restart pathprobe-scheduler pathprobe-server
  sudo systemctl restart pathprobe-discovery   # if enabled
EOF
