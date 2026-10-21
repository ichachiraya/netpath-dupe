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
"$PREFIX/.venv/bin/pip" install --quiet --upgrade "$PREFIX"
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
systemctl daemon-reload

cat <<EOF

Installed. The service is NOT enabled or started. Next:

  sudoedit $CONF_DIR/pathprobe.env          # targets, interval, DB URL
  sudo systemctl enable --now pathprobe-scheduler
  systemctl status pathprobe-scheduler
  journalctl -u pathprobe-scheduler -f

After upgrading (re-running this script) on a running service:

  sudo systemctl restart pathprobe-scheduler
EOF
