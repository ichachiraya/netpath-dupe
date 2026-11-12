#!/bin/sh
# Download a fresh IP -> network (ASN) table for pathprobe-server's
# "group hops by network" view. Run weekly by pathprobe-asn-update.timer
# as user pathprobe; safe to run by hand too:
#
#   sudo -u pathprobe /opt/pathprobe/deploy/update-asn.sh
#
# Only a public file is fetched; no hop IP leaves this machine. The file
# is checked, then moved into place in one step, so pathprobe-server
# (which reloads it when it changes) never reads a half-written file.
set -eu

URL="${PATHPROBE_ASN_URL:-https://iptoasn.com/data/ip2asn-v4.tsv.gz}"
DEST="${PATHPROBE_ASN_FILE:-/var/lib/pathprobe/ip2asn-v4.tsv.gz}"
MIN_LINES=100000  # the real file has ~500k ranges; less means a broken download

tmp="$(mktemp "$(dirname "$DEST")/.ip2asn.XXXXXX")"
trap 'rm -f "$tmp"' EXIT

curl --fail --silent --show-error --location --max-time 300 --retry 3 -o "$tmp" "$URL"
gzip -t "$tmp"
lines="$(gzip -dc "$tmp" | wc -l)"
if [ "$lines" -lt "$MIN_LINES" ]; then
    echo "error: $URL has only $lines lines, keeping the old file" >&2
    exit 1
fi
chmod 640 "$tmp"
mv -f "$tmp" "$DEST"
trap - EXIT
echo "updated $DEST ($lines IP ranges)"
