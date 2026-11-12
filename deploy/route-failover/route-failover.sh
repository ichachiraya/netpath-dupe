#!/bin/bash
# route-failover: keep the default route on PRIMARY while it reaches the
# internet, and let BACKUP (e.g. a phone hotspot) take over when it
# doesn't. Run every ~20 s by route-failover.timer; one check per run.
#
# Only PRIMARY's default route is changed, by metric: METRIC_UP (lower
# than BACKUP's, so PRIMARY is used) or METRIC_DOWN (higher, so BACKUP
# is used). BACKUP's own route (from DHCP) is never touched, and no
# route is ever deleted outright, so both links can always be checked.
#
# Settings: /etc/default/route-failover (see route-failover.default).
# DRY_RUN=1 prints what it would change instead of changing it.
set -u

PRIMARY=ens33
BACKUP=ens38
PRIMARY_GW=                 # empty: read from PRIMARY's current default route
CHECK_HOSTS="1.1.1.1 8.8.8.8"
FAILS_TO_SWITCH=3           # PRIMARY must fail this many checks in a row ...
OKS_TO_RETURN=3             # ... and pass this many in a row to come back
METRIC_UP=50
METRIC_DOWN=300
STATE=${STATE:-/run/route-failover/state}
CONF=${CONF:-/etc/default/route-failover}
DRY_RUN=${DRY_RUN:-0}
[ -r "$CONF" ] && . "$CONF"

run() { if [ "$DRY_RUN" = 1 ]; then echo "would run: $*"; else "$@"; fi; }

# "Online" = any check host answers a ping or a TLS connect on 443 through
# that interface (some networks block ping but pass TCP, which is what
# pathprobe sends).
online() {
    local h
    for h in $CHECK_HOSTS; do
        ping -I "$1" -c 1 -W 2 -q "$h" >/dev/null 2>&1 && return 0
        curl -s -o /dev/null --interface "$1" --connect-timeout 3 --max-time 5 "https://$h/" && return 0
    done
    return 1
}

# Lines of PRIMARY's default routes, e.g. "default via 1.2.3.4 proto static metric 50".
routes() { ip -4 route show default dev "$PRIMARY"; }
gateway() { routes | awk '{for (i = 1; i < NF; i++) if ($i == "via") { print $(i + 1); exit }}'; }
metric_of() {  # no "metric" in the line means 0
    local m
    m=$(echo "$1" | awk '{for (i = 1; i < NF; i++) if ($i == "metric") { print $(i + 1); exit }}')
    echo "${m:-0}"
}

# Leave exactly one PRIMARY default route, with metric $1.
set_metric() {
    local want=$1 gw line m
    gw=${PRIMARY_GW:-$(gateway)}
    if [ -z "$gw" ]; then
        echo "no gateway for $PRIMARY: set PRIMARY_GW in $CONF" >&2
        return 1
    fi
    if [ "$(routes | wc -l)" = 1 ] && [ "$(metric_of "$(routes)")" = "$want" ]; then
        return 0
    fi
    # Add the new route first, then remove the others: no moment without one.
    run ip route replace default via "$gw" dev "$PRIMARY" proto static metric "$want"
    routes | while read -r line; do
        m=$(metric_of "$line")
        [ "$m" = "$want" ] && continue
        run ip route del default via "$gw" dev "$PRIMARY" metric "$m"
    done
}

active=primary fails=0 oks=0
[ -r "$STATE" ] && read -r active fails oks <"$STATE"

if online "$PRIMARY"; then
    fails=0 oks=$((oks + 1))
else
    oks=0 fails=$((fails + 1))
fi

if [ "$active" = primary ] && [ "$fails" -ge "$FAILS_TO_SWITCH" ]; then
    active=backup
    echo "$PRIMARY has no internet ($fails checks failed): default route now via $BACKUP"
    online "$BACKUP" || echo "warning: $BACKUP has no internet either"
elif [ "$active" = backup ] && [ "$oks" -ge "$OKS_TO_RETURN" ]; then
    active=primary
    echo "$PRIMARY reaches the internet again ($oks checks ok): default route back via $PRIMARY"
fi

if [ "$active" = primary ]; then set_metric "$METRIC_UP"; else set_metric "$METRIC_DOWN"; fi

[ "$DRY_RUN" = 1 ] && echo "state: active=$active fails=$fails oks=$oks"
mkdir -p "$(dirname "$STATE")" && echo "$active $fails $oks" >"$STATE"
