#!/bin/sh
set -e

CONF=/etc/zabbix/zabbix_agent2.conf

# Passive checks: Zabbix server connects IN to this container on :10050.
# Only accepts connections from the host(s) listed in Server=.
if [ -n "${ZBX_SERVER_HOST:-}" ]; then
    sed -i "s/^Server=.*/Server=${ZBX_SERVER_HOST}/" "$CONF"
fi

# Active checks (agent pushes its own data out to the server) — optional,
# only needed if you configure active items in Zabbix for this host.
if [ -n "${ZBX_SERVER_ACTIVE:-}" ]; then
    sed -i "s/^# *ServerActive=.*/ServerActive=${ZBX_SERVER_ACTIVE}/" "$CONF"
fi

# Must match the exact host name you register for this container in Zabbix.
if [ -n "${ZBX_HOSTNAME:-}" ]; then
    sed -i "s/^Hostname=.*/Hostname=${ZBX_HOSTNAME}/" "$CONF"
fi

if [ -z "${ZBX_SERVER_HOST:-}" ]; then
    echo "WARNING: ZBX_SERVER_HOST is not set — zabbix-agent2 will reject connections from your Zabbix server (default Server=127.0.0.1)." >&2
fi

# Runs in the background; the app itself (below) stays the container's
# foreground/main process.
zabbix_agent2 -c "$CONF" &

exec "$@"
