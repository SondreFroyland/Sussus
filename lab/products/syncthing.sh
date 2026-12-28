#!/bin/sh
# Syncthing of the lab (compose.d/programs.yml): started without a login, and with the
# announcements off, so that it sends nothing to the other lab hosts.
#   syncthing.sh          make the configuration if there is none, and start
#   syncthing.sh login    give it a user and a password; Syncthing takes them into use at
#                         once (the integration test does this between two scans)
#   syncthing.sh logout   take them away again
set -eu
home=/var/syncthing/config
case "${1:-}" in
login) set -- password lab-only-not-a-secret user labadmin ;;
logout) set -- user "" password "" ;;
esac
if [ $# -gt 0 ]; then
    # Each change makes the GUI listen anew, which refuses the next one for a moment.
    while [ $# -gt 0 ]; do
        n=0
        until syncthing cli --home "$home" config gui "$1" set "$2"; do
            n=$((n + 1))
            [ "$n" -lt 20 ] || exit 1
            sleep 0.5
        done
        shift 2
    done
    exit
fi
if [ ! -e "$home/config.xml" ]; then
    syncthing generate --home "$home" --no-default-folder
    for option in globalAnnounceEnabled localAnnounceEnabled relaysEnabled natEnabled \
        crashReportingEnabled; do
        sed -i "s#<$option>true</$option>#<$option>false</$option>#" "$home/config.xml"
    done
    # No version check, and no question about reporting usage.
    sed -i -e 's#<autoUpgradeIntervalH>[0-9]*<#<autoUpgradeIntervalH>0<#' \
        -e 's#<urAccepted>0<#<urAccepted>-1<#' "$home/config.xml"
fi
exec syncthing serve --home "$home" --no-browser --gui-address 0.0.0.0:8384
