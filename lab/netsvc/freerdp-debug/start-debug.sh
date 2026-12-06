#!/bin/sh
# Throwaway diagnostics for netsvc-rdp-nla (PR #10). Same start as start-shadow.sh,
# but FreeRDP runs under strace and a watcher logs Xvfb's state every 0.5 s.
set -u
t() { date -u +%H:%M:%S.%N | cut -c1-12; }
echo "$(t) start; resolv.conf: $(tr '\n' ' ' < /etc/resolv.conf); hostname $(hostname)"
rm -f /tmp/.X0-lock /tmp/.X11-unix/X0
ready=/tmp/xvfb-ready
rm -f "$ready"
Xvfb :0 -screen 0 800x600x24 -nolisten tcp -displayfd 3 3>"$ready" 2>/tmp/xvfb.err &
xvfb=$!
i=0
while [ ! -s "$ready" ]; do
    if [ "$i" -ge 1200 ] || ! kill -0 $xvfb 2>/dev/null; then echo "$(t) Xvfb not ready"; cat /tmp/xvfb.err; exit 1; fi
    sleep 0.1; i=$((i + 1))
done
echo "$(t) Xvfb ready after $i polls (pid $xvfb); xdpyinfo: $(xdpyinfo 2>&1 | grep -m1 -E 'depth of root|unable')"
(
    while :; do
        alive=no; kill -0 $xvfb 2>/dev/null && alive=yes
        echo "$(t) watch xvfb=$alive sock=$(ls /tmp/.X11-unix 2>&1 | tr '\n' ' ') $(timeout 5 xdpyinfo 2>&1 | grep -m1 -E 'depth of root|unable' || echo xdpyinfo-timeout)"
        sleep 0.5
    done
) &
watch=$!
echo "$(t) getent hostname: $( (time -p getent hosts "$(hostname)") 2>&1 | tr '\n' ' ')"
strace -f -tt -o /tmp/strace.log freerdp-shadow-cli /port:3389 /sec:nla &
rdp=$!
wait $rdp
code=$?
kill $watch 2>/dev/null
echo "$(t) freerdp exited $code; xvfb alive: $(kill -0 $xvfb 2>/dev/null && echo yes || echo no)"
echo "--- xvfb stderr"; cat /tmp/xvfb.err
echo "--- ps"; ps -eo pid,ppid,stat,etime,cmd
echo "--- strace: connect/socket/X11/slow lines"
grep -nE 'connect\(|X11-unix|SIG|exit|resolv|:53|poll\(|select\(' /tmp/strace.log | tail -150
echo "--- strace: last 60 lines"; tail -60 /tmp/strace.log
exit $code
