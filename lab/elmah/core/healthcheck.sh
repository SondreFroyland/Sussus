#!/bin/bash
# Healthy once the three planted errors (/boom) are in the log (loopback /lab-count);
# other entries, such as the 404s of an earlier scan, do not count.
exec 3<>/dev/tcp/127.0.0.1/8080
printf 'GET /lab-count HTTP/1.0\r\nHost: localhost\r\n\r\n' >&3
planted=$(sed '1,/^\r$/d' <&3 | awk '$4 == "/boom"' | wc -l)
[ "${planted:-0}" -ge 3 ]
