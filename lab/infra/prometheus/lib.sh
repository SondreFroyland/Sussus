# Shared by health.sh and state.sh: the base URL, with the lab credentials on the auth twin
# and the route prefix on the prefix variant (.170).
if [ "$LAB_MODE" = auth ]; then
    BASE=http://labadmin:lab-prom-pass@127.0.0.1:9090
elif [ "$LAB_MODE" = prefix ]; then
    BASE=http://127.0.0.1:9090/prom
else
    BASE=http://127.0.0.1:9090
fi
