# Shared by health.sh and state.sh: the base URL, with the lab credentials on the auth twin.
if [ "$LAB_MODE" = auth ]; then
    BASE=http://labadmin:lab-prom-pass@127.0.0.1:9090
else
    BASE=http://127.0.0.1:9090
fi
