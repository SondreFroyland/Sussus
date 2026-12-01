FROM python:3.12-slim-bookworm
COPY canary.py /canary.py
# Runs as root inside its own container: AF_PACKET needs CAP_NET_RAW.
CMD ["python", "-u", "/canary.py"]
