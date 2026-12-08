# SYNTHETIC, NOT WINDOWS. Replays two recorded Windows-shaped conversations on 445
# (smb-ms17-010 unpatched, windows-version 6.1.7601) byte for byte and closes on
# anything else. See winreplay.py and docs/lab-windows.md.
FROM python:3.12.7-alpine3.20
COPY winreplay.py conversations.json /
# Port 445 needs root in the container (no extra privileges are granted).
CMD ["python", "-I", "/winreplay.py"]
