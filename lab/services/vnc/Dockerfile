# TigerVNC's Xvnc: an X server that is also the VNC server (no desktop, no
# applications). VNC_SECURITY selects the RFB security types: "None" is the
# planted weakness, "VncAuth" with a password file is the hardened twin.
#
# Xvnc counts a client that closes during the security handshake (which is
# what the check does) as a failed attempt and blacklists its address after
# BlacklistThreshold (default 5) of them; while blacklisted it answers every
# connection with RFB 003.003 and security type 0. Repeated lab scans would
# then see a different server, so the lab raises the threshold.
FROM alpine:3.20.3
RUN apk add --no-cache tigervnc xkbcomp xkeyboard-config \
    && adduser -D -H vnc \
    && mkdir -p /etc/vnc \
    && echo "lab-only" | vncpasswd -f > /etc/vnc/passwd \
    && chown vnc /etc/vnc/passwd && chmod 600 /etc/vnc/passwd
USER vnc
ENV VNC_SECURITY=None
CMD ["sh", "-c", "exec Xvnc :0 -rfbport 5900 -geometry 320x240 -depth 16 -nolisten tcp -BlacklistThreshold 100000 -SecurityTypes $VNC_SECURITY -PasswordFile /etc/vnc/passwd"]
