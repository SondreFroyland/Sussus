# SYNTHETIC, NOT WINDOWS (docs/ssh-windows.md section 8): an SSH server that names itself
# OpenSSH for Windows and answers the eight registry commands from a recording. See
# winssh/winssh.py. Build context: lab/sshauth.
FROM python:3.12.7-alpine3.20
RUN pip install --no-cache-dir --root-user-action=ignore asyncssh==2.24.2
COPY winssh/winssh.py winssh/answers.json /etc/sussus-lab/
COPY keys/host_188_ed25519 /etc/sussus-lab/host_key
COPY keys/scan_ed25519.pub /etc/sussus-lab/authorized_keys
RUN echo behind > /etc/sussus-lab/state \
    && mkdir -p /var/log/sussus-lab \
    && touch /var/log/sussus-lab/commands.log
CMD ["python", "-I", "-B", "/etc/sussus-lab/winssh.py", "/etc/sussus-lab/answers.json", \
     "/etc/sussus-lab/host_key", "/etc/sussus-lab/authorized_keys", \
     "/var/log/sussus-lab/commands.log"]
