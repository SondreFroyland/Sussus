# SSH login target on an old Alpine (apk parser; Alpine 3.17 is past its end of life).
# Build context: lab/sshauth. No upgrade: the packages stay as the 3.17.0 image has them,
# except openssh and what it needs from the 3.17 repository.
FROM alpine:3.17.0@sha256:8914eb54f968791faf6a8638949e480fef81e697984fba772b3976835194c6d4
# sudo without a rule for the scan account: Sussus's sudo commands are refused.
RUN apk add --no-cache openssh-server sudo && rm -f /etc/ssh/ssh_host_*
COPY common /lab/common
COPY keys /lab/keys
RUN sh /lab/common/setup.sh 182 hardened no norule && rm -rf /lab
CMD ["/usr/local/sbin/entrypoint.sh"]
