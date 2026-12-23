# Everything the benchmark compares, in one image: our binary, croc, scp and iperf3.
FROM alpine:3.22
RUN apk add --no-cache bash coreutils croc iperf3 iproute2 iproute2-tc openssh time
COPY p2p run-inside.sh /
RUN chmod +x /p2p /run-inside.sh && ssh-keygen -A && mkdir -p /root/.ssh /run/sshd && chmod 700 /root/.ssh \
 && ssh-keygen -q -t ed25519 -N '' -f /root/.ssh/id_ed25519 && cp /root/.ssh/id_ed25519.pub /root/.ssh/authorized_keys \
 && sed -i 's/^root:[^:]*/root:*/' /etc/shadow
ENTRYPOINT ["/run-inside.sh"]
