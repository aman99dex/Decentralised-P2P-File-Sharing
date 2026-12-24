# One image for every lab node: a Linux userland with iptables (NAT), iproute2 + tc (netem)
# and the p2p binary cross-built by run.sh.
FROM alpine:3.20
RUN apk add --no-cache iptables iproute2 iproute2-tc coreutils tcpdump conntrack-tools
COPY p2p /p2p
COPY nat.sh peer.sh /
RUN chmod +x /p2p /nat.sh /peer.sh
