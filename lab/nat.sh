#!/bin/sh
# A NAT router. NAT_TYPE chooses how it maps and filters UDP:
#   cone       port-restricted cone, as RFC 4787 asks for: the mapping is the same for every
#              destination, a reply is accepted only from the exact address:port we sent to,
#              and an unsolicited packet is dropped WITHOUT leaving any state behind.
#   full       full cone: also forwards ANY inbound UDP to the peer (a "DMZ"/port-forward).
#   symmetric  a different external port per destination (MASQUERADE --random). Hole
#              punching cannot work through this one.
#   quirky     plain Linux conntrack with no extra rule. Same mapping/filtering as cone, but
#              an early unsolicited packet leaves an "unreplied" entry that later makes the
#              router remap our source port, so a punch that arrives first breaks the hole.
#              Real Linux-based routers do this, so it is worth measuring.
# Optional NETEM (for example "delay 30ms loss 1%") is applied to the WAN side.
set -e
WAN=$(ip -o -4 addr show | awk '/ 10\.100\.0\./{print $2; exit}')
LAN=$(ip -o -4 addr show | awk '!/ 10\.100\.0\./ && !/ lo /{print $2; exit}')
# A real ISP never routes private (RFC 1918) addresses between customers. Without these rules
# Docker's host would happily route 192.168.1.x to 192.168.2.x and the peers would reach each
# other's private addresses directly, which would make every NAT test pass for the wrong reason.
iptables -P FORWARD ACCEPT
iptables -A FORWARD -i "$LAN" -d 10.100.0.0/24 -j ACCEPT   # the relay lives here
for net in 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16; do iptables -A FORWARD -i "$LAN" -d "$net" -j DROP; done
# Drop unsolicited inbound UDP in mangle/PREROUTING: the conntrack entry it created is never
# confirmed, so it leaves no state behind (RFC 4787 REQ-1/REQ-8 behaviour).
drop_unsolicited() { iptables -t mangle -A PREROUTING -i "$WAN" -p udp -m conntrack --ctstate NEW -j DROP; }
case "$NAT_TYPE" in
cone)      iptables -t nat -A POSTROUTING -o "$WAN" -j MASQUERADE; drop_unsolicited ;;
quirky)    iptables -t nat -A POSTROUTING -o "$WAN" -j MASQUERADE ;;
full)      iptables -t nat -A POSTROUTING -o "$WAN" -j MASQUERADE
           iptables -t nat -A PREROUTING -i "$WAN" -p udp -j DNAT --to-destination "$PEER_IP" ;;
symmetric) iptables -t nat -A POSTROUTING -o "$WAN" -j MASQUERADE --random; drop_unsolicited ;;
*)         echo "unknown NAT_TYPE '$NAT_TYPE'" >&2; exit 1 ;;
esac
[ -n "$NETEM" ] && tc qdisc add dev "$WAN" root netem $NETEM
echo "NAT $NAT_TYPE up on $WAN (peer $PEER_IP) netem='$NETEM'"
exec sleep infinity
