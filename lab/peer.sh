#!/bin/sh
# A peer behind a NAT: send its traffic through the NAT router, then wait to be driven.
set -e
ip route replace default via "$GATEWAY"
exec sleep infinity
