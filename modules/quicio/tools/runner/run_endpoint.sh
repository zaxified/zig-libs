#!/bin/bash
# SPDX-License-Identifier: MIT
# What the QUIC interop runner starts in the image: routes through the simulator, then the endpoint.
# Exit 127: a test case it does not know.
set -e
/setup.sh
if [ "$ROLE" = client ]; then
    /wait-for-it.sh sim:57832 -s -t 30
fi
exec /usr/local/bin/interop-quicio -endpoint
