#!/bin/bash
set -euo pipefail
test "$(readlink /proc/self/ns/net)" != "$(readlink /proc/1/ns/net)"
ip link set lo up
nft -c -f gateway.nft
python3 -B -m unittest discover -s tests -p hosted.py
bash tests/restricted.sh
