#!/bin/sh
set -eu
if grep -rnE "(^|[^0-9])(100\.75\.207\.[0-9]+|100[[:space:]]*,[[:space:]]*75[[:space:]]*,[[:space:]]*207)([^0-9]|$)|/home/plex|Scripts/Tailscale-Splitter" --exclude=check-sanitize.sh --exclude-dir=.git --exclude-dir=target .; then echo "sanitize check failed" >&2; exit 1; fi
echo "sanitize check ok"
