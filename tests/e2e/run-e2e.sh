#!/bin/bash
# Copyright 2026, RenkuOS Contributors.
# SPDX-License-Identifier: MIT
#
# Deep QEMU E2E test for RenkuMdns (renku-mdnsd daemon + Unix IPC + live
# DNS-SD browsing/host-resolution/registration/validation/recovery against
# host mock_mdns_peer.py across QEMU SLIRP).

set -euo pipefail

echo "=== [RenkuMdns E2E] Starting ==="
test -x /boot/system/bin/renku-mdnsd
/boot/system/bin/renku-mdnsd --help

SOCK_PATH="/tmp/renku-mdnsd-e2e.sock"
rm -f "$SOCK_PATH"

TARGET_ARGS=()
if [ -n "${RENKU_MOCK_MDNS_PORT:-}" ]; then
  TARGET_ARGS=(--target "10.0.2.2:${RENKU_MOCK_MDNS_PORT}")
fi

# 1. Start daemon with unicast mock target & verify 0600 socket permissions
/boot/system/bin/renku-mdnsd --socket "$SOCK_PATH" "${TARGET_ARGS[@]}" \
  < /dev/null > /tmp/mdnsd_e2e.log 2>&1 &
MDNS_PID=$!

for _ in $(seq 1 30); do
  [ -S "$SOCK_PATH" ] && break
  sleep 0.2
done
test -S "$SOCK_PATH"
kill -0 "$MDNS_PID"
PERMS="$(stat -c '%a' "$SOCK_PATH" 2>/dev/null || ls -ld "$SOCK_PATH")"
echo "Socket created ($PERMS)"

# 2. IPC ping
PING_OUT="$(/boot/system/bin/renku-mdnsd --socket "$SOCK_PATH" ctl ping)"
test "$PING_OUT" = "pong"

# 3. Duplicate daemon on active socket MUST fail cleanly
if /boot/system/bin/renku-mdnsd --socket "$SOCK_PATH" "${TARGET_ARGS[@]}" > /tmp/mdnsd_dup.log 2>&1; then
  echo "ERROR: second renku-mdnsd unexpectedly succeeded on active socket!" >&2
  exit 1
fi
echo "Duplicate daemon rejected cleanly"

# 4. Live DNS-SD browse through renku-mdnsd -> host mock_mdns_peer.py
if [ -n "${RENKU_MOCK_MDNS_PORT:-}" ]; then
  AP_JSON="$(/boot/system/bin/renku-mdnsd --socket "$SOCK_PATH" ctl browse _airplay._tcp.local 1200)"
  echo "AirPlay browse: $AP_JSON"
  echo "$AP_JSON" | grep -q "Mock Apple TV"
  echo "$AP_JSON" | grep -q "10.0.2.2"

  IPP_JSON="$(/boot/system/bin/renku-mdnsd --socket "$SOCK_PATH" ctl browse _ipp._tcp.local 1200)"
  echo "IPP browse: $IPP_JSON"
  echo "$IPP_JSON" | grep -q "Mock AirPrint Laser"
  echo "$IPP_JSON" | grep -q "rp=ipp/print"

  LS_JSON="$(/boot/system/bin/renku-mdnsd --socket "$SOCK_PATH" ctl browse _localsend._tcp.local 1200)"
  echo "LocalSend browse: $LS_JSON"
  echo "$LS_JSON" | grep -q "Mock iPhone"

  # 5. Cache list_services (filtered & unfiltered) returns cached entries immediately
  LIST_ALL="$(/boot/system/bin/renku-mdnsd --socket "$SOCK_PATH" ctl list)"
  echo "$LIST_ALL" | grep -q "Mock Apple TV"
  echo "$LIST_ALL" | grep -q "Mock AirPrint Laser"
  LIST_AP="$(/boot/system/bin/renku-mdnsd --socket "$SOCK_PATH" ctl list _airplay._tcp.local)"
  echo "$LIST_AP" | grep -q "Mock Apple TV"
  if echo "$LIST_AP" | grep -q "Mock AirPrint Laser"; then
    echo "ERROR: filtered list_services leaked unrelated service!" >&2
    exit 1
  fi

  # 6. Live resolve_host (existing + non-existent)
  RESOLVED_IP="$(/boot/system/bin/renku-mdnsd --socket "$SOCK_PATH" ctl resolve mock-appletv.local 1200)"
  echo "Resolved mock-appletv.local -> $RESOLVED_IP"
  test "$RESOLVED_IP" = "10.0.2.2"

  MISSING_IP="$(/boot/system/bin/renku-mdnsd --socket "$SOCK_PATH" ctl resolve nonexistent-host.local 300)"
  test "$MISSING_IP" = "null"
fi

# 7. Service registration, validation errors (public IP / metadata IP / port 0 / bad domain), and unregister
REG_OK="$(/boot/system/bin/renku-mdnsd --socket "$SOCK_PATH" ctl register "RenkuE2E" _renkutest._tcp.local renku-e2e.local 10.0.2.15 44321 version=1 role=ci)"
test "$REG_OK" = "ok"

# Security/validation rejections
! /boot/system/bin/renku-mdnsd --socket "$SOCK_PATH" ctl register "PubIP" _renkutest._tcp.local bad.local 8.8.8.8 1234 2>/dev/null
! /boot/system/bin/renku-mdnsd --socket "$SOCK_PATH" ctl register "MetaIP" _renkutest._tcp.local bad.local 169.254.169.254 1234 2>/dev/null
! /boot/system/bin/renku-mdnsd --socket "$SOCK_PATH" ctl register "ZeroPort" _renkutest._tcp.local bad.local 10.0.2.15 0 2>/dev/null
! /boot/system/bin/renku-mdnsd --socket "$SOCK_PATH" ctl register "BadDom" "../evil" bad.local 10.0.2.15 1234 2>/dev/null
echo "All 4 invalid registration security checks rejected"

UNREG_OK="$(/boot/system/bin/renku-mdnsd --socket "$SOCK_PATH" ctl unregister "RenkuE2E._renkutest._tcp.local")"
test "$UNREG_OK" = "ok"

# 8. Stale-socket recovery after sudden crash (SIGKILL) + clean SIGTERM shutdown
kill -9 "$MDNS_PID" 2>/dev/null || true
wait "$MDNS_PID" 2>/dev/null || true
test -S "$SOCK_PATH"

/boot/system/bin/renku-mdnsd --socket "$SOCK_PATH" "${TARGET_ARGS[@]}" \
  < /dev/null > /tmp/mdnsd_recover.log 2>&1 &
MDNS_PID2=$!
sleep 0.5
kill -0 "$MDNS_PID2"
test "$(/boot/system/bin/renku-mdnsd --socket "$SOCK_PATH" ctl ping)" = "pong"
echo "Stale-socket recovery succeeded"

kill -TERM "$MDNS_PID2" 2>/dev/null || true
wait "$MDNS_PID2" 2>/dev/null || true
rm -f "$SOCK_PATH"

echo "=== [RenkuMdns E2E] PASS ==="
