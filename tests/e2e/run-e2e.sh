#!/bin/bash
# Copyright 2026, RenkuOS Contributors.
# SPDX-License-Identifier: MIT
#
# Deep QEMU E2E test suite for RenkuMdns with per-case ✓/✗ reporting.

set -euo pipefail

SOCK_DIR="/boot/home/config/var/run/renku/e2e"
mkdir -p "$SOCK_DIR"
SOCK_PATH="$SOCK_DIR/renku-mdnsd-e2e.sock"
rm -f "$SOCK_PATH"
TARGET_ARGS=()
if [ -n "${RENKU_MOCK_MDNS_PORT:-}" ]; then
  TARGET_ARGS=(--target "10.0.2.2:${RENKU_MOCK_MDNS_PORT}")
fi

MDNS_PID=""

case_daemon_startup_and_ping() {
  test -x /boot/system/bin/renku-mdnsd
  /boot/system/bin/renku-mdnsd --help
  /boot/system/bin/renku-mdnsd --socket "$SOCK_PATH" "${TARGET_ARGS[@]}" \
    < /dev/null > /tmp/mdnsd_e2e.log 2>&1 &
  MDNS_PID=$!
  echo "$MDNS_PID" > /tmp/mdnsd_e2e.pid
  for _ in $(seq 1 30); do
    [ -S "$SOCK_PATH" ] && break
    sleep 0.2
  done
  test -S "$SOCK_PATH"
  kill -0 "$MDNS_PID"
  test "$(/boot/system/bin/renku-mdnsd --socket "$SOCK_PATH" ctl ping)" = "pong"
}

case_duplicate_daemon_rejected() {
  ! /boot/system/bin/renku-mdnsd --socket "$SOCK_PATH" "${TARGET_ARGS[@]}" > /tmp/mdnsd_dup.log 2>&1
}

case_live_browse_airplay_ipp_localsend() {
  if [ -z "${RENKU_MOCK_MDNS_PORT:-}" ]; then
    return 0
  fi
  AP_JSON="$(/boot/system/bin/renku-mdnsd --socket "$SOCK_PATH" ctl browse _airplay._tcp.local 1200)"
  echo "$AP_JSON" | grep -q "Mock Apple TV"
  echo "$AP_JSON" | grep -q "10.0.2.2"

  IPP_JSON="$(/boot/system/bin/renku-mdnsd --socket "$SOCK_PATH" ctl browse _ipp._tcp.local 1200)"
  echo "$IPP_JSON" | grep -q "Mock AirPrint Laser"
  echo "$IPP_JSON" | grep -q "rp=ipp/print"

  LS_JSON="$(/boot/system/bin/renku-mdnsd --socket "$SOCK_PATH" ctl browse _localsend._tcp.local 1200)"
  echo "$LS_JSON" | grep -q "Mock iPhone"
}

case_cache_list_and_resolve_host() {
  if [ -z "${RENKU_MOCK_MDNS_PORT:-}" ]; then
    return 0
  fi
  LIST_ALL="$(/boot/system/bin/renku-mdnsd --socket "$SOCK_PATH" ctl list)"
  echo "$LIST_ALL" | grep -q "Mock Apple TV"
  echo "$LIST_ALL" | grep -q "Mock AirPrint Laser"
  LIST_AP="$(/boot/system/bin/renku-mdnsd --socket "$SOCK_PATH" ctl list _airplay._tcp.local)"
  echo "$LIST_AP" | grep -q "Mock Apple TV"
  ! echo "$LIST_AP" | grep -q "Mock AirPrint Laser"

  test "$(/boot/system/bin/renku-mdnsd --socket "$SOCK_PATH" ctl resolve mock-appletv.local 1200)" = "10.0.2.2"
  test "$(/boot/system/bin/renku-mdnsd --socket "$SOCK_PATH" ctl resolve nonexistent-host.local 300)" = "null"
}

case_register_unregister_and_security_rejections() {
  test "$(/boot/system/bin/renku-mdnsd --socket "$SOCK_PATH" ctl register "RenkuE2E" _renkutest._tcp.local renku-e2e.local 10.0.2.15 44321 version=1 role=ci)" = "ok"
  ! /boot/system/bin/renku-mdnsd --socket "$SOCK_PATH" ctl register "PubIP" _renkutest._tcp.local bad.local 8.8.8.8 1234 2>/dev/null
  ! /boot/system/bin/renku-mdnsd --socket "$SOCK_PATH" ctl register "MetaIP" _renkutest._tcp.local bad.local 169.254.169.254 1234 2>/dev/null
  ! /boot/system/bin/renku-mdnsd --socket "$SOCK_PATH" ctl register "ZeroPort" _renkutest._tcp.local bad.local 10.0.2.15 0 2>/dev/null
  ! /boot/system/bin/renku-mdnsd --socket "$SOCK_PATH" ctl register "BadDom" "../evil" bad.local 10.0.2.15 1234 2>/dev/null
  test "$(/boot/system/bin/renku-mdnsd --socket "$SOCK_PATH" ctl unregister "RenkuE2E._renkutest._tcp.local")" = "ok"
}

case_stale_socket_recovery_and_shutdown() {
  MDNS_PID="$(cat /tmp/mdnsd_e2e.pid 2>/dev/null || true)"
  [ -n "$MDNS_PID" ] && kill -9 "$MDNS_PID" 2>/dev/null || true
  sleep 0.3
  test -S "$SOCK_PATH"
  /boot/system/bin/renku-mdnsd --socket "$SOCK_PATH" "${TARGET_ARGS[@]}" \
    < /dev/null > /tmp/mdnsd_recover.log 2>&1 &
  MDNS_PID2=$!
  sleep 0.6
  kill -0 "$MDNS_PID2"
  test "$(/boot/system/bin/renku-mdnsd --socket "$SOCK_PATH" ctl ping)" = "pong"
  kill -TERM "$MDNS_PID2" 2>/dev/null || true
  wait "$MDNS_PID2" 2>/dev/null || true
  rm -f "$SOCK_PATH" /tmp/mdnsd_e2e.pid
}

e2e_run "Daemon startup, Unix socket creation & IPC ping" case_daemon_startup_and_ping
e2e_run "Duplicate daemon on active socket rejected" case_duplicate_daemon_rejected
e2e_run "Live DNS-SD browse (_airplay, _ipp, _localsend) via mock_mdns_peer" case_live_browse_airplay_ipp_localsend
e2e_run "Cache list_services filtering & live resolve_host (hit + miss)" case_cache_list_and_resolve_host
e2e_run "Service register/unregister + security validation rejections" case_register_unregister_and_security_rejections
e2e_run "Stale-socket recovery after SIGKILL & clean SIGTERM shutdown" case_stale_socket_recovery_and_shutdown
