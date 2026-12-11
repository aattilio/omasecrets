#!/usr/bin/env bash
set -euo pipefail

daemon=$1
gdbus=$2
secret_tool=$3
test_home=$(mktemp -d "${TMPDIR:-/tmp}/omasecrets-secret-tool.XXXXXX")
trap 'rm -r -- "$test_home"' EXIT

mkdir -p "$test_home/.config" "$test_home/.local/share/dbus-1/services" \
  "$test_home/.local/state" "$test_home/.local/libexec"
cat > "$test_home/.local/libexec/omasecretsd-test" <<EOF
#!/bin/sh
printf '%s\n' "\$\$" > "$test_home/.local/state/omasecretsd.pid"
exec "$daemon"
EOF
chmod +x "$test_home/.local/libexec/omasecretsd-test"
cat > "$test_home/.local/share/dbus-1/services/org.freedesktop.secrets.service" <<EOF
[D-BUS Service]
Name=org.freedesktop.secrets
Exec=$test_home/.local/libexec/omasecretsd-test
EOF

export HOME="$test_home"
export XDG_CONFIG_HOME="$HOME/.config"
export XDG_DATA_HOME="$HOME/.local/share"
export XDG_STATE_HOME="$HOME/.local/state"
export SECRET_TOOL_BIN="$secret_tool"
export DBUS_CALLER_BIN="$gdbus"

dbus-run-session -- bash -c '
set -euo pipefail
export DBUS_SYSTEM_BUS_ADDRESS="$DBUS_SESSION_BUS_ADDRESS"
dbus-update-activation-environment DBUS_SYSTEM_BUS_ADDRESS
cleanup_service() {
  local pid_file="$HOME/.local/state/omasecretsd.pid"
  if [[ -s "$pid_file" ]]; then
    local daemon_pid
    daemon_pid=$(<"$pid_file")
    kill -TERM "$daemon_pid" 2>/dev/null || true
    for _ in {1..50}; do
      if ! kill -0 "$daemon_pid" 2>/dev/null; then
        break
      fi
      sleep 0.1
    done
  fi
}
trap cleanup_service EXIT
"$DBUS_CALLER_BIN" call --session --dest org.freedesktop.secrets \
  --object-path /org/freedesktop/secrets \
  --method org.omarchy.Secrets1.Initialize \
  "[byte 0x6f, 0x6d, 0x61, 0x73, 0x65, 0x63, 0x72, 0x65, 0x74, 0x73]" >/dev/null
printf "%s" "synthetic-secret" | "$SECRET_TOOL_BIN" store \
  --label="Omasecrets integration test" app omasecrets-test key synthetic
value=$("$SECRET_TOOL_BIN" lookup app omasecrets-test key synthetic)
if [[ "$value" != "synthetic-secret" ]]; then
  printf "Secret Service returned an unexpected value\n" >&2
  exit 1
fi
"$DBUS_CALLER_BIN" call --session --dest org.freedesktop.secrets \
  --object-path /org/freedesktop/secrets \
  --method org.omarchy.Secrets1.Lock >/dev/null
"$DBUS_CALLER_BIN" call --session --dest org.freedesktop.secrets \
  --object-path /org/freedesktop/secrets \
  --method org.omarchy.Secrets1.Unlock \
  "[byte 0x6f, 0x6d, 0x61, 0x73, 0x65, 0x63, 0x72, 0x65, 0x74, 0x73]" >/dev/null
value=$("$SECRET_TOOL_BIN" lookup app omasecrets-test key synthetic)
if [[ "$value" != "synthetic-secret" ]]; then
  printf "Secret Service lookup after unlock returned an unexpected value\n" >&2
  exit 1
fi
printf "Secret Service DH store, lookup, lock, and unlock passed\n"
'
