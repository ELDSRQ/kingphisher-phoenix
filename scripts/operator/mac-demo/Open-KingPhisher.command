#!/bin/bash
# macOS access to the existing .105 runtime. No installation or server changes.
set -euo pipefail
umask 077

if [[ "$(uname -s)" != Darwin ]]; then
  echo 'Run this launcher on your Mac.' >&2
  exit 1
fi
mode="${1:-open}"
if [[ "$mode" != open && "$mode" != --check ]]; then
  echo "Usage: bash $0 [--check]" >&2
  exit 2
fi
operator_port="${KP_LOCAL_OPERATOR_PORT:-8000}"
tracking_port="${KP_LOCAL_TRACKING_PORT:-8001}"
inbox_port="${KP_LOCAL_INBOX_PORT:-8025}"
for port in "$operator_port" "$tracking_port" "$inbox_port"; do
  if [[ ! "$port" =~ ^[0-9]{1,5}$ ]] || (( 10#$port < 1024 || 10#$port > 65535 )); then
    echo 'Local ports must be numbers between 1024 and 65535.' >&2
    exit 2
  fi
  if /usr/sbin/lsof -nP -iTCP:"$port" -sTCP:LISTEN >/dev/null 2>&1; then
    echo "Local port $port is already in use. This launcher will leave that process running." >&2
    echo 'If an earlier launcher window is open, disconnect it there and try again.' >&2
    exit 1
  fi
done
if [[ "$operator_port" == "$tracking_port" || "$operator_port" == "$inbox_port" || "$tracking_port" == "$inbox_port" ]]; then
  echo 'The console, training and inbox ports must all differ.' >&2
  exit 2
fi
log_dir="$(mktemp -d "${TMPDIR:-/tmp}/kingphisher-laptop.XXXXXX")"
known_hosts="$log_dir/known_hosts"
cat > "$known_hosts" <<'HOSTKEY'
[192.168.1.105]:2222 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBcnY9LeP7nHNe0UnEkMVAGIVBfpJMqT7tO1mcngWSiq
HOSTKEY
ssh_pid=''
close_owned_tunnel() {
  local job_pid
  for job_pid in $(jobs -pr); do
    if [[ -n "$ssh_pid" && "$job_pid" == "$ssh_pid" ]]; then
      kill "$ssh_pid" 2>/dev/null || true
      wait "$ssh_pid" 2>/dev/null || true
    fi
  done
}
trap close_owned_tunnel EXIT
trap 'exit 130' INT
trap 'exit 143' TERM HUP
identity_args=(-o LogLevel=ERROR)
identity="${KP_SSH_IDENTITY:-}"
if [[ -z "$identity" && -f "$HOME/.ssh/kingphisher_work_laptop" ]]; then
  identity="$HOME/.ssh/kingphisher_work_laptop"
fi
if [[ -n "$identity" ]]; then
  if [[ ! -f "$identity" ]]; then
    echo "SSH identity file does not exist: $identity" >&2
    exit 2
  fi
  identity_args=(-i "$identity" -o IdentitiesOnly=yes)
fi
url="http://localhost:$operator_port/console/"
inbox_url="http://localhost:$inbox_port/"
echo 'Connecting to the existing application on 192.168.1.105...'
echo "Connection diagnostics will remain in: $log_dir"
/usr/bin/ssh -F /dev/null -N -T -p 2222 \
  -o ExitOnForwardFailure=yes -o ConnectTimeout=10 \
  -o ServerAliveInterval=30 -o ServerAliveCountMax=3 \
  -o ControlMaster=no -o ControlPath=none -o ForkAfterAuthentication=no \
  -o StrictHostKeyChecking=yes -o HostKeyAlgorithms=ssh-ed25519 \
  -o "UserKnownHostsFile=$known_hosts" -o GlobalKnownHostsFile=/dev/null -o UpdateHostKeys=no \
  "${identity_args[@]}" \
  -L "127.0.0.1:$operator_port:127.0.0.1:8000" \
  -L "127.0.0.1:$tracking_port:127.0.0.1:8001" \
  -L "127.0.0.1:$inbox_port:127.0.0.1:8025" \
  builder@192.168.1.105 >"$log_dir/ssh.log" 2>&1 &
ssh_pid=$!
ready=0
deadline=$((SECONDS + 90))
while (( SECONDS < deadline )); do
  if ! kill -0 "$ssh_pid" 2>/dev/null; then
    cat "$log_dir/ssh.log" >&2
    echo 'SSH access failed. See README.md for enrolling the public key from this Mac.' >&2
    exit 1
  fi
  if /usr/bin/curl -fsS --connect-timeout 2 --max-time 4 "http://127.0.0.1:$operator_port/readyz" >/dev/null 2>&1 \
    && /usr/bin/curl -fsS --connect-timeout 2 --max-time 4 "http://127.0.0.1:$tracking_port/readyz" >/dev/null 2>&1 \
    && /usr/bin/curl -fsS --connect-timeout 2 --max-time 4 "$url" >/dev/null 2>&1 \
    && /usr/bin/curl -fsS --connect-timeout 2 --max-time 4 "http://127.0.0.1:$inbox_port/api/v1/info" >/dev/null 2>&1; then
    ready=1
    break
  fi
  sleep 1
done
if [[ "$ready" != 1 ]]; then
  echo "The application did not become reachable. See $log_dir/ssh.log" >&2
  exit 1
fi
echo "Console: $url"
echo "Test inbox: $inbox_url"
if [[ "$mode" == --check ]]; then
  echo 'Both APIs, the console and the test inbox responded. This check will close only its own tunnel.'
  exit 0
fi
echo 'Use your existing application login. Keep this Terminal window open.'
echo 'Press Control-C to disconnect.'
/usr/bin/open "$url" "$inbox_url"
wait "$ssh_pid"
