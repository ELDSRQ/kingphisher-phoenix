#!/bin/bash
# Print this Mac's public enrollment key; create a new key only with --create.
set -euo pipefail
umask 077

mode="${1:---show}"
if (( $# > 1 )) || [[ "$mode" != --show && "$mode" != --create ]]; then
  echo "Usage: bash $0 [--show|--create]" >&2
  exit 2
fi
identity="${KP_SSH_IDENTITY:-$HOME/.ssh/kingphisher_work_laptop}"
public_file="$identity.pub"
if [[ -L "$identity" || -L "$public_file" ]]; then
  echo 'A key path is a symbolic link; no key was changed. Select a regular key file.' >&2
  exit 2
fi
if [[ ! -e "$identity" ]]; then
  if [[ -e "$public_file" ]]; then
    echo 'A public key exists without its private key. Both paths are preserved; select another filename.' >&2
    exit 2
  fi
  if [[ "$mode" != --create ]]; then
    echo 'No dedicated key exists yet. Run prepare-access.command --create to create one on this Mac.' >&2
    exit 3
  fi
  mkdir -p "$(dirname "$identity")"
  echo "Creating a dedicated key at $identity. Choose a passphrase when asked." >&2
  /usr/bin/ssh-keygen -t ed25519 -f "$identity" -C kingphisher-work-laptop >/dev/null
fi
if [[ ! -f "$identity" ]]; then
  echo 'The selected private-key path is not a regular file; nothing was changed.' >&2
  exit 2
fi
if [[ ! -e "$public_file" ]]; then
  echo 'A private key exists without its public key. The private key is preserved; ask the operator to review it.' >&2
  exit 2
fi
# Derive rather than trusting a stale/mismatched .pub file. The private key is
# read by ssh-keygen locally and is never printed or copied to another host.
public_key="$(/usr/bin/ssh-keygen -y -f "$identity")"
read -r derived_type derived_data _derived_comment <<< "$public_key"
public_key="$derived_type $derived_data"
if [[ -e "$public_file" ]]; then
  if [[ ! -f "$public_file" ]]; then
    echo 'The public-key path is not a regular file; nothing was changed.' >&2
    exit 2
  fi
  if ! { read -r saved_type saved_data _saved_comment < "$public_file" || [[ -n "${saved_type:-}" && -n "${saved_data:-}" ]]; } \
    || [[ "$saved_type $saved_data" != "$public_key" ]]; then
    echo 'The saved public key does not match the private key. Both files are preserved; ask the operator to review them.' >&2
    exit 2
  fi
fi
echo 'Share only this public-key line with the deployment operator:' >&2
printf '%s\n' "$public_key"
echo 'Keep the private key and passphrase on this Mac. No server enrollment was performed.' >&2
