# Open the existing app from your work Mac

Use this folder on the work Mac at `192.168.1.216`. The app runs on `.105`.

1. Open Terminal in this folder and run:

   ```sh
   /bin/bash Open-KingPhisher.command
   ```

2. Enter your SSH key passphrase if asked. The launcher checks the connection
   and opens the console and test inbox:

   | Page | Address |
   | --- | --- |
   | Operator console | http://localhost:8000/console/ |
   | Captured test email | http://localhost:8025/ |
   | Recipient training links | http://127.0.0.1:8001/ |

3. Sign in with your existing console password. Keep Terminal open throughout
   the demonstration. Press Control-C there when finished.

For a connection check that disconnects afterward:

```sh
/bin/bash Open-KingPhisher.command --check
```

The launcher uses macOS's built-in SSH and curl. It forwards three loopback
ports through `builder@192.168.1.105:2222`. It verifies the server's pinned
Ed25519 key, refuses occupied local ports, and closes only the SSH process it
started. It opens no LAN listener. Diagnostic files remain in the private
temporary folder printed in Terminal. SSH stays in the foreground of its owned
child process even if your SSH configuration normally backgrounds connections.
It ignores personal/system SSH configuration so unrelated forwarding rules
cannot add listeners. Use `KP_SSH_IDENTITY` below for a key normally selected
through an SSH configuration file.

## If SSH says Permission denied

This Mac needs an authorized SSH public key on `.105`. In this folder on the
work Mac, run:

```sh
/bin/bash prepare-access.command --create
```

Choose a passphrase when asked. This creates
`~/.ssh/kingphisher_work_laptop` only if both key paths are absent. Existing
keys are preserved, and an incomplete or mismatched public/private pair or
symbolic link is refused. With an existing pair it only derives and prints the public line;
`--show` performs that read-only check without creating a key.
The helper may ask for the passphrase again to verify the keypair locally.

Send only the final `ssh-ed25519 ...` public-key line to the deployment
operator for enrollment. Keep the private file and passphrase on this Mac.
The helper performs no server enrollment. The launcher automatically uses
`~/.ssh/kingphisher_work_laptop` when present. An existing key at another
location can be selected explicitly for both commands:

```sh
KP_SSH_IDENTITY="$HOME/.ssh/my_existing_key" /bin/bash prepare-access.command --show
KP_SSH_IDENTITY="$HOME/.ssh/my_existing_key" /bin/bash Open-KingPhisher.command --check
```

Enrollment should allow only forwarding to the application's three loopback
ports, preserving all existing authorized keys. A forwarding-only key may
intentionally refuse a remote shell: use the launcher's `--check` as the
connection test.

## If a port is occupied or the connection times out

Close your earlier launcher with Control-C, then retry. The launcher leaves
existing processes running. The normal demo requires local training port
`8001`, because captured messages contain links to that port.

For timeouts, confirm the work Mac is on the same reachable LAN as `.105` and
that SSH port `2222` is available. Port `22` on `.105` is a different endpoint.
The pinned server fingerprint is:

```text
SHA256:LyYDwp6u3jJGubH+caIm+/5jUURBcMEoOSMiJedfWOU
```

## Demonstrate the workflow

The December 10 read-only check confirmed Gmail SMTP (`smtp.gmail.com:587`) on `.105`.
Opening Mailpit does not change the send destination. Until the deployment
operator explicitly configures a capture-only demo, demonstrate preview and
approval and stop before **Send**. The launcher changes no server settings.

Start with `DEMO-CHECKLIST.md` and the supplied synthetic recipient CSV. Confirm
the currently configured mail provider captures into Mailpit before sending.
Use a new campaign and the exact current authorization, recipients, wording,
training lesson and delivery dates you review in the console.

Use the [full human trial and observation record](../../../docs/WORK-MAC-HUMAN-TRIAL.md)
for the independent driver and manual keyboard/screen-reader/content checks.
