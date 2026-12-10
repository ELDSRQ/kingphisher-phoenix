# Work Mac demo preparation — December 5, 2026

For the subsequent access fixes, independent reviews and current trial guide,
read [the December10 wave record](WORK-MAC-WAVES-2026-12-10.md). The observations
below retain their original December5 date and scope.

The existing `.105` application is running release
`3512a4129262425999e6baaaaf0cc6a0b5f866e6`. Its guided campaign interface is already
merged and deployed. The controller's preserved `cf659d5` working draft is
older than this release; it must not replace the deployed bundle.

Use the [Mac access folder](../scripts/operator/mac-demo/README.md) for the work
laptop at `192.168.1.216`. It forwards console `8000`, recipient tracking `8001`
and Mailpit `8025` through `builder@192.168.1.105:2222`. The launcher changes no
server settings and requires this Mac's SSH key to be authorized.

## Observed verification

- Both APIs ready; console HTML, JavaScript and CSS exactly match the release.
- Existing administrator login succeeds. The accepted environment SHA-256
  remains `08d5aa174ca62c9a92b25a5170ef8a33a1e1a49c5206430be0a5896d46c262a0`.
- Synthetic `example.com` domain active; existing authorization valid through
  `2026-12-20T19:13:33.701114Z`. There are 21 approved email templates and two
  approved training lessons.
- **17/17 existing live Chromium checks passed, no skips**, in six minutes:
  login and ten primary-view accessibility scans, navigation, campaign setup,
  and approved library email selection at 1280 and 768 pixels. The two campaign
  screenshots were visually inspected. The accessibility suite fails serious
  and critical findings; it does not establish full WCAG conformance or replace
  a human keyboard/screen-reader/content review.
- The Mac launcher passed a real three-port connection check from controller
  `.104`, using unused local `19800`, `19801`, `19825`, and closed its own tunnel.
  Invalid ports, duplicate ports, occupied-port refusal and missing-identity
  refusal also passed; the existing test tunnel stayed running.

The Browser integration could not initialize because its runtime rejected a
module import. These checks used the project's existing live Playwright suite
with a separately downloaded Chromium under the qualification directory.
Private credentials stayed in worker/controller child-process memory; traces
were disabled. No campaign send, recall, configuration change or runtime restart
was performed. Human acceptance remains unproven.

## Two remaining demonstration constraints

**Work Mac authentication:** `.216` is reachable, but the controller's attempted
SSH login was rejected. This does not establish whether `.216` can authenticate
to `.105`. Run the launcher on the work Mac; if needed, enroll that Mac's public
key using the access guide. Never copy a private key from another laptop.

**Send destination:** the active app uses Gmail SMTP (`smtp.gmail.com:587`),
while the local reply provider uses Mailpit. Opening the local inbox does not
route outbound mail there. The current guide therefore stops before Send until
the operator chooses a concrete demo scope. Temporarily switching the existing
`.105` runtime to Mailpit, preserving its complete Gmail configuration and
restoring it afterward, is recommended for a full synthetic demonstration.
That changes routing for the whole app and therefore needs the user's scope
choice. The alternatives are to keep Gmail and demonstrate preview/approval
without sending, or provision a separate isolated Mailpit demo with additional
services and a different address. No such routing change has been executed.

A full human D6 run, manual accessibility/content checks, correlated reply
observation, controlled pilot and broader-use acceptance remain separate from
this automated preparation. Production/RSA remains NO-GO.

Private controller evidence is retained in
`data/qualification/work-mac-demo-20261205/`, including `preflight-v3.json`,
`launcher-guards.json`, `live-browser-v1.log` and the browser run
`48108b18-a6e8-4195-9d93-92a0bee05b25`. Earlier attempts and original project
assets remain preserved.
