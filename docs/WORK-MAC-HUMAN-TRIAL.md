# Human trial from the work Mac

Use the work Mac at `192.168.1.216` to drive the existing application on `.105`.
One independent human driver can use the existing administrator login for this
on-prem trial. A second account or participant is not a universal D6 requirement.
Record coaching and assistance; a developer or automated agent completing a task
is not evidence that the independent driver completed it.

## Trial scope

The current deployment uses Gmail SMTP (`smtp.gmail.com:587`); Mailpit is also
running, but opening its inbox does not redirect outbound messages. Keep the
current walkthrough at preview/approval and do not confirm **Send**.

For a full synthetic trial, temporarily routing the entire existing `.105`
application to Mailpit, preserving its complete Gmail configuration and restoring
it afterward, is recommended so the trial messages can be captured and inspected.
Because that affects every campaign's outbound routing, it requires the user's
explicit scope choice before the deployment operator acts. The alternatives are
to keep Gmail and complete only the no-send walkthrough, or create a separate
isolated Mailpit demo with additional services and a different address. No
unanswered question authorizes a routing change. See the
[mail-demo plan](WORK-MAC-MAIL-DEMO-PLAN.md) for operator preparation.

## Operator preparation

1. Transfer the [Mac access folder](../scripts/operator/mac-demo/README.md) to
   the work Mac. In Terminal in that folder, run
   `/bin/bash Open-KingPhisher.command --check`, then
   `/bin/bash Open-KingPhisher.command` for the demonstration. Record success from the actual work Mac;
   a successful controller tunnel does not establish `.216` access. Keep the
   launcher Terminal window open throughout the trial.
2. Verify the console at http://localhost:8000/console/, test inbox at
   http://localhost:8025/, and tracking API at http://127.0.0.1:8001/readyz.
   Use the existing console credential privately. Password rotation remains
   deferred until completed-build sign-off under the user's standing instruction.
3. Verify the intended release, presently `3512a41`, and that `example.com`, a
   current signed authorization, approved email examples and an approved training
   lesson are available. The December 5 preflight found 21 approved templates
   and two approved lessons. Recheck the UI; those counts are historical evidence.
4. Inspect the authorization's exact dates. The existing lab RoE was verified
   through **December 20, 2026 at 19:13:33 UTC**. Keep the delivery window inside
   it. After expiry, stop and obtain actually authorized current terms; do not
   backdate or extend the old record just for a demo.
5. Use `demo-recipients.csv`. For a repeated full-send trial, make a working copy
   with a fresh run suffix in each address, keeping the two `example.com`
   addresses and one `unauthorized.example` address. Retain the exact uploaded
   file with the trial record and use synthetic data only.
6. For a full captured-mail trial, verify that the chosen Mailpit routing is
   actually active before Send. Prepare a scoped way to place a synthetic
   correlated reply in the configured reply mailbox, referencing this trial's
   captured message. If that channel is unavailable, record the reply check as
   blocked. An open inbox or a running reply worker is not a reply demonstration.

## Driver task

The current progress steps are **Select domain → Sign RoE → Recipients →
Choose/edit email → Approve → Send → Monitor**. Library selection and editing
share step 4; approval is step 5. Older scripts that describe a separate step 5
editor and step 6 approval have obsolete numbering.

1. Sign in and open **Campaigns**. If a previous campaign opens, use **Start a
   new campaign**; preserve the old campaign. In **1. Select domain**, try **Select domain**
   without selecting anything. Read the error and follow its link to **Company
   domain**. Select `example.com`, then **Select domain**. Pass: **2. Sign RoE**
   appears and the driver can correct the error without coaching.
2. Choose **Saved signed authorization**, then **Use signed RoE**. This selects
   the authorization for setup and opens **3. Recipients**. Use **Back** or
   progress step **2. Sign RoE** to inspect its approved domains, signer,
   validity and **View signed terms**. Then choose **Continue to recipients**.
   Pass: the driver reviews the selected authorization before uploading rows.
   Sign new terms only with actual owner authorization.
3. Use **Download CSV template** and locate the downloaded file. Its header is
   `email,name,department`. Upload the prepared file using **Completed recipient
   CSV**, then **Review uploaded recipients**. Pass: two allowed rows and the
   unauthorized row's rejection are clear. **Confirm validated recipients** must
   show exactly the two allowed rows from this upload, including the unnamed
   row, and exclude the rejected row.
4. In **4. Choose/edit email**, choose **Library email** and **Use this email as
   a starting point**. Give **Email subject** a unique value such as `Work Mac
   trial YYYY-MM-DD HHMM`. Edit **Email body**, keeping `[recipient name]` and
   `[training link]`. **Create fake email for review** must show the exact
   **Email preview** in **5. Approve**, with nothing sent. Use **Back**, edit
   again and create a new preview; stale wording must not stay approvable.
5. In **5. Approve**, enter a matching unique **Campaign name**. Inspect **From
   email**, **From display name**, and the lesson, hostname `127.0.0.1` and
   current dates in the visible **Delivery window and after-click training page**
   fieldset. Keep the
   window inside the RoE. Try once with a required field empty and recover via
   the error summary. Restore the value, choose **Approve campaign**, read the
   final dialog and cancel once. Reopen and approve only the exact authorized
   roster and reviewed content. Pass: the new campaign's status makes sense and
   **Send** becomes available. Record its ID; do not operate an old campaign.
6. In **6. Send**, open the confirmation and choose **Cancel**. Pass: no Send
   confirmation was given and this campaign's action remains available.
   **With current Gmail routing, stop here and record later tasks as not run.**
   Approval and cancellation do not constitute a full send trial.
7. **Only after the deployment operator has verified the chosen Mailpit scope:**
   reopen **Send**, confirm it and record the queue acknowledgement and time.
   Search the inbox by the unique subject. Pass: exactly one captured message
   for each of the two allowed recipients and none for the rejected address.
   Inspect the named greeting and unnamed recipient's neutral fallback. Queue
   acknowledgement or provider acceptance alone is not proof of captured mail,
   real-inbox delivery or readership.
8. Open the exact training link in a captured email, read the lesson and complete
   its required interaction. Use this campaign's **Open dashboard**, confirm the
   selection and **Refresh recipient results**. Pass: its click, confirmed
   interaction and training states appear. A link request alone may be a scanner.
9. Exercise the prepared synthetic reply channel for one captured trial message.
   Refresh results and observe the recipient's **Replied** value change. Record
   the message/reply reference and any operator assistance. This proves header
   correlation for the fixture, not who authored a reply. Employee phishing
   reports are a separate signal. An unavailable or unobserved reply is blocked,
   never passed merely because the worker exists.
10. Use **Report and exports**, download results CSV and evidence ZIP, locate
    both and open them. Use **Stop this campaign** only on this trial campaign,
    then confirm **Stop campaign**. Pass: it becomes recalled and its old link
    no longer starts active training. Retain the campaign and evidence; do not
    delete older records or clear the inbox.

The no-send walkthrough can establish usability through approval and Send
cancellation. It leaves sending, capture, received-message personalization,
training, reply correlation and recall behavior untested for this run.

## Manual accessibility and content checks

Repeat relevant tasks with keyboard only, then with VoiceOver or the driver's
screen reader. Record its name/version and exact problems.

- Reach navigation, progress, fields, errors, preview and dialogs in a sensible
  order. Focus must stay visible and move to the appropriate heading or error.
  Cancelling a dialog must return focus to a useful control. Check for traps.
- Read labels, required states, current step, errors and status changes. Follow
  error-summary links and confirm they focus the named field. Recover without
  guessing what failed.
- Use **Back** and return: wording and details should survive internal
  navigation. Pause at least 30 seconds with an uncommitted edit; background
  refresh must not erase it or steal focus. A full browser reload is separate
  and is not a promise to preserve sensitive draft data.
- Enter and leave the rendered email preview, and use its plain-text alternative
  when present. Inspect actual email/training content for readable wording,
  meaningful links, image alternatives, clear instructions and disclosed
  simulation/training context.
- Check text and controls at 200% zoom and reflow at a 320 CSS-pixel viewport.
  Inspect focus and text/control contrast. A wide table may scroll, but form
  actions must stay reachable without sideways scrolling of the entire form.

Automated scans prepare this review. Passing them does not establish keyboard
order, screen-reader comprehensibility, content accessibility or complete WCAG
conformance.

## Trial record

Keep records containing recipients, signed terms and downloaded evidence private.
Keep passwords, bearer tokens and private keys out of notes and screenshots.

| Run field | Observed value |
| --- | --- |
| UTC start/end; work Mac IP | |
| Driver; observer; independence/coaching | |
| Browser/version; macOS; screen reader/version | |
| Actual app release; launcher version | |
| Scope; verified outbound and reply destinations | |
| RoE ID; signer; domains; validity | |
| Exact CSV; allowed/rejected counts | |
| Campaign name/ID; subject; window/timezone | |
| Captured messages/reply references; downloaded evidence | |

Use **pass**, **fail**, **blocked** or **not run** for each task/check. Record the
actual observation, UTC time, exact error, evidence location and assistance.
Start every row as not run and fill it only from observations.

| Task/check | Result | Observation/error/evidence | Assistance |
| --- | --- | --- | --- |
| Actual work-Mac access and sign-in | Not run | | |
| Domain error recovery/selection | Not run | | |
| Current authorization review | Not run | | |
| CSV download/rejection/confirmation | Not run | | |
| Library, editing, new preview, Back | Not run | | |
| Final review, validation, approval | Not run | | |
| Send cancellation | Not run | | |
| Exact captured two-message send | Not run | | |
| Named/unnamed received greetings | Not run | | |
| Training and confirmed interaction | Not run | | |
| Observed correlated synthetic reply | Not run | | |
| CSV/ZIP downloads opened | Not run | | |
| Trial-only recall and old-link behavior | Not run | | |
| Keyboard/focus/error recovery | Not run | | |
| Screen-reader labels/status/preview | Not run | | |
| Zoom/reflow/contrast/content | Not run | | |

A full D6 result requires actual human observations, including reply and manual
accessibility/content checks. Preserve failures and blockers. This document,
previous synthetic runs and automated checks do not mark D6, pilot, broader-use
or production/RSA acceptance complete.

## Preparation evidence

Read-only checks on **December 10, 2026 at 17:42 UTC** confirmed the service
active, both APIs ready, Mailpit available with zero captured messages and the
accepted environment hash unchanged. Served HTML/JavaScript/CSS still match the
`3512a41` release. December 5's 17/17 live browser checks are automated
preparation, not this human trial. Controller inspection does not establish
`.216` access. Review content counts and RoE state at trial time. This task
did not create, approve, send, recall or modify any campaign.
