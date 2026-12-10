# Work Mac demonstration

**Current scope:** `.105` uses Gmail SMTP, with its accepted configuration
unchanged in the December 10 read-only check. Opening Mailpit does not redirect
Send. Complete steps 1–6 without sending under the current configuration.

For a full synthetic demo, temporarily routing the entire `.105` app to Mailpit,
preserving complete Gmail settings and restoring them afterward, is recommended
so messages can be captured and inspected. This changes routing for every
campaign and requires the user's explicit scope choice. Alternatives are to
keep Gmail and demonstrate without sending, or create a separate isolated
Mailpit instance with additional services and a different address. No routing
change is authorized by silence.

1. In Terminal in the kit folder on the actual work Mac (`.216`), run
   `/bin/bash Open-KingPhisher.command --check`, then
   `/bin/bash Open-KingPhisher.command`, sign in and open **Campaigns**. Keep Terminal open.
   Console: http://localhost:8000/console/; inbox: http://localhost:8025/;
   tracking readiness: http://127.0.0.1:8001/readyz. A controller connection does
   not prove work-Mac access. See `README.md` if SSH needs a public key. If an
   old campaign opens, use **Start a new campaign** and preserve the old one.
2. In **1. Select domain**, select `example.com`, then **Select domain**. In
   **2. Sign RoE**, choose its current signed authorization and **Use signed RoE**.
   In **3. Recipients**, use **Back** to inspect the selected authorization's
   domain, signer, **View signed terms** and dates, then **Continue to recipients**.
   The lab RoE ends December 20, 2026 at 19:13:33 UTC; recheck its current
   state and fit the delivery window within it. Do not reuse it after expiry.
   Sign new terms only with the domain owner's actual authorization.
3. In **3. Recipients**, use **Download CSV template** and locate the file.
   Upload `demo-recipients.csv` through **Completed recipient CSV**, then
   **Review uploaded recipients**. Expect two allowed rows and one rejected row
   from `unauthorized.example`. **Confirm validated recipients** must show only
   the two allowed rows, including the row with no name.
4. In **4. Choose/edit email**, select **Library email**, then **Use this email
   as a starting point**. Give **Email subject** a fresh value such as
   `Work Mac demo YYYY-MM-DD HHMM`, edit **Email body** and
   **Create fake email for review**.
   Check the sample greeting, training link, rendered email and plain-text
   version. Use Back, edit again and make a new preview; the stale wording
   must not remain approvable.
5. In **5. Approve**, give **Campaign name** a fresh value such as
   `Work Mac demo YYYY-MM-DD HHMM`. Inspect sender, approved training lesson and
   delivery window. Review the exact authorization, recipients and content.
   Cancel the approval dialog once, then reopen and approve only your new
   campaign. Record its ID; do not operate an existing real campaign.
6. In **6. Send**, open the confirmation and choose **Cancel**. Leave Send
   available without confirming it. **Stop here with current Gmail routing.**
   Record the remaining full-send checks as not run.
7. **Only after the operator has verified the selected Mailpit demo routing:**
   confirm Send and find exactly two matching messages in the test inbox; the
   rejected address must receive none. Inspect the named greeting and neutral
   fallback. A queue acknowledgement alone does not establish captured mail or
   real-inbox delivery.
8. Follow the exact training link from a captured message. Complete the lesson,
   open this campaign's dashboard and refresh results. Check click, confirmed
   interaction and training state. A link request alone can be a scanner.
9. Use the operator-prepared synthetic reply channel for one captured trial
   message and observe its recipient's **Replied** state change after refresh.
   Record the message/reply reference and any help. This demonstrates header
   correlation, not who authored a reply. Mark this check blocked if a scoped
   reply channel is unavailable; employee phishing reports are a separate signal.
10. Download the results CSV and evidence ZIP and open both. Stop only this new
    campaign and verify its old link no longer starts active training. Preserve
    its records and captured messages.

Record the release, browser/version, campaign ID, UTC time, exact uploaded CSV,
observed results, exact errors and coaching. Use pass/fail/blocked/not run for
each task; do not prefill a passing human result.

One independent human driver must complete the full journey, including the
observed correlated reply, for full human acceptance. Repeat relevant tasks
with keyboard only and a screen reader: check labels, error links, current-step
and status announcements, visible focus, dialog cancellation and preview
entry/exit. Use Back and return to confirm draft values survive internal
navigation; pause 30 seconds with an uncommitted edit to check background
refresh. Check 200% zoom, 320 CSS-pixel reflow, contrast and actual email/training
content. Automated scans do not substitute for these observations. No second
account is universally required for this on-prem trial.

This checklist prepares a controlled synthetic demonstration. Production/RSA
and broader pilot acceptance retain their separate documented evidence gates.
