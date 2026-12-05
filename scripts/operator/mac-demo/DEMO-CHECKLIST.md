# Work Mac demonstration

**Current mail destination:** `.105` uses Gmail SMTP as observed December 5,
2026. Steps 6–8 that require captured mail apply only after the deployment
operator has explicitly configured and verified a Mailpit demo. With the
current configuration, stop after preview/approval; do not assume that the
local inbox makes sending capture-only.

1. Run `Open-KingPhisher.command`, sign in, and open **Campaigns**. Confirm the
   console, test inbox and recipient training URLs in `README.md` respond.
2. Select the synthetic `example.com` domain. Choose its current signed RoE
   and inspect its domain and dates. On December 5, 2026 the existing lab RoE
   ends December 20, 2026; recheck it at the time of the demonstration. Sign
   new terms only when you have the domain owner's actual authorization.
3. Upload `demo-recipients.csv` and review it. Expect two allowed rows and one
   rejected row from `unauthorized.example`. Confirm only the two allowed rows.
4. Choose an approved library email, edit its wording, and create a preview.
   Check the named greeting and neutral fallback, the training link, and the
   rendered and plain-text versions. Editing again must require a new preview.
5. Give the campaign a fresh name such as `Work Mac demo YYYY-MM-DD HHMM`.
   Inspect its sender, training lesson and delivery window. Review the final
   authorization, exact recipients and content, then approve your new campaign.
6. Open **Send**, cancel once, and confirm nothing was queued. Reopen Send only
   after confirming the configured destination is the synthetic Mailpit sink.
   Confirm the send and find exactly two matching messages in the test inbox;
   the rejected address must receive none. A queue acknowledgement alone does
   not establish delivery.
7. Follow a training link from the captured message. Complete the lesson, open
   the campaign's dashboard, refresh results and check click, confirmed
   interaction and training state. A link request alone can be a scanner.
8. Download the results CSV and evidence ZIP and open both. Stop only this new
   campaign and verify its old link no longer starts active training.

Record the release, browser/version, campaign ID, time, observed results and
exact errors. For human acceptance, a person must independently drive the full
journey, check keyboard navigation and a screen reader, review email/training
content, and observe a correlated reply through the configured reply mailbox.
Reply and employee phishing-report signals are distinct. An unconfigured or
unobserved reply is an unfinished check.

This checklist prepares a controlled synthetic demonstration. Production/RSA
and broader pilot acceptance retain their separate documented evidence gates.
