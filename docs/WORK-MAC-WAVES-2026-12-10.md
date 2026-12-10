# Work Mac demo preparation — December 10 waves

The existing `.105` application remains release `3512a41`, schema `0060`, with
its accepted environment unchanged. Three agents completed disjoint tasks and
then independently reviewed one another's outputs. Root integrated the fixes.

| Task | Result |
| --- | --- |
| A1: Mac access | Added explicit foreground SSH and a local public-key preparation helper that preserves existing keys and refuses partial, mismatched or symlinked pairs. |
| H1: Human trial | Added the current seven-step trial, blank observation record and manual accessibility/content/reply checks. Corrected the shared D6/operator guide and access examples. |
| M1: Mail plan | Prepared the exact six-key, privately checkpointed Mailpit transition and restoration contract. No transition tool or active configuration change is claimed. |
| R2: Mail review | Incorporated full reminder eligibility, pre-SMTP committed follow-up claims, real environment precedence, shared configuration-writer locking and both provider-binding restore cases. |
| R3: Trial review | Corrected commit-button order, Back navigation for signed terms, subject editing in step4, campaign naming in step5 and the visible delivery fieldset. |
| R4: Access review | Found and fixed inherited SSH forwarding rules with `-F /dev/null`; explicit identity selection remains available. |

## Validation

- Ten launcher/key-preparation behavioral tests pass. They cover preservation,
  malformed keypairs, occupied-port refusal, owned-child cleanup, exact loopback
  forwards and real `ssh -G` effective configuration. The new inheritance test
  reproduced an unwanted LAN forward before the fix and passed afterward.
- Bash 3.2 syntax, ShellCheck, focused Ruff lint/format and diff checks pass.
- The final launcher passed a real three-port readiness check from controller
  `.104`, using unused local ports `21800`, `21801`, `21825`. Its own listeners
  closed afterward. Existing connections were preserved.
- Fresh read-only checks confirmed both APIs ready, exact deployed assets,
  service PID299 and accepted environment SHA-256
  `08d5aa174ca62c9a92b25a5170ef8a33a1e1a49c5206430be0a5896d46c262a0`.
- The original PR178 candidate passed all three CI jobs. Consult
  [PR178](https://github.com/ELDSRQ/kingphisher-phoenix/pull/178) and the private
  qualification receipts for updated candidate and merged-main CI results.
  The earlier December5 live browser
  sweep remains dated evidence of its actual 17 checks, not a new human run.

Use the [access kit instructions](../scripts/operator/mac-demo/README.md) and
[human trial](WORK-MAC-HUMAN-TRIAL.md). The helper creates a dedicated key only
when the person on the Mac explicitly runs `prepare-access.command --create`;
its default `--show` is read-only. Share only the printed public line for
enrollment. No real key was created or enrolled by this work.

## Remaining evidence and scope

Actual `.216`→`.105` authentication has not been observed. The work Mac rejected
the controller's SSH login; that does not establish whether the work Mac's own
outbound authentication succeeds. A controller tunnel is not a substitute for
that test. Human trial, keyboard/screen-reader/content review and actual reply
correlation remain unperformed.

The active mail destination remains Gmail SMTP. For a full synthetic demo,
temporarily routing the entire existing `.105` app to Mailpit while preserving
and later restoring Gmail settings is recommended only if an exclusive demo
window and zero unrelated eligible mail can be proven. This affects all
campaigns/reminders and requires the user's explicit scope choice. Alternatives
are retaining Gmail for preview/approval without sending, or a separate
isolated Mailpit demo with additional services and another address. Existing
drafts and unfinished training work remain untouched; empty queues alone do
not establish that the global transition is safe. See the
[concrete plan](WORK-MAC-MAIL-DEMO-PLAN.md).

No mail, campaign mutation, runtime restart, configuration change, key
enrollment or cleanup was performed. Original controller UX changes and older
qualification evidence remain preserved. Production/RSA remains NO-GO.

Private evidence and task matrix: `data/qualification/demo-waves-20261210/`.
