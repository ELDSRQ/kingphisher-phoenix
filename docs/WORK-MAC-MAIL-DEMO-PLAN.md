# Reversible mail-demo plan for the existing .105 app

This is a plan and implementation contract, not an executed configuration
change. The request to continue subagent waves does not select a mail route.
No mail was sent, campaign changed, service restarted or active file replaced
while preparing this plan.

## Scope and choice

For a full synthetic demonstration, the recommendation is temporarily routing
the existing `.105` app through Mailpit, preserving its complete Gmail
configuration privately and restoring it afterward. This needs the user's
explicit choice because SMTP configuration applies to the entire app, including
other campaigns and reminder mail. It is suitable only if the exclusive demo
window and unrelated-work guards below can be satisfied. Alternatives are
keeping Gmail and demonstrating preview/approval without Send, or using a
separate isolated Mailpit instance with additional services and another address.
If existing work prevents a safe exclusive window, retain Gmail and use one of
those alternatives; do not alter other campaigns to make this plan pass.

## Read-only observations on December 10

At `2026-12-10T17:50:43Z`, the existing service was active with PID `299`, release
`3512a4129262425999e6baaaaf0cc6a0b5f866e6`, schema
`0060_delivery_authority_locks` and accepted active environment SHA-256
`08d5aa174ca62c9a92b25a5170ef8a33a1e1a49c5206430be0a5896d46c262a0`.

Outbound SMTP was `smtp.gmail.com:587`, with username/password configured,
STARTTLS enabled and implicit TLS disabled. Loopback `127.0.0.1:1025` returned
an SMTP `220` banner. The reply provider was Mailpit; system alerts were disabled.
All eleven canonical queues had zero ready, processing and delayed messages;
their 1,131 historical dead letters remained. The transactional outbox had no
undispatched rows and all 32 recipient assignments were accepted. There were no
campaign programs, but there were two saved drafts, one pending approval and
one due, unfinished training assignment.

The training count is a broad indicator, not the complete reminder-eligibility
predicate. It does not establish that a reminder will be sent, or that one
cannot be sent. Queue emptiness is only a snapshot. Current readiness for a
global mail switch is therefore **not established**.

The active environment is
`/home/builder/kp-runtime-releases/3512a4129262425999e6baaaaf0cc6a0b5f866e6-20261107T163000Z-3lkij1v3/source/.env`.
The service is user-owned `kp-supervisor.service`; connect as
`builder@192.168.1.105:2222`. Preserve its existing drop-in, original unit,
shared data directory and seven infrastructure containers in place.

## Exact proposed transition

Only these six settings may change in the active environment:

| Key | Temporary value |
| --- | --- |
| `KP_WORKER_EMAIL_PROVIDER` | `smtp` |
| `KP_WORKER_SMTP_ADDRESS` | `127.0.0.1:1025` |
| `KP_WORKER_SMTP_USERNAME` | empty |
| `KP_WORKER_SMTP_PASSWORD` | empty |
| `KP_WORKER_SMTP_STARTTLS` | `false` |
| `KP_WORKER_SMTP_SSL` | `false` |

Explicitly clear both authentication fields. Keep the sender and every other
key unchanged, including `KP_WORKER_AUDIT_ANCHOR_LOCAL_DIR`, database/Redis
bindings, training URLs, console credentials and the preserved fallback
`KP_WORKER_MAILPIT_SMTP`. Do not copy Gmail credentials into Mailpit, rotate
passwords, change campaign authorization or replay old jobs.

Use a separately reviewed offline transition tool. The console settings writer
is intentionally unsuitable for this transition: `_atomic_update_env` retains
blank secret values, and `_require_fresh_credentials_for_rebound_destinations`
rejects a destination change without freshly supplied existing credentials.
`WorkerSettings.validate_provider_credentials` also requires SMTP username and
password together. Do not bypass those protections in the product API.

## Minimum tool contract before any execution

1. **Dry-run default and exact authorization.** `plan` performs bounded reads
   only; it does not stage files, stop services or arm recovery. Applying a plan
   requires an explicit execution flag and a new receipt binding the user's
   selected mail-demo scope, complete plan digest, target, source and proposed
   environment hashes. The November 8 audit-epoch authorization does not grant
   this change. Use a unique run directory, a single foreground owner and a
   private exclusive coordinator lock; refuse a second owner or existing run.
2. **Bind the actual runtime.** Require builder's reviewed user/session bus,
   host `Docker`, native engine `1e63b43c-027f-4c1b-954a-0c29ea867b33`, exact
   seven container IDs and full typed mounts, source and served asset hashes,
   schema `0060`, shared-data symlink, original unit and owned drop-in. Bind the
   current active environment's entire hash, inode, owner and private mode.
   Compare the current accepted November 8 epoch, not its older environment
   hash. Refuse unexpected environment overrides, key duplicates/case aliases,
   symlinks, path drift or unsupported configuration.
3. **Establish an exclusive, quiet window.** Inspect all eleven queue topics,
   undispatched outbox, nonterminal recipient assignments, existing campaign
   schedules, recurring programs, reminder eligibility through the planned
   window end and any other SMTP-producing role. Require no unrelated eligible
   work. Preserve drafts/pending approvals without activating or modifying them.
   Arrange exclusive operator use and no other launches during the window,
   without revoking existing sessions or rotating credentials; an offline
   configuration tool does not enforce that admission rule. If exclusive use
   cannot be established, this global plan must not run;
   use an isolated demo or preview-only demonstration. A polling guard cannot
   eliminate races with another operator or a newly eligible producer.
   Reminder eligibility must include the full `followup_jobs.py` predicate:
   `completed_at IS NULL`, `due_at <= evaluated_time`, `followup_sent_at IS NULL`,
   future access expiry and linked recipient assignment;
   active/nondeleted recipient with mailbox, active tracking token, current
   campaign/RoE/allowlist/exclusions, matching training verifiers and permitting
   global safety state. Check future eligibility through the window end too.
   That worker commits `followup_sent_at` before SMTP; capturing an unrelated
   reminder would consume its normal no-retry claim even though Gmail never
   received it. The broad due-training count above is not this proof.
4. **Checkpoint privately before publication.** Record queue/DLQ hashes and
   original business/audit/cipher facts. Stop only the reviewed user service,
   retain its original cgroup path, and prove that cgroup and descendants are
   empty. Recheck the workload boundary after stop. Keep a no-clobber hardlink
   of the original active environment inode, plus private byte copies and hashes
   of configuration/unit/drop-in. Capture PostgreSQL dump/globals, binary Redis
   `DUMP` values with absolute expiries, and project data using the established
   bounded checkpoint patterns. All raw payloads stay on `.105`. Check space
   beforehand; never delete anything to fit a checkpoint. Preserve current and
   historical audit witnesses and every old dead letter.
5. **Validate the exact candidate.** Build a separate mode-0600 candidate with
   exclusive creation. Preserve all non-target raw lines and parsed values;
   refuse duplicate target assignments instead of guessing. Validate the full
   candidate with the pinned operator/worker settings classes and confirm
   effective unauthenticated SMTP at `127.0.0.1:1025`, STARTTLS/SSL off, and no
   inherited authentication aliases. The installed current classes treat empty
   environment values as unset. Prove all non-target keys and source files are
   unchanged. Do not supply constructor SMTP overrides to make validation pass:
   settings resolve constructor arguments before environment, dotenv and secret
   sources. Validate the same clean environment/configuration bindings the
   restarted service and every SMTP-producing child will actually use.
   Acquire the same parent-directory advisory lock used by `env_store` around
   baseline comparison and publication, in addition to the coordinator lock;
   use that writer lock for restoration too, so console updates cannot race it.
   Fsync candidate and directory, recheck baseline identity/hash,
   then atomically publish only that candidate and fsync its parent.
6. **Start and verify before the human sends.** Restart only the same owned
   service. Verify all thirteen native children use the pinned source/venv and
   intended SMTP values, both APIs are ready, exact console assets match, the
   Mailpit API responds, and original container/mount/data/audit identities are
   preserved. Receipt metadata must distinguish this SMTP configuration proof
   from an actual captured message. No campaign or mail action belongs in the
   configuration transition. The human's reviewed synthetic campaign remains
   the only permitted demo activity.
7. **Own failure recovery.** Recovery must be phase-aware and independently
   bounded if the foreground connection fails. Before any demo activity,
   recovery may restore/start the old configuration only after unchanged
   workload and exact config/ownership proofs pass. After demo activity, never
   automatically start Gmail while demo deliveries, reminders or outbox rows
   remain. If their intended provider is uncertain, retain all state and leave
   the owned service stopped for inspection. Never operate on an unexpected
   replacement service or configuration. Disarm only the task's own recovery
   timer on completion; retain its definitions and evidence so it cannot later
   override an intentional user stop.
8. **Restore without discarding the demonstration.** Quiesce again and prove
   every demo send/reminder/outbox job is terminal and no demo mail can become
   eligible after Gmail returns. In particular, a never-started
   `reviewed_direct` job binds its provider on its first delivery; leaving it
   queued while restoring Gmail can bind and send through Gmail. An already
   Mailpit-bound job instead rejects provider drift. Prove both paths are fenced;
   do not infer safety only from the latter refusal. Retain captured messages, campaign/recipient
   records, training/reply observations, exports and audit history. Keep the
   temporary environment inode privately too. Restore the byte-exact original
   environment atomically only if the live file still matches the expected
   temporary hash and no non-target setting changed. Otherwise refuse to
   overwrite concurrent user edits and report the drift. Do not restore an old
   database/Redis checkpoint over the new demo evidence. Restart the same
   service, verify exact original environment hash/effective Gmail settings and
   preserved containers/source/assets/data, and record that configuration was
   restored. Do not send a Gmail message as an implicit restoration test.

The development-upgrade and audit-epoch tools supply useful preservation and
checkpoint patterns, not executable commands for this plan. The former pins
the historical `0045` starting schema and original checkout; the latter pins
the earlier anchor change. Neither may be rerun against the current runtime.
No migration, installer, Compose recreation or audit-epoch change is needed.

## Required validation for the later implementation wave

Use meaningful isolated tests for dry-run non-mutation; wrong app/schema/engine/
container/config/inode refusal; all six exact key changes and non-target byte
preservation; clear-both-credentials model validation; permission-safe,
no-clobber checkpoints; queued/delayed/future-reminder and outbox refusal;
interruption at each publication/restart stage; phase-aware fallback; and
restore refusal after configuration or workload drift. Tests must prove that
no old DLQ is replayed and no demo job can cross back to Gmail, including
never-started and already-provider-bound direct sends. Include future reminder
eligibility, its pre-SMTP committed claim, environment precedence and concurrent
console-writer locking in those tests. Integration
requires a synthetic isolated rehearsal before the root agent applies anything
to the normal app under the user's selected scope.

Private planning evidence is in
`data/qualification/demo-waves-20261210/mail/`. Human approval of actual campaign
content/recipients, observed captured mail/replies and manual accessibility
acceptance remain distinct from a configuration tool's success.
