# Human-reviewed workflow, rules and execution monitor

The five workflow surfaces are restored as a bounded local investigation task
system rather than a remote command executor. The existing manual case
workspace is unchanged. Legacy action execution and its 410/501 guards remain
unchanged; no external tool, shell, network scan, AI call, or automatic response
is dispatched by the new workflow.

1. Draft a playbook using 1–12 short manual task descriptions. The owner reviews
   the exact title/steps and approves the displayed revision and SHA-256 digest.
   Editing creates a fresh revision and clears approval. An outdated automation
   must be configured again using the current approved revision.
2. Create an immutable rule counting all observations or one of the four
   supported evidence observation kinds from an existing offline capture
   comparison. The preview verifies both archived capture byte hashes and the
   signed metadata, returns the exact matching finding and frame references,
   and determines whether the observation threshold is met. It does not claim
   that a host is compromised. A missing comparison is not evidence of zero
   observations. New evaluations require the current decoder version. Signed
   historical decoder comparisons remain archived, but must be re-imported
   from their original captures for new rule review or automation.
3. Configure a manual automation selecting an approved playbook revision and an
   existing rule. Select an archived comparison, preview it, and explicitly
   create pending internal tasks. The backend verifies approval and re-evaluates
   the evidence at this point. If the threshold is not met, no tasks are created.
   Repeated requests for the same configuration and comparison reuse the same
   execution rather than adding duplicate tasks.
4. In the execution monitor, explicitly start the next task, perform the manual
   review, and record completion with a nonempty analyst note. Tasks must be
   handled in order. The execution becomes completed only when every manual
   task is recorded complete; cancellation marks unfinished tasks cancelled
   while retaining completed tasks and all actor/time audit events. A completed
   record represents an analyst assertion, not proof that an external action
   ran. An individual execution whose evidence can no longer be verified does
   not hide other recorded executions. An authorized reviewer may cancel its
   remaining tasks with a reason, but cannot start or record completion from
   unverified evidence.

Reads and role-appropriate writes pass through the authenticated, same-origin
project gateway and the backend's existing private pilot service authorization.
Only the owner/administrator can approve; viewers can read but cannot change
or run a workflow. The source evidence must be in the same project. The
project-specific SQLite snapshot includes its full audit sequence and is
protected by a project/domain-bound HMAC, using the configured evidence key
(or stable service token fallback). Changing the key will invalidate the saved
state. SQLite transactions commit state and audit together; tampering is
rejected, including a changed source capture when evaluating or viewing its
execution. The signed snapshot does not protect against a privileged operator
who also holds the signing key or deletion/rollback of the entire database.
Retained data belongs under `NETFUSION_DATA_DIR/review_workflow/<project>/`;
back up this state together with the associated `evidence` directory and
its stable integrity key. Lists include retained records only; quotas bound the
local state and audit.

## New scoped API

Every path below exists under backend `/review-workflow`, proxied through
`/api/projects/<id>/review-workflow`:

* GET `/dashboard`, `/evidence`, `/playbooks`, `/rules`, `/automations`,
  `/executions`, `/executions/<id>`.
* POST `/playbooks` with title and steps (strings), PUT `/playbooks/<id>`
  with title, steps and expected revision, POST `/playbooks/<id>/approve`
  with exact revision and digest.
* POST `/rules` with title, kind and minimum count;
  POST `/rules/evaluate` with rule_id and comparison_id.
* POST `/automations` with title, playbook_id, revision and rule_id;
  POST `/automations/<id>/run` with comparison_id.
* POST `/executions/<id>/tasks/<number>` with action (`start` or
  `complete`) and note; POST `/executions/<id>/cancel` with note.

No user-provided project/actor ID or target URL/path is accepted in these
strict request schemas.

## Verification

The dedicated API tests construct the real project authorization boundary, use
the golden PCAP bytes and actual signed comparator, create and approve a
playbook, preview and run, assert manual task order, re-open the retained
execution from a separate Python process, and check invalid input, tampered
state/source, stale approval, project/role isolation, concurrent idempotency
and cancellation. A separate Next gateway test checks strict method/route,
same-origin, authentication, bounded request and authorization forwarding.
