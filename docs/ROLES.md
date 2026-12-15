# Roles and permissions

Threatline decides who may do what from one permission map (`packages/core/src/rbac.ts`). Every Custom UI resolver and
every Rovo or MCP action is registered in it against one capability, and each capability lists the roles that hold it.
The resolver table refuses a caller whose roles do not hold the capability before any other code runs; a key the map
does not know is refused. Finer rules (who may approve which severity, never approving your own request, Not applicable
being a champion's call) are decided where the action happens and only ever narrow what the map allows.

Tests keep this honest (`apps/core/test/rbac.test.ts`):

- every resolver and every manifest action is in the map, and the map names nothing that does not exist;
- each Rovo/MCP action checks the caller at the level its capability names (edit, browse, or visible work items);
- every resolver is called as six personas (viewer, developer, tech lead, champion, Jira admin, a champion of one project
  only) and runs or is refused exactly as the map says;
- this table is generated from the map, and the test fails if the two differ.

## Roles

Roles come from Jira on every call, never from Threatline's own storage. A lookup that fails grants nothing.

| Role | Who holds it |
| --- | --- |
| **Viewer** | Anyone who can browse the work item (Jira's Browse projects permission). |
| **Developer** | Anyone who can edit the work item (Jira's Edit issues permission). |
| **Tech lead** | Members of the site's tech lead group (`techLeadGroup`), of any extra site-wide tech lead groups, and, on a project's work items, of that project's tech lead groups. |
| **Security champion** | Members of the site's champion group (`championGroup`), of any extra site-wide champion groups, and, on a project's work items, of that project's champion groups. |
| **Jira administrator** | Jira's Administer Jira global permission. |

**Per project.** `roleGroups.projects` adds groups whose members hold the role only on that project's work items, so a
team's own champion can decide its threats without deciding everyone's. On the site-wide surfaces a project champion is
a champion of their projects only: the champion inbox shows and decides only those projects' items, and suppression
rules (site-wide) stay with site-wide champions and admins. Extra site-wide groups go in `roleGroups.site`.

Roles are set on the admin page (**Roles**), which also lists each group's members; group membership itself is managed
in Atlassian administration. Every policy change is recorded in the risk ledger (`policy.changed`).

## Permissions

| Capability | Viewer | Developer | Tech lead | Security champion | Jira administrator | Endpoints | Finer rule |
| --- | :---: | :---: | :---: | :---: | :---: | --- | --- |
| **See the review, threats, requirements, history and what-if** (`review.read`, work item) | ✓ | ✓ | ✓ | ✓ | ✓ | `panel.get`, `panel.status`, `panel.threats`, `panel.enrich`, `panel.delivery`, `panel.memory`, `panel.diff`, `panel.whatIf`, `panel.export`, `panel.epic`, `panel.epicExport`, `threat.explain`, `attestation.check`, `get-review` (action), `get-security-requirements` (action), `explain-threat` (action), `check-change-risk` (action), `get-review-context` (action) |  |
| **Start or re-run a review** (`review.run`, work item) |  | ✓ |  |  |  | `panel.rerun`, `start-review` (action) |  |
| **Create requirement sub-tasks, change a requirement’s status, publish the threat model, copy a merge attestation** (`requirement.manage`, work item) |  | ✓ |  |  |  | `requirements.create`, `requirements.setStatus`, `confluence.publish`, `attestation.copy`, `verify-requirement` (action), `get-merge-attestation` (action) | Not applicable needs a security champion; a verification counts once a champion confirms it or the fix check shows the fix (docs/VERIFICATION.md). |
| **Confirm a verification or a fix the fix check could not show** (`requirement.confirm`, work item) |  |  |  | ✓ |  | `requirements.confirm`, `fixCheck.confirm` |  |
| **Accept, dismiss, edit or merge threats; confirm a review held for a champion; unhide a suppressed threat** (`threat.triage`, work item) |  |  |  | ✓ |  | `threats.triage`, `review.confirm`, `suppressions.unhide` |  |
| **Request a risk acceptance** (`risk.request`, work item) |  | ✓ |  |  |  | `acceptance.request`, `request-risk-acceptance` (action) |  |
| **Approve or reject a risk acceptance** (`risk.approve`, work item) |  |  | ✓ | ✓ | ✓ | `acceptance.decide` | Who may approve each severity, and whether two approvers are needed, is the site’s approval rules (default: High and Critical need a champion or admin); never the requester. |
| **Revoke a risk acceptance** (`risk.revoke`, work item) |  | ✓ | ✓ | ✓ | ✓ | `acceptance.revoke` | Only its requester or approver, a security champion or an admin. |
| **Use a break-glass override (at most 72 hours, written reason)** (`override.request`, work item) |  |  |  |  | ✓ | `override.breakglass` |  |
| **Confirm another person’s break-glass override, where the site requires two people** (`override.confirm`, work item) |  |  |  | ✓ | ✓ | `override.confirm` | Never the person who requested it. |
| **See posture, release readiness and controls across projects** (`posture.read`, site) | ✓ | ✓ | ✓ | ✓ | ✓ | `posture.get`, `posture.drill`, `release.report`, `posture.controls`, `posture.controlDrill`, `release-readiness` (action), `posture-summary` (action) | Only work items the caller can see in Jira are counted or named. |
| **Open the champion inbox** (`inbox.read`, site) |  |  |  | ✓ | ✓ | `inbox.list` | A project champion sees only their projects’ items. |
| **Confirm or dismiss threats from the champion inbox** (`inbox.decide`, site) |  |  |  | ✓ |  | `inbox.decide` | A project champion decides only their projects’ items. |
| **See, create and revoke suppression rules** (`suppression.manage`, site) |  |  |  | ✓ | ✓ | `suppressions.list`, `suppressions.create`, `suppressions.revoke` | Site-wide groups only: a project champion does not manage site rules. |
| **Site policy, roles, projects, budgets, keys, CI tokens, ledger export and verification, demo data** (`admin.manage`, site) |  |  |  |  | ✓ | `admin.seed`, `admin.setupStatus`, `admin.championGroupStatus`, `admin.getPolicy`, `admin.setPolicy`, `admin.roles`, `admin.warnOnly`, `admin.warnOnlyEnd`, `admin.purgeProject`, `admin.resumeReviews`, `admin.runs`, `admin.usage`, `admin.setNotifications`, `admin.getHouseRules`, `admin.setHouseRules`, `admin.installGate`, `admin.projectStatuses`, `ledger.verify`, `ledger.export`, `ledger.proof`, `ledger.treeHead`, `compliance.export`, `keys.public`, `keys.rotate`, `keys.copied`, `ci.tokens`, `ci.createToken`, `ci.revokeToken` |  |
| **Submit an AI review run (Rovo agent)** (`agent.submit`, work item) |  | ✓ |  |  |  | `submit-threat-model` (action) | Only with the review’s one-time submission token, and only the site’s review authors when set. |

## Approval rules

A risk acceptance needs an approver other than the requester. By default a tech lead approves Low and Medium (up to the
site's `techLeadMaxSeverity`), and a tech lead may accept such a risk themselves; High and Critical need a security
champion or a Jira administrator. A site can set its own rule per severity (`approvalRules`): which role approves, and
whether **two different approvers** are needed. With two, the first approval is recorded and the acceptance waits for a
second, different person; neither may be the requester, and nobody counts twice. The rule is judged at the
requirement's current severity, so a requirement raised to Critical after the request needs Critical's approvers.

**Break-glass.** A Jira administrator may override the gate for up to 72 hours with a written reason. A site that sets
`breakGlassApprovals: 2` needs a second person: the administrator's override becomes a request, and it takes effect only
when a security champion or another administrator confirms it in the panel within 24 hours. Both people and the reason
are in the risk ledger.

## A project's own blocking level

The site blocks at one severity (`blockAtOrAbove`, High by default). A project can block at its own level instead
(`projectBlockAt`, on the admin page under *Severity policy*): stricter for a payments project, looser for a project that
holds design documents. Every place that judges a work item reads the policy through one function
(`policyForProject`): the Done gate and merge check, assembly, the verifier's calibration and the full threat model.
Projects not named use the site's level. A change is recorded in the risk ledger with its old and new values, like
every role and approval change, so loosening a project's gate always leaves a trail.

## Separation of duties already built in

- A developer's own verification of a blocking requirement counts once a champion confirms it or the fix check shows the
  fix ([VERIFICATION.md](VERIFICATION.md)). A champion's own verification confirms itself and the panel marks it
  "Verified and confirmed by the same champion"; a site can require a second champion instead (`requireSecondChampion`).
- Threats that wait for a person are decided by a security champion, never by an admin alone.
- A coding agent acting for a champion never counts as the champion.
- Submitting an AI review run needs the review's one-time token, and only the site's review authors when set.
