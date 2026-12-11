# Who can clear the gate: separation of duties

A security requirement at or above the site's blocking level (High by default) blocks Done and merge until it is
Verified, Not applicable, or covered by an approved risk acceptance. Not applicable and risk acceptances were always a
security champion's decision. Verified used to need only edit permission on the work item, so the developer the gate
holds, or their coding agent through MCP, could mark every requirement Verified with any pull request link and clear
it. The ledger recorded it, but nothing stopped it.

Now a Verified requirement that would block counts only when someone independent stands behind it:

| Who verified it | What it takes to count towards Done and merge |
| --- | --- |
| A security champion, in the panel | Nothing more: their verification is their confirmation (a second champion's, if the site needs one) |
| Anyone else who can edit the work item (the developer, a tech lead) | A champion's **Confirm verified** in the panel, or a fix check that shows the change fixes it |
| A coding agent (Rovo or MCP `verify-requirement`), whoever it acts for | The same: an agent's verification never counts as a champion's |
| CI, with the pull request's change (`diff`) | The fix check: "fixed", with a quote code finds in the added lines, counts ([FIX_CHECK.md](FIX_CHECK.md)) |
| CI, with passing tests only (no `diff`) | A champion's confirmation. CI's reply says so and asks for the diff (`fixCheck: "not_sent"`) |

**A champion who wrote the code confirms their own work.** Threatline knows who is a champion, not who implemented the
work item, so a champion's own verification counts as their confirmation. Separation of duties therefore holds only as
far as the champion group is kept apart from the people whose work it gates. On a one-person evaluation site (the judge
path) the same account is both, which is why its verification clears the gate at once.

It is never hidden. The panel says **Verified and confirmed by the same champion** under such a requirement (instead of
"Confirmed by a security champion"), and the ledger entry records `selfConfirmed: true`: on `requirement.verified` when a
champion verifies in the panel, and on `requirement.verification_confirmed` when a champion confirms a verification
their own coding agent made.

A site whose champions also write the code they gate can make it strict: **A champion's own verification needs a second
champion** under "Who can clear the gate" on the admin page (`requireSecondChampion: true`; off by default). Then a
champion's Verified waits for a champion like anyone else's, the champion who verified it is not offered **Confirm
verified** (the server refuses it too), and any other champion confirms it. A self-confirmation saved before the site
turned it on stops counting until another champion confirms it. A fix check that shows the change fixes it still counts,
unless the fix check is hold-only. The option does nothing while separation of duties is off.

Until then the requirement stays Verified (its evidence is kept and shown) and the gate says what is missing:
`verification_unconfirmed`, "1 verified requirement at High or above needs a security champion to confirm it, or CI to
send the pull request's change so the fix check can show it is fixed." The panel marks it **Waits for a champion**, and
a champion sees **Confirm verified** beside it.

The rules (code, not a model):

- **A confirmation is ledgered before it is saved** (`requirement.verification_confirmed`, with who verified it and the
  evidence), and saved only if the requirement is still Verified.
- **Any later status change clears it.** Reopened and verified again, a requirement needs a new confirmation; a
  champion's earlier word does not carry over to new evidence.
- **Only requirements that would block are held.** Below the blocking level nothing changes.
- **Not applicable and accepted risks are unchanged**: they were always a champion's call.
- **A fix check never verifies an open requirement.** It holds a Verified one it cannot show fixed, and its "fixed"
  lets a developer's own verification count without a champion. That is one AI judgement of the pull request: a site that
  wants a person every time turns it off (`fixCheckReleases: false`, "Who can clear the gate" on the admin page).
- **A fix check speaks only for the verification it checked**: the commit the CI evidence names, the pull request the
  verification links to, or a check that finished (or was confirmed) after the requirement was last verified. A
  requirement reopened and verified again with a note is not released by a check of the code it had before.
- **Finished work is not reopened.** A verification made before the rule existed (before 2026-12-03, or with no
  recorded time) was accepted under the rule of its day and keeps counting. Anything verified since needs a champion or
  a fix check.

A site with no security champions, or that chooses to trust its editors, can turn this off in the site policy
(`independentVerification: false`). Then anyone who can edit a work item can clear its gate by marking requirements
Verified, as before; every change is still ledgered.

## CI tokens name their projects

A CI token verifies requirements, so it follows least privilege: a new token must name the projects it may report for
(`PAY, SEC`). Tokens created before this rule, with no projects, keep working for every Threatline project; the admin
page marks them "created before tokens named projects: rotate it".
