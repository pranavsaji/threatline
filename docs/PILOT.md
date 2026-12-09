# Two-week pilot

A pilot answers what the evals cannot: does a real team keep the gate switched on, and does it catch something that
matters on their work? This page is what to send a team, what they do, and what to measure.

## Who

One software team (3 to 10 people) that ships through Jira, plus one person who can act as security champion. A team
with something security-sensitive on its board (payments, sign-in, personal data, an AI feature) learns the most.

## Setup (30 minutes, once)

1. Install Threatline for Jira from the link in [JUDGE_GUIDE.md](JUDGE_GUIDE.md) ("Install").
2. Follow "The 2-minute path" there: the wizard, a champion group, **Add the gate for me** on the team's Done
   transition.
3. Put the project in **Warn-only mode** for the first three days (admin page): Threatline shows what would block but
   lets Done through, and switches back to blocking by itself.
4. Optional: the Bitbucket app or the GitHub Action for the merge gate ([GITHUB.md](GITHUB.md)).

Nothing leaves Atlassian: reviews run on Atlassian-hosted Forge LLMs, and logs hold ids, timings and counts only.

## What the team does

Work as usual. When a work item is reviewed, the developer reads the threats and either fixes the requirements or asks
the champion to accept the risk; the champion confirms or dismisses threats in the champion inbox. Dismissing a wrong
threat with a reason is the most useful thing a pilot does: it is what **Accuracy here** counts.

## What to measure

All of these come from Threatline itself (the posture page and the risk ledger), so nobody has to keep notes:

| Question | Where |
| --- | --- |
| How many reviewed work items, and how many blocked? | Posture page |
| Of the threats the champion decided, how many were right? | **Accuracy here** card ([ACCURACY.md](ACCURACY.md)) |
| How long from review to Done for blocked work items? | Dashboard gadget, mean time to verify |
| Did anyone override the gate? Why? | Risk ledger (admin page) |

And three questions to ask at the end, in person:

1. Did Threatline find something you would have shipped otherwise? Which work item?
2. Which block felt wrong, and why?
3. Would you leave the gate switched on? If not, what would change your mind?

## After

Write the answers and the four numbers up (a short paragraph per team is enough). A pilot that says "we turned it off
on day 4 because of X" is as useful as one that went well: X is the next thing to fix.
