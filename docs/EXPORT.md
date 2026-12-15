# Export the threat model

The issue panel's **Export threat model** button (next to Publish to Confluence) builds the latest review's threat
model in two formats:

- **Markdown** (`threatline-PAY-7-r2.md`) to attach to a ticket, paste into a design doc or keep in the repository. It
  includes the verdict and risk score, each threat (most severe first) with its severity, likelihood and impact,
  STRIDE category, status (confirmed, waiting for a security champion, or for information), component, ASVS/CWE/OWASP
  mappings, plain-language summary and scenario, the quoted design text with its source, and the
  [house rules](HOUSE_RULES.md).
- **SARIF 2.1.0** (`threatline-PAY-7-r2.sarif`) for tools that import security findings, such as DefectDojo, a SIEM or a
  GRC tool. Each threat has one rule and one result: `level` comes from severity, and the GitHub/DefectDojo
  `security-severity` scale is 9.5, 8.0, 5.5 and 2.5. CWE mappings become `external/cwe/cwe-N` tags. The work item and
  component are the logical location, and the quoted sources are related locations. Results also carry
  `partialFingerprints`, so a re-import matches the same threat. GitHub code scanning needs a file and line in the
  repository, which a design-level threat does not have, so use a SARIF importer rather than code scanning.

## What is in it

Only what the person exporting may see, using the panel's own scoping:

- A threat that cites a source they cannot open is left out, and the panel says how many were left out.
- House-rules details are included only when they can open every source.
- Dismissed and covered threats are never exported.

The builders are pure (`packages/core/src/render/threat-model-export.ts`): the same review always gives the same file.
Model-written text is escaped, so it cannot inject HTML, links or images into the Markdown.

Downloads use `data:` links. When a site's browser policy blocks downloads from the app's frame, publish to Confluence
instead.
