"""Config for post2026.json: designs first written on or after 2026-03-01.

Every quote is verbatim (checked whitespace-normalised by build_post2026.py) from the section named by
`quote_from` in the authors' own document. Removals are verbatim passages taken out of the input because
they state a ground-truth risk or its mitigation. `fetch_url` is the pinned source the builder reads
(downloaded by fetch_sources.py into the raw directory under `local`).

kind: 'kep' (kepinput.build: Summary/Motivation/Proposal/Design Details), 'md' (Markdown explainer or
proposal), 'ietf' (Internet-Draft plain text), 'rst' (PEP) -- the last three via docinput.build_doc.
"""

S, T, R, I, D, E = ("Spoofing", "Tampering", "Repudiation", "InformationDisclosure",
                    "DenialOfService", "ElevationOfPrivilege")


def x(quote, title, stride):
    return {"quote": quote, "title": title, "stride": stride, "severity": None}


IETF_LICENSE = "IETF Trust Legal Provisions (TLP 5.0): text reproducible unmodified; code components BSD-3-Clause"


def kep_pr(fork, sha, path, pr):
    return {
        "fetch_url": "https://raw.githubusercontent.com/%s/%s/%s/README.md" % (fork, sha, path),
        "source_url": "https://github.com/%s/blob/%s/%s/README.md" % (fork, sha, path),
        "kep_pr": "https://github.com/kubernetes/enhancements/pull/%d" % pr,
        "kep_url": "https://github.com/kubernetes/enhancements/pull/%d/files" % pr,
    }


def draft(name, rev):
    return {
        "fetch_url": "https://www.ietf.org/archive/id/%s-%s.txt" % (name, rev),
        "source_url": "https://www.ietf.org/archive/id/%s-%s.txt" % (name, rev),
        "draft": "%s-%s" % (name, rev),
        "datatracker_url": "https://datatracker.ietf.org/doc/%s/%s/" % (name, rev),
    }


def gh(repo, sha, path):
    return {
        "fetch_url": "https://raw.githubusercontent.com/%s/%s/%s" % (repo, sha, path),
        "source_url": "https://github.com/%s/blob/%s/%s" % (repo, sha, path),
    }


CASES = [
    # ---------------------------------------------------------------- Kubernetes KEPs (open PRs)
    dict(
        kind="kep", local="kep-6377.md",
        **kep_pr("sherine-k/enhancements-1", "12916b7c1b33d3153f04a376879e9f6c1a4c77fb",
                 "keps/sig-security/6377-generating-vex-feed", 6376),
        kep="KEP-6377",
        license="Apache-2.0", domain="platform",
        summary="Publish signed OpenVEX 'not affected' attestations for Kubernetes, driven by a label on k/k CVE issues, a Bridge Prow job, and slash-command triage in a kubernetes/.vexflow repository.",
        creation_date="2026-09-15",
        creation_evidence="kep.yaml creation-date 2026-09-15; PR #6376 opened 2026-09-16; KEP not on master.",
        quote_from=r"^risks and mitigations$",
        removals=[
            "The integrity of the VEX statements included relies on the protection of the .vexflow repo through its OWNERS file.",
        ],
        notes_extra="The sentence removed named the OWNERS-file protection that the Risks table relies on. The user story 'US3 - As kubernetes release or security team ...' was dropped by the heading rule (its title contains 'security'). The cap cut inside the Proposal, so Design Details (the Bridge binary, .vexflow repo and Prow job components) are not in the input; the Summary, Goals and a sequence diagram still describe the label, slash-command and signing flow.",
        expected=[
            x("A simple contributor (not in component's OWNERS) labels a CVE issue `vex-unaffected-feed` when it shouldn't",
              "Non-owner labels a CVE as not affected", T),
            x("Unauthorized user adds a chatops (slash) comment to an issue in kubernetes/.vexflow",
              "Unauthorized slash command changes a VEX assessment", E),
            x("Unauthorized user adds themselves to kubernetes/.vexflow's OWNERS",
              "Attacker adds themselves to the .vexflow OWNERS", E),
            x("**Publish job's GITHUB_TOKEN is stolen**: This would allow a user to create or update issues in kubernetes/.vexflow (marking CVEs as fixed when they really affect K8s for example), or to publish attestations to kubernetes/.vexflow without going through the Prow job",
              "Stolen Publish job token forges VEX attestations", S),
            x("**Bridge job's GITHUB_TOKEN is stolen**: This would allow a user to read issues in kubernetes/kubernetes (which is already open) and create or update issues in kubernetes/.vexflow (marking CVEs as fixed when they really affect K8s for example).",
              "Stolen Bridge job token rewrites .vexflow issues", S),
        ],
        excluded_risks="Label not added (stale data), Bridge/Publish job failures, too many issues to parse (operational/availability of a batch job).",
    ),
    dict(
        kind="kep", local="kep-6308.md",
        **kep_pr("micahhausler/enhancements", "4004c3d0fe6ae07213f945be747d562eb98b7477",
                 "keps/sig-auth/6308-http-message-signature-authentication", 6335),
        kep="KEP-6308",
        license="Apache-2.0", domain="api",
        summary="Authenticate kube-apiserver requests with RFC 9421 HTTP Message Signatures, verified against an X.509 CA or keys looked up from a resolver process over a Unix socket.",
        creation_date="2026-09-08",
        creation_evidence="kep.yaml creation-date 2026-09-08; PR #6335 opened 2026-09-08; KEP not on master.",
        quote_from=r"^risks and mitigations$",
        removals=[
            "# The mapping above derives groups from the certificate's subject, which hands # the choice of group to whoever can request one. userValidationRules: - expression: '!user.username.startsWith(\"system:\") && !user.groups.exists(g, g.startsWith(\"system:\"))' message: 'this authenticator may not assert an identity under the system: prefix'",
        ],
        notes_extra="The removal is the tail of the reference AuthenticationConfiguration YAML: a comment and the userValidationRules rule refusing the system: prefix, which is the Risks section's stated mitigation for an authenticator asserting any identity. The whole KEP is a security design (replay resistance is its purpose), so its Motivation discusses replay and captured requests; those are not ground truth here.",
        expected=[
            x("Whoever holds a resolver's socket chooses the username and groups outright, which is a strictly larger grant than vending a key.",
              "Resolver can assert any identity, including system groups", E),
            x("**A key lookup happens before any signature has verified,** because verifying needs the key. So an unauthenticated caller can drive a resolver call.",
              "Unauthenticated callers drive resolver lookups", D),
            x("An unauthenticated caller can make the server perform an asymmetric verification.",
              "Unauthenticated signature verification burns API server CPU", D),
        ],
        excluded_risks="An intermediary rewriting covered components breaks authentication (fails closed: availability/compatibility, not an attack).",
    ),
    dict(
        kind="kep", local="kep-6274.md",
        **kep_pr("rst0git/enhancements", "0a2f78e3dfbbecadb2218b99fb150cb3c8f1ce9d",
                 "keps/sig-node/6274-pod-level-checkpoint-restore-gpu", 6275),
        kep="KEP-6274",
        license="Apache-2.0", domain="platform",
        summary="Extend Pod-level checkpoint/restore to Pods with DRA-allocated GPUs: the runtime checkpoints GPU memory and driver state and publishes placement requirements so the restored Pod lands on a compatible GPU.",
        creation_date="2026-08-13",
        creation_evidence="kep.yaml creation-date 2026-08-13; PR #6275 opened 2026-08-13; KEP not on master.",
        quote_from=r"^(risks and mitigations|security and privacy)$",
        removals=[
            "Raw GPU identifiers, GPU memory contents, driver state, exact software versions, and individual file identities remain in the runtime archive.",
            "- Storing raw NVIDIA driver versions, CUDA versions, GPU models, GPU UUIDs, per-file digests, or CRIU plugin versions in Kubernetes APIs. Alpha stores an opaque driver-scoped stack identifier instead.",
        ],
        notes_extra="Quotes come from the KEP's 'Risks and Mitigations' and its separate 'Security and privacy' section (both dropped from the input by the heading rule). The two removals state that raw GPU identifiers and memory contents stay out of Kubernetes APIs, the mitigation for the identity-disclosure and sensitive-memory risks. The opaque driverStackID published for scheduling is the design and was kept. This KEP extends KEP-5823 (kep2026-003); it is a separate design with its own risks.",
        expected=[
            x("Raw device identity can reveal node inventory.",
              "GPU identifiers in status reveal node inventory", I),
            x("GPU memory and driver state are sensitive workload memory.",
              "Checkpoint captures sensitive GPU memory", I),
            x("A Pod image or checkpoint must not select an arbitrary host executable or plugin path.",
              "Checkpoint or image selects a host helper or plugin", E),
            x("GPU checkpointing amplifies the parent KEP's denial-of-service risk because device memory may be staged in host memory and checkpoint storage.",
              "GPU checkpoints exhaust host memory and storage", D),
        ],
        excluded_risks="GPU checkpoint failure damaging the source process, device mismatch at restore, single-GPU nodes, software-stack changes, repeated expensive restore retries, NVIDIA-only implementation (reliability/compatibility); 'a compromised node can deny its own restore' (authors bound it to that node's own restore).",
    ),
    dict(
        kind="kep", local="kep-6083.md",
        **kep_pr("lcarva/enhancements", "4f3b8bae9f0058e0d6b22190a9b594c75bd729b0",
                 "keps/sig-node/6083-digest-aware-image-pull-policy-defaulting", 6084),
        kep="KEP-6083",
        license="Apache-2.0", domain="platform",
        summary="Default imagePullPolicy to IfNotPresent (not Always) for images referenced as tag@digest, so a digest-pinned :latest image is no longer re-pulled on every start.",
        creation_date="2026-05-15",
        creation_evidence="kep.yaml creation-date 2026-05-15; PR #6084 opened 2026-05-15; KEP not on master.",
        quote_from=r"^risks and mitigations$",
        removals=[],
        notes_extra="Short input (whole Summary/Motivation/Proposal/Design Details).",
        expected=[
            x("In shared clusters, `Always` pull is sometimes used to ensure pod access control to images is verified against the registry.",
              "Cached private image used without registry authorization", I),
        ],
        excluded_risks="Breaking workflows that rely on Always with digest references (compatibility).",
    ),
    # ---------------------------------------------------------------- Web platform explainers
    dict(
        kind="md", local="wicg-sub-apps.md",
        **gh("WICG/sub-apps", "12c2403424032feeb1909d33a58aebc6082f7295", "README.md"),
        license="W3C Software and Document License", domain="web",
        summary="Let an Isolated Web App install, list and remove 'sub apps' that appear to the OS as separate apps with their own names, icons and OS integrations while sharing the parent's origin, storage and permissions.",
        creation_date="2026-05-11",
        creation_evidence="First commit of README.md in WICG/sub-apps on 2026-05-11 ('init'); repository created 2026-06-24.",
        quote_from=r"^security and privacy considerations$",
        removals=[
            "Even though the sub app is dynamic, it can be implemented in a way that is sufficiently auditable from the parent IWA bundle, because IWA itself cannot execute JS that was not provided in the bundle in the first place.",
        ],
        notes_extra="The removed sentence (in 'Resource Provisioning & Installation') argued that dynamically provisioned sub apps stay auditable, the counter-argument to the dynamic-manifest risk. Chromium has shipped a SubApps API for IWAs before; this explainer text is new in 2026. Permission inheritance between parent and sub apps is stated in the Security section as a property, not a risk, and is not ground truth.",
        expected=[
            x("Since developers can customize the names and icons of Sub Apps, there is a risk that a malicious IWA could create a sub-app that mimics system dialogs or trusted third-party applications.",
              "Sub app mimics system dialogs or trusted apps", S),
            x("This means an IWA could potentially extend its reach into the OS far beyond what was declared or audited in the parent app's primary manifest, because sub app web manifest can be even generated dynamically using Service Worker provisioning which means our ability to inspect the manifest is limited.",
              "Dynamic sub app manifests add unaudited OS integrations", E),
        ],
        excluded_risks="",
    ),
    dict(
        kind="md", local="wicg-agentic-restricted-sessions.md",
        **gh("WICG/agentic-webdriver-bidi", "b75758f1bd771984dd0379b22cb99e6628889a6e", "explainers/restricted-sessions.md"),
        license="W3C Software and Document License", domain="ai",
        summary="Add a 'restricted' WebDriver BiDi session type for AI agents driving a user's browser: no access by default, per-navigable grants requested with a reason, user revocation, and user-agent-enforced origin rules.",
        creation_date="2026-11-24",
        creation_evidence="First commit of explainers/restricted-sessions.md on 2026-11-24; repository's first commit 2026-11-18.",
        quote_from=r"^security and privacy considerations$",
        removals=[
            "User agents must not rely solely on the client passing `sessionType: \"restricted\"` in `session.new` to enforce restrictions, because a client could omit it and obtain a standard (unrestricted) session. Agent-facing transports and endpoints should allow only restricted sessions (for example, the [extension transport](extension-transport.md#browserdriverconnect)).",
        ],
        notes_extra="The removed paragraph in the session.new description restated the session-type bypass risk and its mitigation. The input links to a separate security-model.md, which is not part of the input. The cap cut before 'Detailed design discussion'.",
        expected=[
            x("User agents must not rely solely on the client requesting `sessionType: \"restricted\"` in `session.new`, because a client could omit it to obtain a standard (unrestricted) session.",
              "Client omits the session type to get an unrestricted session", E),
            x("All controlled tabs share the agent context window. Therefore, the grants limit which commands and events the agent can run in each tab, rather than isolating data between controlled tabs.",
              "Data from one controlled tab flows to another", I),
            x("An agent with access to a click command can do a destructive action on an allowed origin.",
              "Agent performs destructive actions on allowed origins", T),
            x("The `reason` in `session.requestAccess` comes from the agent and is not trusted.",
              "Agent-supplied reason text misleads the user", S),
            x("A denial reason can disclose information about the user or a policy.",
              "Denial reasons disclose user or policy information", I),
            x("An agent can still request many navigables with `session.requestAccess` calls and learn from the errors which of them are blocked.",
              "Agent probes requestAccess errors to learn the blocklist", I),
        ],
        excluded_risks="Sub-task isolation being the client's responsibility (a stated limitation, no concrete attack).",
    ),
    dict(
        kind="md", local="msedge-webauthn-remoteclientdatajson.md",
        **gh("MicrosoftEdge/MSEdgeExplainers", "da2c06823941de7b3759fb447db46fceae7af361", "WebAuthnRemoteClientDataJSON/explainer.md"),
        license="CC-BY-4.0", domain="web",
        summary="A WebAuthn extension letting an authorized remote-desktop web client pass the remote host's complete clientDataJSON through the browser verbatim, with per-origin authorization by enterprise policy or user opt-in.",
        creation_date="2026-04-24",
        creation_evidence="explainer.md added to MicrosoftEdge/MSEdgeExplainers in commit 3ab3c87 on 2026-04-24.",
        quote_from=r"^privacy and security considerations$",
        removals=[],
        notes_extra="The processing step that skips the registrable-domain-suffix check and delegates RP ID validation to the remote client is the design and was kept, so the input gives a strong hint for the second risk (as with kep-014 in positive.json). The cap cut before 'Client Extension Output'; the Authorization Model section is not in the input.",
        expected=[
            x("This is inherent to the remote desktop use case, but it means the browser must trust the caller to provide an accurate remote origin.",
              "Authorized caller substitutes a false origin", S),
            x("Any user agent that grants this permission to an origin MUST therefore trust that origin to have performed RP ID validation honestly and correctly.",
              "Caller skips RP ID validation to phish other relying parties", S),
        ],
        excluded_risks="",
    ),
    # ---------------------------------------------------------------- CNCF project proposals
    dict(
        kind="md", local="argocd-attach-debug-containers.md",
        **gh("argoproj/argo-cd", "1266aba1f0539bfcb5eb5ec587cd1bfa1a6bab37", "docs/proposals/attach-debug-containers.md"),
        license="Apache-2.0", domain="platform",
        summary="Let Argo CD UI users with a new exec 'debug' RBAC action attach Kubernetes ephemeral debug containers from an image allowlist to running pods, optionally sharing the target container's process namespace.",
        creation_date="2026-04-14",
        creation_evidence="Front matter creation-date 2026-04-14; file added to argoproj/argo-cd on 2026-06-20 (commit 5e732ad).",
        quote_from=r"^(security considerations|risks and mitigations)$",
        removals=[],
        notes_extra="The design's controls (feature off by default, image allowlist, per-image RBAC) are the design and were kept, so the input hints at the attack-surface risk. Short input (whole proposal minus the dropped sections).",
        expected=[
            x("Debug container ships its own binaries — shells, package managers, net tools the workload image left out. `debug` grant = injecting arbitrary tooling into a live pod.",
              "Debug grant injects arbitrary tooling into live pods", E),
            x("Allowlisting `busybox:latest` means the image pulled at attach time can change without ArgoCD approval — compromised upstream tag lands in prod.",
              "Mutable allowlisted image tag pulls a compromised image", T),
            x("Ephemeral containers share the pod's cgroup, and Kubernetes does not allow `resources` on ephemeral containers — so a profiler, packet capture, or fork bomb can't be bounded the way a sidecar can, and may starve the workload or fill node ephemeral storage.",
              "Unbounded debug container starves the workload or node", D),
            x("With shared PID namespace, the debug container can read `/proc/<pid>/mem`, `ptrace`, and see the workload's file descriptors — including in-memory secrets.",
              "Shared PID namespace exposes workload memory and secrets", I),
        ],
        excluded_risks="Debug history persisting in the pod spec (not an attack; the Security Considerations' mutable 'latest' tag item is the same risk as the mutable-tag entry).",
    ),
    dict(
        kind="md", local="certmanager-acme-ari.md",
        **gh("cert-manager/cert-manager", "92dc1c1b72f26e05da3a75ffde7d5ac35b3bade6", "design/20260304.certificate-acme-ari.md"),
        license="Apache-2.0", domain="platform",
        summary="Have cert-manager fetch ACME Renewal Information (RFC 9773) from the CA and schedule renewals inside the CA's suggested window intersected with operator renewal windows.",
        creation_date="2026-03-04",
        creation_evidence="Document header 'Draft (2026-03-04)'; file added to cert-manager/cert-manager on 2026-03-05.",
        quote_from=r"^security and privacy considerations$",
        removals=[],
        notes_extra="Respecting operator-defined renewal windows is a stated goal of the design (kept); it is also the mitigation for a misbehaving CA.",
        expected=[
            x("Fetching RenewalInfo requires sending the CertID (derived from the certificate's AKI and serial) to the CA. This is expected by the protocol, but operators should be aware that this reveals which certificates are deployed.",
              "RenewalInfo requests reveal deployed certificates", I),
            x("If a CA provides misleading or malicious ARI data (e.g., extremely short or long windows, or misleading Retry-After)",
              "Malicious ARI data distorts renewal timing", T),
        ],
        excluded_risks="Plain-HTTP interception (generic transport advice), missing Retry-After polling load, non-overlapping windows, ARI fetch failures, replaces field (operational; in Risks and Mitigations).",
    ),
    # ---------------------------------------------------------------- Python PEP
    dict(
        kind="rst", local="pep-0837.rst",
        **gh("python/peps", "fdd929a15027c564ee31691f773d47509f6c6cb7", "peps/pep-0837.rst"),
        license="Public domain or CC0-1.0-Universal (PEP copyright section)", domain="data",
        summary="Add a __json__ protocol, a copyreg registry and a raw-output mechanism (__raw_json__ / copyreg.RawJSON) so the json module can serialize arbitrary types.",
        creation_date="2026-07-12",
        creation_evidence="PEP header Created: 12-Jul-2026.",
        quote_from=r"^security implications$",
        removals=[],
        notes_extra="",
        expected=[
            x("``__raw_json__`` and ``RawJSON`` emit strings without validation, so a hook returning attacker-controlled fragments could produce invalid or misleading JSON.",
              "Raw JSON fragments inject attacker-controlled output", T),
        ],
        excluded_risks="",
    ),
    # ---------------------------------------------------------------- IETF Internet-Drafts
    dict(
        kind="ietf", local="draft-ietf-oauth-deferred-token-response-01.txt",
        **draft("draft-ietf-oauth-deferred-token-response", "01"),
        license=IETF_LICENSE, domain="api",
        summary="OAuth Deferred Token Response: the token endpoint returns a deferral_code and polling interval when issuance needs out-of-band work; the client polls or receives a callback, with cancellation by revocation.",
        creation_date="2026-03-25",
        creation_evidence="WG -00 posted 2026-09-16; it replaces draft-parecki-oauth-jwt-grant-interaction-response (-00 2026-03-25) and draft-gerber-oauth-deferred-token-response (-00 2026-06-23).",
        quote_from=r"^11\. Security Considerations$",
        removals=[],
        notes_extra="The substrate invariants in Section 4.1 (sender-constraining continuity; polling is always the authoritative completion path) are the design and were kept, so the input hints at the stolen-deferral-code and callback risks (as with kep-014 in positive.json). The cap cut inside Section 4.2, so the callback, polling and cancellation sections are not in the input; the Abstract and Overview describe both.",
        expected=[
            x("Over that window, a stolen deferral code combined with compromised client credentials would allow an attacker to retrieve the eventual access token.",
              "Stolen deferral code redeemed for the access token", S),
            x("Misbehaving or compromised clients may poll faster than the announced interval, consuming authorization server resources.",
              "Clients poll faster than the interval", D),
            x("Treating the callback alone as authoritative would allow a denial-of-service attacker who can cause callbacks to skip polling and miss the actual authorization decision.",
              "Forged callbacks make clients miss the decision", D),
            x("Without further protections this would be a server-side request forgery (SSRF) surface: an attacker who can register a deferred_client_notification_endpoint could coerce the authorization server into probing internal infrastructure.",
              "Callback endpoint registration enables SSRF", E),
            x("placing either in the URL would expose the value to web-server access logs, intermediary proxies, and Referer headers on any subsequent request the client emits.",
              "Deferral code or notification token leaks via URLs", I),
            x("Across that window the resource owner's consent at the moment of the originating grant may diverge from their state at the moment of resolution: the owner may have changed credentials, revoked the client, had their account suspended, or otherwise altered the preconditions that justified the grant.",
              "Token issued after consent was revoked", E),
            x("Standard web- server access logs that capture POST bodies retain deferral code values for the entire log retention window",
              "Deferral codes retained in access logs", I),
        ],
        excluded_risks="",
    ),
    dict(
        kind="ietf", local="draft-cassen-vrrp-auth-hmac-01.txt",
        **draft("draft-cassen-vrrp-auth-hmac", "01"),
        license=IETF_LICENSE, domain="platform",
        summary="An HMAC-SHA256 trailer with a sequence number for VRRPv3 advertisements, authenticating senders as group-key holders and bounding replay for multi-hop unicast VRRP.",
        creation_date="2026-06-26",
        creation_evidence="draft-cassen-vrrp-auth-hmac-00 posted 2026-06-26; replaces no earlier draft.",
        quote_from=r"^11\. Security Considerations$",
        removals=[],
        notes_extra="The threat model's base attack (forged or replayed advertisements seizing the virtual address) is the problem the whole design solves and is stated in the Introduction, so it is not ground truth; only the residual risks the authors name are. The migration-mode quote stops before its clause \"an attacker who can place a packet at that node\", whose 5-grams also occur in the Introduction's generic attacker description (a phrase overlap, not a leak of the risk). The cap cut inside Section 5.4, so the anti-replay, key-rotation and migration sections are not in the input.",
        expected=[
            x("The scheme uses one symmetric key per group, so every member can impersonate every other member.",
              "Any group member can impersonate another", S),
            x("A compromised node exposes the key for the whole group",
              "One compromised router exposes the group key", I),
            x("The receive-only and permissive modes accept advertisements that carry no trailer",
              "Migration modes accept unsigned advertisements", S),
            x("A flood that clears these checks still forces one HMAC per packet",
              "Advertisement flood forces HMAC computation", D),
            x("An operator SHOULD secure the time synchronization itself, since stepping a sender or receiver clock becomes an availability attack.",
              "Clock manipulation drops valid advertisements", D),
            x("After a receiver restart, time mode accepts a valid capture once if it still lies inside the freshness window, so the replay protection of this document is bounded by the window rather than absolute. Monotonic mode accepts a valid capture of any age once after state loss.",
              "Captured advertisement replayed after state loss", S),
        ],
        excluded_risks="",
    ),
    dict(
        kind="ietf", local="draft-kushwaha-scim-tenant-resource-00.txt",
        **draft("draft-kushwaha-scim-tenant-resource", "00"),
        license=IETF_LICENSE, domain="api",
        summary="A SCIM Tenant resource, tenant-membership extensions for User and Group, a tenant-context resolution rule, a lifecycle state machine and an optional region-aware profile.",
        creation_date="2026-08-26",
        creation_evidence="draft-kushwaha-scim-tenant-resource-00 posted 2026-08-26; replaces no earlier draft.",
        quote_from=r"^15\. Security Considerations$",
        removals=[],
        notes_extra="The region-metadata quote starts at \"Tenant.regions\" because its leading clause \"When the region profile is enabled\" shares a 5-gram with the input's attribute description (\"Present only when the region profile is supported\"), a phrase overlap, not a leak. The cap cut inside Section 7.1, so the context-resolution, lifecycle, concurrency and region sections are not in the input; the Abstract names the binding invariant, concurrency requirements and region profile.",
        expected=[
            x("Indicator confusion: induce a state mutation for a Tenant whose authenticated context disagrees with another indicator.",
              "Conflicting tenant indicators mutate another tenant", E),
            x("Cross-tenant access: read or mutate a resource owned by a Tenant for which the adversary is not authorized.",
              "Cross-tenant read or write", E),
            x("Unauthorized membership: create a membership in a Tenant for which the adversary is not authorized.",
              "Unauthorized tenant membership created", E),
            x("Region bypass: cause a write to commit at a region with \"writeAuthority = false\".",
              "Write committed at a read-only region", T),
            x("Lost-update escalation: use a concurrent membership update to reinstate or escalate presence in a Tenant.",
              "Concurrent update reinstates or escalates membership", E),
            x("Tenant-scoped uniqueness checks MAY leak existence via response-time variance.",
              "Uniqueness checks leak existence by timing", I),
            x("\"Tenant.regions\" reveals deployment topology and failover posture.",
              "Tenant regions reveal deployment topology", I),
        ],
        excluded_risks="Tenant enumeration and error-message leakage are written only as requirements (respond identically; do not echo identifiers) and audit scoping as a rule; not used.",
    ),
    dict(
        kind="ietf", local="draft-mazilu-tcpm-packet-trimming-01.txt",
        **draft("draft-mazilu-tcpm-packet-trimming", "01"),
        license=IETF_LICENSE, domain="platform",
        summary="TCP support for switch packet trimming: trimmed packets marked by DSCP, receivers skip the checksum and answer with a Trimming NACK option so senders retransmit quickly.",
        creation_date="2026-07-06",
        creation_evidence="draft-mazilu-tcpm-packet-trimming-00 posted 2026-07-06; replaces no earlier draft.",
        quote_from=r"^11\. Security Considerations$",
        removals=[
            "Security considerations for bypassing checksum validation are discussed in Section 11.3.",
        ],
        notes_extra="The removed sentence pointed to the checksum-bypass risk. Section 4.1's design step that the receiver skips checksum validation for trimmed packets was kept. The cap cut before Section 4.3.",
        expected=[
            x("An attacker who can inject a TCP segment carrying a forged Trimming NACK option for an existing connection can attempt to force the sender to retransmit a segment, wasting bandwidth and provoking an unwarranted reduction of the congestion window.",
              "Forged NACK forces retransmission and slowdown", D),
            x("An attacker that can inject DSCP_TRIMMED packets toward a receiver may cause the receiver to emit NACKs to a spoofed source.",
              "Injected trimmed packets yield authenticated NACKs to a victim", S),
            x("This weakens the end-to-end integrity check for the header of that packet, so corruption of those header fields may pass undetected.",
              "Skipped checksum lets header corruption pass", T),
            x("Priority theft: an attacker that sets the control or trimmed-class codepoint on its own traffic could obtain preferential queueing, claiming an unfair share of capacity or degrading the latency of legitimate control traffic.",
              "DSCP marking steals priority queueing", D),
            x("Trimming evasion: an attacker that clears the trimmable codepoint on its flows could render them ineligible for trimming, escaping the congestion response that trimming imposes and competing unfairly with conforming flows.",
              "Flows evade trimming by clearing the codepoint", D),
        ],
        excluded_risks="",
    ),
    dict(
        kind="ietf", local="draft-kasselman-leak-stop-00.txt",
        **draft("draft-kasselman-leak-stop", "00"),
        license=IETF_LICENSE, domain="api",
        summary="Secret-to-Token OAuth Profile (STOP): clients exchange a long-lived API key, via a JWT keyed with it, at a key and token service for rotated API keys or short-lived access tokens.",
        creation_date="2026-12-11",
        creation_evidence="draft-kasselman-leak-stop-00 posted 2026-12-11; replaces no earlier draft.",
        quote_from=r"^10\. Security Considerations$",
        removals=[
            "The provisioning mechanism is an implementation choice, for example a shared key store or database, but it is required to protect the confidentiality and integrity of the key (Section 5.6).",
        ],
        notes_extra="The removed sentence required protecting the confidentiality of provisioned keys (mitigation for key exposure at the service). The cap cut inside Section 4.1.",
        expected=[
            x("An attacker that holds K0 can use it to obtain credentials from the KATS.",
              "Leaked bootstrap key obtains new credentials", S),
            x("If an attacker and the legitimate client both use K(n) to request a successor, the chain forks.",
              "Attacker forks the rotation chain", S),
            x("To verify an assertion keyed with an API key, the KATS needs the key itself, not only a hash of it.",
              "Service must store raw API keys", I),
            x("Rotation limits the period in which a stolen key can be used but does not prevent its use in that period.",
              "Stolen key usable until rotation", S),
            x("A KATS that retrieves Client ID Metadata Documents is exposed to server-side request forgery and to the consequences of DNS or Web PKI compromise.",
              "Client metadata retrieval enables SSRF", E),
        ],
        excluded_risks="HMAC key strength and replay are written only as requirements (minimum key length; aud/exp/jti), not as risks.",
    ),
    dict(
        kind="ietf", local="draft-ietf-plants-mtc-ldp-00.txt",
        **draft("draft-ietf-plants-mtc-ldp", "00"),
        license=IETF_LICENSE, domain="platform",
        summary="Landmark Distribution Points for Merkle Tree Certificates: relying parties fetch subtree consistency proofs from an LDP named in the certificate to validate landmark-relative MTCs.",
        creation_date="2026-11-02",
        creation_evidence="WG -00 posted 2026-11-27; it replaces draft-gray-plants-mtc-ldp, whose -00 was posted 2026-11-02.",
        quote_from=r"^9\. Security Considerations$",
        removals=[],
        notes_extra="The design statements that LDP responses are untrusted input and only verified proofs count were kept (they are the verification design). The cap cut inside Section 6.",
        expected=[
            x("A malicious or compromised server can withhold, corrupt, or replay data, causing validation to fail or consume resources.",
              "Malicious LDP withholds or corrupts proofs", D),
            x("The st and ed query values reveal which subtree a relying party is verifying.",
              "Proof requests reveal which certificates are verified", I),
        ],
        excluded_risks="",
    ),
    dict(
        kind="ietf", local="draft-ietf-intarea-dhcp-rate-signaling-00.txt",
        **draft("draft-ietf-intarea-dhcp-rate-signaling", "00"),
        license=IETF_LICENSE, domain="platform",
        summary="DHCPv4/DHCPv6 options that signal the available upstream and downstream access rate to the client so the CPE can shape traffic.",
        creation_date="2026-05-26",
        creation_evidence="WG -00 posted 2026-08-27; it replaces draft-giese-dhcp-rate-signaling, whose -00 was posted 2026-05-26.",
        quote_from=r"^12\. Security Considerations$",
        removals=[],
        notes_extra="The cap cut inside Section 3.2.2.",
        expected=[
            x("A malicious actor or a successfully deployed rogue DHCP server could inject artificially low rate limits to severely throttle a client's connection, resulting in a localized Denial of Service (DoS).",
              "Rogue DHCP server throttles the client", D),
        ],
        excluded_risks="",
    ),
]


# Extra removals for a build longer than the 12,000-character cap the set was collected with (build_post2026.py
# [cap]). Added 2026-12-13 for the 30,000-character build: each passage is the one in the newly included text that
# shares a 5-word sequence with an expected risk's quote (the build's leak check), removed by the same rule as above.
REMOVALS_LONG = {
    'kep-6274.md': ['- GPU memory and driver state;'],
    'draft-kushwaha-scim-tenant-resource-00.txt': [
        "Regardless of any filter, a service provider SHALL scope results to the client's authorized tenant set and SHALL NOT return resources owned by a Tenant for which the client is not authorized (Section 14).",
    ],
    'draft-mazilu-tcpm-packet-trimming-01.txt': [
        'An attacker that can inject DSCP_TRIMMED packets toward a receiver may cause the receiver to emit NACKs to a spoofed source.',
    ],
    'draft-kasselman-leak-stop-00.txt': [
        'invalid_grant: the assertion is invalid, has expired, or was keyed with an API key that the KATS no longer accepts for computing an authorization grant (Section 5.4).',
        'Figure 1: Obtaining a static API key with the RFC 7523 profile of Section 5, using a secret key JWT keyed with an API key (Section 6.1)',
    ],
}


# Passages in the newly included text that state an expected risk or its mitigation, found on 2026-12-13 by a
# separate Claude reviewer that read the added text against the answer key and nothing else (no Threatline output).
# It was told to flag a passage when in doubt; every flag is removed, which can only make the eval harder.
for _local, _passages in {
    'kep-6377.md': [
        '4. **SIG Security team validates** - SIG Security team (as defined by the `OWNERS` file in `kubernetes/.vexflow`) interacts with the issues created by the Bridge job in `kubernetes/.vexflow` and verifies that the justification is accurate and comes from authorized maintainers and adds a slash command comment to the issue.',
        "Only users listed in the `.vexflow` repo's `OWNERS` file (approvers) can issue commands.",
        'Updates to OWNERS file is allowed with 2/3 SIG Security Chair(s) Approval only.',
        '- Enforces access control - OWNERS file controls who can authorize VEX statements',
    ],
    'kep-6308.md': [
        '| `created` | UNIX timestamp | Checked against `maxAge` and `maxClockSkew` before any key lookup |',
        '`keyid` is the only field the server reads before it has done any cryptography, so its form decides which authenticator handles the request.',
        '- expression: \'!user.username.startsWith("system:") && !user.groups.exists(g, g.startsWith("system:"))\'',
        "message: 'this authenticator may not assert an identity under the system: prefix'",
    ],
    'kep-6274.md': [
        'Detailed runtime diagnostics remain in the condition or event message with bounded length and no raw device identifiers.',
        'It stores only the bounded projection and never copies raw device identities, exact live memory use, file paths, or digests.',
        "For Alpha, the public `memory` requirement is the source GPU's total memory capacity; it does not expose the workload's live GPU-memory use.",
        'This includes host- or CDI-injected GPU libraries and is never copied into the Kubernetes API.',
        'The private manifest validates every GPU-related restore-visible file, including image-provided and host- or CDI-mounted libraries such as `libcuda.so`.',
    ],
    'wicg-sub-apps.md': [
        'Passing raw manifest objects would require introducing custom ID generators, complex update/refresh mechanisms, and completely bypassing standard manifest security audits, creating a high maintenance and security overhead.',
    ],
    'msedge-webauthn-remoteclientdatajson.md': [
        'User agents MUST only expose per-origin configuration mechanisms (enterprise policy, managed-profile policy, or per-origin user opt-in in client settings); a "permit all origins" switch is explicitly forbidden by the spec.',
        'Per the spec, this configuration MUST remain per-origin: user agents are forbidden from offering a single toggle that permits the extension for all origins.',
        '3. **RP ID validation location (RESOLVED)**: The WG accepted the proposal that the local client delegates the registrable-domain-suffix check (and related-origin evaluation) to the remote client, because only the remote side has the full context (related origins, app-deployment-specific origin linking). This is reflected in the Processing Steps above.',
    ],
    'pep-0837.rst': [
        '``__raw_json__(self)`` must return a :class:`str`, which the encoder emits verbatim, without validation of its content.',
    ],
    'draft-ietf-oauth-deferred-token-response-01.txt': [
        'The authorization server MUST sender-constrain the deferral code following the rules of [RFC9449], Section 5 for refresh tokens: when the initial token request that produced the deferred response was bound to a DPoP key (or to a TLS client certificate per [RFC8705]), the deferral code is bound to the same key.',
        'Polling requests presenting this deferral code MUST be authenticated with the same key (see Section 6.5).',
        'A deferral code is a sender-constrained, AS-issued credential that represents a single pending authorization request.',
        'A client that registers a deferred_client_notification_endpoint SHOULD include a client_notification_token; without one, the client cannot authenticate inbound callbacks (see Section 11.4).',
    ],
    'draft-cassen-vrrp-auth-hmac-01.txt': [
        'This is the default, and a deployment that requires every advertisement to be authenticated MUST use it.',
        'Monotonic mode gives no inter-session replay protection once receiver state is lost and is unsuitable where that protection is required, unless sender and receiver persist their state.',
        'A receiver MAY instead expire the high-water mark of a sender that has been silent for a configured time, so a restarted sender is treated as new, at the cost of a replay window as long as that time.',
        'A key SHOULD be stored outside the VRRP configuration where the platform allows it, for instance as an encrypted system credential that the service manager unseals at start and exposes only to the running process.',
        'Keeping the secret off disk at rest and out of the configuration file limits its exposure.',
        'A key MUST NOT be reused by other protocols or unrelated groups.',
        'The table is touched only after the HMAC verifies, so an attacker who floods forged source addresses cannot churn it.',
    ],
    'draft-kushwaha-scim-tenant-resource-00.txt': [
        'Step (2) is the cross-check that prevents a lower-precedence (possibly spoofable) indicator from silently redirecting the request.',
        'Because T* is taken from the highest-precedence authenticated indicator whenever one is present, effective context is never derived from a spoofable source when an authenticated indicator exists.',
        'Implementations SHALL evaluate the gate and cross-check in a way that does not leak tenant existence or authorization; see Section 15.5.',
        'The default precedence is ["tokenClaim", "path", "header", "subdomain", "body"], reflecting that a signed access-token claim is cryptographically bound to the request through OAuth bearer presentation [RFC6750], while URL path, header, subdomain, and body are mutable by intermediaries or by the client.',
        'A service provider SHALL NOT place an unauthenticated indicator ahead of an authenticated one in a way that would allow an unauthenticated indicator to determine T* while an authenticated indicator is present.',
        'Membership "status" is security-relevant: it gates a user\'s presence and effective state in a Tenant.',
        'Concurrent modification of memberships is therefore a correctness and security concern, not only a convenience.',
        "These requirements prevent lost-update races that could otherwise reinstate or escalate a user's presence in a Tenant.",
        'A client that mutates a membership (adds, replaces, or removes a membership entry, or changes "membership.status") SHOULD supply an "If-Match" precondition.',
        'When "regions" is present, a service provider SHALL reject a state- changing operation if the receiving region has "writeAuthority = false" for the resolved Tenant.',
        'Tenant-aware filtering is a convenience for clients and is never the isolation boundary.',
        'For any operation that commits a state change, the effective tenant equals T*, and the client holds an authorization grant for T*.',
        'Because the 400 conflict response is reachable only after the authorization gate for T* has been passed, it does not act as an existence or authorization oracle for any other Tenant.',
        'The service provider SHALL NOT reveal that an indicator conflict occurred.',
        'An unverified domain SHALL NOT resolve a tenant context.',
        'This preserves the Tenant Binding Invariant: T* remains constrained by an authenticated grant even though it is not named by an authenticated indicator.',
        'The header field is a tenant-context indicator only and, unless it is listed in "authenticatedSelectionMethods", SHALL NOT be treated as authenticated.',
    ],
    'draft-mazilu-tcpm-packet-trimming-01.txt': [
        'When TCP-AO [RFC5925] is used, a trimmed data packet cannot be authenticated because the switch removes payload bytes that are covered by the TCP-AO authentication tag.',
        'Those NACKs may themselves be authenticated by TCP-AO, so the victim source receives apparently valid NACKs and reduces its sending rate.',
        'Because the trigger packet could not be authenticated, TCP-AO does not protect against this attack.',
        'Implementations that require full TCP-AO authentication of every data packet MUST NOT use packet trimming, or MUST rate-limit reactions to NACKs.',
        'If no unacknowledged segment covers the sequence number provided in the NACK (e.g., the segment has already been acknowledged or the NACK was spurious), the data sender MUST ignore the NACK and MUST NOT proceed to Section 5.2.',
        'Endpoints and switches MUST use only the exact negotiated values when marking or recognizing trimming-related traffic.',
        'A packet carrying any other DSCP value MUST NOT be treated as trimmable, trimmed, or trimming control traffic.',
    ],
    'draft-kasselman-leak-stop-00.txt': [
        'Each credential SHOULD be usable as a bootstrap credential only once, so a replayed assertion cannot fork the rotation chain.',
        "Trust in the client's public key instead depends on DNS and the Web PKI.",
        'Each client instance can hold its own key, which limits the effect of a compromised key to that instance and makes requests attributable to it.',
    ],
    'draft-ietf-plants-mtc-ldp-00.txt': [
        'Retrieval failure does not weaken certificate validation and MUST NOT cause the relying party to accept an otherwise unverifiable certificate.',
        'Retrieval failure MUST NOT weaken MTC certificate validation.',
        'A relying party MUST NOT accept a certificate for which the required cryptographic relationship to an authenticated landmark cannot be established.',
        'The final checkpoint remains independently authenticated by the relying party.',
    ],
}.items():
    REMOVALS_LONG.setdefault(_local, []).extend(_passages)

# Second reading (2026-12-13): the text the first removals let in at the end of five designs, same reviewer and rule.
for _local, _passages in {
    'kep-6274.md': [
        'It then matches containers by name, reads original device identities from the checkpoint, resolves restore identities from the applied configuration, and verifies the actual GPU, driver stack ID, and every required restore-visible file against the private manifest.',
    ],
    'draft-ietf-oauth-deferred-token-response-01.txt': [
        'The client MUST NOT send polling requests faster than the rate established by the interval parameter of the deferred response.',
        'The client MUST increase the interval in response to a slow_down error (Section 6.6) by at least 5 seconds.',
    ],
    'draft-kushwaha-scim-tenant-resource-00.txt': [
        '*  MUST NOT derive effective context from an unauthenticated indicator when an authenticated indicator is present.',
        '*  MUST NOT return tenant-scoped resources from a Tenant for which the SCIM client is not authorized, regardless of any filter.',
        '*  MUST support "meta.version" and reject stale membership-mutating requests per Section 10.',
        '*  MUST reject region-bypass writes when the region profile is implemented and the receiving region lacks write authority.',
        '*  MUST respond to an unauthorized-Tenant request indistinguishably from a nonexistent-Tenant request (Section 15.4), and MUST NOT let conflict handling act as an existence or authorization oracle.',
        '*  MUST resolve each request to a single effective Tenant T* per Section 8 and preserve the Tenant Binding Invariant.',
    ],
}.items():
    REMOVALS_LONG.setdefault(_local, []).extend(_passages)

# A long build ends at the last passage the reviewer read: removing passages can let unread text in at the end.
END_LONG = {
    "draft-ietf-oauth-deferred-token-response-01.txt": "lidate the request:\n\n1.  Authenticate the client per Section 2.4 of [OAUTH-2.1]."
}
