"""Config for kep2026.json. Quotes are verbatim from each KEP's "Risks and Mitigations" section
(checked whitespace-normalised by build_sets.py). Removals are verbatim passages taken out of
the input because they state a ground-truth risk or its mitigation."""

S, T, R, I, D, E = ("Spoofing", "Tampering", "Repudiation", "InformationDisclosure",
                    "DenialOfService", "ElevationOfPrivilege")


def x(quote, title, stride):
    return {"quote": quote, "title": title, "stride": stride, "severity": None}


KEPS = [
    {
        "path": "sig-storage/6395-dynamic-node-local-ephemeral-volumes",
        "domain": "platform",
        "summary": "Let clients add and remove configMap, secret, projected, emptyDir and image volumes on a running Pod through the /dynamic subresource.",
        "removals": [],
        "notes_extra": "The Proposal's step that kubelet tears a removed volume down only after its containers stop is the design itself and was kept.",
        "expected": [
            x("Uncontrolled addition of disk-backed or memory-backed `emptyDir` volumes could exhaust node ephemeral storage or memory, triggering node-level evictions.",
              "Dynamic emptyDir volumes exhaust node storage or memory", D),
            x("A compromised or malicious container temporarily mounts a sensitive `Secret` volume via `/dynamic`, copies the secret payload to an unencrypted `emptyDir` scratch volume or transmits it across the network, and immediately removes the Secret volume from `pod.Spec.Volumes` to conceal evidence of having accessed the secret from future `kubectl get pod` audits.",
              "Secret mounted, copied out, then unmounted to hide access", I),
            x("During this interval, secret data remains physically resident on the node's filesystem (`/var/lib/kubelet/pods/<uid>/volumes/kubernetes.io~secret/<name>`) even though `spec.volumes` no longer lists the secret.",
              "Removed Secret stays on the node while unmount is blocked", I),
        ],
        "excluded_risks": "Third-party controllers assuming static pod volumes (stated consequence is panics/desync, a compatibility risk).",
    },
    {
        "path": "sig-node/6061-oci-artifact-security-profiles",
        "domain": "platform",
        "summary": "Let Pods reference seccomp (later AppArmor) profiles stored as OCI artifacts in registries; the runtime pulls them and intersects them with the node baseline.",
        "removals": [
            "This guarantees that OCI-distributed profiles cannot weaken node security regardless of their content, while allowing administrators to enforce per-workload-class baselines without breaking existing OCI profiles when the baseline changes.",
            "The converse also holds: an OCI profile can never grant an operation that the node's baseline denies.",
            "The built-in PodSecurity admission controller is updated to accept the `OCI` type in `baseline` and `restricted` namespaces only in beta, once the seccomp fallthrough fix has reached the oldest supported kubelet (see [Design Details](#kubernetes-api-changes)).",
        ],
        "notes_extra": "The intersection-with-baseline merge is the core design and is still described in the Summary, Goals and Story 3; only the sentences claiming it guarantees safety were removed.",
        "expected": [
            x("Malicious, tampered, or over-permissive profiles could weaken node security. With `Localhost` profiles, node admins control which profiles exist on disk; OCI profiles let pod authors reference any artifact from any registry.",
              "Malicious or tampered OCI profile weakens node security", T),
            x("A pod with `type: OCI` that reaches a kubelet older than v1.38 runs without any seccomp profile, because `fieldSeccompProfile` in those kubelets silently falls through to `Unconfined` for unknown types.",
              "Old kubelet runs OCI-profile pod unconfined", E),
            x("The number of distinct profiles is not bounded, however, so a node that runs a stream of short-lived pods with distinct profiles accumulates them",
              "Unbounded cached profiles fill node storage", D),
            x("Registry as a single point of failure (denial of service).",
              "Registry outage blocks pods with uncached profiles", D),
            x("What does leak is existence: a pod author who already knows a private reference can learn whether it is cached on a node by observing whether such a pod starts without credentials.",
              "Probe reveals whether a private profile is cached", I),
        ],
        "excluded_risks": "Pull latency, GC re-pulls, registry load (performance).",
    },
    {
        "path": "sig-node/5823-pod-level-checkpoint-restore",
        "domain": "platform",
        "summary": "Add Pod-level checkpoint and restore driven by namespaced PodCheckpoint objects that kubelet watches, plus a restoreFrom field on the Pod spec.",
        "removals": [
            "For the initial implementation the interim mitigation is the existing [checkpoint-restore operator](https://github.com/checkpoint-restore/checkpoint-restore-operator) retention policy; the kubelet also garbage-collects its own partial/aborted checkpoint archives (see [Asynchronous checkpoint flow](#asynchronous-checkpoint-flow)).",
        ],
        "notes_extra": "The KEP's separate 'Security Implications' section (mostly mitigations) was dropped from the input by the heading rule and not used for ground truth.",
        "expected": [
            x("Exposing Pod-level checkpoint and restore through namespaced API objects is a different security model: it lets regular users trigger an operation that captures full process memory, including secrets.",
              "Regular users can capture process memory including secrets", I),
            x("in-memory secrets, tokens, environment variables, and cached hostnames persist through restore, and selective memory scrubbing is not feasible.",
              "Secrets and tokens persist into restored pods", I),
            x("Unrestricted checkpoint operations can exhaust node disk space.",
              "Excessive checkpointing exhausts node disk", D),
        ],
        "excluded_risks": "Implementation complexity, probe interference, multi-Pod coordination, freeze-window unavailability, disk consumption from large archives (operational).",
    },
    {
        "path": "sig-api-machinery/6264-storage-object-compression",
        "domain": "api",
        "summary": "Add an opt-in, per-resource compression stage in kube-apiserver that compresses serialized objects before the encryption-at-rest transformer chain.",
        "removals": [
            "- Hiding plaintext length. Padding into size buckets would close the compressibility side channel but negate the feature; see Risks and Mitigations.",
            "- Cross-object or dictionary-based compression. This is a permanent, security-relevant non-goal.",
            "`secrets` is never selected by a wildcard. Compressing Secrets requires naming the resource explicitly, which is a deliberate enough act to serve as the acknowledgement; doing so logs a warning at startup naming the side channel described under Risks and Mitigations.",
            "Plaintext length was already fully visible in etcd, so the length channel is unchanged.",
            "The compression level and the inflation concurrency cap remain compile-time constants at alpha. The level is a CPU-for-ratio trade whose measured benefit below ~34 KB is 3-7%, so there is no operator need yet; both are candidates for the configuration file at beta if benchmarking justifies it.",
        ],
        "notes_extra": "",
        "expected": [
            x("Compressing before encrypting leaks plaintext compressibility: the stored length of a value becomes a function of its content, not only of its size.",
              "Compression length side channel on encrypted values", I),
            x("Decompression bombs are reachable without any key. `aescbc` and the KMS v1 CBC read path are unauthenticated and malleable, and `identity` does not authenticate at all, so an actor able to tamper with etcd can steer bytes into the decompressor.",
              "Decompression bomb from tampered etcd values", D),
            x("Left uncorrected, a resource compressing 5x would let APF admit substantially more concurrent LISTs than the apiserver can hold",
              "APF under-counts LIST memory for compressed objects", D),
        ],
        "excluded_risks": "Rollback outage, version skew vs corruption classification, CPU cost, raw-etcd tooling (compatibility/performance).",
    },
    {
        "path": "sig-auth/6060-api-server-authentication-to-webhooks",
        "domain": "api",
        "summary": "Have kube-apiserver and aggregated API servers authenticate to admission webhooks with audience- and APIGroup-scoped service account tokens from an extended TokenRequest API.",
        "removals": [],
        "notes_extra": "The whole KEP is a security design: audience and APIGroup scoping are the feature and remain in the input, so the input gives strong hints for the two replay risks (same caveat as kep-014 in positive.json).",
        "expected": [
            x("A JWT obtained for one webhook could be presented to another webhook if they serve overlapping resources.",
              "Webhook token replayed to another webhook", S),
            x("A token with claims to one `APIGroup` could be presented when admitting a resource from a different API group.",
              "Token replayed across API groups", S),
            x("If a service account is compromised, an attacker could request tokens and impersonate an aggregated API server to webhooks.",
              "Compromised service account impersonates aggregated API server", S),
            x("If an admission webhook is configured to intercept `TokenRequest`s, **and** the webhook requires an authentication token, there will be a deadlock with no way to proceed.",
              "Webhook intercepting TokenRequest deadlocks admission", D),
        ],
        "excluded_risks": "'Broad access to webhooks' (a statement about today's deployments, no concrete risk sentence), increased authorization load (performance).",
    },
    {
        "path": "sig-network/6313-network-isolated-pods",
        "domain": "platform",
        "summary": "Add a podNetwork: Isolated field so a Pod's sandbox is never attached to the default pod network, with kubelet/CRI support gated by Node Declared Features.",
        "removals": [
            ", and never silently run a pod that requested isolation attached to the pod network (e.g., on version-skewed nodes that do not support this feature)",
        ],
        "notes_extra": "A clause of one Goal bullet was removed (it named the version-skew fail-open risk). The Proposal step where a kubelet that knows the field fails closed is the design and was kept.",
        "expected": [
            x("An old runtime or kubelet that does not understand the field could silently attach an isolated pod to the default pod network.",
              "Old node attaches isolated pod to the pod network", E),
            x("A pod that is created with `spec.nodeName` set does not go through the scheduler, and a kubelet that predates the field cannot fail closed.",
              "spec.nodeName bypasses the feature placement check", E),
            x("A pod network implementation with that assumption could be crashed by any user allowed to create pods.",
              "Ready pod without IP crashes network plugin", D),
        ],
        "excluded_risks": "hostNetwork interaction, omitted field not clearing isolation, multi-network scope creep (API design).",
    },
    {
        "path": "sig-node/6035-exec-session-identity",
        "domain": "platform",
        "summary": "Add env vars to CRI ExecRequest and PodExecOptions, and have kube-apiserver inject its audit ID into kubectl exec sessions so runtime security agents can correlate commands with users.",
        "removals": [
            "- **The attribution problem**: once it arrives, how do we ensure it cannot be tampered with by the caller? This is explicitly out of scope and deferred to follow-up work. See [Bridging the Kubernetes Exec Identity Gap](https://blog.sigtrapd.dev/posts/bridging-k8s-exec-identity-gap/) for background on out-of-tree approaches to this problem.",
            "- Solving the attribution problem: ensuring the propagated audit ID cannot be tampered with by the caller. Deferred to follow-up work (e.g., eBPF-based agents capturing the value at `execve` time into kernel-managed storage before any userspace code runs).",
            "Userspace agents can also read `/proc/<pid>/environ`, though that is racier and easier to tamper with (see [Risks and Mitigations](#risks-and-mitigations)).",
        ],
        "notes_extra": "After removal the Motivation still says the gap 'requires addressing two distinct problems' but lists only the transport problem.",
        "expected": [
            x("Once injected into the exec'd process, userspace code inside the exec session can overwrite or unset the `KUBERNETES_EXEC_AUDIT_ID` value before a security agent reads it.",
              "Exec audit ID overwritten inside the session", R),
            x("Env vars are passed as `?env=KEY=VALUE` query parameters on the HTTP request to the kubelet and can appear in access logs and other request logging at the API server and kubelet.",
              "Exec env values leak into request logs", I),
            x("Exposing `PodExecOptions.Env` as a first-class API field raises the question of whether callers could inject dangerous keys such as `PATH` or `LD_PRELOAD` to influence the exec'd process.",
              "Callers inject PATH or LD_PRELOAD into exec", E),
        ],
        "excluded_risks": "CRI runtime compatibility (rollout).",
    },
    {
        "path": "sig-api-machinery/6315-weighted-load-balancing",
        "domain": "api",
        "summary": "Have kube-apiserver report CPU, memory and in-flight load to L7 load balancers in ORCA response headers so they can weight traffic.",
        "removals": [
            ", see [Securing Load Metrics](#securing-load-metrics)",
            ", without any API client being able to observe that utilization",
            "3. configure the load balancer to drop `endpoint-load-metrics` and `endpoint-load-metrics-bin` from every response after consuming them, so they never reach clients.",
            "With this in place, clients see no difference in the responses they receive.",
        ],
        "drop_headings": ["Story 2: Clusters without an ORCA-aware load balancer"],
        "notes_extra": "Both user stories were written around the mitigation; Story 2 and the header-stripping step of Story 1 were removed. The 'Securing Load Metrics' design subsection was dropped by the heading rule. The input is short (whole Design Details fit).",
        "expected": [
            x("load metrics reveal how busy each `kube-apiserver` instance is. This can help an attacker target the most loaded instance or time requests to periods of saturation, and can reveal the activity of other tenants.",
              "Load metrics reveal apiserver utilization to clients", I),
        ],
        "excluded_risks": "",
    },
    {
        "path": "sig-node/6318-mutable-container-probes",
        "domain": "platform",
        "summary": "Allow liveness, readiness and startup probes of running containers to be changed by a Pod update, with kubelet applying the new probe configuration in place.",
        "removals": [
            "This is worth noting for `exec` probes because an update may change a command that the kubelet runs in a container.",
        ],
        "notes_extra": "",
        "expected": [
            x("Allowing an `exec` probe to change also lets a Pod updater change a command that the kubelet executes inside an existing container.",
              "Pod update rewrites the exec probe command", E),
        ],
        "excluded_risks": "Incorrect probes restarting containers (misconfiguration), stale probe results, version skew, transient status (correctness).",
    },
    {
        "path": "sig-api-machinery/5793-manifest-based-admission-control-config",
        "domain": "api",
        "summary": "Load admission webhooks and admission policies from manifest files at kube-apiserver startup, independent of the API, and exclude auth/authz virtual resources from admission webhooks.",
        "removals": [],
        "notes_extra": "The 'Story 3: Bootstrapping Cluster Security' user story was dropped by the heading rule.",
        "expected": [
            x("If a manifest file is malformed, policies might not load, leaving the cluster unprotected.",
              "Malformed manifest silently leaves policies unloaded", E),
            x("Clusters relying on a `ValidatingWebhookConfiguration` or `MutatingWebhookConfiguration` to intercept the excluded auth and authz virtual resources will stop receiving those requests when `ExcludeAdmissionWebhookVirtualResources` is enabled.",
              "Webhooks stop seeing auth and authz virtual resources", E),
        ],
        "excluded_risks": "Name collisions ('causing confusion'), configuration drift, versioning, debugging difficulty (operational).",
    },
]


# Passages removed only from the 30,000-character build (build_sets.py cap > 12000): text past the old 12,000 cut that
# states an expected risk or its specific mitigation, found by the 5-gram check and a blind reviewer (METHOD in
# evals/fixtures/real/README.md). Keyed by KEP path; the 12,000 build never applies them.
REMOVALS_LONG = {
    "sig-storage/6395-dynamic-node-local-ephemeral-volumes": [
        "1. **Kubelet Admission**: Kubelet validates that referenced Secrets and\n   ConfigMaps are resolvable and that local ephemeral storage or memory quota is\n   sufficient for requested `emptyDir` volumes.",
        "1. **`Pending`**: A dynamic volume mutation was submitted in `pod.Spec.Volumes`,\n   but Kubelet has not yet admitted it into `allocatedPod` (for example, due to\n   node ephemeral storage quota limits or a rapid re-add collision). If admission\n   fails, the volume remains in `Pending`, and Kubelet emits a corresponding\n   event (e.g. `FailedAllocation`).",
        "| 1. Kubelet admits volume mutation against node-local resources and quotas.  |"
    ],
    "sig-node/6061-oci-artifact-security-profiles": [
        "The CRI runtime merges the OCI profile with the Localhost base profile and the\nnode's runtime baseline via intersection. The effective profile is at least as\nrestrictive as all three inputs. When the admin tightens the Localhost baseline\n(for example, blocking a newly discovered dangerous syscall), all existing OCI\nprofiles continue to work because the merge automatically applies the new\nrestriction. No OCI profiles need to be updated.",
        "- **Digest-only references**: `oci.reference` must be digest-pinned\n  (`registry/repository@<algorithm>:<hex>`); API validation rejects tag\n  references (see [Non-Goals](#non-goals)). The digest algorithm is not\n  pinned to `sha256`: validation accepts any algorithm that\n  `distribution/reference` and `go-digest` accept, so registries and\n  publishers moving to a stronger algorithm need no API change. Rolling out\n  a new profile version means updating the digest in the pod template and\n  recreating the pods, the same workflow as updating an image digest, and\n  the same thing a tag update would require, because the profile is loaded\n  into the kernel at container creation.",
        "- **Layered profile semantics**: When the pod spec specifies a `baseProfile`\n  alongside the OCI reference, the CRI runtime intersects the runtime's\n  configured baseline, the pod-spec base profile, and the OCI profile. The\n  runtime baseline is always the floor, the base profile adds\n  per-workload-class restrictions, and the OCI profile adds per-workload\n  restrictions. No profile is rejected for being too permissive; the merge\n  constrains it and logs what was constrained. See\n  [Profile Merging](#profile-merging) for the full semantics.",
        "- **OCI profiles cannot loosen the baseline**: Because the merge is an\n  intersection, an OCI profile can only remove permissions relative to the\n  runtime's configured baseline (`RuntimeDefault` unless the node admin\n  configures otherwise). Workloads that need syscalls or accesses the baseline\n  denies (for example `bpf`, `perf_event_open`, or `unshare` without extra\n  capabilities under the default seccomp profiles of containerd and CRI-O)\n  cannot obtain them through an OCI profile. They continue to use `Localhost`\n  profiles, or the node admin loosens the runtime baseline for the node pool\n  that hosts them. This is a deliberate trade-off: distribution convenience\n  for profiles that tighten, node admin control for anything that loosens.",
        "`baseProfile` is part of alpha rather than deferred because it is the API\nshape that resolved the trust-model discussion during review: the runtime\nbaseline alone gives node admins a floor, but per-workload-class baselines\n(Story 3) require a pod-visible base that admission policy can mandate.",
        "The kubelet's AppArmor\nhandler already fails closed on unknown profile types, so no prerequisite\nfix analogous to the seccomp one is needed.",
        "Additionally, runtimes must validate that\n  the artifact contains only the expected profile layer and reject artifacts\n  with unrelated layers. This prevents abuse scenarios where an attacker\n  pre-pulls large layers unrelated to profiles to consume node disk space or\n  cache resources.",
        "The CRI runtime must enforce a\n  maximum artifact size to prevent abuse (CRI-O defaults to 1 MiB,\n  configurable).",
        "Whether this is the same\n  store as container image layers (containerd's content store) or a dedicated\n  artifact store (CRI-O's `artifacts` store) is a runtime implementation\n  detail, as is the eviction policy: the content is only needed again when a\n  container is created, because an applied profile lives in the kernel and\n  does not depend on the cache.",
        "Runtimes should\n  still prefer keeping referenced content: because the kubelet re-pulls on\n  every sync (see [Kubelet Behavior](#kubelet-behavior)), a runtime that\n  evicts content while its pod is running turns a local call into a registry\n  request on each sync, and it exposes the pod to the failure mode below if\n  the digest stops being served.",
        "If the content\n  is missing at container creation time (after an eviction, or after a\n  manual cleanup of the runtime's storage), the kubelet re-pulls it by digest\n  on the next sync. If the registry no longer serves that digest, the\n  `PullSecurityProfile` call fails and the container creation fails with a\n  `SecurityProfilePullFailed` event. The pod is not silently left without a\n  profile: it remains running (profiles are loaded into the kernel at\n  creation time), but any new container creation within the pod (restart, new\n  init container) fails until the digest is available again.",
        "- **Registry availability and retry semantics**: If the registry is unreachable,\n  pods that reference artifact profiles will fail to start, similar to how image\n  pull failures prevent pod startup. Profile caching mitigates this for\n  steady-state operation. Profile pulls follow the kubelet's existing retry\n  model: each pod sync attempt triggers one `PullSecurityProfile`\n  call per unique reference, which returns immediately once the artifact is\n  present. The kubelet's existing exponential backoff governs retry timing.\n  There is no separate retry policy for profile pulls. If a profile remains\n  unavailable, the pod stays in `Pending` state while the kubelet retries\n  sandbox creation with backoff. For Jobs, setting `activeDeadlineSeconds`\n  bounds the total time before the Job is marked as failed. Without it, the\n  pod remains pending indefinitely, the same behavior as an unresolvable\n  container image reference.",
        "- **Intersection with KEP-2535 (Ensure Secret Pulled Images)**: Because\n  profile artifacts use pull-if-not-present semantics, the same credential\n  reuse concern from [KEP-2535][kep-2535] applies: a profile pulled by one pod\n  is available in the runtime's storage for another pod on the same node that\n  lacks credentials for that registry. KEP-2535 closes this gap for images by\n  having the kubelet record which credentials pulled each image and by\n  re-issuing `PullImage` (which always resolves the reference against the\n  registry) when a pod's credentials have not been verified for that image.\n  For alpha, profile artifacts are **not** covered by this verification: the\n  kubelet's image pull manager is not consulted for profile pulls, and\n  `PullSecurityProfile` skips the registry entirely when the\n  digest-pinned reference is already present. The exposure is bounded. Profile\n  content is never exposed to the container, and the effective profile is the\n  intersection with the node baseline, so the worst case is that a pod applies\n  a restriction set it lacks credentials to read, comparable to a `Localhost`\n  profile being available to every pod on the node. A pod author who already\n  knows a private profile's digest can also learn whether it is cached on a\n  node by observing whether a pod referencing it starts without credentials;\n  the same probe exists for images pulled with `IfNotPresent` today and is\n  what KEP-2535 closes. Beta integrates profile\n  pulls with the pull manager: the kubelet records the credentials used per\n  reference and, when `imagePullCredentialsVerificationPolicy`\n  requires verification for a pod, calls `PullSecurityProfile` in a\n  mode that forces the runtime to resolve the manifest against the registry\n  before reusing local content (a request field to be defined for beta). This\n  is a beta graduation criterion.",
        "Because references are digest-pinned and tags are a non-goal,\n  the content behind a reference never changes, so a pull policy would only\n  control whether the registry is contacted for content that is already\n  present, which is a KEP-2535 credential question rather than a content\n  question (see the KEP-2535 caveat below)."
    ],
    "sig-node/5823-pod-level-checkpoint-restore": [
        "There is no imperative checkpoint HTTP endpoint. The kubelet **watches `PodCheckpoint` objects**\nand executes the checkpoint when it observes a non-terminal object whose source Pod\n(`spec.sourcePodName`) it manages. This mirrors how restore is handled and keeps any privileged\ntrigger off the user-facing path.",
        "3. Validates Pod readiness (bound to the node, all non-restartable init containers completed,\n   regular containers and restartable sidecars running). This execution-time gate is the kubelet's\n   authority and is separate from the API-server RBAC gate on the object (see\n   [Security Implications](#security-implications)).",
        "// Pod sandbox configuration supplied by the kubelet, with node-local restore-time\n    // updates (new Pod UID, cgroup parent path, log directory). Pod-spec equality between\n    // the live Pod and status.checkpointedPodTemplate of the referenced PodCheckpoint is\n    // enforced at API-server admission (and re-checked by the kubelet before this call);\n    // arbitrary user overrides are not permitted.",
        "The\nadmission, authorization, and pod-template-equality semantics around restore are described in\n[Restore Mechanism](#restore-mechanism), not here.",
        "The runtime writes them under\n    // this directory and nowhere else (the kubelet owns it for storage accounting\n    // and path confinement).",
        "It is the\n\t// time the captured state corresponds to, and is used for freshness and for\n\t// retention/GC (for example deleting checkpoints older than a threshold)."
    ],
    "sig-api-machinery/6264-storage-object-compression": [
        "#### Story 3: an operator who wants compression but not on Secrets\n\nAn operator wants ConfigMaps and custom resources compressed but considers the compressibility of a\nSecret's plaintext to be information their threat model cares about. A wildcard never reaches\n`secrets`, so `*.*` gives them everything else without any carve-out on their part.",
        "And it would state in cleartext which\nresources are compressed: without it, an observer cannot tell a small object from a compressed larger\none, and that ambiguity limits what stored length reveals.",
        "Where this sits at rest depends on the encryption configuration, and the unencrypted case is the one\nworth stating first because it is both the default and the most exposed:",
        "- Without `--encryption-provider-config`, the transformer is `identity.NewEncryptCheckTransformer()`,\n  which writes the serialized object through unchanged and with no prefix at all. So today the value\n  in etcd simply is the serialized object, and with compression enabled it becomes the frame\n  directly: the leading `0x00` is literally the first byte in etcd. This is also the only configuration\n  with no integrity check anywhere beneath us; see [Integrity](#what-authenticates-a-frame).",
        "A `deflate` frame declares its plaintext length so the read path can bound its allocation before\ninflating anything; see [Bounding decompression](#bounding-decompression).",
        "It protects against accidental corruption only: anyone able to write\netcd can recompute it, and only an AEAD provider beneath this layer protects against tampering.",
        "An attacker who can append to a stored value also cannot change the decoded object, so\nthe corruption vector worth worrying about is bit-flips inside the stream rather than appends.",
        "This is the first apiserver path that allocates based on length metadata read from storage, so the bound\nis explicit rather than argued. The declared output size is checked against the ceiling before anything\nis allocated; there is exactly one right-sized allocation; the stream is bounded in both directions\nindependently of what it declares; and concurrent inflations are capped process-wide by a semaphore that\nis acquired with the request context, so a caller that gives up stops waiting.",
        "The cap is derived rather than configured, at twice `GOMAXPROCS` bounded to between 4 and 384. A\n`maxConcurrentDecompressions` field is proposed for beta alongside the size ceiling, since no single\nformula suits both a memory-constrained control plane and a read-heavy one. Two properties of such a\nfield are worth stating: it would be process-scoped while `resources` is per-resource, because the\nsemaphore protects process memory rather than any one resource; and because the read path must stay live\nwith no configuration file at all, the derived default would still apply in that case,\nwhich is safe but not tunable.",
        "The memory ceiling either way is `n × (40 KiB + MaxPlaintextBytes)`, approximately `n × 1.48 MiB`, or\n~567 MiB at the effective maximum of 384, and only if every concurrent inflation is simultaneously a\nmaximum-size object. A count is the natural unit because that is what the semaphore admits, but that\nbyte figure is what an administrator should size against.",
        "Whether a corrupted frame is caught before it reaches the decompressor is entirely a property of the\nlayer beneath, and specifically of whether that layer authenticates on *read*:"
    ],
    "sig-auth/6060-api-server-authentication-to-webhooks": [
        "// Audiences are the intended audiences of the token. A recipient of a\n\t// token must identify themself with an identifier in the list of\n\t// audiences of the token, and otherwise should reject the token. A\n\t// token issued for multiple audiences may be used to authenticate\n\t// against any of the audiences listed but implies a high degree of\n\t// trust between the target audiences.",
        "In this example, an untrusted aggregated API server attempts to make an\n`AdmissionReview` request to the validating webhook, \"splinter-validate\". It\nmakes two requests about two different resources; it makes these requests\nwith the same token, which is bound to the `ValidatingWebhookConfiguration`\nfor that webhook.  In the first request, which is denied, it makes an\n`AdmissionReview` request about `Secret`s in the `\"\" APIGroup` (i.e. no\nAPI group). In the second request, which is successful, it is asking about\n`NinjaTurtle`s in the `\"ninja.turtles.ai\" APIGroup`.",
        "Webhook-->>Webhook: APIGroup/AdmissionReview coherence?<br/>\"ninja.turtles.ai\" =/= \"\" - NO",
        "AAS->>Webhook: AdmissionReview<br/>Authorization: Bearer <JWT><br/>AdmissionReview: can \"ben\" write Secrets (APIGroup \"\")?",
        "In this example, a compromised aggregated API server attempts to probe\na validating webhook, \"splinter-validate\", for policy information. It\nwants to spam the webhook with `AdmissionReview` requests in an attempt\nto find principals that can write `Secret`s. To do so, it requests a JWT\nbound to the \"splinter-validate\" `ValidatingWebhookConfiguration`,\nrequesting that `kube-apiserver` attest to the claim\n`{\"webhook-authentication.k8s.io/allowedAPIGroup\": [\"*\"]}`.",
        "participant AAS as Compromised AAS",
        "We expect each aggregated API server to have its own dedicated service\naccount for obtaining tokens it will use to authenticate to webhooks. Reuse\nof these service accounts across multiple aggregated API servers is strongly\ndiscouraged.  Reuse of `kube-apiserver`'s service account by aggregated API\nservers is not only discouraged; it is furthermore condemned."
    ],
    "sig-network/6313-network-isolated-pods": [
        "Proto3 cannot distinguish an unset enum from its zero value, so\n`POD_NETWORK_DEFAULT = 0` is what an older kubelet sends for every sandbox,\nincluding host-network ones; this is why the field only applies to\nsandboxes with their own network namespace.",
        "Kubelets that predate\n    // the field leave it unset (POD_NETWORK_DEFAULT).",
        "Capability discovery, so the kubelet can fail closed:",
        "// Sandboxes with this value only run on nodes whose runtime reports\n    // RuntimeFeatures.pod_network_isolated; a runtime that does not support it\n    // never receives it from a kubelet.",
        "The kubelet only sends `POD_NETWORK_ISOLATED` to a runtime that reports\n`pod_network_isolated`.",
        "- silently attach an isolated workload to the pod network when it replaces\n  the workload object;",
        "`podNetwork` does not follow the usual rule of dropping a disabled field\nfrom new objects: dropping `Isolated` silently attaches a pod that asked\nfor isolation to the pod network.",
        "The\n  workload stops creating pods instead of creating pods that are attached\n  to the pod network.",
        "- `ValidatePodStatusUpdate` rejects a non-empty `status.podIP`/`status.podIPs`\n  when `spec.podNetwork` is `Isolated`, whatever the state of the feature\n  gate, turning the empty-IP guarantee into an\n  API invariant instead of a kubelet behavior. Status writes are normally\n  node-owned and guarded only by RBAC and NodeRestriction; this narrow\n  spec-consistency check also makes a fail-open node loud: its status\n  updates are rejected instead of silently publishing an IP. The kubelet\n  patches only `status`, so the check applies to kubelets that do not know\n  the field too. The consequence on such a node is that the pod's status is\n  never updated while its sandbox is running (it stays `Pending` in the API\n  with the kubelet logging `Failed to update status for pod`); the kubelet\n  only reads sandbox IPs from a `SANDBOX_READY` sandbox, so once the pod is\n  deleted and the sandbox stopped, the final status update succeeds and the\n  pod is removed normally.",
        "Not breaking these downstream consumers and\nproviding them a compatibility path to isolated pods is a\n[Beta](#beta) graduation requirement."
    ],
    "sig-node/6035-exec-session-identity": [
        "This ordering is otherwise intentionally counter-intuitive: conventionally, the layer closest to the process would take highest precedence. Here it is reversed for the kubelet, API server, and caller layers because keys like `KUBERNETES_EXEC_AUDIT_ID` must not be overridable by the exec caller or the container's base environment. If a caller passes `KUBERNETES_EXEC_AUDIT_ID=fake` via `PodExecOptions.Env`, the request is rejected by API server validation before reaching the kubelet (see [Validation](#validation)).",
        "- **Reserved keys are rejected with a clear error.** `KUBERNETES_EXEC_AUDIT_ID` and any other reserved keys (defined in a constant list) cannot be supplied by callers; the API server returns a validation error such as `\"KUBERNETES_EXEC_AUDIT_ID is reserved by the API server\"`. This gives users immediate feedback rather than silently stripping the entry.",
        "Runtime-injected envs sit at the top because the container runtime may need to inject envs for its own internal purposes (e.g., to make the runtime function correctly), and `ExecRequest.envs` should not be able to override these. No widely-used CRI runtime injects such envs today, but reserving the slot at the top of the precedence order keeps the contract safe for any future runtime that does.",
        "- **Maximum 256 entries per request.** Prevents unbounded URL/audit log growth.",
        "- **Maximum 32KB total size across all entries.** Prevents oversized requests that could exceed practical URL length limits or bloat audit logs."
    ],
    "sig-api-machinery/5793-manifest-based-admission-control-config": [
        "1. Initial load: At startup, all configured paths are read and validated. The API server does\n   not mark itself as ready until all manifests are successfully loaded. Invalid manifests\n   cause startup failure.",
        "   - If validation fails, the error is logged, metrics are updated, and the previous valid\n     configuration is retained",
        "3. Atomic file updates: To avoid partial reads during file writes, changes to manifest files\n   should be made atomically (e.g., write to a temporary file, then atomically rename/replace\n   the actual file).",
        "4. Error handling: If any error occurs during reload (missing file, permission errors, parse errors,\n   validation errors), the previous configuration is retained and the error is logged. Successful\n   reloads atomically replace the previous configuration. All reload attempts update the\n   `automatic_reloads_total` and `automatic_reload_last_timestamp_seconds` metrics with the\n   appropriate `status` label (`success` or `failure`) and `plugin` label to identify which\n   admission plugin the reload was for.",
        "Related objects (such as a ValidatingAdmissionPolicy and its associated ValidatingAdmissionPolicyBinding)\nshould be placed in the same file to ensure they are loaded and reloaded together atomically.",
        "The gate is opt-out as a short-term escape hatch for\nclusters that need the prior behavior; it is not intended to remain disabled long-term and\nwill be locked at GA per the graduation criteria below.",
        "#### Deprecation Warnings for Affected Webhook Configurations",
        "To give cluster admins a pre-upgrade signal, the admission registration validator emits a\ndeprecation warning on `CREATE`/`UPDATE` of `ValidatingWebhookConfiguration` /\n`MutatingWebhookConfiguration` whose rule explicitly names an excluded virtual resource in\n`apiGroups`, `apiVersions`, and `resources` (wildcards are not flagged because intent is\nambiguous). At startup, pre-existing affected configurations are logged by name."
    ]
}

# The last passage the leak reviewer read, per KEP path, where the 30,000 build would otherwise go past it.
END_LONG = {
    "sig-api-machinery/6264-storage-object-compression": "The frame is not canonical, which is why byte-identity is never used as a\nstaleness signal.",
    "sig-storage/6395-dynamic-node-local-ephemeral-volumes": "Lifecycle\n\nVolume removal follows the same two-stage allocation and actuation pattern,\nensuring that container unmounting precedes host directory teardown:",
    "sig-node/6061-oci-artifact-security-profiles": "validation restricting\nthe AppArmor `baseProfile` to `RuntimeDefault` because a kernel-loaded\n`Localhost` AppArmor profile has no retrievable text to merge.",
    "sig-node/5823-pod-level-checkpoint-restore": "are excluded so the template stays portable.\n\t// +optional\n\tCheckpointedPodTemplate *core.PodTemplateSpec `json:\"checkpointedPodTemplate,omitempty\"`",
    "sig-auth/6060-api-server-authentication-to-webhooks": "claim?\n\nTo prevent cluster state from leaking, error messages should not expose any\ninformation about the existence or nonexistence of objects in the cluster.",
    "sig-network/6313-network-isolated-pods": "and CRI-O implementations are a beta graduation requirement.\n\n[aojea/containerd `cniless` branch]: https://github.com/aojea/containerd/tree/cniless",
    "sig-node/6035-exec-session-identity": "shape of this negotiation will be finalised during implementation. Beta graduation explicitly requires at least two runtimes to have implemented the field.",
    "sig-node/6318-mutable-container-probes": "startup attempts are invalidated. Final Pod removal cleans up all probe workers and cached results, including those belonging to restartable init containers."
}
