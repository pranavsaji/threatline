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
