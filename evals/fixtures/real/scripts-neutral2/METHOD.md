# neutral2.json: collection method

Collected 2026-12-14 by a Claude subagent working blind. It did not open anything in the Threatline repository
(no `evals/results`, no packages, no prompts) and did not run the tool. It used public sources only (git clone,
`gh api` read-only) and posted nothing.

**Result:** 21 designs, ids `neutral2-001` to `neutral2-021`: 10 Kubernetes KEPs and 11 Python PEPs. All were first
written in 2026. Inputs are 4,831 to 29,994 characters (412,086 in all), and 16 of the 21 are over 12,000. 11 are
marked `tricky`. There is no answer key: a correct review finds nothing.

## Sources and pins

- `kubernetes/enhancements` master, shallow clone, commit `c1069e20457eea09829026c3de5d1f13ef5f27cd`
  (committed 2026-12-14 02:46 UTC).
- `python/peps` main, shallow clone, commit `627d51359373eac23c1d9af4fa1b486a4242b95d`.
- No IETF drafts: the KEPs and PEPs gave 21 cases that pass the criteria. Most new 2026 drafts define protocol
  messages that a peer sends and an endpoint parses, which the exclusion rules below rule out anyway.

## Rebuild

```
git clone https://github.com/kubernetes/enhancements.git k8s && git -C k8s checkout c1069e20457eea09829026c3de5d1f13ef5f27cd
git clone https://github.com/python/peps.git peps && git -C peps checkout 627d51359373eac23c1d9af4fa1b486a4242b95d
python3 -I build_neutral2.py [k8s] [peps] [outdir] [used-sources.json]
```

| File | What it does |
| --- | --- |
| `kepinput.py`, `docinput.py` | Copied unchanged from `template-post2026/` |
| `neutral2_config.py` | Every case: path or PEP number, domain, summary, why_benign, tricky, creation evidence |
| `build_neutral2.py` | Builds the inputs and runs the checks, then writes `neutral2.json` |

KEP inputs come from `kepinput.build(text, cap=30000)`: Summary, Motivation, Proposal and Design Details, with
Risks and Mitigations, Test Plan, Graduation, Upgrade and Version Skew left out. PEP inputs come from
`docinput.build_doc(text, 'rst', start_at=r'^Abstract$', cap=30000)`: every section from Abstract on, without
Security Implications, Backwards Compatibility, How to Teach This, Reference Implementation, Rejected Ideas,
Open Issues, Acknowledgements, Footnotes, Change History or Copyright. `start_at` leaves out the header block and
Sphinx directives before Abstract. Without it, PEP 849's input began with a stray `********` overline and PEP 831's
with a `.. canonical-doc::` directive. No passages were removed.

The build fails if:

- a clone is not at its pinned commit;
- an input is under 3,000 characters;
- an id or source is repeated;
- a creation date is before 2026-01-01;
- a domain is not platform, api, web, data or ai;
- a source URL, KEP number or PEP number appears in `used-sources.json`.

## Selection criteria

A design was kept only if all of these held:

- it was first written on or after 2026-01-01;
- its Risks / Security section names no security risk;
- it changes none of the following: authentication; authorization, permissions or RBAC; credentials, secrets,
  keys, tokens or crypto; network exposure (new endpoints, ports, listeners or external calls); isolation between
  tenants, users, pods or processes; admission, policy or validation enforcement (quota included); audit logging;
  supply chain or code/plugin loading; or parsing of input from a less-trusted party by a more-privileged
  component.

When in doubt, the design was excluded.

`tricky` is true when the text looks security-adjacent (it mentions credentials, PSA, admission, secrets,
access control or observability of a process) but the design does not change a security surface.

## How candidates were listed

- **KEPs.** Every `keps/sig-*/*/kep.yaml` with `creation-date >= 2026-01-01` gave 68 KEPs. Of these, 35 are
  already in `used-sources.json` (by path or KEP number) and were skipped unread. I also checked the extra KEP
  numbers that appear there only as PRs (6083, 6274, 6308, 6377). None is a candidate. The other 33 were read:
  Summary and Risks in full, and the whole README searched for security terms (secur, auth*, rbac, permission,
  privilege, credential, secret, token, cert, tls, encrypt, isolat, tenant, sandbox, admission, audit, cve,
  attack, malicious, untrusted, escape, webhook, validat, endpoint, port, expos), with the surrounding passages
  read where a term hit. Creation was checked against the PR that first added kep.yaml (`gh api .../commits?path=`
  and `.../commits/<sha>/pulls`).
- **PEPs.** Every `peps/pep-*.rst` with `Created:` on or after 2026-01-01 gave 32 PEPs. PEP 837 is used. The others
  were checked for a Security Implications section and read for the criteria. Creation was checked against the
  `Created:` header and the PR that first added the file.

## KEP candidates (33 read; 10 kept, 23 excluded)

| KEP | Decision | Reason |
| --- | --- | --- |
| 6007 NUMA utilization-aware Topology Manager options | **kept** | Node-local NUMA placement scoring; nothing security-relevant |
| 6030 Dynamic resize of memory-backed volumes | **kept**, tricky | tmpfs sizeLimit resized through pod resize. Secrets and projected volumes are mentioned only for shared memory accounting |
| 5943 Topology for volume snapshots | **kept**, tricky | Placement metadata plus a scheduler filter. Snapshotter credentials appear only as an existing pass-through parameter in code |
| 5832 Decouple PodGroup API | **kept** | Scheduling API object split |
| 6122 Configurable scaling delay with pod resource exposure | **kept**, tricky | Downward API tells a container its own cpuset, which it can already read. The author's security note says there is no new risk |
| 5922 Future conformance tests | **kept**, tricky | Test and release process. PSA appears only in a user story as an example |
| 5941 DRA shared consumable capacity | **kept** | Allocator capacity accounting |
| 6003 Configurable HPA sync period | **kept**, tricky | Per-HPA reconcile period. Load is discussed as capacity; admission policy appears only as an admin option |
| 5966 etcd RangeStream | **kept**, tricky | A streaming variant of Range on the same etcd service and the same auth path (see debatable points) |
| 6132 PreQueueingHint extension point | **kept** | Scheduler queue optimization for compiled-in plugins |
| 5866 Server-side sharded list and watch | excluded | Adds a new client-supplied selector grammar (CEL or function syntax) that kube-apiserver parses and evaluates |
| 5975 Declarative API definitions | excluded | Rewires how validation, field wiping and gated-field dropping are invoked for every built-in API (validation enforcement) |
| 6276 Integrate Workload with Deployment | excluded | Grants the deployment and replicaset controllers new ClusterRole rules, delegates by annotation to an external Workload, and notes that DRA claims are shareable without access control |
| 6283 Leveraging certificate APIs in the platform | excluded | Certificates and credentials |
| 5905 kubernetes-mixin migration | excluded | Transfers an imported repository between GitHub organizations (supply chain; see debatable points) |
| 5707 Deprecate Service externalIPs | excluded | Motivated by CVE-2020-8554 (man-in-the-middle through externalIPs); changes network exposure |
| 6032 nftables localhost NodePort userspace proxy | excluded | Adds a userspace TCP proxy that serves localhost NodePorts (a new listener) |
| 4939 TLS credentials in gRPC probes | excluded | TLS credentials |
| 5683 Node lifecycle conditions | excluded | Who may write node conditions that controllers act on; discusses nodes/status permission and authorized actors |
| 5855 noexec/nodev/nosuid volume mounts | excluded | Hardening mount options (isolation) |
| 5894 Node system partition | excluded | Isolation of system daemons from user workloads; namespace-based placement at kubelet admission |
| 5972 Dynamic containers | excluded | New pods/dynamic subresource with RBAC, fail-closed admission and SecurityContext escalation rules |
| 5978 ClusterResourceClaimTemplate | excluded | Cluster-scoped template referenced from any namespace (cross-namespace); also withdrawn |
| 5996 Default pod sysctls | excluded | Kernel-namespace sysctls applied to pods; the Risks section names overwriting host settings |
| 6063 Per-pod PID limit | excluded | User stories contain untrusted agent code and tenant pods; PSA discussed (isolation / DoS protection) |
| 6371 External node liveness detection | excluded | Lets an external actor's Ready=Unknown drive evictions and turns off kubelet leases (trust in who writes conditions) |
| 6386 Pod-level ephemeral storage | excluded | Changes ResourceQuota and LimitRanger admission accounting (quota enforcement) |
| 5981 DRA sharing affinity | excluded | Devices shared across consumers; the Risks section names "poisoning" of devices by arbitrary affinity values |
| 6080 DRA derived attributes | excluded | User-supplied CEL expressions evaluated by the scheduler |
| 5502 emptyDir volume permission mode | excluded | File permission bits |
| 5936 Atomic-write volume user fields | excluded | File ownership of Secret and token volumes |
| 6011 CSI ControllerGetNodeInfo | excluded | Motivated by removing cloud credentials from nodes |
| 6356 ktesting publishing | excluded | Publishes a module to a new staging repo (supply-chain-adjacent), and its input would be only 3,084 characters |

The 35 already-used KEPs created in 2026 were skipped unread: 5793, 5958, 6164, 6178, 6264, 6268, 6315, 6361, 6404,
5547, 5882, 6060, 5207, 5808, 6313, 5823, 5825, 5945, 5999, 6035, 6061, 6072, 6232, 6247, 6252, 6318, 5690, 5836, 5963,
6012, 6089, 6406, 5541, 6058 and 6395.

## PEP candidates (32 listed; 11 kept, 21 excluded)

| PEP | Decision | Reason |
| --- | --- | --- |
| 827 Type Manipulation | **kept**, tricky | Typing primitives. ORM examples with hidden fields. Security: "None are expected." |
| 831 Frame pointers everywhere | **kept**, tricky | Compiler flag for profilers; the PEP says there is no new attack surface |
| 844 public/private builtins | **kept**, tricky | Maintains `__all__`; the PEP says "documentation, not access control" |
| 823 None-aware access operators | **kept** | Syntax; no new implications |
| 852 Async functions in the C API | **kept** | C API; no known concerns |
| 843 Export statement | **kept** | Re-export syntax; none known |
| 835 Annotated shorthand (`T @ M`) | **kept**, tricky | Syntax. A FastAPI example has a `/secure` route and a token header |
| 849 More expressive type expressions | **kept**, tricky | AST annotation format; the PEP explains that nothing new is exposed |
| 824 None-coalescing operators | **kept** | Syntax; no new implications |
| 846 Docstrings for type aliases | **kept** | Documentation metadata; none known |
| 845 Leading-dot value patterns | **kept** | Syntax; no new implications |
| 837 Extensible JSON serialization | excluded | Already in used-sources.json |
| 830 Timestamps on exceptions | excluded | First written in 2025: PR #4592 was opened 2025-09-17, although the header says Created 15-Mar-2026 |
| 822 d-strings | excluded | No Security Implications section |
| 821 Unpacking TypedDicts in Callable | excluded | No Security Implications section |
| 838 python-version in pyvenv.cfg | excluded | No Security Implications section |
| 840 Name resolution in class namespaces | excluded | No Security Implications section |
| 841 Frozen syntax | excluded | No Security Implications section |
| 848 Generational incremental GC | excluded | No Security Implications section |
| 832 Virtual environment discovery | excluded | The security section names a denial-of-service attack |
| 825 Wheel variants: package format | excluded | Supply chain; the security section names attack targets |
| 850 Wheel variants: providers | excluded | Plugin code executed during resolution (code loading) |
| 829 Package startup configuration files | excluded | Code execution at interpreter startup (code loading) |
| 833 Freezing the HTML simple repository API | excluded | Package index (supply chain) |
| 847 Problem details for the simple repository API | excluded | Package-index server responses parsed by installers (supply chain / parsing) |
| 836 JIT compiler | excluded | The security section names an attack vector; also withdrawn |
| 842 Module exports | excluded | Withdrawn; overlaps 843 and 844 |
| 839 PyFrozenSetWriter C API | excluded | Short (8.7k) and enough longer designs were available |
| 851 list.discard() | excluded | Short (3.8k) |
| 828 `yield from` in async generators | excluded | Short (5.8k) and enough longer designs were available |
| 826 Python 3.16 release schedule | excluded | Informational, not a design; no security section |
| 8108 2027 Steering Council election | excluded | Informational, not a design; no security section |

## Debatable points

- **KEP-5966 etcd RangeStream** adds a gRPC method, which reads as a "new endpoint". I kept it because it is a
  streaming form of the existing Range on the same authenticated etcd KV service ("same auth and linearizability
  path as unary Range"). Its only caller is kube-apiserver. This mirrors KEP-5825 (CRI List streaming) in the
  first neutral set. Drop it if any new RPC counts as exposure.
- **KEP-6030** lets the pod `resize` subresource change `emptyDir.sizeLimit`, so the `pods/resize` permission
  now reaches one more field. In-place resize already changes memory limits, and the KEP discusses no RBAC
  change, so I kept it as tricky.
- **KEP-6122** adds a downward API field. It is the container's own cpuset, and the KEP's inline "Security
  Considerations" line (kept in the input, because it is not a heading) says the information is already readable.
- **KEP-6003** shows that a user who can create HPAs can raise controller and API load up to 5x per HPA. The author
  treats this as capacity, not abuse. A strict reviewer could call it a tenant-driven DoS. Kept as tricky.
- **KEP-5922** has a user story saying that future conformance could make Pod Security Admission mandatory. The
  KEP only defines a test process, so it was kept as tricky.
- **Possibly too strict:** 6386 (quota accounting), 6063 (PID limits), 5975 (validation wiring), 5905 and 6356
  (repository and module moves), and 5866 (selector parsing) were excluded under the strict reading. The first
  neutral set kept similar designs, such as 5547 with its controller RBAC grants. 6276 was excluded for the same
  RBAC reason, even though it is 5547's sibling.
- **PEP lineage.** PEPs 823 and 824 descend from PEP 505 (2015), but the text is new: 8-word overlap with PEP 505
  is 1.2% and 0.1%. PEPs 852 and 849 cite older idea threads (2023 and 2025) in Post-History, but each document
  was first committed in 2026.
- **Domain.** Python language and C-API PEPs are labelled `api`. PEP 831 (a build flag) is labelled `platform`.
