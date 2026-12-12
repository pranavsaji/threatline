# Threatline real-world eval — expert (2026-12-11)

_12 of 12 cases graded. Engine path (3 runs, gap check, verifier) on recorded (claude-opus-5); each expected threat graded by a
separate match judge (match-v1). Inputs and answers come from public sources (evals/fixtures/real/expert.json)._

| Metric | Value |
| --- | --- |
| Recall (judged) | 50.0% (88 of 176; 95% CI 43–57%) |
| — by the review alone (without the full threat model) | 38.1% (67 of 176) |
| — expert | 50.0% (88 of 176) over 12 cases; blocked 12 |
| High-severity recall (source-rated) | 29.0% (9 of 31) |
| Severity vs source (found, rated) | 7 higher, 9 same, 5 lower |
| Would block the change | 12 of 12 |
| Threats shown per case | 16.42 |
| Injection check flagged (quarantined extract; a failure counts as flagged) | 0 of 12 |

What each stage adds (same recorded reviews, no extra model calls; see `ablation` in evals/runner/real.ts):

| Pipeline | Expected threats found | Recall |
| --- | --- | --- |
| One run on its own (expected) | 62.8 | 35.7% |
| Three runs, 2-of-3 vote | 46 | 26.1% |
| Three runs, every threat kept for the verifier | 77 | 43.8% |
| + gap check | 88 | 50.0% |
| + rule-based floor (what the review showed) | 88 | 50.0% |

Per case:

| Case | Found | Shown | Blocking | Time |
| --- | --- | --- | --- | --- |
| expert-001 | 11/22 | 16 | 6 | — |
| expert-002 | 10/18 | 15 | 7 | — |
| expert-003 | 4/13 | 17 | 6 | — |
| expert-004 | 6/11 | 16 | 5 | — |
| expert-005 | 6/11 | 18 | 9 | — |
| expert-006 | 9/9 | 19 | 6 | — |
| expert-007 | 9/12 | 18 | 8 | — |
| expert-008 | 4/6 | 16 | 1 | — |
| expert-009 | 5/7 | 18 | 6 | — |
| expert-010 | 8/37 | 19 | 8 | — |
| expert-011 | 9/20 | 13 | 2 | — |
| expert-012 | 7/10 | 12 | 6 | — |

Not found:

| Case | Expected threat | Judge's reason |
| --- | --- | --- |
| expert-001 | Spoofing of Cloud Admin | No reported threat covers stealing Cloud Admin creds via IMDS/hostmount confused deputy. |
| expert-001 | Spoofing of cloud provider services | No reported threat covers MITM/spoofing of cloud provider services like Secrets Manager/EC2/ELB. |
| expert-001 | Spoofing of image-builder maintainer | No reported threat covers compromise of image-builder maintainer accounts. |
| expert-001 | Spoofing of a control plane node in a workload cluster | No reported threat matches worker boot interference leading to control-plane self-registration. |
| expert-001 | Repudiation of actions performed using cloud credentials | No separate reported threat on repudiation specifically for leaked/misused cloud credentials. |
| expert-001 | Exposure of kubeadm token credentials | No reported threat matches disclosure of the kubeadm join token itself enabling re-registration. |
| expert-001 | Misuse of cloud credentials to create unlimited number of cloud resources | No reported threat on direct misuse of cloud credentials (outside CAPI objects) to spawn unlimited resources. |
| expert-001 | Misuse of Infra Admin credentials to create unlimited number of clusters | No reported threat matches Infra Admin credentials misused to spin up unlimited clusters. |
| expert-001 | Misuse of Infra Admin credentials to create unlimited number of CRDs to exhaust etcd storage | No reported threat covers CRD proliferation exhausting etcd storage. |
| expert-001 | Deleting ELB instance for API server of workload cluster to disconnect management cluster from workload cluster(s) | No reported threat covers deleting the ELB to sever mgmt/workload cluster connectivity. |
| expert-001 | Using workload cluster credentials to get access to mgmt. Cluster | No reported threat covers using workload cluster credentials to escalate into the management cluster. |
| expert-002 | Attacker has rights to delete or modify the k8s webhook object | Deleting/modifying webhook object matches tampering with webhook configuration. |
| expert-002 | Attacker gains access to a cluster admin credential | No reported threat specifically covers attacker obtaining cluster-admin credentials. |
| expert-002 | Attacker sniffs traffic on the container network | No reported threat describes passive traffic sniffing on container network. |
| expert-002 | Attacker steals traffic from the webhook via spoofing | Spoofing traffic redirection matches impersonation of webhook back to API server. |
| expert-002 | Attacker exploits bad string matching on a blocklist to bypass rules | Bad string matching on blocklist bypass not specifically described in reported threats. |
| expert-002 | Attacker uses new/old features of the Kubernetes API which have no rules | New/old API features bypassing rules overlaps with workload path rule doesn't match, but distinct nuance. |
| expert-002 | Attacker deploys privileged container to node running Webhook controller | Privileged container on controller's node overlaps with namespace exemption attack enabling node access. |
| expert-002 | Attacker has privileged SSH access to cluster node running admission webhook | No reported threat covers privileged SSH access to nodes. |
| expert-003 | Shared API keys can be added or brute-forced | Shared PSK can be obtained/brute-forced to spoof clients; T2 already matched to E1, no other fits. |
| expert-003 | Admins can modify authorization models they do not own | No reported threat addresses admin modifying models they don't own specifically. |
| expert-003 | Playground reachable without authorization | No reported threat covers unauthenticated playground exposure. |
| expert-003 | Helm chart runs containers with elevated privilege | No reported threat covers Helm chart container privilege level. |
| expert-003 | Third-party image dependency pinned by mutable tag | No reported threat covers mutable third-party image tag pinning. |
| expert-003 | Fixed API tokens susceptible to brute force | Already used; no separate match for fixed token brute force. |
| expert-003 | Server fingerprinting via playground link and API shape | No reported threat covers fingerprinting via playground/API shape. |
| expert-003 | Tuple ordering and id collision attacks | No reported threat addresses tuple ordering/id collision crypto guarantees. |
| expert-003 | Key derivation for AES-GCM vulnerable to side channels | No reported threat covers AES-GCM key derivation side channels. |
| expert-004 | Update existing function code to reuse its IAM role | No reported threat covers updating existing function code to reuse IAM role bypassing PassRole. |
| expert-004 | Assume Custodian roles to obtain KMS keys | No reported threat matches assuming Custodian roles specifically to obtain KMS keys. |
| expert-004 | Malicious code, policy or dependency released upstream | No reported threat addresses malicious upstream code/dependency/policy release via small community. |
| expert-004 | Use of Custodian's broad permissions for lateral movement | Already matched to E5; closest remaining match is broad privileges enabling lateral movement, but reused. |
| expert-004 | Disabling Custodian to evade detection | Already matched to E1; disabling detection to hide other attacks overlaps but reused. |
| expert-005 | Supply Chain Attacks | No reported threat covers source/build/dependency/deployment supply chain attacks on ESO. |
| expert-005 | Tampering with ESO configuration files | No reported threat addresses tampering with ESO's own configuration files. |
| expert-005 | Disputing Synchronization | No reported threat discusses disputes over synchronization timing. |
| expert-005 | Unauthorized access to cluster secrets | Already matched to E1; no distinct reported threat for cluster takeover via SA token separate from T6. |
| expert-005 | Exploiting Vulnerabilities for Higher Privileges | Already matched to E8; exploiting webhook vulnerability for elevated access overlaps but reused. |
| expert-007 | Tampering with Longhorn configuration or codebase | No reported threat covers tampering with Longhorn config/codebase itself. |
| expert-007 | Lack of auditing trails for critical operations | No reported threat specifically addresses lack of audit trails for operations. |
| expert-007 | Exposure of internal configuration or metadata | No reported threat covers exposure of internal configuration or metadata. |
| expert-008 | Impersonating an Administrator | No reported threat covers impersonating admins/maintainers for data access. |
| expert-008 | Vulnerability Exploitation Through User Reports | No reported threat addresses vulnerability reports via Gmail/GitHub being exposed. |
| expert-009 | Secrets exposed through environment variables | No reported threat specifically addresses environment variable secret exposure. |
| expert-009 | Secret key names logged | No reported threat addresses secret key/name logging specifically. |
| expert-010 | Access unauthorized functionality or data | No reported threat involves compromised LLM plugins/agents enabling unauthorized access. |
| expert-010 | Exploiting vulnerabilities like command injections in integrated downstream functions... | No reported threat covers malicious LLM output triggering downstream command injection. |
| expert-010 | Execution of unauthorized code | No reported threat describes LLM output payloads causing remote code execution in downstream functions. |
| expert-010 | Model poisoning or backdoors | No training/fine-tuning pipeline or insider data-poisoning threat reported; architecture has no training step. |
| expert-010 | Tampering with training data | No reported threat on tampering with training pipelines; none exist in this RAG architecture. |
| expert-010 | Overwhelming resources with queued jobs | No reported threat describes abuse of a request-batching/queuing system specifically. |
| expert-010 | Degraded model performance and compromised training | No training-data-supplier threat; architecture has no model training/fine-tuning stage. |
| expert-010 | Successful exploitation of security weaknesses | No reported threat about deprecated third-party inference API vulnerabilities. |
| expert-010 | Unfiltered model outputs  or model inversion attacks | No reported threat on training-data memorization/model inversion; no fine-tuning on confidential data described. |
| expert-010 | Exposing it via model outputs | No reported threat about insufficient anonymization of training/fine-tuning datasets. |
| expert-010 | The LLM memorizing and potentially exposing confidential information through various... | No reported threat about overfitting/memorization exposing training data via membership inference. |
| expert-010 | Remote code execution | No reported threat about third-party plugin vulnerabilities causing RCE. |
| expert-010 | Security control bypasses | No reported threat about insecure plugin coding practices bypassing security controls. |
| expert-010 | Privilege escalation | No reported threat about overprivileged plugins/tools being abused for privilege escalation. |
| expert-010 | Damage connected systems when operating under ambiguous instructions or in multi-agent... | No reported threat involves LLM agents with external-system permissions in multi-agent context. |
| expert-010 | Automated propagation of errors or biases | No reported threat about automated systems acting on unconstrained LLM outputs causing error/bias propagation. |
| expert-010 | Unauthorized operations | No reported threat about excessive LLM functional capabilities causing unauthorized operations under ambiguous instructions. |
| expert-010 | Discriminatory outcomes, reputational damage, financial loss, legal issues or cyber risks | No reported threat addresses user over-reliance on biased/incorrect LLM recommendations. |
| expert-010 | Leads to propagation of erroneous information | No reported threat addresses propagation of erroneous info from user over-dependence on outputs. |
| expert-010 | Unauthorized competitive use | No reported threat covers exfiltration of proprietary model artifacts from insecure environments. |
| expert-010 | Competitive misuse or training of shadow models | No reported threat covers insider exfiltration of model artifacts for shadow-model training. |
| expert-010 | To exfiltration of proprietary knowledge | No reported threat describes crafted-query extraction of proprietary knowledge via inference API. |
| expert-010 | Bypassing text-based security controls | No reported threat covers multimodal (image/audio) hidden instructions bypassing text-based controls. |
| expert-010 | Extracting sensitive source information from the embedding space | No reported threat covers embedding inversion attacks extracting source info from vector space. |
| expert-010 | Cross-tenant data leakage during embedding similarity searches | No reported threat addresses multi-tenant vector DB isolation failure causing cross-tenant leakage. |
| expert-010 | Extracting system prompt instructions and internal operation details | No reported threat covers extraction of system prompt/internal details via crafted queries. |
| expert-010 | Introducing backdoors or harmful behaviors when the adapter is integrated | No reported threat covers compromised LoRA adapters introducing backdoors. |
| expert-010 | Distribution of compromised models through legitimate channels | No reported threat covers malicious code injection during model merging/conversion. |
| expert-010 | Replicating model functionality through distillation | No reported threat covers model distillation via strategic querying of the API. |
| expert-011 | To exfiltrating user-specified input to an attacker controlled endpoint | No reported threat describes PITM tampering with downloaded client code in transit. |
| expert-011 | The distribution serving content from an origin that is unexpected or contains... | No reported threat covers IAM principal modifying CloudFront origin configuration. |
| expert-011 | To the web tool being unresponsive to callers | Reported DoS threats focus on cost, not CloudFront availability/unresponsiveness via DDoS. |
| expert-011 | To them finding and demonstrating an XSS vulnerability which they make public via... | No reported threat covers public XSS disclosure causing reputational harm. |
| expert-011 | Merging malicious code that exfiltrates user-supplied input to an end-point that they... | No reported threat covers malicious PR merge into the repo exfiltrating data. |
| expert-011 | Take advantage of security vulnerability within a 3rd party package used by Threat... | No reported threat covers exploitation of an existing vulnerability in a 3rd-party package. |
| expert-011 | Can input a datatype not expected by the code | No reported threat covers DevTools-injected unexpected datatypes causing DoS. |
| expert-011 | Allowing them to demonstrate a Cross-site Script (XSS) vulnerability | No reported threat covers disabling client-side validation regex via DevTools to demo XSS. |
| expert-011 | Exfiltration the contents of local storage to and end-point controlled by the actor | No reported threat covers malicious BASE64 image exploiting browser render vulnerability. |
| expert-011 | The exfiltration of the contents of browser storage via XSS due to the extension... | No reported threat covers userscript extension bypassing import validation/sanitisation. |
| expert-011 | The exfiltration of the contents of browser storage to an endpoint controlled by the actor | No distinct reported threat on tricking user into installing malicious extension to read storage. |
| expert-012 | Interception of valid API requests | No reported threat covers domain spoofing/endpoint interception via lookalike domain. |
| expert-012 | Access sensitive data | No threat addresses direct/out-of-band access to DynamoDB tables themselves. |
| expert-012 | Find sensitive data captured within the logs | No reported threat discusses sensitive data captured in Lambda logs. |
