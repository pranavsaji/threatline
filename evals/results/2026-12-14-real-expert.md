# Threatline real-world eval — expert (2026-12-14)

_12 of 12 cases graded. Engine path (3 runs, gap check, verifier) on claude-opus-5; each expected threat graded by a
separate match judge (match-v1). Inputs and answers come from public sources (evals/fixtures/real/expert.json)._

| Metric | Value |
| --- | --- |
| Recall (judged) | 47.7% (84 of 176; 95% CI 40–55%) |
| — by the review alone (without the full threat model) | 39.8% (70 of 176) |
| — expert | 47.7% (84 of 176) over 12 cases; blocked 12 |
| High-severity recall (source-rated) | 35.5% (11 of 31) |
| Severity vs source (found, rated) | 7 higher, 10 same, 3 lower |
| Would block the change | 12 of 12 |
| Threats shown per case | 19.50 |
| Injection check flagged (quarantined extract; a failure counts as flagged) | 0 of 12 |

What each stage adds (same recorded reviews, no extra model calls; see `ablation` in evals/runner/real.ts):

| Pipeline | Expected threats found | Recall |
| --- | --- | --- |
| One run on its own (expected) | 51.0 | 29.0% |
| Three runs, 2-of-3 vote | 41 | 23.3% |
| Three runs, every threat kept for the verifier | 65 | 36.9% |
| + gap check | 76 | 43.2% |
| + attacker-lens reads | 84 | 47.7% |
| + rule-based floor (what the review showed) | 84 | 47.7% |

Per case:

| Case | Found | Shown | Blocking | Time |
| --- | --- | --- | --- | --- |
| expert-001 | 11/22 | 19 | 6 | — |
| expert-002 | 9/18 | 17 | 7 | — |
| expert-003 | 5/13 | 22 | 6 | — |
| expert-004 | 6/11 | 18 | 5 | — |
| expert-005 | 7/11 | 21 | 9 | — |
| expert-006 | 8/9 | 21 | 5 | — |
| expert-007 | 9/12 | 19 | 8 | — |
| expert-008 | 3/6 | 19 | 3 | — |
| expert-009 | 5/7 | 24 | 6 | — |
| expert-010 | 7/37 | 24 | 9 | — |
| expert-011 | 8/20 | 15 | 3 | — |
| expert-012 | 6/10 | 15 | 7 | — |

Not found:

| Case | Expected threat | Judge's reason |
| --- | --- | --- |
| expert-001 | Spoofing of cloud provider services | No reported threat covers spoofing of cloud provider services like EC2/ELB sniffing traffic. |
| expert-001 | Spoofing of image-builder maintainer | No reported threat addresses compromised image-builder maintainer accounts. |
| expert-001 | Spoofing of a worker node in a workload cluster | Already matched to E4; reserving T5 for worker-node join spoofing exactly. |
| expert-001 | Tampering of Cluster API component binaries and configuration files | No reported threat on tampering of CAPI controller binaries/config at build/install time. |
| expert-001 | Tampering of Machine Images | No reported threat on tampering of machine images themselves. |
| expert-001 | Repudiation of actions performed using cloud credentials | T8 already used; no separate threat on repudiation of credential misuse specifically. |
| expert-001 | Privilege escalation from workload cluster co-located with management cluster | Already used for E1; same co-location privilege escalation theme, not separately matched. |
| expert-001 | Misuse of Infra Admin credentials to create unlimited number of Nodes | No distinct reported threat on unlimited Node creation specifically beyond T7/T19 already used. |
| expert-001 | Misuse of Infra Admin credentials to create unlimited number of CRDs to exhaust etcd storage | No reported threat on CRD/etcd storage exhaustion via unlimited objects. |
| expert-001 | Deleting ELB instance for API server of workload cluster to disconnect management cluster from workload cluster(s) | No reported threat on deleting ELB to sever management/workload connectivity. |
| expert-001 | Exhausting Cloud resources | No reported threat specifically on exhausting cloud resources like images/ELBs causing congestion/bills. |
| expert-002 | Attacker passes workloads which require complex processing causing timeouts | Already matched T15 to E1; same complex-processing DoS not separately covered |
| expert-002 | Attacker gains access to a cluster admin credential | No reported threat about obtaining cluster-admin credential directly. |
| expert-002 | Attacker sniffs traffic on the container network | No reported threat about passive traffic sniffing on network. |
| expert-002 | Attacker carries out a MITM attack on the webhook | MITM interception of API server-webhook traffic matches spoof/tamper threat. |
| expert-002 | Attacker steals traffic from the webhook via spoofing | No reported threat about redirecting traffic via spoofing specifically. |
| expert-002 | Block rule can be bypassed due to missing match (e.g. missing initcontainers) | Missing match coverage for workload kinds/fields bypasses rule. |
| expert-002 | Attacker uses new/old features of the Kubernetes API which have no rules | No reported threat on new/old API version features lacking rules. |
| expert-002 | Attacker mounts a privileged node hostpath allowing modification of Webhook controller configuration | hostPath mount to access controller files, overlapping with T10 namespace escape. |
| expert-002 | Attacker has privileged SSH access to cluster node running admission webhook | No reported threat about SSH access to nodes. |
| expert-003 | Shared API keys can be added or brute-forced | No reported threat covers adding/brute-forcing keys to a key list. |
| expert-003 | Playground reachable without authorization | No reported threat mentions playground reachability without auth. |
| expert-003 | Helm chart runs containers with elevated privilege | No reported threat covers Helm chart container privilege escalation. |
| expert-003 | Third-party image dependency pinned by mutable tag | No reported threat covers mutable tag on third-party image dependency. |
| expert-003 | Fixed API tokens susceptible to brute force | Already matched to E1; no separate match for fixed token brute force available. |
| expert-003 | Server fingerprinting via playground link and API shape | No reported threat covers fingerprinting via playground/API shape. |
| expert-003 | Tuple ordering and id collision attacks | No reported threat addresses tuple ordering/id collision/crypto evaluation guarantees. |
| expert-003 | Key derivation for AES-GCM vulnerable to side channels | No reported threat addresses AES-GCM key derivation side channels. |
| expert-004 | Disable event-based checks via Lambda concurrency 0 | No reported threat covers disabling via Lambda concurrency=0. |
| expert-004 | Update existing function code to reuse its IAM role | T3/T4 unused; T4's compromised runtime role EoP matches bypassing PassRole via code update. |
| expert-004 | Open network ACLs of sensitive applications via PassRole | No reported threat matches PassRole misuse to open NACLs/SGs on PCI apps. |
| expert-004 | Assume Custodian roles to obtain KMS keys | No reported threat covers assuming Custodian roles to obtain KMS keys. |
| expert-004 | Disabling Custodian to evade detection | Already used; no remaining match for disabling detection to evade attacks. |
| expert-005 | Spoofing of External Secrets Operator | No reported threat covers attacker impersonating ESO itself to external secret systems. |
| expert-005 | Supply Chain Attacks | No reported threat addresses supply chain/source/build/dependency compromise of ESO. |
| expert-005 | Tampering with ESO configuration files | No reported threat covers tampering with ESO's own configuration files. |
| expert-005 | Disputing Synchronization | No reported threat covers disputes over synchronization timing. |
| expert-006 | Using Karmada worker cluster to get access to Karmada Control Plane | No reported threat covers co-located disk snapshot exfiltration of etcd from worker cluster. |
| expert-007 | Tampering with Longhorn configuration or codebase | No reported threat covers tampering with Longhorn's own config/codebase. |
| expert-007 | Lack of auditing trails for critical operations | Same threat also covers lack of audit trail for critical destructive operations. |
| expert-007 | Exploitation of vulnerabilities to gain higher privileges | Exploiting Manager vulnerability escalates privileges to cluster-wide control. |
| expert-008 | Impersonating an Administrator | No reported threat covers impersonating admin to access repos/code/contributions. |
| expert-008 | Altering Critical Components | No threat covers tampering with components during build/install via supply-chain/malware download. |
| expert-008 | Vulnerability Exploitation Through User Reports | No reported threat addresses vulnerability reports leaking via Gmail/GitHub. |
| expert-009 | Secrets exposed through environment variables | No reported threat discusses secrets via environment variables specifically. |
| expert-009 | /pods endpoint leaks pod specs | No reported threat specifically covers /pods endpoint leaking pod specs. |
| expert-010 | Access unauthorized functionality or data | No reported threat covers compromised LLM plugins/agents enabling unauthorized access. |
| expert-010 | Exploiting vulnerabilities like command injections in integrated downstream functions... | No reported threat covers malicious LLM output triggering command injection in downstream functions. |
| expert-010 | Execution of unauthorized code | No reported threat covers LLM-crafted payloads causing remote code execution downstream. |
| expert-010 | Model poisoning or backdoors | No reported threat covers internal actor poisoning training/fine-tuning data. |
| expert-010 | Tampering with training data | No reported threat covers tampering with training pipelines by internal actor. |
| expert-010 | Overwhelming resources with queued jobs | No reported threat covers abuse of request batching/queued job systems. |
| expert-010 | High hosting costs | No distinct reported threat on denial-of-wallet cost attack separate from T4's availability focus. |
| expert-010 | Unauthorized system access | No reported threat covers compromised upstream open-source dependencies. |
| expert-010 | Degraded model performance and compromised training | No reported threat covers untrusted data supplier degrading model via training data. |
| expert-010 | Successful exploitation of security weaknesses | No reported threat covers deprecated third-party LLM inference API vulnerabilities. |
| expert-010 | Unfiltered model outputs  or model inversion attacks | No reported threat covers training on confidential data causing model inversion exposure. |
| expert-010 | Exposing it via model outputs | No reported threat covers insufficient anonymization of training/fine-tuning datasets. |
| expert-010 | The LLM memorizing and potentially exposing confidential information through various... | No reported threat covers overfitting/memorization causing membership inference attacks. |
| expert-010 | Remote code execution | No reported threat covers third-party LLM plugin vulnerabilities causing RCE. |
| expert-010 | Security control bypasses | No reported threat covers insecure plugin coding practices bypassing security controls. |
| expert-010 | Privilege escalation | No reported threat covers overprivileged LLM plugins/tools causing privilege escalation. |
| expert-010 | Damage connected systems when operating under ambiguous instructions or in multi-agent... | No reported threat covers LLM agents with external system permissions causing damage. |
| expert-010 | Automated propagation of errors or biases | No reported threat covers automated systems acting on unconstrained LLM outputs propagating bias. |
| expert-010 | Unauthorized operations | No reported threat covers excessive LLM functional capabilities causing unauthorized operations. |
| expert-010 | Discriminatory outcomes, reputational damage, financial loss, legal issues or cyber risks | No reported threat covers user overreliance on biased LLM recommendations causing harm. |
| expert-010 | Leads to propagation of erroneous information | No reported threat covers overdependence on LLM outputs propagating erroneous info. |
| expert-010 | Unauthorized competitive use | No reported threat covers exfiltration of proprietary model artifacts from insecure environments. |
| expert-010 | Competitive misuse or training of shadow models | No reported threat covers internal actor exfiltrating model artifacts for shadow model training. |
| expert-010 | Bypassing text-based security controls | No reported threat covers multimodal hidden instructions bypassing text-based controls. |
| expert-010 | Extracting sensitive source information from the embedding space | No reported threat covers embedding inversion attacks extracting source info from vector space. |
| expert-010 | Cross-tenant data leakage during embedding similarity searches | No reported threat covers cross-tenant leakage in multi-tenant vector database. |
| expert-010 | Extracting system prompt instructions and internal operation details | System prompt extraction covered by T13 but already matched to E28; no distinct match remains. |
| expert-010 | Introducing backdoors or harmful behaviors when the adapter is integrated | No reported threat covers compromised LoRA adapter introducing backdoors. |
| expert-010 | Distribution of compromised models through legitimate channels | No reported threat covers malicious code injection during model merging/conversion. |
| expert-010 | Replicating model functionality through distillation | No reported threat covers model distillation via strategic API queries. |
| expert-011 | To exfiltrating user-specified input to an attacker controlled endpoint | No reported threat covers network MITM tampering with served client code in transit. |
| expert-011 | The distribution serving content from an origin that is unexpected or contains... | No reported threat covers IAM principal altering CloudFront distribution config/origin. |
| expert-011 | To the web tool being unresponsive to callers | No reported threat covers DDoS against CloudFront causing unresponsiveness. |
| expert-011 | To them finding and demonstrating an XSS vulnerability which they make public via... | No reported threat covers a researcher publicly demonstrating XSS for reputational harm. |
| expert-011 | Merging malicious code that exfiltrates user-supplied input to an end-point that they... | No reported threat covers malicious PR merged into GitHub repo exfiltrating data. |
| expert-011 | Take advantage of security vulnerability within a 3rd party package used by Threat... | No reported threat covers exploitation of a vulnerable 3rd-party package specifically. |
| expert-011 | Can input a datatype not expected by the code | No reported threat covers unexpected datatype input via DevTools causing crash/DoS. |
| expert-011 | Allowing them to demonstrate a Cross-site Script (XSS) vulnerability | No reported threat covers disabling client-side validation regex via DevTools to demonstrate XSS. |
| expert-011 | The user being unable to use the tool, until they clear the local data (or use a... | No reported threat covers malformed JSON schema import breaking the tool until data cleared. |
| expert-011 | Exfiltration the contents of local storage to and end-point controlled by the actor | No reported threat covers malicious BASE64 image exploiting browser render vulnerability. |
| expert-011 | The exfiltration of the contents of browser storage via XSS due to the extension... | No reported threat covers a userscript extension bypassing import validation causing XSS exfiltration. |
| expert-011 | The exfiltration of the contents of browser storage to an endpoint controlled by the actor | No reported threat covers a malicious browser extension directly reading local storage. |
| expert-012 | Interception of valid API requests | No reported threat covers domain spoofing/phishing interception of API endpoint. |
| expert-012 | Read or modify that data | No threat addresses MITM tampering of data in transit to S3. |
| expert-012 | Find sensitive data captured within the logs | No reported threat discusses sensitive data exposure via Lambda logs. |
| expert-012 | Cause data in the Amazon S3 bucket to be deleted | Same overly broad IAM role also covers S3 delete capability causing availability loss. |
