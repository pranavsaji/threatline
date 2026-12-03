# Threatline real-world eval — expert (2026-12-03)

_12 of 12 cases graded. Engine path (3 runs, gap check, verifier) on recorded (claude-opus-5); each expected threat graded by a
separate match judge (match-v1). Inputs and answers come from public sources (evals/fixtures/real/expert.json)._

| Metric | Value |
| --- | --- |
| Recall (judged) | 36.9% (65 of 176; 95% CI 30–44%) |
| — expert | 36.9% (65 of 176) over 12 cases; blocked 12 |
| High-severity recall (source-rated) | 29.0% (9 of 31) |
| Severity vs source (found, rated) | 4 higher, 8 same, 3 lower |
| Would block the change | 12 of 12 |
| Threats shown per case | 8.92 |

What each stage adds (same recorded reviews, no extra model calls; see `ablation` in evals/runner/real.ts):

| Pipeline | Expected threats found | Recall |
| --- | --- | --- |
| One run on its own (expected) | 45.7 | 25.9% |
| Three runs, 2-of-3 vote | 56 | 31.8% |
| Three runs, every threat kept for the verifier | 56 | 31.8% |
| + gap check | 65 | 36.9% |
| + rule-based floor (what the review showed) | 65 | 36.9% |

Per case:

| Case | Found | Shown | Blocking | Time |
| --- | --- | --- | --- | --- |
| expert-001 | 8/22 | 8 | 7 | — |
| expert-002 | 6/18 | 7 | 6 | — |
| expert-003 | 3/13 | 8 | 4 | — |
| expert-004 | 5/11 | 9 | 5 | — |
| expert-005 | 5/11 | 10 | 7 | — |
| expert-006 | 7/9 | 10 | 5 | — |
| expert-007 | 7/12 | 9 | 6 | — |
| expert-008 | 4/6 | 9 | 2 | — |
| expert-009 | 4/7 | 10 | 6 | — |
| expert-010 | 7/37 | 10 | 7 | — |
| expert-011 | 5/20 | 8 | 3 | — |
| expert-012 | 4/10 | 9 | 6 | — |

Not found:

| Case | Expected threat | Judge's reason |
| --- | --- | --- |
| expert-001 | Spoofing of cloud provider services | No reported threat covers spoofing of cloud provider services like EC2/ELB/Secrets Manager API traffic sniffing. |
| expert-001 | Spoofing of image-builder maintainer | No reported threat covers spoofing of image-builder maintainer accounts/supply chain tampering of base image by maintainers. |
| expert-001 | Tampering of Cluster API component binaries and configuration files | No reported threat covers tampering of Cluster API controller binaries/config at build or install time. |
| expert-001 | Tampering of Machine Images | No reported threat covers tampering of machine images themselves during build/install/runtime. |
| expert-001 | Repudiation of actions performed using cloud credentials | No reported threat specifically addresses repudiation of cloud credential misuse/leakage detection. |
| expert-001 | Privilege escalation from workload cluster co-located with management cluster | No reported threat covers colocated workload/mgmt cluster snapshot/disk exfiltration of etcd via shared AWS account. |
| expert-001 | Exposure of Management and Workload Cluster CA private keys and certs | Exposure of CA private keys/certs matches CA material readable via instance metadata in userdata. |
| expert-001 | Misuse of Infra Admin credentials to create unlimited number of clusters | No reported threat specifically addresses creating unlimited clusters to exhaust ops capacity/cost. |
| expert-001 | Misuse of Infra Admin credentials to create unlimited number of Nodes | Unlimited node creation exhausting capacity matches DoS via scaling MachineDeployment replicas. |
| expert-001 | Misuse of Infra Admin credentials to create unlimited number of CRDs to exhaust etcd storage | No reported threat covers etcd storage exhaustion via unlimited CRD creation. |
| expert-001 | Deleting ELB instance for API server of workload cluster to disconnect management cluster from workload cluster(s) | No reported threat covers deleting ELB to sever mgmt-workload connectivity. |
| expert-001 | Exhausting Cloud resources | No reported threat covers general cloud resource exhaustion via machine image/ELB misuse causing bills/congestion. |
| expert-001 | Using create pod permission to get cluster admin access to workload cluster | Pod create permission used to drive controller's broad credentials for cluster-admin access matches elevation via CR creation. |
| expert-001 | Use shared cloud credentials to get access to other unrelated cloud resources | Shared cloud credentials misused beyond cluster scope matches credential leak enabling unrelated resource creation. |
| expert-002 | Attacker floods webhook with traffic preventing its operations | No reported threat covers raw traffic-volume flooding DoS. |
| expert-002 | Attacker passes workloads which require complex processing causing timeouts | No reported threat covers complex-processing timeout DoS. |
| expert-002 | Attacker exploits misconfiguration of webhook to bypass | General misconfiguration bypass not matched by a specific reported threat. |
| expert-002 | Attacker gains access to a cluster admin credential | No reported threat specifically about obtaining cluster-admin credentials. |
| expert-002 | Attacker sniffs traffic on the container network | No reported threat about network sniffing of traffic. |
| expert-002 | Attacker carries out a MITM attack on the webhook | Covers MITM-style interception/spoofing between API server and webhook. |
| expert-002 | Attacker steals traffic from the webhook via spoofing | T2 covers spoofing/redirecting webhook traffic via impersonation. |
| expert-002 | Attacker deploys workloads to namespaces that are exempt from admission control | No reported threat on namespace exemption bypass specifically. |
| expert-002 | Attacker exploits bad string matching on a blocklist to bypass rules | No reported threat on bad string matching for blocklist bypass. |
| expert-002 | Attacker uses new/old features of the Kubernetes API which have no rules | Covers new/old API versions or paths bypassing rules. |
| expert-002 | Attacker mounts a privileged node hostpath allowing modification of Webhook controller configuration | Covers compromising controller via privileged access to its files/config. |
| expert-002 | Attacker has privileged SSH access to cluster node running admission webhook | No reported threat on SSH access to nodes. |
| expert-003 | Pre-shared keys exposed in container environment variables | No reported threat covers PSK exposure via container env vars specifically. |
| expert-003 | Admins can modify authorization models they do not own | No reported threat addresses admins modifying models they don't own via missing fga store scoping. |
| expert-003 | Playground reachable without authorization | No reported threat discusses playground being reachable without authorization. |
| expert-003 | Helm chart runs containers with elevated privilege | No reported threat covers Helm chart running containers with elevated privilege. |
| expert-003 | Third-party image dependency pinned by mutable tag | No reported threat covers mutable tag pinning of third-party image. |
| expert-003 | Fixed API tokens susceptible to brute force | T2 is about shared PSK impersonation, not brute force of fixed tokens; no exact match. |
| expert-003 | Server fingerprinting via playground link and API shape | No reported threat covers fingerprinting via playground/API shape. |
| expert-003 | PII stored in relationship tuples | No reported threat covers PII stored in tuples disclosure. |
| expert-003 | Tuple ordering and id collision attacks | No reported threat covers tuple ordering/id collision crypto evaluation issues. |
| expert-003 | Key derivation for AES-GCM vulnerable to side channels | No reported threat covers AES-GCM key derivation side-channel vulnerability. |
| expert-004 | Open network ACLs of sensitive applications via PassRole | No reported threat covers PassRole abuse to open NACLs/security groups of other apps |
| expert-004 | Assume Custodian roles to obtain KMS keys | No reported threat covers assuming Custodian roles specifically to obtain KMS keys |
| expert-004 | Conflicting remediation policies terminate all instances | Overlaps DoS via mass resource termination from broad/conflicting policies running destructive actions |
| expert-004 | Malicious code, policy or dependency released upstream | No reported threat addresses upstream supply-chain risk of malicious code/policy/dependency release |
| expert-004 | Use of Custodian's broad permissions for lateral movement | Already matched to E3; T4's privilege takeover also covers lateral movement, but reused threat not allowed |
| expert-004 | Disabling Custodian to evade detection | Already used; disabling Custodian to evade detection distinct from mass deletion, no unused match available |
| expert-005 | Spoofing of External Secrets Operator | No reported threat covers impersonating ESO itself to external systems. |
| expert-005 | Spoofing of External Secrets | No reported threat covers ESO being deceived into trusting a fake/spoofed secret store. |
| expert-005 | Supply Chain Attacks | No reported threat addresses supply chain/build/dependency compromise of ESO. |
| expert-005 | Tampering with ESO configuration files | No reported threat covers tampering with ESO's own configuration files. |
| expert-005 | Disputing Synchronization | No reported threat addresses disputes over sync timing/logs. |
| expert-005 | Man-in-the-Middle (MITM) attack | Covers webhook compromise affecting conversion/validation similarly; closest match available. |
| expert-006 | Tampering of Communication to Karmada Worker Cluster | No reported threat addresses in-transit tampering of control-plane-to-worker communication. |
| expert-006 | Exposure of communication between Karmada Control Plane and Karmada Worker Cluster | No reported threat covers eavesdropping/snooping on control plane-worker communication. |
| expert-007 | Impersonation of Longhorn components or services | No reported threat covers impersonation of Longhorn components/services. |
| expert-007 | Tampering with Longhorn configuration or codebase | No threat addresses tampering with Longhorn configuration or codebase. |
| expert-007 | Lack of auditing trails for critical operations | No distinct threat about lack of audit trails generally (T7 is about attribution, not logging gap). |
| expert-007 | Exposure of internal configuration or metadata | No reported threat on exposure of internal configuration/metadata. |
| expert-007 | Exploiting vulnerabilities to crash the system or degrade performance | No distinct threat on exploiting vulnerabilities to crash/degrade performance. |
| expert-008 | Impersonating an Administrator | No reported threat covers admin impersonation to access code/data/contributions. |
| expert-008 | Vulnerability Exploitation Through User Reports | No reported threat addresses vulnerability report disclosure via Gmail/GitHub. |
| expert-009 | Secrets exposed through environment variables | No reported threat mentions secrets exposure via environment variables. |
| expert-009 | Secret key names logged | No reported threat mentions secret key names being logged. |
| expert-009 | /pods endpoint leaks pod specs | No reported threat specifically addresses /pods endpoint leaking pod specs. |
| expert-010 | Manipulation of the LLM into undertaking harmful actions | No reported threat covers generic indirect prompt injection via submitted content distinct from KB poisoning. |
| expert-010 | Access unauthorized functionality or data | No plugins/agents described; no reported threat matches compromised plugin exploitation. |
| expert-010 | Exploiting vulnerabilities like command injections in integrated downstream functions... | No reported threat on malicious LLM output triggering command injection in downstream functions. |
| expert-010 | Model poisoning or backdoors | No training/fine-tuning pipeline or insider data poisoning reported. |
| expert-010 | Tampering with training data | No training pipeline tampering reported. |
| expert-010 | Overwhelming resources with queued jobs | No reported threat on batching/queued job abuse specifically. |
| expert-010 | High hosting costs | T4 already matched to availability aspect; no separate denial-of-wallet threat reported. |
| expert-010 | Unauthorized system access | No reported threat on compromised upstream open-source dependencies. |
| expert-010 | Degraded model performance and compromised training | No untrusted training data supplier threat reported. |
| expert-010 | Successful exploitation of security weaknesses | No deprecated third-party inference API threat reported. |
| expert-010 | Unfiltered model outputs  or model inversion attacks | No training-on-confidential-data/model inversion threat reported. |
| expert-010 | Exposing it via model outputs | No insufficient anonymization of training data threat reported. |
| expert-010 | The LLM memorizing and potentially exposing confidential information through various... | No overfitting/memorization threat reported. |
| expert-010 | Remote code execution | No third-party plugin RCE threat reported; design has no plugins. |
| expert-010 | Security control bypasses | No insecure plugin coding practices threat reported. |
| expert-010 | Privilege escalation | No overprivileged plugin/tool threat reported. |
| expert-010 | Damage connected systems when operating under ambiguous instructions or in multi-agent... | No multi-agent/external system permission abuse threat reported. |
| expert-010 | Automated propagation of errors or biases | No automated downstream decision-propagation threat reported. |
| expert-010 | Unauthorized operations | No excessive LLM functional capability abuse threat reported. |
| expert-010 | Discriminatory outcomes, reputational damage, financial loss, legal issues or cyber risks | No over-reliance/biased-advice threat reported. |
| expert-010 | Leads to propagation of erroneous information | No over-dependence erroneous-decision threat reported. |
| expert-010 | Unauthorized competitive use | No model/artifact exfiltration threat reported. |
| expert-010 | Competitive misuse or training of shadow models | No internal exfiltration of model artifacts threat reported. |
| expert-010 | Bypassing text-based security controls | No multimodal hidden-instruction bypass threat reported. |
| expert-010 | Extracting sensitive source information from the embedding space | No embedding inversion attack threat reported. |
| expert-010 | Cross-tenant data leakage during embedding similarity searches | No multi-tenant vector DB isolation threat reported. |
| expert-010 | Extracting system prompt instructions and internal operation details | No system-prompt-extraction-via-crafted-query threat reported. |
| expert-010 | Introducing backdoors or harmful behaviors when the adapter is integrated | No LoRA adapter supply-chain threat reported. |
| expert-010 | Distribution of compromised models through legitimate channels | No model merge/conversion supply-chain threat reported. |
| expert-010 | Replicating model functionality through distillation | No model distillation/extraction-via-queries threat reported. |
| expert-011 | To exfiltrating user-specified input to an attacker controlled endpoint | No reported threat describes network PITM tampering with downloaded client code. |
| expert-011 | The distribution serving content from an origin that is unexpected or contains... | No reported threat covers IAM principal reconfiguring CloudFront origin. |
| expert-011 | Trick our users into interacting with an illegitimate endpoint | No reported threat addresses domain-spoofing to lure users to illegitimate endpoint. |
| expert-011 | To the web tool being unresponsive to callers | No reported threat covers network DDoS against CloudFront causing unavailability. |
| expert-011 | Unnecessary and/or excessive costs | No reported threat covers cost-based DoS via excessive CloudFront requests. |
| expert-011 | To them finding and demonstrating an XSS vulnerability which they make public via... | No reported threat covers researcher publicly disclosing an XSS PoC via social media. |
| expert-011 | Merging malicious code that exfiltrates user-supplied input to an end-point that they... | No reported threat specifically covers malicious PR merge exfiltrating data via GitHub repo. |
| expert-011 | Take advantage of security vulnerability within a 3rd party package used by Threat... | No reported threat covers exploiting a known vulnerability in a third-party package. |
| expert-011 | Discovery of the additional data by an adversary | No reported threat covers forked deployment lacking auth exposing added custom data. |
| expert-011 | Can input a datatype not expected by the code | No reported threat covers unexpected datatype input via DOM causing crashes. |
| expert-011 | Allowing them to demonstrate a Cross-site Script (XSS) vulnerability | No reported threat covers disabling client-side validation regex via DevTools to demo XSS. |
| expert-011 | The user being unable to use the tool, until they clear the local data (or use a... | No reported threat covers malformed JSON schema breaking the tool until data is cleared. |
| expert-011 | Exfiltration the contents of local storage to and end-point controlled by the actor | No reported threat covers malicious BASE64 image exploiting browser render vulnerability. |
| expert-011 | The exfiltration of the contents of browser storage via XSS due to the extension... | No reported threat covers userscript extension bypassing import sanitisation for XSS. |
| expert-011 | The exfiltration of the contents of browser storage to an endpoint controlled by the actor | Malicious extension only mentioned in passing in T8, not a dedicated threat on this vector. |
| expert-012 | Interception of valid API requests | No reported threat addresses domain spoofing/fake endpoint interception of API traffic. |
| expert-012 | Access sensitive data | No reported threat covers direct DynamoDB table access disclosure outside the API. |
| expert-012 | Read or modify that data | No reported threat covers in-transit interception/tampering between user and S3. |
| expert-012 | Find sensitive data captured within the logs | No reported threat discusses sensitive data exposure via Lambda logs. |
| expert-012 | Delete the data | No reported threat covers IAM principal modifying DynamoDB access permissions to delete data. |
| expert-012 | Cause data in the Amazon S3 bucket to be deleted | No reported threat covers IAM principal modifying S3 access permissions to delete data. |
