# Threatline real-world eval — expert (2026-12-02)

_12 of 12 cases graded. Engine path (3 runs, gap check, verifier) on claude-opus-5; each expected threat graded by a
separate match judge (match-v1). Inputs and answers come from public sources (evals/fixtures/real/expert.json)._

| Metric | Value |
| --- | --- |
| Recall (judged) | 35.2% (62 of 176) |
| — expert | 35.2% (62 of 176) over 12 cases; blocked 12 |
| High-severity recall (source-rated) | 22.6% (7 of 31) |
| Severity vs source (found, rated) | 7 higher, 4 same, 1 lower |
| Would block the change | 12 of 12 |
| Threats shown per case | 8.83 |

Per case:

| Case | Found | Shown | Blocking | Time |
| --- | --- | --- | --- | --- |
| expert-001 | 8/22 | 8 | 7 | — |
| expert-002 | 6/18 | 7 | 6 | — |
| expert-003 | 3/13 | 8 | 6 | — |
| expert-004 | 5/11 | 9 | 6 | — |
| expert-005 | 6/11 | 10 | 9 | — |
| expert-006 | 7/9 | 10 | 7 | — |
| expert-007 | 7/12 | 9 | 7 | — |
| expert-008 | 4/6 | 9 | 3 | — |
| expert-009 | 3/7 | 9 | 7 | — |
| expert-010 | 5/37 | 11 | 10 | — |
| expert-011 | 4/20 | 8 | 5 | — |
| expert-012 | 4/10 | 8 | 7 | — |

Not found:

| Case | Expected threat | Judge's reason |
| --- | --- | --- |
| expert-001 | Spoofing of Cloud Admin | No reported threat covers Cloud Admin identity spoofing via stolen credentials from workload cluster. |
| expert-001 | Spoofing of cloud provider services | No reported threat covers spoofing of cloud provider services like EC2/ELB/Secrets Manager traffic. |
| expert-001 | Spoofing of image-builder maintainer | No reported threat covers maintainer account compromise tampering pre-baked images. |
| expert-001 | Tampering of Cluster API component binaries and configuration files | No reported threat covers tampering of Cluster API controller binaries/config during build or install. |
| expert-001 | Repudiation of actions performed using cloud credentials | T8 addresses admin action repudiation, not repudiation of cloud credential misuse specifically; no exact match. |
| expert-001 | Exposure of kubeadm token credentials | T4 focuses on tampering not token exposure; no exact match for kubeadm token credential exposure/reuse. |
| expert-001 | Exposure of Management and Workload Cluster CA private keys and certs | Both cover exposure of CA private keys/certs via userdata/instance metadata leading to cluster control. |
| expert-001 | Exposure of Cloud credentials that allow privileged actions | No reported threat covers general exposure of cloud credentials enabling spoofing or DoS. |
| expert-001 | Misuse of Infra Admin credentials to create unlimited number of clusters | T7 covers scaling/creating resources exhausting capacity, matching unlimited cluster creation DoS. |
| expert-001 | Misuse of Infra Admin credentials to create unlimited number of Nodes | T7 already matched to E15; no separate reported threat for unlimited node creation specifically. |
| expert-001 | Misuse of Infra Admin credentials to create unlimited number of CRDs to exhaust etcd storage | No reported threat covers CRD/etcd storage exhaustion via mass object creation. |
| expert-001 | Deleting ELB instance for API server of workload cluster to disconnect management cluster from workload cluster(s) | No reported threat covers deleting ELB to sever management/workload connectivity. |
| expert-001 | Exhausting Cloud resources | No reported threat covers general cloud resource exhaustion via misuse of images/ELB. |
| expert-001 | Use shared cloud credentials to get access to other unrelated cloud resources | No reported threat covers using shared cloud credentials for unrelated resource creation/misuse. |
| expert-002 | Attacker floods webhook with traffic preventing its operations | No reported threat covers raw network traffic flooding the webhook. |
| expert-002 | Attacker passes workloads which require complex processing causing timeouts | No reported threat covers complex-processing-induced timeouts/DoS. |
| expert-002 | Attacker has rights to delete or modify the k8s webhook object | Overlaps but T3 already matched E3; delete/modify webhook object tampering covered there. |
| expert-002 | Attacker gains access to a cluster admin credential | No reported threat discusses attacker obtaining cluster-admin credentials directly. |
| expert-002 | Attacker sniffs traffic on the container network | No reported threat discusses network sniffing of API server-webhook traffic. |
| expert-002 | Attacker carries out a MITM attack on the webhook | No reported threat describes MITM via NET_RAW on container network. |
| expert-002 | Attacker steals traffic from the webhook via spoofing | T2's spoofed webhook response matches traffic redirection/spoofing to steal webhook role. |
| expert-002 | Attacker deploys workloads to namespaces that are exempt from admission control | No reported threat covers namespace-exemption bypass specifically. |
| expert-002 | Attacker exploits bad string matching on a blocklist to bypass rules | No reported threat discusses blocklist string-matching bypass. |
| expert-002 | Attacker uses new/old features of the Kubernetes API which have no rules | Already matched; new/old API features bypassing rules overlaps T6's kind/op gaps. |
| expert-002 | Attacker mounts a privileged node hostpath allowing modification of Webhook controller configuration | hostPath access to controller files enabling compromise/disable matches T5's compromise scenario. |
| expert-002 | Attacker has privileged SSH access to cluster node running admission webhook | No reported threat covers SSH node access as attack vector. |
| expert-003 | Shared API keys can be added or brute-forced | No reported threat on adding/brute-forcing shared keys to key list. |
| expert-003 | Playground reachable without authorization | No reported threat mentions playground reachability without auth. |
| expert-003 | Helm chart runs containers with elevated privilege | No reported threat on Helm chart elevated container privilege. |
| expert-003 | Third-party image dependency pinned by mutable tag | No reported threat on mutable tag for third-party image dependency. |
| expert-003 | Fixed API tokens susceptible to brute force | T2 already matched to E1; no separate match for fixed token brute force. |
| expert-003 | Server fingerprinting via playground link and API shape | No reported threat on server fingerprinting via playground/API shape. |
| expert-003 | PII stored in relationship tuples | T6 covers enumeration, not PII storage in tuples specifically. |
| expert-003 | Audit logs can be turned off | No reported threat on disabling audit logs to mask actions. |
| expert-003 | Tuple ordering and id collision attacks | No reported threat on tuple ordering/id collision crypto issues. |
| expert-003 | Key derivation for AES-GCM vulnerable to side channels | No reported threat on AES-GCM key derivation side channels. |
| expert-004 | Disable event-based checks via Lambda concurrency 0 | No reported threat covers disabling via Lambda concurrency 0. |
| expert-004 | Update existing function code to reuse its IAM role | Already matched to E3; no separate reported threat for UpdateFunctionCode bypassing PassRole. |
| expert-004 | Open network ACLs of sensitive applications via PassRole | No reported threat covers PassRole abuse to open NACLs/SGs for PCI apps. |
| expert-004 | Assume Custodian roles to obtain KMS keys | No reported threat covers assuming Custodian roles to obtain KMS keys. |
| expert-004 | Use of Custodian's broad permissions for lateral movement | Already matched; lateral movement via broad privileges overlaps E3 match, no distinct reported threat. |
| expert-004 | Disabling Custodian to evade detection | No reported threat specifically covers disabling Custodian overall to evade detection of other attacks. |
| expert-005 | Spoofing of External Secrets Operator | No reported threat covers attacker impersonating ESO itself to external systems. |
| expert-005 | Supply Chain Attacks | No reported threat covers supply chain/build/dependency compromise of ESO. |
| expert-005 | Disputing Synchronization | No reported threat addresses disputes over sync timing/logging discrepancies. |
| expert-005 | Webhook DOS | No reported threat matches webhook cert-based DoS from unauthenticated apiserver. |
| expert-005 | Man-in-the-Middle (MITM) attack | No reported threat describes MITM hijack of webhook pod causing DoS/injection. |
| expert-006 | Tampering of Communication to Karmada Worker Cluster | No reported threat addresses in-transit tampering of control-to-cluster communication. |
| expert-006 | Exposure of communication between Karmada Control Plane and Karmada Worker Cluster | No reported threat covers eavesdropping/snooping on control-worker communication channel. |
| expert-007 | Impersonation of Longhorn components or services | No reported threat covers impersonation of Longhorn components/services. |
| expert-007 | Tampering with Longhorn configuration or codebase | No threat addresses tampering with Longhorn config/codebase. |
| expert-007 | Lack of auditing trails for critical operations | T7 also covers lack of audit trail for operations outside Kubernetes audit. |
| expert-007 | Exposure of internal configuration or metadata | No threat covers exposure of internal configuration/metadata. |
| expert-007 | Exploiting vulnerabilities to crash the system or degrade performance | No threat describes exploiting vulnerabilities to crash/degrade system. |
| expert-008 | Impersonating an Administrator | No reported threat addresses impersonating admins/maintainers to access code or repos. |
| expert-008 | Vulnerability Exploitation Through User Reports | No reported threat covers vulnerability disclosure/report exposure via Gmail or GitHub. |
| expert-009 | Self-signed TLS on kubelet port 10250 | No reported threat covers self-signed/unvalidated TLS on 10250. |
| expert-009 | Secrets exposed through environment variables | No reported threat mentions env var secret exposure. |
| expert-009 | Secret key names logged | No reported threat covers secret/key names being logged. |
| expert-009 | /pods endpoint leaks pod specs | No reported threat specifically covers /pods endpoint leaking pod specs. |
| expert-010 | Access unauthorized functionality or data | No reported threat covers compromised LLM plugins/agents causing unauthorized access. |
| expert-010 | Exploiting vulnerabilities like command injections in integrated downstream functions... | No threat on malicious outputs causing command injection in downstream functions. |
| expert-010 | Execution of unauthorized code | No threat describes crafted LLM output payloads causing unauthorized code execution downstream. |
| expert-010 | Model poisoning or backdoors | No insider training-data poisoning/backdoor threat reported. |
| expert-010 | Tampering with training data | No threat on tampering with training/fine-tuning pipelines. |
| expert-010 | Overwhelming resources with queued jobs | No threat on abusing batching/queued jobs specifically. |
| expert-010 | High hosting costs | Already matched to T4 |
| expert-010 | Unauthorized system access | No threat on compromised open-source dependencies. |
| expert-010 | Degraded model performance and compromised training | No threat on untrusted data supplier degrading training. |
| expert-010 | Successful exploitation of security weaknesses | No threat on deprecated third-party inference API vulnerabilities. |
| expert-010 | Unfiltered model outputs  or model inversion attacks | No threat on training on confidential data causing model inversion exposure. |
| expert-010 | Exposing it via model outputs | No threat on insufficient anonymization of training data. |
| expert-010 | The LLM memorizing and potentially exposing confidential information through various... | No threat on overfitting/memorization exposing training data. |
| expert-010 | Remote code execution | No threat on third-party plugin RCE. |
| expert-010 | Security control bypasses | No threat on insecure plugin coding practices bypassing controls. |
| expert-010 | Privilege escalation | No threat on overprivileged plugins/tools privilege escalation. |
| expert-010 | Damage connected systems when operating under ambiguous instructions or in multi-agent... | No threat on LLM agents with external system permissions causing damage. |
| expert-010 | Automated propagation of errors or biases | No threat on automated system acting on unconstrained biased LLM outputs. |
| expert-010 | Unauthorized operations | No threat on excessive functional capabilities causing unauthorized operations. |
| expert-010 | Discriminatory outcomes, reputational damage, financial loss, legal issues or cyber risks | No threat on user over-reliance on biased/incorrect LLM guidance. |
| expert-010 | Leads to propagation of erroneous information | No threat on propagation of erroneous info from user over-dependence. |
| expert-010 | Unauthorized competitive use | No threat on exfiltrating proprietary model artifacts from insecure environments. |
| expert-010 | Competitive misuse or training of shadow models | No threat on insider exfiltrating model artifacts for shadow models. |
| expert-010 | To exfiltration of proprietary knowledge | No threat on crafted queries extracting proprietary knowledge via inference API. |
| expert-010 | AI system providing incorrect or malicious information | Already matched; same corruption of knowledge base causing incorrect info. |
| expert-010 | Bypassing text-based security controls | No threat on multimodal hidden instruction injection bypassing text controls. |
| expert-010 | Extracting sensitive source information from the embedding space | No threat on embedding inversion attacks extracting source info. |
| expert-010 | Cross-tenant data leakage during embedding similarity searches | No threat on cross-tenant vector DB data leakage. |
| expert-010 | Extracting system prompt instructions and internal operation details | No threat on extracting system prompt via crafted queries. |
| expert-010 | Introducing backdoors or harmful behaviors when the adapter is integrated | No threat on LoRA adapter backdoor compromise. |
| expert-010 | Distribution of compromised models through legitimate channels | No threat on malicious code injection during model merging/conversion. |
| expert-010 | Replicating model functionality through distillation | No threat on model distillation via strategic querying. |
| expert-011 | Read local storage | No reported threat addresses local device access reading browser local storage directly. |
| expert-011 | The distribution serving content from an origin that is unexpected or contains... | No reported threat covers IAM-privileged actor altering CloudFront origin configuration. |
| expert-011 | Trick our users into interacting with an illegitimate endpoint | No reported threat covers domain spoofing/phishing with similar domain name. |
| expert-011 | To the web tool being unresponsive to callers | No reported threat covers DDoS causing unavailability of CloudFront-served tool. |
| expert-011 | Unnecessary and/or excessive costs | No reported threat covers excessive cost from resource-intensive requests to CloudFront. |
| expert-011 | Untrusted code running in a users browser | Both describe malicious npm/dependency code injected into CI/CD leading to untrusted code in browser. |
| expert-011 | To them finding and demonstrating an XSS vulnerability which they make public via... | No reported threat covers researcher finding/publicizing XSS via malicious UI input. |
| expert-011 | Merging malicious code that exfiltrates user-supplied input to an end-point that they... | Both describe malicious code merged/injected into build/pipeline exfiltrating user-supplied data. |
| expert-011 | Take advantage of security vulnerability within a 3rd party package used by Threat... | No reported threat covers exploiting a vulnerability in a 3rd party package itself (distinct from supply-chain injection). |
| expert-011 | Discovery of the additional data by an adversary | No reported threat covers a forked deployment exposing additional embedded data to adversaries. |
| expert-011 | Can input a datatype not expected by the code | No reported threat covers unexpected datatype input via DOM causing DoS. |
| expert-011 | Allowing them to demonstrate a Cross-site Script (XSS) vulnerability | No reported threat covers disabling client-side validation regex via DevTools to demonstrate XSS. |
| expert-011 | The user being unable to use the tool, until they clear the local data (or use a... | No reported threat covers malformed JSON schema causing tool unusability until data cleared. |
| expert-011 | Exfiltration the contents of local storage to and end-point controlled by the actor | No reported threat covers malicious BASE64 image exploiting browser render vuln to exfiltrate storage. |
| expert-011 | The exfiltration of the contents of browser storage via XSS due to the extension... | No reported threat covers userscript extension bypassing import sanitisation via XSS. |
| expert-011 | The exfiltration of the contents of browser storage to an endpoint controlled by the actor | No reported threat covers malicious browser extension reading/exfiltrating local storage. |
| expert-012 | Interception of valid API requests | No reported threat covers phishing/lookalike domain interception of API requests. |
| expert-012 | Access sensitive data | No reported threat addresses direct unauthorized access/compromise of DynamoDB table itself. |
| expert-012 | Read or modify that data | No reported threat covers in-transit interception/tampering of data to S3. |
| expert-012 | Find sensitive data captured within the logs | No reported threat discusses sensitive data exposure via Lambda logs. |
| expert-012 | Delete the data | No reported threat covers IAM principal modifying access to delete DynamoDB data (availability). |
| expert-012 | Cause data in the Amazon S3 bucket to be deleted | No reported threat covers IAM principal modifying S3 access causing deletion of documents. |
