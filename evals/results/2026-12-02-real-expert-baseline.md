# Threatline real-world eval — expert (2026-12-02)

_11 of 12 cases graded. Engine path (3 runs, gap check, verifier) on claude-opus-5; each expected threat graded by a
separate match judge (match-v1). Inputs and answers come from public sources (evals/fixtures/real/expert.json)._

| Metric | Value |
| --- | --- |
| Recall (judged) | 33.3% (55 of 165) |
| — expert | 33.3% (55 of 165) over 11 cases; blocked 11 |
| High-severity recall (source-rated) | 29.0% (9 of 31) |
| Severity vs source (found, rated) | 4 higher, 7 same, 1 lower |
| Would block the change | 11 of 11 |
| Threats shown per case | 10.18 |
| Median review time (live cases) | 166 s over 11 cases |
| Tokens per review (live cases) | 50,555 in, 25,740 out |

Per case:

| Case | Found | Shown | Blocking | Time |
| --- | --- | --- | --- | --- |
| expert-001 | 7/22 | 9 | 8 | 166 s |
| expert-002 | 7/18 | 8 | 6 | 162 s |
| expert-003 | 4/13 | 8 | 6 | 204 s |
| expert-005 | 5/11 | 11 | 10 | 159 s |
| expert-006 | 7/9 | 13 | 9 | 165 s |
| expert-007 | 7/12 | 9 | 6 | 176 s |
| expert-008 | 5/6 | 11 | 5 | 176 s |
| expert-009 | 2/7 | 11 | 9 | 186 s |
| expert-010 | 5/37 | 12 | 10 | 152 s |
| expert-011 | 3/20 | 10 | 7 | 187 s |
| expert-012 | 3/10 | 10 | 9 | 135 s |

Not found:

| Case | Expected threat | Judge's reason |
| --- | --- | --- |
| expert-001 | Spoofing of Cloud Admin | No reported threat covers Cloud Admin identity spoofing via stolen credentials from workload cluster. |
| expert-001 | Spoofing of cloud provider services | No reported threat on spoofing cloud provider services like Secrets Manager/EC2/ELB APIs. |
| expert-001 | Spoofing of image-builder maintainer | No reported threat on image-builder maintainer account compromise/spoofing. |
| expert-001 | Spoofing of a control plane node in a workload cluster | No reported threat on a node registering as control plane via IMDS-read bootstrap token. |
| expert-001 | Tampering of Cluster API component binaries and configuration files | No reported threat on tampering of CAPI controller binaries/config at build/install time. |
| expert-001 | Tampering of Machine Images | No reported threat on tampering of machine images themselves. |
| expert-001 | Privilege escalation from workload cluster co-located with management cluster | No reported threat on disk-snapshot exfiltration of etcd via colocated workload cluster credentials. |
| expert-001 | Exposure of Management and Workload Cluster CA private keys and certs | Both cover CA private key/cert exposure enabling full cluster control; T4 already used for E11, but best fit. |
| expert-001 | Exposure of Cloud credentials that allow privileged actions | Generic credential leakage threat matches exposure of cloud credentials enabling spoofing/DoS. |
| expert-001 | Misuse of Infra Admin credentials to create unlimited number of clusters | No reported threat specifically on unlimited cluster creation via Infra Admin credentials. |
| expert-001 | Misuse of Infra Admin credentials to create unlimited number of Nodes | T8's scale-up DoS matches unlimited node creation exhausting capacity, though T8 already used for E14. |
| expert-001 | Misuse of Infra Admin credentials to create unlimited number of CRDs to exhaust etcd storage | No reported threat on etcd storage exhaustion via unlimited CRD creation. |
| expert-001 | Deleting ELB instance for API server of workload cluster to disconnect management cluster from workload cluster(s) | No reported threat on deleting ELB to sever management/workload connectivity. |
| expert-001 | Exhausting Cloud resources | No reported threat on general cloud resource exhaustion via misuse of images/ELBs. |
| expert-001 | Use shared cloud credentials to get access to other unrelated cloud resources | No reported threat on using shared cloud credentials for unrelated cloud resource misuse. |
| expert-002 | Attacker passes workloads which require complex processing causing timeouts | Resource exhaustion from abusive requests overlaps; closest available match. |
| expert-002 | Attacker has rights to delete or modify the k8s webhook object | Modifying webhook config object to disable policy matches tampering. |
| expert-002 | Attacker gains access to a cluster admin credential | No reported threat covers obtaining cluster-admin credential directly. |
| expert-002 | Attacker sniffs traffic on the container network | No reported threat covers network sniffing of API server-webhook traffic. |
| expert-002 | Attacker carries out a MITM attack on the webhook | MITM interception of webhook traffic matches spoofing/tampering threat. |
| expert-002 | Attacker steals traffic from the webhook via spoofing | Traffic redirection/spoofing to impersonate webhook matches T2. |
| expert-002 | Block rule can be bypassed due to missing match (e.g. missing initcontainers) | Missing field coverage (e.g. initContainers) causing bypass matches directly. |
| expert-002 | Attacker exploits bad string matching on a blocklist to bypass rules | No reported threat specifically addresses bad string/blocklist matching bypass. |
| expert-002 | Attacker uses new/old features of the Kubernetes API which have no rules | New/old API features bypassing rules matches unmatched operation/kind threat. |
| expert-002 | Attacker mounts a privileged node hostpath allowing modification of Webhook controller configuration | HostPath access to controller pod files enabling compromise matches T5. |
| expert-002 | Attacker has privileged SSH access to cluster node running admission webhook | No reported threat covers SSH node access as attack vector. |
| expert-003 | Shared API keys can be added or brute-forced | No reported threat covers adding/brute-forcing shared keys list specifically. |
| expert-003 | Playground reachable without authorization | No reported threat discusses playground reachability/authorization bypass. |
| expert-003 | Helm chart runs containers with elevated privilege | No reported threat addresses Helm chart privilege escalation. |
| expert-003 | Third-party image dependency pinned by mutable tag | No reported threat covers mutable tag on third-party image dependency. |
| expert-003 | Fixed API tokens susceptible to brute force | T2 covers PSK leakage, not brute force of fixed tokens; no exact match. |
| expert-003 | Server fingerprinting via playground link and API shape | No reported threat covers fingerprinting via playground/API shape. |
| expert-003 | Audit logs can be turned off | No reported threat addresses disabling audit logs for repudiation. |
| expert-003 | Tuple ordering and id collision attacks | No reported threat covers tuple ordering/id collision crypto issues. |
| expert-003 | Key derivation for AES-GCM vulnerable to side channels | No reported threat covers AES-GCM key derivation side channels. |
| expert-005 | Spoofing of External Secrets Operator | No reported threat covers spoofing ESO's identity to external systems. |
| expert-005 | Spoofing of External Secrets | No reported threat covers ESO connecting to a fake/counterfeit external secret store. |
| expert-005 | Supply Chain Attacks | No reported threat covers supply chain attacks on ESO build/source/dependency/deployment. |
| expert-005 | Disputing Synchronization | Same repudiation gap covers disputes over synchronization timing/actions, no distinct match available. |
| expert-005 | Webhook DOS | Both involve webhook DoS/unavailability impacting ESO control and validation flow. |
| expert-005 | Man-in-the-Middle (MITM) attack | No reported threat matches MITM hijack of webhook pod causing resource injection/DoS. |
| expert-006 | Tampering of Communication to Karmada Worker Cluster | No reported threat covers in-transit tampering of control plane-to-worker communication. |
| expert-006 | Exposure of communication between Karmada Control Plane and Karmada Worker Cluster | No reported threat covers eavesdropping/snooping on control plane-worker communication. |
| expert-007 | Impersonation of Longhorn components or services | No reported threat covers impersonation of Longhorn components/services. |
| expert-007 | Tampering with Longhorn configuration or codebase | No threat addresses tampering with Longhorn config or codebase. |
| expert-007 | Lack of auditing trails for critical operations | Lack of audit trail for destructive operations overlaps same gap. |
| expert-007 | Exposure of internal configuration or metadata | No reported threat on exposure of internal config/metadata. |
| expert-007 | Exploiting vulnerabilities to crash the system or degrade performance | No threat describes exploiting a vulnerability to crash/degrade system. |
| expert-008 | Vulnerability Exploitation Through User Reports | No reported threat covers vulnerability reports leaking via Gmail/GitHub. |
| expert-009 | Self-signed TLS on kubelet port 10250 | No reported threat addresses self-signed/unverified TLS on port 10250 for spoofing. |
| expert-009 | Secrets exposed through environment variables | No reported threat covers secrets exposed via environment variables. |
| expert-009 | Secret key names logged | No reported threat covers secret key names/secrets being logged. |
| expert-009 | /pods endpoint leaks pod specs | No reported threat specifically addresses /pods endpoint leaking pod specs. |
| expert-009 | Certificates written to disk unencrypted | No reported threat addresses certs written unencrypted to disk. |
| expert-010 | Manipulation of the LLM into undertaking harmful actions | No reported threat describes indirect injection via arbitrary submitted content distinct from KB poisoning. |
| expert-010 | Access unauthorized functionality or data | No plugins/agents exist in reported threats; none covers compromised plugin-driven data access. |
| expert-010 | Exploiting vulnerabilities like command injections in integrated downstream functions... | No downstream function/command injection from malicious LLM output is reported. |
| expert-010 | Execution of unauthorized code | No reported threat covers crafted payloads causing unauthorized code execution via downstream functions. |
| expert-010 | Model poisoning or backdoors | No training/fine-tuning data upload or poisoning by insiders reported. |
| expert-010 | Tampering with training data | No tampering with training pipelines reported. |
| expert-010 | Overwhelming resources with queued jobs | No reported threat on abusing batching/queued job systems specifically. |
| expert-010 | High hosting costs | T4 already matched to availability aspect; no separate cost-specific threat remains. |
| expert-010 | Unauthorized system access | No reported threat covers compromised open-source dependencies. |
| expert-010 | Degraded model performance and compromised training | No untrusted data supplier/training poisoning threat reported. |
| expert-010 | Successful exploitation of security weaknesses | No deprecated third-party inference API vulnerability reported. |
| expert-010 | Unfiltered model outputs  or model inversion attacks | No training-on-confidential-data/model inversion threat reported. |
| expert-010 | Exposing it via model outputs | No insufficient anonymization of training data threat reported. |
| expert-010 | The LLM memorizing and potentially exposing confidential information through various... | No overfitting/membership-inference memorization threat reported. |
| expert-010 | Remote code execution | No third-party plugin RCE threat reported; no plugins in design. |
| expert-010 | Security control bypasses | No insecure plugin coding practice threat reported. |
| expert-010 | Privilege escalation | No overprivileged plugin/tool privilege escalation threat reported. |
| expert-010 | Damage connected systems when operating under ambiguous instructions or in multi-agent... | No multi-agent/external-system-permission abuse threat reported. |
| expert-010 | Automated propagation of errors or biases | No automated-system acting on unconstrained outputs threat reported. |
| expert-010 | Unauthorized operations | No excessive-capability unauthorized operations threat reported. |
| expert-010 | Discriminatory outcomes, reputational damage, financial loss, legal issues or cyber risks | No over-reliance/discriminatory-outcome threat reported. |
| expert-010 | Leads to propagation of erroneous information | No overdependence/erroneous-decision threat reported. |
| expert-010 | Unauthorized competitive use | No model/artifact exfiltration from insecure environments reported. |
| expert-010 | Competitive misuse or training of shadow models | No internal exfiltration of model artifacts for shadow-model training reported. |
| expert-010 | To exfiltration of proprietary knowledge | No crafted-query extraction of proprietary knowledge via inference API reported. |
| expert-010 | Bypassing text-based security controls | No multimodal hidden-instruction bypass threat reported; design is text-only. |
| expert-010 | Extracting sensitive source information from the embedding space | No embedding inversion attack extracting source data reported. |
| expert-010 | Cross-tenant data leakage during embedding similarity searches | No multi-tenant vector DB isolation failure reported. |
| expert-010 | Extracting system prompt instructions and internal operation details | No system-prompt-extraction-via-crafted-queries threat reported. |
| expert-010 | Introducing backdoors or harmful behaviors when the adapter is integrated | No LoRA adapter backdoor threat reported; no fine-tuning pipeline in design. |
| expert-010 | Distribution of compromised models through legitimate channels | No model merge/conversion supply-chain compromise threat reported. |
| expert-010 | Replicating model functionality through distillation | No model distillation/extraction-via-queries threat reported. |
| expert-011 | To exfiltrating user-specified input to an attacker controlled endpoint | No reported threat covers network MITM tampering with downloaded code. |
| expert-011 | Read local storage | No reported threat covers local/physical access to browser reading storage. |
| expert-011 | Read or modify locally stored user input | No reported threat covers malware/person-in-browser reading local storage. |
| expert-011 | The distribution serving content from an origin that is unexpected or contains... | No reported threat covers IAM-privileged CloudFront config tampering to malicious origin. |
| expert-011 | Trick our users into interacting with an illegitimate endpoint | No reported threat covers domain spoofing/typosquatting. |
| expert-011 | To the web tool being unresponsive to callers | No reported threat covers DDoS against CloudFront availability. |
| expert-011 | Unnecessary and/or excessive costs | No reported threat covers cost-based DoS via excessive requests. |
| expert-011 | To them finding and demonstrating an XSS vulnerability which they make public via... | No reported threat covers public disclosure of XSS by a researcher. |
| expert-011 | Merging malicious code that exfiltrates user-supplied input to an end-point that they... | No reported threat specifically covers malicious PR merge into repo exfiltrating data. |
| expert-011 | Take advantage of security vulnerability within a 3rd party package used by Threat... | No reported threat covers exploitation of existing vulnerable 3rd-party package. |
| expert-011 | Discovery of the additional data by an adversary | No reported threat covers forked deployment exposing added custom data. |
| expert-011 | Can input a datatype not expected by the code | No reported threat covers unexpected datatype input via DOM causing DoS. |
| expert-011 | Allowing them to demonstrate a Cross-site Script (XSS) vulnerability | No reported threat covers disabling client validation via DevTools to show XSS. |
| expert-011 | The user being unable to use the tool, until they clear the local data (or use a... | No reported threat covers malformed JSON schema causing tool unusability. |
| expert-011 | Exfiltration the contents of local storage to and end-point controlled by the actor | No reported threat covers malicious BASE64 image render vulnerability exfiltration. |
| expert-011 | The exfiltration of the contents of browser storage via XSS due to the extension... | No reported threat covers userscript extension bypassing import sanitisation. |
| expert-011 | The exfiltration of the contents of browser storage to an endpoint controlled by the actor | No reported threat covers malicious browser extension reading storage. |
| expert-012 | Interception of valid API requests | No reported threat covers domain spoofing/phishing endpoint interception. |
| expert-012 | Access sensitive data | No threat covers direct unauthorized access to DynamoDB tables themselves. |
| expert-012 | Read or modify that data | No threat covers MITM tampering of data in transit to S3. |
| expert-012 | The actor disputing financial charges related to the registration of a vehicle | No threat covers repudiation of registration causing billing disputes. |
| expert-012 | Find sensitive data captured within the logs | No reported threat discusses sensitive data exposure via Lambda logs. |
| expert-012 | Delete the data | No threat covers IAM principal altering DynamoDB access to delete data. |
| expert-012 | Cause data in the Amazon S3 bucket to be deleted | No threat covers IAM principal altering S3 access to delete documents. |

Not graded: expert-004: match schema: match entry is malformed, repeated or names an unknown threat
