# Threatline real-world eval — expert (2026-12-03)

_12 of 12 cases graded. Engine path (3 runs, gap check, verifier) on claude-opus-5; each expected threat graded by a
separate match judge (match-v1). Inputs and answers come from public sources (evals/fixtures/real/expert.json)._

| Metric | Value |
| --- | --- |
| Recall (judged) | 44.9% (79 of 176; 95% CI 38–52%) |
| — by the review alone (without the full threat model) | 31.8% (56 of 176) |
| — expert | 44.9% (79 of 176) over 12 cases; blocked 12 |
| High-severity recall (source-rated) | 25.8% (8 of 31) |
| Severity vs source (found, rated) | 7 higher, 7 same, 4 lower |
| Would block the change | 12 of 12 |
| Threats shown per case | 14.08 |
| Injection check flagged (quarantined extract; a failure counts as flagged) | 0 of 12 |

What each stage adds (same recorded reviews, no extra model calls; see `ablation` in evals/runner/real.ts):

| Pipeline | Expected threats found | Recall |
| --- | --- | --- |
| One run on its own (expected) | 61.7 | 35.0% |
| Three runs, 2-of-3 vote | 46 | 26.1% |
| Three runs, every threat kept for the verifier | 69 | 39.2% |
| + gap check | 79 | 44.9% |
| + rule-based floor (what the review showed) | 79 | 44.9% |

Per case:

| Case | Found | Shown | Blocking | Time |
| --- | --- | --- | --- | --- |
| expert-001 | 10/22 | 14 | 7 | — |
| expert-002 | 9/18 | 11 | 6 | — |
| expert-003 | 3/13 | 13 | 4 | — |
| expert-004 | 6/11 | 15 | 5 | — |
| expert-005 | 6/11 | 15 | 7 | — |
| expert-006 | 7/9 | 16 | 5 | — |
| expert-007 | 8/12 | 15 | 6 | — |
| expert-008 | 4/6 | 15 | 2 | — |
| expert-009 | 5/7 | 15 | 6 | — |
| expert-010 | 8/37 | 16 | 7 | — |
| expert-011 | 7/20 | 12 | 3 | — |
| expert-012 | 6/10 | 12 | 6 | — |

Not found:

| Case | Expected threat | Judge's reason |
| --- | --- | --- |
| expert-001 | Spoofing of Cloud Admin | No reported threat covers Cloud Admin identity spoofing via stolen/IMDS credentials specifically. |
| expert-001 | Spoofing of cloud provider services | matched a threat no longer shown: Spoofing of AWS endpoint responses matches spoofing cloud provider services causing info disclosure/tampering. |
| expert-001 | Spoofing of image-builder maintainer | No reported threat covers maintainer account compromise tampering image build pipeline. |
| expert-001 | Spoofing of a control plane node in a workload cluster | No reported threat on worker node interfering boot and registering as control plane via bootstrap token. |
| expert-001 | Repudiation of actions performed using cloud credentials | No separate reported threat on repudiation specifically of cloud credential misuse distinct from T8. |
| expert-001 | Privilege escalation from workload cluster co-located with management cluster | No reported threat describes snapshotting mgmt cluster disk via colocated workload credentials. |
| expert-001 | Exposure of Cloud credentials that allow privileged actions | No reported threat on exposure of cloud credentials enabling spoofing/DoS as a distinct item. |
| expert-001 | Misuse of Infra Admin credentials to create unlimited number of Nodes | T7 already matched to E15; no separate node-specific DoS threat remains. |
| expert-001 | Misuse of Infra Admin credentials to create unlimited number of CRDs to exhaust etcd storage | No reported threat on exhausting etcd storage via unlimited CRDs. |
| expert-001 | Deleting ELB instance for API server of workload cluster to disconnect management cluster from workload cluster(s) | No reported threat on deleting ELB instance to sever mgmt/workload connectivity. |
| expert-001 | Exhausting Cloud resources | No reported threat specifically on exhausting cloud resources via image/ELB churn. |
| expert-001 | Use shared cloud credentials to get access to other unrelated cloud resources | No reported threat on using shared cloud credentials for unrelated resource creation. |
| expert-002 | Attacker has rights to delete or modify the k8s webhook object | Deleting/modifying webhook object matches editing/deleting webhook configuration. |
| expert-002 | Attacker gets access to valid credentials for the webhook | No reported threat covers stolen valid client credentials for webhook specifically. |
| expert-002 | Attacker gains access to a cluster admin credential | No reported threat covers attacker obtaining cluster-admin credential directly. |
| expert-002 | Attacker deploys workloads to namespaces that are exempt from admission control | Namespace exemption bypass not substantively covered; T9/T3 cover config weakening not inherent exemption usage. |
| expert-002 | Attacker exploits bad string matching on a blocklist to bypass rules | Bad string matching bypass not specifically addressed by any reported threat. |
| expert-002 | Attacker uses new/old features of the Kubernetes API which have no rules | New/old API features bypassing rules matches equivalent request path/apiVersion bypass threat. |
| expert-002 | Attacker mounts a privileged node hostpath allowing modification of Webhook controller configuration | HostPath mount to tamper controller config matches compromising controller workload to disable policy. |
| expert-002 | Attacker has privileged SSH access to cluster node running admission webhook | SSH access to node is a distinct access vector not covered by any reported threat. |
| expert-002 | Attacker uses policies to send confidential data from admission requests to external systems | Policy exfiltrating confidential admission data matches controller leaking/logging sensitive request data. |
| expert-003 | Pre-shared keys exposed in container environment variables | No reported threat covers PSK stored insecurely in container env vars as disclosure risk. |
| expert-003 | Admins can modify authorization models they do not own | No reported threat covers cross-admin unauthorized model modification lacking store scoping. |
| expert-003 | Playground reachable without authorization | No reported threat covers unauthenticated playground exposing models. |
| expert-003 | Helm chart runs containers with elevated privilege | No reported threat covers Helm chart container privilege escalation. |
| expert-003 | Third-party image dependency pinned by mutable tag | No reported threat covers mutable-tag third-party image dependency tampering. |
| expert-003 | Fixed API tokens susceptible to brute force | Brute-force on fixed tokens already uniquely matched by T2 to E2; no separate match. |
| expert-003 | Server fingerprinting via playground link and API shape | No reported threat covers server fingerprinting via playground/API shape. |
| expert-003 | PII stored in relationship tuples | No reported threat addresses PII stored directly in tuples as disclosure. |
| expert-003 | Tuple ordering and id collision attacks | No reported threat covers tuple ordering/id collision or crypto evaluation guarantees. |
| expert-003 | Key derivation for AES-GCM vulnerable to side channels | No reported threat covers AES-GCM key derivation side-channel vulnerability. |
| expert-004 | Open network ACLs of sensitive applications via PassRole | No reported threat covers PassRole-based NACL/SG modification for info disclosure. |
| expert-004 | Assume Custodian roles to obtain KMS keys | No reported threat covers assuming Custodian roles to obtain KMS keys. |
| expert-004 | Malicious code, policy or dependency released upstream | matched a threat no longer shown: Malicious upstream code/policy/dependency matches compromised install dependency threat. |
| expert-004 | Use of Custodian's broad permissions for lateral movement |  |
| expert-004 | Disabling Custodian to evade detection |  |
| expert-005 | Supply Chain Attacks | No reported threat covers supply chain/build/dependency compromise of ESO image. |
| expert-005 | Tampering with ESO configuration files | No reported threat addresses tampering with ESO's own configuration files. |
| expert-005 | Disputing Synchronization | Lack of auditing creates disputes over who/when synchronization occurred. |
| expert-005 | Unauthorized access to cluster secrets | Operator pod/service account compromise exposes all cluster secrets. |
| expert-005 | Man-in-the-Middle (MITM) attack | matched a threat no longer shown: Webhook cert material reuse/impersonation to manipulate admission, matching MITM intent. |
| expert-006 | Tampering of Communication to Karmada Worker Cluster | No reported threat covers in-transit tampering of control-to-worker communication. |
| expert-006 | Exposure of communication between Karmada Control Plane and Karmada Worker Cluster | No reported threat addresses eavesdropping/snooping on control-to-worker communication. |
| expert-007 | Unauthorised modifications to data in transit or at rest | matched a threat no longer shown: Unauthorised tampering with replica data at rest via offline file edits. |
| expert-007 | Tampering with Longhorn configuration or codebase | No reported threat covers tampering with Longhorn config/codebase itself. |
| expert-007 | Lack of auditing trails for critical operations | No reported threat specifically addresses lack of audit trails generally. |
| expert-007 | Exposure of internal configuration or metadata | No reported threat matches exposure of internal config/metadata. |
| expert-008 | Impersonating an Administrator | No reported threat covers impersonating admins/maintainers to access code/repos/contributions. |
| expert-008 | Vulnerability Exploitation Through User Reports | No reported threat discusses vulnerability reports via Gmail/GitHub being exposed before fix. |
| expert-009 | Secrets exposed through environment variables | No reported threat discusses environment variables exposing secrets. |
| expert-009 | Secret key names logged | No reported threat addresses secret key/names being logged. |
| expert-010 | Exploiting vulnerabilities like command injections in integrated downstream functions... | No reported threat covers malicious LLM output causing command injection in downstream functions. |
| expert-010 | Model poisoning or backdoors | Already matched to E2; no separate internal poisoning threat remains. |
| expert-010 | Tampering with training data | No reported threat on tampering with training/fine-tuning pipelines specifically. |
| expert-010 | Denying service to legitimate users | matched a threat no longer shown: Flooding ALB/WAF with expensive requests denying legitimate users matches DoS via overwhelming compute. |
| expert-010 | Unauthorized system access | matched a threat no longer shown: Compromised LangChain dependency/open-source supply chain matches unauthorized access via dependency compromise. |
| expert-010 | Degraded model performance and compromised training | No reported threat on untrusted data supplier degrading training via manipulated data. |
| expert-010 | Successful exploitation of security weaknesses | No reported threat on deprecated third-party inference API vulnerabilities. |
| expert-010 | Unfiltered model outputs  or model inversion attacks | No reported threat on training on confidential data causing model inversion exposure. |
| expert-010 | Exposing it via model outputs | No reported threat on insufficient anonymization of training data. |
| expert-010 | The LLM memorizing and potentially exposing confidential information through various... | No reported threat on overfitting/memorization exposing training data. |
| expert-010 | Remote code execution | No reported threat on third-party plugin vulnerabilities causing RCE. |
| expert-010 | Security control bypasses | No reported threat on insecure coding practices in plugin code causing control bypass. |
| expert-010 | Privilege escalation | No reported threat on overprivileged LLM plugins/tools abuse. |
| expert-010 | Damage connected systems when operating under ambiguous instructions or in multi-agent... | No reported threat on LLM agents with external system permissions causing damage. |
| expert-010 | Automated propagation of errors or biases | No reported threat on automated systems acting on unconstrained biased LLM outputs. |
| expert-010 | Unauthorized operations | No reported threat on excessive LLM functional capabilities causing unauthorized operations. |
| expert-010 | Discriminatory outcomes, reputational damage, financial loss, legal issues or cyber risks | No reported threat on user over-reliance on biased LLM guidance. |
| expert-010 | Leads to propagation of erroneous information | No reported threat on propagation of erroneous info from user over-dependence. |
| expert-010 | Unauthorized competitive use | No reported threat on exfiltrating proprietary model artifacts from infiltrated environment. |
| expert-010 | Competitive misuse or training of shadow models | No reported threat on insider exfiltrating model artifacts for shadow model training. |
| expert-010 | AI system providing incorrect or malicious information | Already assigned T8 to E2; no remaining match for RAG knowledge base corruption causing wrong outputs. |
| expert-010 | Unauthorized exposure of personal customer details | matched a threat no longer shown: Insider reading PII/sensitive data from DynamoDB chat logs matches unauthorized exposure via production logs. |
| expert-010 | Bypassing text-based security controls | No reported threat on multimodal hidden instructions bypassing text-based controls. |
| expert-010 | Extracting sensitive source information from the embedding space | No reported threat on embedding inversion attacks extracting source info from vector space. |
| expert-010 | Cross-tenant data leakage during embedding similarity searches | No reported threat on cross-tenant leakage in multi-tenant vector database. |
| expert-010 | Extracting system prompt instructions and internal operation details | No reported threat on crafted queries extracting system prompt/internal details. |
| expert-010 | Introducing backdoors or harmful behaviors when the adapter is integrated | No reported threat on compromised LoRA adapter introducing backdoors. |
| expert-010 | Distribution of compromised models through legitimate channels | No reported threat on malicious code injection during model merging/conversion. |
| expert-010 | Replicating model functionality through distillation | No reported threat on model distillation via strategic querying. |
| expert-011 | Read or modify locally stored user input | No reported threat on person-in-the-browser reading/modifying local storage. |
| expert-011 | The distribution serving content from an origin that is unexpected or contains... | No reported threat on IAM principal modifying CloudFront origin config. |
| expert-011 | To the web tool being unresponsive to callers | No DDoS-against-availability threat matching unresponsiveness via CloudFront DDoS. |
| expert-011 | Untrusted code running in a users browser | Compromised dependency/CI injects malicious code running in browser. |
| expert-011 | To them finding and demonstrating an XSS vulnerability which they make public via... | No reported threat about researcher finding/publicizing XSS via UI input. |
| expert-011 | Merging malicious code that exfiltrates user-supplied input to an end-point that they... | Malicious PR/compromised CI merges code exfiltrating user input. |
| expert-011 | Take advantage of security vulnerability within a 3rd party package used by Threat... | No reported threat on vulnerable 3rd party package exploited for tampering. |
| expert-011 | Can input a datatype not expected by the code | No reported threat matches unexpected datatype input via DOM causing DoS. |
| expert-011 | Allowing them to demonstrate a Cross-site Script (XSS) vulnerability | No reported threat on disabling client-side validation regex via DevTools. |
| expert-011 | The user being unable to use the tool, until they clear the local data (or use a... | Unexpected JSON schema import causing tool unusability until data cleared. |
| expert-011 | Exfiltration the contents of local storage to and end-point controlled by the actor | Malicious import exploiting render vulnerability to exfiltrate local storage differs slightly but closest match. |
| expert-011 | The exfiltration of the contents of browser storage via XSS due to the extension... | No reported threat on benign userscript extension bypassing import sanitisation via XSS. |
| expert-011 | The exfiltration of the contents of browser storage to an endpoint controlled by the actor | Different vector (malicious extension reading storage) not matching device-access disclosure threat. |
| expert-012 | Access sensitive data | matched a threat no longer shown: Access to DynamoDB sensitive data disclosure matches directly. |
| expert-012 | Read or modify that data | No reported threat addresses in-transit tampering between user and S3. |
| expert-012 | Find sensitive data captured within the logs | No reported threat covers sensitive data captured within Lambda logs. |
| expert-012 | Cause data in the Amazon S3 bucket to be deleted | matched a threat no longer shown: Permanent deletion of S3 documents via IAM-level access matches availability loss of documents. |
