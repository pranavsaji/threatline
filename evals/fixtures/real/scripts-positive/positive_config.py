"""Which positive.json KEPs extend_positive.py extends (their notes say the 12,000 cap cut them), and the leak review
of the appended text: passages removed (REMOVALS_LONG) and the last passage the reviewer read (END_LONG)."""
EXTEND = ['kep-008', 'kep-009', 'kep-013', 'kep-016', 'kep-017', 'kep-023']
REMOVALS_LONG = {
    "kep-008": [
        "In additions, as stated in the KEP's summary, issues like evictions and scheduling won't be addressed in this KEP.",
        "To make swap more useful for workloads, we acknowledge the need for proper APIs for swap to make it customizable and flexible,\neviction and scheduling aware.",
        "- [KEP-5424] Swap-Aware Scheduling: https://github.com/kubernetes/enhancements/issues/5424.",
        "- [KEP-5433] Swap-Aware Evictions: https://github.com/kubernetes/enhancements/issues/5433."
    ],
    "kep-013": [
        "// ReferenceGrant is a form of runtime verification allowing users to assert\n// which cross-namespace object references are permitted. Implementations that\n// support ReferenceGrant MUST NOT permit cross-namespace references which have\n// no grant, and MUST respond to the removal of a grant by revoking the access\n// that the grant allowed.",
        "// Implementation of ReferenceGrant is eventually consistent, dependent on\n// watch events being received from the Kubernetes API. Although some processing\n// delay is inevitable, any updates that could result in revocation of access MUST\n// be considered high priority and handled as quickly as possible.",
        "// Implementations of ReferenceGrant MUST treat all of the following scenarios\n// as equivalent:\n//\n// * A reference to a Namespace that doesn't exist\n// * A reference to a Namespace that exists and a Resource that doesn't exist\n// * A reference to Namespace and Resource that exists but a ReferenceGrant\n//   allowing the reference does not exist\n//\n// If any of the above occur, a generic error message such as \"RefNotPermitted\" \n// should be communicated, likely via status on the referring resource.",
        "* Clarify that the expected operating model for implementations expects them to\n  have broad, read access to both ReferenceGrant and the specific `To` Kinds they\n  support, and then self-limit to only _use_ the relevant ones."
    ],
    "kep-009": [
        "- If the CEL evaluation exceeds the bounds we set (details below), the server will return a 408\n  (Request Timeout) HTTP status code. The timeout will be a backstop we expect to rarely be used\n  since CEL evaluations are multiple orders of magnitude faster that typical webhook invocations,\n  and we can use CEL expression complexity estimations\n  ([xref](https://github.com/jinmmin/cel-go/blob/a661c99f8e27676c70fc00f4f328476ca4dcdb7f/cel/program.go#L265))\n  during CRD update to bound complexity.",
        "- Regex replace is very powerful and useful. It is also potentially dangerous due to its ability to allocate memory.",
        "- `isSorted` makes it possible to check if a list is sorted without the expense of performing a sort",
        "When CRDs are written to the kube-apiserver, all expressions will be [parsed and\ntypechecked](https://github.com/google/cel-go#parse-and-check) and the resulting\nprogram will be cached for later evaluation (CEL evaluation is thread-safe and\nside-effect free). Any parsing or type checking errors will cause the CRD write\nto fail with a descriptive error."
    ],
    "kep-023": [
        "1. kubelet-csi-plugins-path: String parameter pointing to the path used by Kubernetes CSI plugins on each node. Will default to: `C:\\var\\lib\\kubelet\\plugins\\kubernetes.io\\csi`. All requests for creation and deletion of paths through the CSIProxyService RPCs (detailed below) will need to be under this path.",
        "By default it will be set to: `C:\\var\\lib\\kubelet\\pods` Parameters to `LinkPath` (detailed below) will need to be under this path.",
        "    // Restrictions:\n    // SMB remote path specified in the format: \\\\server-name\\sharename, \\\\server.fqdn\\sharename or \\\\a.b.c.d\\sharename\n    // If not an IP address, share name has to be a valid DNS name.\n    // UNC specifications to local paths or prefix: \\\\?\\ is not allowed.\n    // Characters: + [ ] \" / : ; | < > , ? * = $ are not allowed."
    ]
}
END_LONG = {
    "kep-008": "=NAME:.metadata.name,LABELS:.metadata.labels | grep memory-swap:true | cut -d\" \" -f1\nk8s-dev-worker1\nk8s-dev-worker3\n```",
    "kep-013": "* Decide whether to formally add `*` as a special value for Namespace, to mean\n  \"all namespaces\".",
    "kep-017": "lob/bb838fde5bb9df4becb9fd267c84759be9f5400f/staging/src/k8s.io/apiserver/plugin/pkg/authorizer/webhook/webhook.go#L440)",
    "kep-009": "eed a compiler that can be configured to\n  compile a CEL expression according to the language rules of an older version.",
    "kep-016": "In both cases, legacy SPDY requests from older API servers are still handled correctly.",
    "kep-023": "message NewSmbGlobalMappingResponse {\n    // Intentionally empty\n}"
}
