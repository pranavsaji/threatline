// Relationship: "Jira work item links external vulnerability". Registered 2026-11-29 (queryKey in src/adapters/graph-delivery.ts).
// Registered text (exact, the content hash depends on it):
// MATCH (item:JiraWorkItem {ari: $issueAri})-[:jira_work_item_links_external_vulnerability]->(vulnerability:ExternalVulnerability) RETURN vulnerability
MATCH (item:JiraWorkItem {ari: $issueAri})-[:jira_work_item_links_external_vulnerability]->(vulnerability:ExternalVulnerability) RETURN vulnerability
