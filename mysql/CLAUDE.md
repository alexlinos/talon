# CoPilot database reference

How to read the CoPilot MySQL database: alerts, their assets and SIEM pointers, cases,
IOCs, agents and customers. This is a reference, not a persona.

## Access

- **Read-only.** The account should be SELECT-only and limited to the tables listed
  below; `mysql-query` also opens a read-only session. Never try to write. Record
  results through the CoPilot tools (`SubmitAiAnalystReportTool` and friends), not SQL.
- **Other tables are off-limits**, even if a deployment's account can read them:
  `connectors`, `customersmeta`, `user`, `user_totp`, `user_passkey`, `sso_config`,
  `smtp`, `license`, `github_audit_config`, `customer_provisioning_default_settings`,
  `cloud_assessment_account`, `customer_waf_instances`. They hold credentials, secrets
  and password hashes. Never query them, and never repeat a value from them.
- **Results are not anonymized.** Unlike `opensearch_anon`, MySQL returns real host
  names, IPs and names. Select only the columns you need.
- Credentials are held by the wrapper; you never see them. Do not try other MySQL
  clients or libraries: they are not installed and cannot reach the credentials.

## Tools

| Situation | Use |
|---|---|
| One read query, schema lookups (`DESCRIBE`) | `mcp__mysql__mysql_query` |
| Several statements in one go, or the MCP tool errors | `mysql-query` in Bash |

```bash
mysql-query -e "SELECT id, alert_name, status FROM incident_management_alert ORDER BY id DESC LIMIT 5"
mysql-query <<EOF
SELECT ...;
SELECT ...;
EOF
```

`mysql-query` returns JSON: one object per statement with `statement`, `rowcount` and `rows`.

## Query rules

1. **Check columns first** (`DESCRIBE <table>`) before filtering on them.
2. **Filter by `customer_code`.** Most tables hold several customers.
3. **Always `LIMIT`** (20–100 to start). The alert and asset tables are large.
4. **Check live values** for status-like columns before filtering on them
   (`SELECT status, COUNT(*) ... GROUP BY status`). Current CoPilot uses `OPEN` and
   `CLOSED` for alerts.

## Alert → asset → SIEM event

A CoPilot alert is a summary. The raw event is in OpenSearch, and
`incident_management_asset` points to it:

```
incident_management_alert.id
    ↓  incident_management_asset.alert_linked
incident_management_asset
    ├── index_name  → OpenSearch index      (e.g. wazuh-<customer_code>_110)
    └── index_id    → OpenSearch document _id
```

```sql
SELECT a.id AS alert_id, a.alert_name, a.source, a.status, a.alert_creation_time,
       ast.agent_id, ast.index_name, ast.index_id
FROM incident_management_alert a
JOIN incident_management_asset ast ON ast.alert_linked = a.id
WHERE a.id = <alert_id>
  AND ast.index_name != '' AND ast.index_id != '';
```

Then fetch the event with `mcp__opensearch_anon__get_document(index=index_name, id=index_id)`.
The alert id is CoPilot's internal counter, not a field in the SIEM: never search
OpenSearch for it.

## Tables

### Alerts and cases

| Table | Key columns |
|---|---|
| `incident_management_alert` | `id`, `alert_name`, `alert_description`, `status`, `source` (wazuh, office365, …), `customer_code`, `alert_creation_time`, `assigned_to`, `escalated`, `time_closed`, `severity`, `verdict`, `verdict_reason`, `verdict_by`, `verdict_at` |
| `incident_management_asset` | `id`, `alert_linked` → alert, `asset_name`, `agent_id`, `velociraptor_id`, `customer_code`, `index_name`, `index_id`, `alert_context_id` |
| `incident_management_alertcontext` | `id`, `source`, `context` (raw alert JSON) |
| `incident_management_case` | `id`, `case_name`, `case_description`, `case_status`, `assigned_to`, `customer_code`, `case_creation_time`, `case_closed_time` |
| `incident_management_casealertlink` | `case_id`, `alert_id` |
| `incident_management_ioc` | `id`, `value`, `type`, `description` |
| `incident_management_alert_to_ioc` | `alert_id`, `ioc_id` |
| `incident_management_alerttag`, `incident_management_alert_to_tag` | alert tags |
| `incident_management_comment`, `incident_management_case_comment` | analyst comments |
| `incident_management_*fieldname` | which log field holds the title, asset, customer code, IOC and timestamp for each `source` |

### Agents and customers

| Table | Key columns |
|---|---|
| `agents` | `agent_id`, `hostname`, `ip_address`, `os`, `customer_code`, `wazuh_agent_status`, `wazuh_last_seen`, `critical_asset`, `quarantined`, `velociraptor_id` |
| `agent_vulnerabilities` | `agent_id`, `customer_code`, `cve_id`, `severity`, `title`, `package_name`, `status`, `epss_score`, `discovered_at` (may be empty if vulnerability sync is off) |
| `agent_datastore` | Velociraptor collection results: `agent_id`, `artifact_name`, `flow_id`, `collection_time`, `status` |
| `customers` | `customer_code`, `customer_name`, `parent_customer_code`, `created_at` |
| `customer_integrations` | `customer_code`, `integration_service_name`, `deployed` |
| `event_sources` | `customer_code`, `name`, `index_pattern`, `event_type`, `time_field`, `enabled` |

`critical_asset = 1` marks a crown-jewel host: weigh that in severity.
`customers` also holds contact names, phone numbers and addresses: select only
`customer_code` and `customer_name`.
An alert's `verdict` set by an analyst (`verdict_by`) is human-reviewed: it is the best
evidence of how similar alerts were judged before.

## Examples

### Other alerts on the same host (last 7 days)

```sql
SELECT a.id, a.alert_name, a.status, a.alert_creation_time
FROM incident_management_alert a
JOIN incident_management_asset ast ON ast.alert_linked = a.id
WHERE ast.agent_id = '<agent_id>'
  AND a.alert_creation_time >= NOW() - INTERVAL 7 DAY
ORDER BY a.alert_creation_time DESC
LIMIT 50;
```

### Host context

```sql
SELECT agent_id, hostname, os, wazuh_agent_status, wazuh_last_seen, critical_asset, quarantined
FROM agents
WHERE agent_id = '<agent_id>' AND customer_code = '<customer_code>';
```

### Is the alert already in a case?

```sql
SELECT c.id, c.case_name, c.case_status
FROM incident_management_casealertlink l
JOIN incident_management_case c ON c.id = l.case_id
WHERE l.alert_id = <alert_id>;
```

### IOCs linked to an alert

```sql
SELECT i.value, i.type, i.description
FROM incident_management_ioc i
JOIN incident_management_alert_to_ioc m ON m.ioc_id = i.id
WHERE m.alert_id = <alert_id>;
```
