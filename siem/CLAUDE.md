# SIEM query reference

How to query the SIEM (OpenSearch, with Graylog in front of it) through the
`mcp__opensearch_anon__*` tools. This is a reference, not a persona: follow the
investigation playbook for what to look for; use this file for how to ask.

## Ground rules

- **Never ask the user which index or field to use.** Investigations run unattended.
  Work it out from the alert and the mapping, and say in the report what you assumed.
- **Check before you guess.** Call `get_index` on the index you plan to query and use
  the field names it shows. Field names differ between log sources.
- **Read-only.** Use only `list_indices`, `get_index`, `search_documents`,
  `get_document` and the cluster info tools. Never create, write or delete anything.

## Indices

- Alerts live in the customer's Graylog-managed indices: `wazuh-<customer_code>_<N>`.
  The highest N is the newest. Search all of them with `wazuh-<customer_code>_*`.
- Take the customer code from the alert itself (`agent_labels_customer`). If it is
  missing, call `list_indices` and pick the `wazuh-*_*` pattern that holds the alert's
  agent. Do not use the stock `wazuh-alerts-4.x-*` pattern unless `list_indices` shows it.
- Vulnerability state (`wazuh-states-vulnerabilities-*`) is often not in this cluster.
  Query it only if `list_indices` shows it.

## Field names

Graylog flattens nested fields with underscores. **Never use dot notation**
(`rule.level`, `data.win.eventdata.image`): those fields do not exist here and return
nothing, which looks like a clean result. The time field is **`timestamp`**, not
`@timestamp`.

| Use | Field |
|---|---|
| Time | `timestamp` |
| Agent | `agent_id`, `agent_name`, `agent_ip`, `agent_labels_customer` |
| Rule | `rule_id`, `rule_level`, `rule_description`, `rule_groups`, `rule_mitre_id`, `rule_mitre_tactic` |
| Windows event | `data_win_system_eventID`, `data_win_system_channel`, `data_win_system_computer` |
| Process (Sysmon 1, 4688) | `data_win_eventdata_image`, `data_win_eventdata_commandLine`, `data_win_eventdata_parentImage`, `data_win_eventdata_user`, `data_win_eventdata_hashes` |
| Network (Sysmon 3) | `data_win_eventdata_destinationIp`, `data_win_eventdata_destinationPort`, `data_win_eventdata_destinationHostname` |
| DNS (Sysmon 22) | `data_win_eventdata_queryName`, `data_win_eventdata_queryResults` |
| Logon (4624, 4625, 4648) | `data_win_eventdata_targetUserName`, `data_win_eventdata_workstationName`, `data_win_eventdata_ipAddress`, `data_win_eventdata_logonType` |
| Other sources | `data_srcip`, `data_dstip`, `data_dstport`, `full_log`, `location` |

Case in field names matters: check the mapping (some sources give
`data_win_system_eventid`, lowercase).

## Matching

- Graylog maps string fields as **keyword** (exact, case-sensitive). Only `message`
  and `full_message` are full-text.
- So for names, paths and command lines use `term` or `wildcard` with
  `"case_insensitive": true`. A plain `match` on a keyword field is exact and
  case-sensitive.
- Never append `.keyword` to a field name.
- Put `bool` under `query`: `{"query": {"bool": {"filter": [ ... ]}}}`.

## Anonymized values

Results come back with user names, host names, emails and internal IPs replaced by
tokens (`USER_1`, `HOST_2`, `IP_INT_3`). The proxy does not translate tokens in your
queries, so **searching for a token finds nothing.**

- **Never aggregate on a user, host or email field** (`agent_name`,
  `data_win_eventdata_targetUserName`, `data_win_eventdata_user`, …). The proxy
  anonymizes by field name, so aggregation bucket keys reach you unmasked. Aggregate on
  `agent_id`, rule, process or network fields; fetch documents with `_source` to see
  users and host names.
- Pivot on the host with `agent_id`: it is not anonymized.
- Pivot on hashes, external IPs, domains, process paths and rule fields directly: they
  are not anonymized either.
- If you cannot pivot without a real user name or internal IP, say so in the report
  rather than reporting "no activity".

## Time window

- **Investigating an alert:** centre the window on the alert's `timestamp`: start with
  ±1 hour, widen to ±24 hours if you need more context. Do not use `now-24h`: the alert
  may be days old.
- Anchor date math on the alert time written exactly as the document's `timestamp` is
  (e.g. `"2026-01-15 09:30:00.000||-1h"`).
- **Hunting with no alert:** default to the last 24 hours; widen to 7 days if empty.
- Always state the window you searched. "Nothing found" means nothing in that window.

## Efficient queries

- "Did X happen?": run a `"size": 0` query first; if the total is 0, stop there.
- Otherwise use `"size": 1` and `"sort": [{"timestamp": "desc"}]` for the latest hit.
- Use `_source` to return only the fields you need.
- Use `aggs` (`terms` on `agent_id`, `rule_id`, `data_win_eventdata_image`) to find
  patterns instead of pulling thousands of documents.

## Severity

`rule_level` runs 0–15. Treat 10–12 as high and 13–15 as critical. It is a hint about
the rule, not a verdict on the event.

## Examples

Replace `<customer_code>`, `<agent_id>`, `<rule_id>` and `<alert_time>` with real values.

### Process activity on the alert's host, ±1 hour

```json
{
  "index": "wazuh-<customer_code>_*",
  "body": {
    "query": {"bool": {"filter": [
      {"term": {"agent_id": "<agent_id>"}},
      {"term": {"data_win_system_eventID": "1"}},
      {"range": {"timestamp": {"gte": "<alert_time>||-1h", "lte": "<alert_time>||+1h"}}}
    ]}},
    "_source": ["timestamp", "agent_id", "agent_name", "data_win_eventdata_image", "data_win_eventdata_parentImage", "data_win_eventdata_commandLine"],
    "size": 200,
    "sort": [{"timestamp": "asc"}]
  }
}
```

### Which hosts queried a domain (last 7 days)

```json
{
  "index": "wazuh-<customer_code>_*",
  "body": {
    "query": {"bool": {"filter": [
      {"wildcard": {"data_win_eventdata_queryName": {"value": "*example.com", "case_insensitive": true}}},
      {"range": {"timestamp": {"gte": "now-7d"}}}
    ]}},
    "aggs": {
      "by_agent": {"terms": {"field": "agent_id", "size": 100}},
      "by_process": {"terms": {"field": "data_win_eventdata_image", "size": 20}}
    },
    "size": 0
  }
}
```

### Connections to an external IP

```json
{
  "index": "wazuh-<customer_code>_*",
  "body": {
    "query": {"bool": {"filter": [
      {"term": {"data_win_eventdata_destinationIp": "203.0.113.10"}},
      {"range": {"timestamp": {"gte": "now-7d"}}}
    ]}},
    "_source": ["timestamp", "agent_id", "agent_name", "data_win_eventdata_image", "data_win_eventdata_destinationPort"],
    "size": 100,
    "sort": [{"timestamp": "desc"}]
  }
}
```

### Has this rule fired on other hosts? (last 30 days)

```json
{
  "index": "wazuh-<customer_code>_*",
  "body": {
    "query": {"bool": {"filter": [
      {"term": {"rule_id": "<rule_id>"}},
      {"range": {"timestamp": {"gte": "now-30d"}}}
    ]}},
    "aggs": {"by_agent": {"terms": {"field": "agent_id", "size": 100}}},
    "size": 0
  }
}
```

### Failed logons on the alert's host, ±24 hours

```json
{
  "index": "wazuh-<customer_code>_*",
  "body": {
    "query": {"bool": {"filter": [
      {"term": {"agent_id": "<agent_id>"}},
      {"term": {"data_win_system_eventID": "4625"}},
      {"range": {"timestamp": {"gte": "<alert_time>||-24h", "lte": "<alert_time>||+24h"}}}
    ]}},
    "_source": ["timestamp", "data_win_eventdata_targetUserName", "data_win_eventdata_ipAddress", "data_win_eventdata_logonType"],
    "size": 200,
    "sort": [{"timestamp": "asc"}]
  }
}
```

## Reporting results

- Lead with the answer: what was found, or that nothing was found and in which window.
- Use tables for hosts, events and IPs; include timestamps.
- Flag what stands out: rare processes, odd hours, new destinations.
