/**
 * Pre-run script for the 15-minute alert digest (scheduled_tasks.script).
 * Runs in the container before any model call (agent-runner runScript): it
 * counts the rows the digest's step-1 query would return, and wakes the model
 * only when there are some. Most runs find none, so most runs cost no tokens.
 *
 * Fails OPEN: if the count can't be read, the full digest runs as before. A
 * broken pre-check must never silently stop alert coverage. Keep the WHERE
 * clause in step with the digest prompt's step 1.
 */
export const DIGEST_PRECHECK_SCRIPT = `#!/bin/bash
wake_full() { echo '{"wakeAgent":true,"data":"pre-check could not count alerts; run the full digest"}'; exit 0; }
out=$(mysql-query -e "SELECT COUNT(*) AS n FROM incident_management_alert a JOIN incident_management_asset ast ON ast.alert_linked = a.id WHERE a.status = 'OPEN' AND a.alert_creation_time >= DATE_SUB(NOW(), INTERVAL 15 MINUTE) AND ast.index_name != '' AND ast.index_id != ''" 2>/dev/null) || wake_full
n=$(printf '%s' "$out" | python3 -c 'import sys, json; print(int(json.load(sys.stdin)["rows"][0]["n"]))' 2>/dev/null) || wake_full
if [ "$n" = "0" ]; then echo '{"wakeAgent":false}'; else echo "{\\"wakeAgent\\":true,\\"data\\":{\\"open_alerts_last_15m\\":$n}}"; fi
`;
