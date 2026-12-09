# How to watch byward in Grafana

byward ships a Grafana dashboard, [`docs/examples/grafana/byward.json`](../examples/grafana/byward.json).
It is built only on what byward already emits: the Prometheus metrics and the audit stream
([observability reference](../reference/observability.md)). It needs no new process, no access to the store, and no
sign-in of its own.

![The byward dashboard on a local run](../assets/grafana-dashboard.png)

## What it shows

- **Requests and upstream:**
  - requests, status classes and p95 latency by route;
  - requests and streams open to the upstream;
  - 503s for a full admission cap, and 401 and 403 the upstream answered;
  - On-Behalf-Of and token exchange results.
- **IdP:** p95 latency and outcome of calls to the IdP, and the IdP alerts that need you
  ([respond to alerts](respond-to-alerts.md)).
- **Clients and consent:**
  - consent pages, dynamic client registration and Client ID Metadata Document fetches;
  - rate-limited OAuth requests and app-only tokens;
  - every audit event by outcome.
- **Process:** live stdio processes, and the version each instance runs.
- **Audit stream (logs):**
  - sign-ins;
  - `access_denied` by rule, and `token_rejected` and `access_token_rejected` by reason;
  - `downstream_token_refused`, `grant_revoked`, `session_rejected` and `process_evicted`;
  - every failed audit record, with its event, reason and request ID.
- **Who (personal data):** sign-ins by user and by client. This row starts collapsed. It shows `user_key`, which
  is personal data (GDPR Recital 26), so share the dashboard only with those allowed to see it.

Every panel reads only metric labels and audit fields that the reference documents, and every audit record leaves
out tokens, secrets and codes. A test checks every metric, label, event and field the JSON uses against the reference,
so a rename in byward fails its build rather than leaving an empty panel.

## Before you import it

1. **Prometheus scrapes byward's internal listener** (`BYWARD_INTERNAL_LISTEN`, [deploy](deploy.md#6-keep-the-internal-listener-private)).
   The listener answers only a `Host` that is an IP address, `localhost` or a name in `BYWARD_ALLOWED_HOSTS`. If
   Prometheus scrapes by a name, such as a Docker container or a Kubernetes Service, add that name, or every scrape
   gets `421` and the audit stream fills with `host_rejected`.
2. **The audit panels read byward's logs from Loki** (or another source with a LogQL API). Ship byward's standard
   output as it is: one JSON object per line. The panels keep the lines with `"log.type":"audit"` and parse them with
   `| json`, which names the field `log_type`. Nothing else in the pipeline needs to know byward's fields.

## Import it

In Grafana, go to **Dashboards → New → Import** and upload `byward.json`. Then set its variables at the top:

| Variable | Set it to |
|---|---|
| Prometheus | your Prometheus data source |
| Loki | your Loki data source |
| Job | the Prometheus `job` (or jobs) that scrapes byward; it is read from `byward_build_info` |
| Resource | with a [resources file](../reference/settings.md#resources-file), the protected resources to show, by name. It filters the request, upstream and downstream token panels and every audit panel; the others count the whole proxy. **All**, the default, also covers the flat settings and the routes and audit records that name no resource (a rate limit, `/revoke`), which a choice of resources leaves out |
| Audit stream selector | the LogQL stream selector of byward's logs in your Loki, `{job="byward"}` by default |

The data sources are yours: the dashboard names the queries, and nothing in it points at a particular instance.

## Checked on

On a local run (byward from `main`, with the flat settings and with a resources file of two resources, Keycloak
sign-ins with real MCP traffic), the dashboard was imported with
Grafana's import API into these pinned images:

- `grafana/grafana:13.4.0`
- `prom/prometheus:v3.16.0`
- `grafana/loki:3.7.11`
