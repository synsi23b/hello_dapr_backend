# Hardening `dapr-ledger` on Azure Container Apps (without Easy Auth)

This guide shows how to harden `dapr-ledger-checkpoint` and its companion backend services on **Azure Container Apps (ACA) without Easy Auth**. It covers network isolation, where TLS terminates, how two separate trust planes safely share a single container port (`8000`), what every token and identity does, why `ca-nginx` must not run a Dapr sidecar, and how to adapt the same pattern to a **private Hub & Spoke VNet** where a central hub team controls DNS.

## Overview and design principle

Without ACA Easy Auth enabled, **ACA Envoy performs zero authentication**—it only terminates TLS and routes HTTP traffic by SNI and `Host`. That means the FastAPI container (`dapr-ledger-checkpoint`) enforces both trust planes directly on its single listening port (`0.0.0.0:8000`):

- **User and API read traffic** arrives over HTTPS through `ca-nginx` and ACA Internal Envoy, and must pass `AUTH_MODE=entra` (RS256 Entra Bearer JWT validation plus optional `READ_ROLE`).
- **Dapr pub/sub traffic** arrives from the pod's own `daprd` sidecar over `127.0.0.1:8000`, and must pass ACA's automatically injected `APP_API_TOKEN` via the `dapr-api-token` header.

Because these two planes never mix—`ca-nginx` has no Dapr sidecar and calls internal HTTPS FQDNs directly—single-port mode (`ingress.target_port = 8000`, `dapr.app_port = 8000`) stays completely fail-closed with no split-port complexity and no `DAPR_LEDGER_INSECURE_DEV=1`.

## Macro view: two networks inside one ACA environment

Inside the ACA environment, every request travels through one of two completely separate planes:

![Two separate planes inside an ACA environment without Easy Auth: HTTPS/Envoy for user API traffic vs Dapr mTLS/TLS for pub/sub.](images/22-aca-macro-topology.svg)

- **Plane 1 (HTTP / HTTPS ingress plane)**: External callers hit ACA External Envoy over HTTPS, which forwards to `ca-nginx`. `ca-nginx` enforces an explicit route allowlist, strips spoofable headers, and proxies directly to each backend's internal HTTPS FQDN (`external_enabled = false`) via ACA Internal Envoy. Because `ca-nginx` has **no Dapr sidecar**, nothing in Plane 1 ever enters the Dapr mesh or receives `dapr-api-token`.
- **Plane 2 (Dapr sidecar mesh and pub/sub plane)**: Producer containers (`ca-time-tracker`, `ca-worktype-mirror`) publish signed **Entries** and **Head Attestations** to their local `daprd` (`127.0.0.1:3500`), which talks to the Pub/Sub broker (Service Bus or Redis) over TLS 1.2+. The receiver's `daprd` sidecar pulls from the broker and delivers events to `ca-checkpoint-receiver` over pod loopback (`127.0.0.1:8000`) stamped with `dapr-api-token`.

### Hop-by-hop encryption (HTTPS / TLS / mTLS)

| Hop | Transport & encryption | Who authenticates what |
|---|---|---|
| Internet / client → ACA External Envoy | **HTTPS (TLS 1.2+)** | TLS server cert only. **No user auth** (Easy Auth is off). |
| ACA External Envoy → `ca-nginx` | Internal HTTP (platform network) | Platform-managed internal routing to `ca-nginx`. |
| `ca-nginx` → ACA Internal Envoy | **HTTPS (TLS 1.2+)** with SNI + `Host: <internal-fqdn>` | Envoy routes by `Host`. **No auth**, never adds `dapr-api-token`. |
| ACA Internal Envoy → backend container (`:8000`) | Internal HTTP (platform network) | `ca-checkpoint-receiver` validates Entra JWT (read routes) or `dapr-api-token` (Dapr routes). |
| Producer container → producer `daprd` | HTTP on pod loopback (`127.0.0.1:3500`) | Same pod network namespace; no external reachability. |
| Producer `daprd` ↔ Pub/Sub broker ↔ receiver `daprd` | **TLS 1.2+** | Broker auth + Dapr component `scopes`. |
| Producer `daprd` ↔ receiver `daprd` (service invocation) | **Dapr mTLS** | Sidecar certificates + `dapr-app-id` identity. |
| Receiver `daprd` → `ca-checkpoint-receiver` (`:8000`) | HTTP on pod loopback (`127.0.0.1:8000`) | **Bypasses Envoy.** Carries ACA-injected `dapr-api-token` header. |
| `ca-checkpoint-receiver` → Key Vault / WORM Blob / Entra JWKS | **HTTPS (TLS 1.2+)** | Azure Managed Identity (Key Vault read-only public keys, WORM storage writes); RS256 JWKS fetch. |

## Micro view: how both paths hit one port (`0.0.0.0:8000`)

Inside the `ca-checkpoint-receiver` pod, both containers share the same network namespace (`localhost`). ACA Internal Envoy and the co-located `daprd` sidecar both send HTTP requests to the same FastAPI server on port `8000`, yet FastAPI keeps their trust boundaries strictly separated by route and credential:

![Inside ca-checkpoint-receiver without Easy Auth, Envoy traffic carries Entra JWTs while daprd carries dapr-api-token on loopback.](images/23-aca-micro-single-port.svg)

1. **Ingress path (`ca-nginx` → Envoy → FastAPI `:8000`)**: Envoy does not inject `dapr-api-token`. Read routes verify `Authorization: Bearer <jwt>` against Entra ID; Dapr routes fail immediately with `401 Unauthorized` before `CheckpointReceiver` ever runs.
2. **Dapr path (Broker → `daprd` → `127.0.0.1:8000`)**: `daprd` bypasses Envoy completely and adds `dapr-api-token: $APP_API_TOKEN`. After `mount_dapr_pubsub` passes the constant-time HMAC check, `CheckpointReceiver` verifies the producer's ES256 signature, **Allowlist**, and Key Vault host allowlist before writing an immutable **Checkpoint** to WORM storage.

### Route-by-route access matrix (`0.0.0.0:8000`)

| Route | Exposed via `ca-nginx`? | Credential required at FastAPI | Result from Envoy (no `dapr-api-token`) | Result from `daprd` (with `dapr-api-token`) |
|---|---|---|---|---|
| `GET /health` | Optional | None (static liveness JSON) | `200 OK` | `200 OK` |
| `GET /readyz` | Optional | None (read-only storage/metrics probe) | `200` / `503` | `200` / `503` |
| `GET /checkpoints`, `GET /checkpoints/{app}/{ledger}/{stream}[/{v}]` | Yes | Entra Bearer JWT (`AUTH_MODE=entra`) + `READ_ROLE` (if set) | `200 OK` (or `401`/`403`) | `401` (no JWT) |
| `GET /incidents` | Yes | Entra Bearer JWT + `READ_ROLE` (if set) | `200 OK` (or `401`/`403`) | `401` (no JWT) |
| `GET /metrics`, `GET /metrics/live`, `GET /metrics/prometheus` | Yes (or internal monitoring) | Entra Bearer JWT + `READ_ROLE` (if set) | `200 OK` (or `401`/`403`) | `401` (no JWT) |
| `GET /dashboard` | Optional (when `DASHBOARD_ENABLED=1`) | Static SPA shell; data fetches still require Entra JWT | `200 OK` (no data without JWT) | N/A |
| `GET /dapr/subscribe` | **No (`404` at edge)** | `dapr-api-token` matching ACA-injected `APP_API_TOKEN` | **`401 Unauthorized`** | `200 OK` (subscription list) |
| `POST /events/ledger-entries` | **No (`404` at edge)** | `dapr-api-token` matching ACA-injected `APP_API_TOKEN` | **`401 Unauthorized`** (0 WORM writes) | `SUCCESS` / `RETRY` / `DROP` |

## What every credential and identity does

Each mechanism protects a different layer. None replaces the others:

| Mechanism | Layer | What it proves | What it does NOT do |
|---|---|---|---|
| **Entra Bearer JWT** (`AUTH_MODE=entra`, `ENTRA_TENANT_ID`, `ENTRA_CLIENT_ID`, `READ_ROLE`) | Application (read APIs) | The human or client holds a valid RS256 token issued by your Entra tenant for this API (and holds `READ_ROLE` if configured). | Does not authenticate Dapr pub/sub deliveries or producer **Entries**. |
| **ACA auto-injected `APP_API_TOKEN` / `dapr-api-token` header** | Pod-local transport | The HTTP request originated from this pod's own `daprd` sidecar, not from ingress or Envoy. | Does not prove which producer signed the event payload. |
| **`dapr-app-id` + Dapr mTLS** | Sidecar-to-sidecar mesh | Identifies the calling Dapr app for service invocation and enforces Dapr component `scopes`. | Does not authenticate end users or replace **Entry** signatures. |
| **Producer ES256 signature + `AllowlistPolicy` + `KEY_VAULT_ALLOWED_HOSTS`** | Cryptographic / domain | Proves the **Entry** or **Head Attestation** was signed by an authorized key for that `app_id` and **Ledger**. | Does not block unauthenticated HTTP requests from hitting the route (that is `APP_API_TOKEN`'s job). |
| **Azure Managed Identity + WORM container lock** | Cloud storage & secrets | Grants least-privilege read access to Key Vault public keys and append-only writes to `checkpoints`/`incidents`. | Does not verify caller identity on incoming HTTP requests. |

> **Important — do not set `APP_API_TOKEN` manually in ACA:**
> When Dapr is enabled, Azure Container Apps [automatically generates a unique `APP_API_TOKEN` per revision](https://learn.microsoft.com/en-us/azure/container-apps/dapr-authentication-token), injects it into the container environment, and makes `daprd` send it as the `dapr-api-token` HTTP header on every call. The upstream `dapr-ledger` package reads `os.environ["APP_API_TOKEN"]` (`src/dapr_ledger/reference/config.py`) and validates `dapr-api-token` with `hmac.compare_digest` (`src/dapr_ledger/fastapi.py`). Setting `APP_API_TOKEN` manually in Terraform or Bicep shadows the platform-injected value and causes `401` errors on legitimate Dapr deliveries.

> **Never enable `AUTH_MODE=easyauth` or `TRUST_EASY_AUTH=1` without Easy Auth:**
> Easy Auth mode trusts the `X-MS-CLIENT-PRINCIPAL` HTTP header. When ACA Easy Auth is disabled, nothing prevents a caller from forging that header. Always use `AUTH_MODE=entra` (and never set `DAPR_LEDGER_INSECURE_DEV=1` in production).

Note on **Security Incident** sizing: even if a forged message somehow passed `dapr-api-token` (for example from a compromised producer on the bus), `CheckpointReceiver` verifies the ES256 signature and **Allowlist**, records rejected events with `halt_stream=False` (streams are never halted by unauthenticated spam), and truncates untrusted payloads to **4 KB** (`MAX_UNTRUSTED_RAW_BYTES = 4096` in `cap_raw_event()` in `src/dapr_ledger/incidents.py`). The 1 MiB limit (`MAX_EVENT_BYTES`) is only the HTTP request body cap.

## Why `ca-nginx` must not run a Dapr sidecar

Giving `ca-nginx` a Dapr sidecar and proxying through `/v1.0/invoke/<app>/method/...` breaks `APP_API_TOKEN` isolation through a **confused-deputy bypass**:

![With a Dapr sidecar, nginx can invoke receiver daprd which stamps a trusted dapr-api-token onto untrusted edge traffic.](images/24-aca-nginx-dapr-antipattern.svg)

- **With a Dapr sidecar on `ca-nginx` (unsafe)**: An external request routed to `/v1.0/invoke/ledger-checkpoint/method/events/ledger-entries` (where `ledger-checkpoint` is `ca-checkpoint-receiver`'s Dapr `app_id`) travels over Dapr mTLS to `ca-checkpoint-receiver`'s `daprd`. Because that request arrived on the Dapr invocation channel, `receiver daprd` **stamps its own trusted `dapr-api-token` header** onto the forwarded HTTP call—completely bypassing FastAPI's token check and allowing unauthenticated callers to spam 4 KB WORM **Security Incidents**.
- **Without a Dapr sidecar on `ca-nginx` (hardened)**: `ca-nginx` cannot reach `/v1.0/invoke/*` at all. It proxies directly to `https://<backend-internal-fqdn>/...` through ACA Internal Envoy, which never adds `dapr-api-token`. Even if an operator accidentally exposed `/events/ledger-entries` in `nginx.aca.conf`, FastAPI still returns `401 Unauthorized` before touching `CheckpointReceiver` or WORM storage.

### Protecting custom Dapr subscribers too

If another backend (for example `ca-worktype-mirror`) mounts pub/sub routes using `mount_dapr_pubsub` from `dapr_ledger.fastapi`, pass ACA's auto-injected token so it gets the exact same `401` guard as `ca-checkpoint-receiver`:

```python
import os
from dapr_ledger.fastapi import DaprPubSubRoute, mount_dapr_pubsub

mount_dapr_pubsub(
    app,
    DaprPubSubRoute(handler=subscriber, pubsub_name="pubsub", topic="ledger-entries"),
    app_api_token=os.environ.get("APP_API_TOKEN"),
)
```

## Private Hub & Spoke deployment (central hub DNS)

This repository deploys an **external** ACA environment by default (`terraform/cae/main.tf`). In an enterprise Hub & Spoke landing zone, you typically deploy the ACA environment as **internal** (`internal_load_balancer_enabled = true`). Azure then assigns:

- A private static Internal Load Balancer (ILB) IP in the ACA infrastructure subnet (`azurerm_container_app_environment.this.static_ip_address`).
- A default domain `<env-unique-id>.<region>.azurecontainerapps.io` that is **not** published in public DNS:
  - `external_enabled = true` apps (e.g., `ca-nginx`): `<app>.<env-domain>`
  - `external_enabled = false` apps (e.g., `ca-checkpoint-receiver`): `<app>.internal.<env-domain>`

When a central hub team owns Azure Private DNS Zones and VNet links, split the boundary at `ca-nginx` so the hub team handles **one DNS ticket, once**.

### 1. Outside callers → `ca-nginx` (the only hub-team touchpoint)

Keep `ca-nginx` as the single fan-in gateway (`external_enabled = true` inside the internal ACA environment):

- Bind **one corporate custom hostname** (e.g., `ledger.internal.corp.com`) with a certificate from your corporate PKI or Key Vault to `ca-nginx`.
- Request **one `A` record** in the existing corporate DNS zone:

  ```text
  ledger.internal.corp.com  A  <aca-static-ip>
  ```

- **Why hub teams accept this:** You avoid asking for a throwaway Private DNS Zone per random `<env-unique-id>.<region>.azurecontainerapps.io` (and its VNet links). Adding, renaming, or retiring backend Container Apps behind `ca-nginx` never requires another DNS ticket.
- **Optional zero-DNS variant (Hub Application Gateway / WAF):** If the hub already places Application Gateway in front of spokes, point its backend pool at `<aca-static-ip>` with a host override of `ledger.internal.corp.com`. Even an ACA environment rebuild that assigns a new ILB IP requires no DNS change.
- **Fallback (direct backend access from outside the ACA env):** Only ask the hub team for a dedicated Private DNS Zone for `<env-domain>` (with `*` and `*.internal` `A` records pointing to `<aca-static-ip>`, plus hub/spoke VNet links) if callers *outside* the ACA environment must reach multiple backend apps directly without going through `ca-nginx`.

### 2. Inside the ACA environment (`ca-nginx` → internal backends: zero hub DNS tickets)

Because `ca-nginx` and the backend Container Apps live in the **same** ACA environment, the hub team never needs to register `*.internal.<env-domain>`. You have two options:

1. **Static ILB IP + SNI + `Host` (most resilient against custom hub DNS):**  
   In an **internal** ACA environment (`internal_load_balancer_enabled = true`), `static_ip_address` is the single Internal Load Balancer. `ca-nginx` can bypass DNS entirely and connect directly to `https://<aca-static-ip>:443` while setting SNI and `Host` to the backend's internal FQDN:

   ```nginx
   proxy_pass https://<aca-static-ip>:443;
   proxy_http_version 1.1;
   proxy_ssl_server_name on;
   proxy_ssl_name <ca-checkpoint-receiver-internal-fqdn>;
   proxy_ssl_verify on;
   proxy_ssl_trusted_certificate /etc/ssl/certs/ca-certificates.crt;
   proxy_ssl_verify_depth 2;
   proxy_set_header Host <ca-checkpoint-receiver-internal-fqdn>;
   ```

   ACA Internal Envoy routes by SNI + `Host` and presents its wildcard certificate for `<env-domain>`, so full TLS verification passes with zero hub DNS records.

   > **Two critical catches:**
   > - **`proxy_ssl_trusted_certificate` is mandatory:** Nginx does **not** load the OS CA trust store automatically. Setting `proxy_ssl_verify on;` without `proxy_ssl_trusted_certificate /etc/ssl/certs/ca-certificates.crt;` fails at startup (and ensure the `ca-certificates` package is installed in the nginx image).
   > - **Internal ACA only:** Do **not** use `static_ip_address` on an **external/public** ACA environment (such as this repo's default Terraform). On an external environment, `static_ip_address` points to **External Envoy**, which returns **`404`** for `.internal.` `Host` headers. Use the CoreDNS `resolver __DNS_RESOLVER__` pattern below for external ACA.

2. **ACA built-in CoreDNS (`resolver __DNS_RESOLVER__` from `/etc/resolv.conf`):**  
   Even without a Private DNS Zone, ACA's in-cluster CoreDNS resolves `<app>.internal.<env-domain>` for traffic originating inside the same environment. Prefer option 1 (static ILB IP) only when strict hub custom-DNS policies interfere with `.azurecontainerapps.io` resolution.

> **Avoid the `http://<app-name>` short-name shortcut in hardened deployments:**  
> While ACA CoreDNS resolves `http://ca-checkpoint-receiver` without TLS config, it requires `allow_insecure_connections = true` (or redirects to HTTPS). Keep HTTPS + SNI + `proxy_ssl_verify on` to preserve end-to-end TLS inside the environment.

### 3. Other Hub & Spoke dependencies

- **Dapr pub/sub (Plane 2):** Needs **zero** ACA DNS records—`daprd` communicates outbound to the broker (Service Bus) and over pod loopback (`127.0.0.1:8000`).
- **PaaS Private Endpoints (Key Vault, WORM Blob Storage, Service Bus, ACR):** In Hub & Spoke landing zones, the hub typically owns the `privatelink.*` Private DNS Zones centrally (often auto-registered via Azure Policy), so spoke Private Endpoints reuse existing zones with no extra DNS tickets.
- **Entra ID egress:** Even in a private ACA environment, user browsers need access to `login.microsoftonline.com` for PKCE sign-in, and backend pods (`ca-checkpoint-receiver`, `ca-time-tracker`) need outbound HTTPS egress (via hub firewall/NAT) to `login.microsoftonline.com` to fetch Entra JWKS signing keys.

## Hardening configuration checklist

### 1. ACA / Terraform settings

- **`ca-nginx`**:
  - `ingress.external_enabled = true`, `ingress.target_port = 8080` (or `80`).
  - **No `dapr {}` block** (no sidecar).
  - Do not expose test/chaos containers (such as `ca-ledger-chaos`) on public nginx routes in production.
- **Backend Container Apps (`ca-checkpoint-receiver`, `ca-time-tracker`, `ca-worktype-mirror`)**:
  - `ingress.external_enabled = false` (internal Envoy only).
  - `ingress.target_port = 8000` (single port matching `PORT=8000`).
  - `dapr { enabled = true, app_id = "...", app_port = 8000, app_protocol = "http" }`.
- **`ca-checkpoint-receiver` environment variables**:
  - **Set**:
    - `CHECKPOINT_STORAGE_BACKEND=azure`
    - `AZURE_STORAGE_ACCOUNT_URL=https://<account>.blob.core.windows.net`
    - `CHECKPOINTS_CONTAINER=checkpoints`, `INCIDENTS_CONTAINER=incidents`, `RECEIVER_STATE_CONTAINER=receiver-state`
    - `AUTH_MODE=entra`
    - `ENTRA_TENANT_ID=<tenant-guid>`
    - `ENTRA_CLIENT_ID=<api-app-client-id>`
    - `READ_ROLE=<role-value>` (recommended so not every tenant user can read audit records)
    - `KEY_RESOLVER_BACKEND=azure`
    - `KEY_VAULT_ALLOWED_HOSTS=<vault>.vault.azure.net`
    - `KEY_VAULT_ALLOWED_KEY_NAMES=<comma-separated-key-names>` (recommended for shared vaults)
    - `ALLOWLIST_JSON` or `ALLOWLIST_PATH`
    - `LOG_FORMAT=json` (recommended for Azure Log Analytics / SIEM alerting)
  - **Do NOT set**:
    - `APP_API_TOKEN` (leave unset so ACA injects it per revision)
    - `DAPR_LEDGER_INSECURE_DEV` (leave unset so all fail-closed checks stay active)
    - `TRUST_EASY_AUTH` (leave unset since Easy Auth is disabled)
- **Dapr component `scopes`**:
  - Restrict the Pub/Sub and state store component YAML `scopes` to only the backend `app_id`s that need them.

### 2. `nginx.aca.conf` reference snippet

**External ACA (default in this repo):** Use explicit `location` blocks (never wildcard-proxy `/dapr/` or `/events/`), set TLS SNI + the backend's internal FQDN as `Host`, strip spoofable headers, and use a dynamic DNS `resolver` with a variable in `proxy_pass` so nginx refreshes ACA internal IPs:

```nginx
# Use the container's /etc/resolv.conf CoreDNS IP (substituted at startup) with a short TTL.
# On Consumption ACA, do NOT hardcode 168.63.129.16: it resolves .internal. FQDNs to External Envoy (404) instead of Internal Envoy.
resolver __DNS_RESOLVER__ valid=30s ipv6=off;

server {
    # Matches nginx/Dockerfile (EXPOSE 80) and terraform/apps/main.tf (target_port = 80).
    listen 80;

    set $receiver_origin "https://<ca-checkpoint-receiver-internal-fqdn>";
    # Extract the hostname explicitly instead of relying on $proxy_host (which can be empty/stale with variable proxy_pass).
    set $receiver_host   "";
    if ($receiver_origin ~* "^https?://([^/]+)") { set $receiver_host $1; }

    # Explicitly reject Dapr routes at the edge (defense-in-depth).
    location ^~ /dapr/   { return 404; }
    location ^~ /events/ { return 404; }

    # Forward only read/health/dashboard routes for ca-checkpoint-receiver.
    location ~ ^/api/checkpoint/(health|readyz|checkpoints|incidents|metrics)(/|$) {
        rewrite ^/api/checkpoint/(.*)$ /$1 break;

        proxy_pass $receiver_origin;
        proxy_http_version 1.1;

        # Required for ACA internal Envoy SNI + Host routing.
        proxy_ssl_server_name on;
        proxy_ssl_name $receiver_host;
        proxy_set_header Host $receiver_host;

        # Forward Entra Bearer token; strip spoofable internal/auth headers.
        proxy_set_header Authorization $http_authorization;
        proxy_set_header dapr-api-token "";
        proxy_set_header X-MS-CLIENT-PRINCIPAL "";
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto https;
    }

    # API-only edge returns 404; in hello-dapr, nginx/nginx.aca.conf serves the SPA here via try_files.
    location / {
        return 404;
    }
}
```

**Startup DNS resolver script (`nginx/25-patch-resolver.sh`):** Because `resolver __DNS_RESOLVER__` is a literal placeholder, run a hook right after nginx's `20-envsubst-on-templates.sh` to inject the container's `/etc/resolv.conf` CoreDNS IP into `/etc/nginx/conf.d/default.conf`:

```sh
#!/bin/sh
set -eu

CONF="/etc/nginx/conf.d/default.conf"
if [ -f "$CONF" ] && grep -q "__DNS_RESOLVER__" "$CONF"; then
  NS="$(awk '/^nameserver[[:space:]]+/ { print $2; exit }' /etc/resolv.conf)"
  if [ -z "$NS" ]; then
    NS="168.63.129.16"
  fi
  case "$NS" in
    *:*) NS="[${NS}]" ;;
  esac
  sed -i "s/__DNS_RESOLVER__/${NS}/g" "$CONF"
fi
```

Copy it into the image in `nginx/Dockerfile`:

```dockerfile
COPY 25-patch-resolver.sh /docker-entrypoint.d/25-patch-resolver.sh
RUN chmod +x /docker-entrypoint.d/25-patch-resolver.sh
```

> **Internal ACA (Private Hub & Spoke) override:** When `internal_load_balancer_enabled = true`, you can bypass DNS inside `ca-nginx` by pointing `proxy_pass` at the static ILB IP (`static_ip_address`) with explicit SNI, `Host`, and CA bundle verification (remove `resolver __DNS_RESOLVER__` if all upstreams use static IPs):
>
> ```nginx
> proxy_pass https://<aca-static-ip>:443;
> proxy_http_version 1.1;
> proxy_ssl_server_name on;
> proxy_ssl_name <ca-checkpoint-receiver-internal-fqdn>;
> proxy_ssl_verify on;
> proxy_ssl_trusted_certificate /etc/ssl/certs/ca-certificates.crt;
> proxy_ssl_verify_depth 2;
> proxy_set_header Host <ca-checkpoint-receiver-internal-fqdn>;
> ```
>
> **Note:** Replace `<ca-checkpoint-receiver-internal-fqdn>` with the exact `latest_revision_fqdn` / internal FQDN from Terraform. Forwarding nginx's external hostname in `Host` makes ACA Internal Envoy return `404`.
>
> **Note:** The diagram links (`images/22-aca-macro-topology.svg`, `images/23-aca-micro-single-port.svg`, `images/24-aca-nginx-dapr-antipattern.svg`) are not committed in this repository's `docs/` directory.

### 3. Post-deploy verification

Run these checks after each deployment:

1. **Startup is fail-closed**: Confirm `ca-checkpoint-receiver` logs contain no `INSECURE (dev mode)` warnings and the container is running without `DAPR_LEDGER_INSECURE_DEV`.
2. **Edge blocks Dapr routes**: Calling `https://<nginx-fqdn>/dapr/subscribe` and `https://<nginx-fqdn>/events/ledger-entries` (or `/api/checkpoint/dapr/subscribe`) returns `404`.
3. **Internal Envoy blocks unauthenticated Dapr routes**: From inside the VNet/environment (without `dapr-api-token`), `GET https://<receiver-internal-fqdn>/dapr/subscribe` and `POST https://<receiver-internal-fqdn>/events/ledger-entries` return **`401 Unauthorized`**.
4. **Read APIs enforce Entra JWT + role**: Calling `GET https://<nginx-fqdn>/api/checkpoint/checkpoints` without a Bearer token returns `401`; with a valid token lacking `READ_ROLE` returns `403`; with `READ_ROLE` returns `200`.
5. **Dapr pub/sub works end-to-end**: Append an **Entry** from a producer (e.g. `ca-time-tracker`) and confirm `dapr_ledger_checkpoints_written_total` increments on `GET /metrics/prometheus` with zero `401` errors in `daprd` logs.
6. **Private Hub & Spoke only**: Run steps 2–4 from inside the VNet or over VPN/ExpressRoute against your custom hostname (e.g. `https://ledger.internal.corp.com`), and confirm `ca-nginx` logs show clean TLS handshakes to `<aca-static-ip>:443` with `proxy_ssl_verify on` and zero `404`/`502` upstream errors.
