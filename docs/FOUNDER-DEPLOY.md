# Founder deployment

Use a dedicated Railway Hobby project and one environment containing only `hub-server` and
`hub-tunnel`. The server has one SQLite volume at `/data`. Both services have
zero public Railway domains and zero TCP proxies. Cloudflare serves public
HTTPS. The connector dials out to Cloudflare and verifies the name and
dedicated CA of the rustls listener on the private network.

The following uses `hub.example.com` as the public hostname placeholder. Use
the approved official hostname from the rollout brief consistently. Complete
the private reader journey, parser and boundary qualification, X3 CA/time
qualification, and independent security review on their exact candidates.
Use the exact official hostname when issuing private setup files. The
issuer selects the CA profile for that origin. The reader must run the
qualified firmware build that supports this profile.

## Accounts and local inputs

1. In Railway **Workspace → Usage → Set Usage Limits**, stay on Hobby and
   set **Compute hard limit** to **$10 USD** with a **$5 compute email alert**.
   Verify automatic warnings at $7.50 and $9 and workspace shutdown at $10.
   Review shared-workspace impact before confirming. The CLI equivalent is
   `railway usage limit set --target workspace --soft 5 --hard 10`. The
   limit covers every project in the workspace, not only Hub.
2. In Cloudflare **R2 → Overview**, create a private **Standard** bucket
   named `newt-hub-backups`. Leave the development URL and custom domains
   disabled. In **Settings → Object Lifecycle Rules**, expire objects in
   `backups/` after **29 days** to allow for R2's usual cleanup delay within
   the **30-day** retention window. Verify actual expiry during the rollout.
   Create one **Object Read & Write** S3 token
   scoped to this bucket. Use a separately scoped **Object Read Only** token
   for drills. Leave the N2 backup bucket and token alone. Keep R2's
   default multipart-abort rule next to the expiry rule. Without the
   dashboard, a bucket-scoped API token with **Workers R2 Storage Bucket
   Item Write** (and **Read**) works as the S3 credential: the access key ID
   is the token ID and the secret is the SHA-256 hex of the token value.
   Creating account-owned tokens needs API-token permissions that a
   Wrangler/`cf` OAuth login may lack.
3. Generate an age X25519 identity on the founder's trusted machine with
   `age-keygen -o <private-identity-file>`. Keep it in the founder's
   password manager and in an independent recovery copy. Put only the
   corresponding `age-keygen -y <private-identity-file>` public recipient
   on Railway. A synthetic-only stage may use a separate disposable
   identity. Replace `HUB_BACKUP_RECIPIENT` with the founder's recipient
   before changing `HUB_DATASET` to `live`.
4. Issue an origin certificate from a dedicated private CA for
   `DNS:hub-origin.example.com`, with `serverAuth` EKU and a monitored
   expiry. This DNS name is only the verified TLS identity. It requires no
   DNS record. A `pathlen:0` CA with a critical `nameConstraints` permit
   for that one name limits what a leaked CA key can sign. Keep the CA
   signing key offline. Put the leaf chain and
   leaf key on `hub-server`, and only the public CA PEM on `hub-tunnel`.
   Cloudflare's edge certificate is independent. For origin CA rotation,
   trust both roots in the connector before replacing the origin leaf, then
   remove the old root. Check both hops after rotation. The CA key needs
   no second copy. If it is lost, create a new CA with the same profile,
   issue a new leaf, and rotate to it the same way.
5. In Cloudflare **Networking → Tunnels**, create a remotely managed
   Cloudflared tunnel and copy its connector token directly to the sealed
   Railway variable. In **Published application routes**, add the approved
   public hostname and set its service to
   `https://hub-server.railway.internal:8443` (substitute the exact private
   name from Railway). Under TLS, set **Origin Server Name** to
   `hub-origin.example.com`, **Certificate Authority Pool** to
   `/tmp/hub-origin-ca.pem`, and keep **No TLS Verify** and **Match SNI to Host**
   off. Confirm the
   hostname has a single proxied DNS CNAME to
   `<tunnel-uuid>.cfargotunnel.com`, created by the published route. A route
   set through the API (`cf tunnels config update`) creates no DNS record,
   so create that CNAME yourself. Use `http_status:404` as the final
   catch-all ingress rule. Leave
   private-network routes, Worker routes and header overrides off for this
   hostname.

## Railway configuration

Create two empty services, `hub-server` and `hub-tunnel`, in the dedicated
project. Enter these runtime variables in Railway before applying IaC so
`preserve()` can retain their values. Seal credentials. Keep values out
of build arguments, shell history and source files. `railway variable set
--service <service> --skip-deploys --stdin <KEY>` reads one value from
stdin, including multiline PEM. Sealing is a dashboard action (variable
menu → **Seal**); the CLI and public API have no seal operation.

| Service | Variable | Value |
|---|---|---|
| hub-server | `HUB_ORIGIN` | `https://hub.example.com`, using the approved hostname |
| hub-server | `HUB_DATASET` | `synthetic` initially |
| hub-server | `HUB_LOG_DEVICE_KEY` | Optional 32-byte random hex key for daily log-only reader pseudonyms |
| hub-server | `HUB_TLS_CERT_PEM`, `HUB_TLS_KEY_PEM` | Origin leaf chain and key, multiline |
| hub-server | `HUB_BACKUP_RECIPIENT` | Offline identity's public age recipient |
| hub-server | `HUB_R2_ACCOUNT`, `HUB_R2_BUCKET` | Cloudflare account ID and `newt-hub-backups` |
| hub-server | `HUB_R2_ACCESS_KEY_ID`, `HUB_R2_SECRET_ACCESS_KEY` | Bucket-only S3 credentials |
| hub-tunnel | `TUNNEL_TOKEN`, `TUNNEL_ORIGIN_CA_PEM` | Connector token and public origin CA PEM |

Use the repository's `.railway/railway.ts` as the desired configuration.
The server builds the root Dockerfile and uses its default entrypoint,
`/usr/local/bin/start-hub.sh`. Keep the Railway start-command override empty. The tunnel builds `deploy/tunnel/Dockerfile`.
Both source the private GitHub repository's `production` branch. The tunnel
only watches its own build context. Keep one replica per service and keep
sleeping off so daily backups run. Keep both Railway services private.
Review `railway config plan` with the linked project and environment before
applying a configuration. For the existing service, use the staged cutover
below. Applying the whole graph at once can redeploy both services.

### Promotion and source cutover

- Merge through a reviewed GitHub pull request with a green **Hub CI** run.
  Promote an explicit, reviewed commit already on `main` by fast-forwarding
  `production`. Require **Hub CI** on the pushed commit and verify the SHA.
  Use Railway's GitHub integration with **Wait for CI** enabled. Keep
  **automatic deployments disabled** on the existing services. The repository's
  current GitHub plan does not enforce branch protection. Initiate a deployment
  with the [Railway deploy API](https://docs.railway.com/integrations/api/manage-services#deploy-a-service)
  and pass the approved `commitSha` explicitly. Never change `production` by
  merging or pushing an implementation branch directly.
- Confirm that the Railway GitHub App can read the private repository. Before
  connecting either existing service, make the first candidate's approved
  `production` commit available and verify its checks. Connecting a source may
  start a deployment. Schedule the first connection in the same window as the
  cutover checks below. Disable auto-deploy on both services and verify the
  settings before any subsequent promotion. Keep PR environments disabled.
- For the running installation, record the service and deployment IDs, volume
  ID and mount, schema version, dataset and mode, collection/grant/record
  counts, and active tunnel identity and TLS checks. Record the runtime variable
  **names**, never their values. Verify a fresh encrypted backup and drill its
  restore into a disposable database with the independent read-only credential.
  Keep the pre-change deployment available for same-schema rollback. The first
  GitHub deployment must keep the running server's schema and protocol.
- Connect **the existing** `hub-server` to the private repository. Preserve
  the volume and its mount at `/data`, all runtime variables, and the existing
  private DNS name. Retain the current connector while verifying the new
  server. Check the deployment's Git SHA, volume identity, mode, schema and
  aggregate counts, the edge and origin TLS checks, authenticated founder sync,
  and a successful backup. A volume can require a short service restart.
- Once the server is verified, connect the existing `hub-tunnel` with its root
  at `/deploy/tunnel`. Reuse the connector token and origin CA. Verify both
  TLS hops and the tunnel's health after its restart. Leave Cloudflare DNS,
  routes, WAF, R2 policy, credentials, and reader-side enrollment in place.

### Deployment rollback

Rehearse each candidate and the previous production image on the same
disposable volume containing a synthetic enrollment and saved record. Check
schema and data before the newer image, after it, and after rolling back.
A source rollback can also restore old Railway variables. Confirm the backup
recipient, dataset and other deployment settings still refer to the current
environment before restoring a previous deployment.

For a same-schema failure, stop promotions and redeploy the previous known-good
GitHub SHA on the existing volume, or use Railway's retained successful
deployment after comparing settings. Keep the volume attached and verify
sync, mode, and backup after recovery. For SQLite v7 to v6, follow the
[offline rollback procedure](../deploy/ROLLBACK.md) after deployment approval.
For other incompatible migrations, fix forward or follow a separately reviewed
offline recovery plan. A database restore can lose writes since the snapshot
and cannot be used as a routine deployment rollback. Keep release commits and deployment receipts so recovery
does not depend on Railway's image retention or a workstation checkout.

In deployment details, verify the Git SHA, Dockerfiles, connector digest,
mounted volume and absence of public Railway listeners. A fresh managed volume
starts closed. An existing volume retains its control mode. Cloudflared logs
only fatal diagnostics because request errors can include raw URLs.

## Edge and first traffic

- Verify Universal SSL is active for this hostname and the endpoint
  negotiates TLS 1.2. Capture the served chain for firmware qualification.
  In December 2026 both the ECDSA and RSA chains ended in a Google Trust
  Services root cross-signed by GlobalSign Root CA. Cloudflare can change
  the issuing CA at renewal. Enable Certificate Transparency Monitoring for the
  zone and set its alert recipient. Hub routes need no JavaScript challenge
  or cache. Check Bot Fight Mode before putting it in the path and avoid
  changing protection for unrelated hostnames.
- Add one scoped Cloudflare WAF **Block** rule. Substitute the approved
  hostname. Use the request headers observed from the qualified reader.

  ```text
  (http.host eq "hub.example.com" and
    (http.request.method ne "POST" or
     not starts_with(http.request.uri.path, "/v1/") or
     not any(http.request.headers["content-type"][*] eq "application/cbor")))
  ```

- Scope the single Free rate-limiting rule to Hub. The Free plan accepted
  `http.host` with a path prefix in December 2026:

  ```text
  (http.host eq "hub.example.com" and
    starts_with(http.request.uri.path, "/v1/"))
  ```

  If the plan rejects the host field, use the path alone only after
  checking that `/v1/` is unused by the zone's other hostnames. Otherwise
  hold the rate rule for founder review. Use **IP**, **300 requests
  per 10 seconds**, **Block**, **10-second** mitigation. A burst of about
  360 requests from one IP should end in edge 429s that clear after the
  mitigation window. Verify ordinary
  two-reader passes on a shared IP fit. Observe edge 429s in Cloudflare
  Security Events. Keep Railway Hobby's own seven-day logs and restrict
  dashboard access. Cloudflare also processes edge traffic and retains
  its own analytics. Recheck actual retention before publishing copy.
  [Cloudflare limits by plan](https://developers.cloudflare.com/waf/rate-limiting-rules/)
- With the service fenced, place a disposable `dev-seed` database in
  `/data/synthetic/hub.sqlite` via the offline installation procedure in
  [Operations](HUB-OPERATIONS.md). Run `resume-sync` so only existing
  synthetic grants work. From outside Railway run the TLS and signed sync
  probes. Cloudflare rejects a client-supplied `CF-Connecting-IP` header at
  the edge with 403 (error 1000), so confirm that separately. Send bogus
  `X-Forwarded-For`, `True-Client-IP` and `X-Real-IP` headers,
  protected-field canaries in CBOR, headers, query and path, and an unknown
  route. Confirm the app reports the
  probe machine's public IP, classifies the request and omits the canary text. Confirm
  the WAF blocks disallowed paths, methods and media types. Exercise
  pause, suspend, redeploy and the encrypted backup drill with synthetic
  data. Verify the first backup was taken after the seed was installed.
  Time restore and verify the signed probe on the restored copy.
- Suspend sync before changing `HUB_DATASET` to `live` and redeploying.
  This starts a separate, empty database under the same volume and control
  directory. Check the closed mode and the empty target. No public
  enrollment route is enabled. Once CA-mode private setup is qualified,
  run these commands in a Railway SSH session as the founder.

  ```sh
  newt-hub control open /data/control
  cd "$(mktemp -d)"
  newt-hub add-a-newt --origin "$HUB_ORIGIN" \
    --cert /run/hub/cert.pem --key /run/hub/key.pem \
    --db /data/live/hub.sqlite --control-dir /data/control
  ```

  Transfer each 10-minute `newt-sync.txt` file directly to the intended
  reader via the private service instance's SSH transfer. Remove each file
  from the server and card after use. Use a fresh private directory for
  the second file once the first is redeemed. After both readers are paired
  run `newt-hub control pause-enrollment /data/control`. The founder's
  multi-day reader journey follows.

[Railway IaC](https://docs.railway.com/infrastructure-as-code) ·
[Railway usage limits](https://docs.railway.com/pricing/cost-control) ·
[Cloudflare Tunnel origin settings](https://developers.cloudflare.com/tunnel/reference/origin-parameters/) ·
[R2 lifecycle](https://developers.cloudflare.com/r2/buckets/object-lifecycles/)
