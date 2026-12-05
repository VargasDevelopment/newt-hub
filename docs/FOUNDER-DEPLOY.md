# Founder deployment

The founder owns the first deployment and all account changes. Use a dedicated
Railway Hobby project and one environment containing only `hub-server` and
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
   Review shared-workspace impact before confirming.
2. In Cloudflare **R2 → Overview**, create a private **Standard** bucket
   named `newt-hub-backups`. Leave the development URL and custom domains
   disabled. In **Settings → Object Lifecycle Rules**, expire objects in
   `backups/` after **29 days** to allow for R2's usual cleanup delay within
   the **30-day** retention window. Verify actual expiry during the rollout.
   Create one **Object Read & Write** S3 token
   scoped to this bucket. Use a separately scoped **Object Read Only** token
   for drills. Leave the N2 backup bucket and token alone.
3. Generate an age X25519 identity on the founder's trusted machine with
   `age-keygen -o <private-identity-file>`. Keep it in the founder's
   password manager and in an independent recovery copy. Put only the
   corresponding `age-keygen -y <private-identity-file>` public recipient
   on Railway.
4. Issue an origin certificate from a dedicated private CA for
   `DNS:hub-origin.example.com`, with `serverAuth` EKU and a monitored
   expiry. This DNS name is only the verified TLS identity. It requires no
   DNS record. Keep the CA signing key offline. Put the leaf chain and
   leaf key on `hub-server`, and only the public CA PEM on `hub-tunnel`.
   Cloudflare's edge certificate is independent. For origin CA rotation,
   trust both roots in the connector before replacing the origin leaf, then
   remove the old root. Check both hops after rotation.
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
   `<tunnel-uuid>.cfargotunnel.com`, created by the published route. Leave
   private-network routes, Worker routes and header overrides off for this
   hostname.

## Railway configuration and first upload

Create two empty services, `hub-server` and `hub-tunnel`, in the dedicated
project. Enter these runtime variables in Railway before applying IaC so
`preserve()` can retain their values. Seal credentials. Keep values out
of build arguments, shell history and source files.

| Service | Variable | Value |
|---|---|---|
| hub-server | `HUB_ORIGIN` | `https://hub.example.com`, using the approved hostname |
| hub-server | `HUB_DATASET` | `synthetic` initially |
| hub-server | `HUB_TLS_CERT_PEM`, `HUB_TLS_KEY_PEM` | Origin leaf chain and key, multiline |
| hub-server | `HUB_BACKUP_RECIPIENT` | Offline identity's public age recipient |
| hub-server | `HUB_R2_ACCOUNT`, `HUB_R2_BUCKET` | Cloudflare account ID and `newt-hub-backups` |
| hub-server | `HUB_R2_ACCESS_KEY_ID`, `HUB_R2_SECRET_ACCESS_KEY` | Bucket-only S3 credentials |
| hub-tunnel | `TUNNEL_TOKEN`, `TUNNEL_ORIGIN_CA_PEM` | Connector token and public origin CA PEM |

In a disposable archive of the approved commit, use the current Railway CLI
and install the TypeScript IaC SDK with `npm install railway`. Link the CLI to
the dedicated project and environment. Review `railway config plan` before
`railway config apply`. The plan should manage the two existing services,
attach one new volume and supply the tunnel's private DNS reference. Confirm
the volume is in the server's region. Keep one replica per service and
disable app sleeping so daily copies run. Upload the clean archive via
Railway CLI. Keep source within the private checkout and Railway's builder.

```sh
railway up --service hub-server
railway up deploy/tunnel --path-as-root --service hub-tunnel
```

In the deployment details verify the Dockerfiles, connector digest, one
mounted volume and no public Railway listeners. The server starts closed
until a local command explicitly changes its mode. Cloudflared logs only
fatal diagnostics because its request errors can include raw URLs.

## Edge and first traffic

- Verify Universal SSL is active for this hostname and the endpoint
  negotiates TLS 1.2. Enable Certificate Transparency Monitoring for the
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

- The Free rate-limiting rule can match path but lacks host and method
  fields. Check the zone's other hostnames for matching paths first.
  Use `starts_with(http.request.uri.path, "/v1/")` only if that prefix is
  exclusive to Hub in the zone. Otherwise choose unambiguous Hub paths
  or hold the rate rule for founder review. Use **IP**, **300 requests
  per 10 seconds**, **Block**, **10-second** mitigation. Verify ordinary
  two-reader passes on a shared IP fit. Observe edge 429s in Cloudflare
  Security Events. Keep Railway Hobby's own seven-day logs and restrict
  dashboard access. Cloudflare also processes edge traffic and retains
  its own analytics. Recheck actual retention before publishing copy.
  [Cloudflare limits by plan](https://developers.cloudflare.com/waf/rate-limiting-rules/)
- With the service fenced, place a disposable `dev-seed` database in
  `/data/synthetic/hub.sqlite` via the offline installation procedure in
  [Operations](HUB-OPERATIONS.md). Run `resume-sync` so only existing
  synthetic grants work. From outside Railway run the TLS and signed sync
  probes. Send a bogus `CF-Connecting-IP` header, protected-field canaries
  in CBOR or headers and an unknown route. Confirm the app reports the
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
