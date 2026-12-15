import { defineRailway, github, preserve, project, service, volume } from "railway/iac";

export default defineRailway((ctx) => {
  if (!ctx.projectName) throw new Error("Railway project name is required");

  // An omitted region plans a destructive reset on existing volumes.
  const region = "us-east4-eqdc4a";
  const data = volume("hub-data", { sizeMB: 1024, region });
  const pg = volume("hub-pg", { sizeMB: 1024, region });

  // github() defaults to main. Leave promotion to the operator on all four services.
  const source = github("VargasDevelopment/newt-hub", { branch: null, checkSuites: null });
  const tunnel = service("hub-tunnel", {
    replicas: 1,
    source: { ...source, rootDirectory: "/deploy/tunnel" },
    build: { builder: "RAILPACK", watchPatterns: ["/deploy/tunnel/**"] },
    deploy: { sleepApplication: false },
    env: {
      TUNNEL_TOKEN: preserve(),
      TUNNEL_ORIGIN_CA_PEM: preserve(),
      TUNNEL_POST_QUANTUM: preserve(),
    },
  });

  // Railway passes HUB_IMAGE_STAGE to the Dockerfile as a build argument:
  // "runtime", or "cutover" (runtime plus newt-hub-migrate) from Decision P
  // until its reverse-copy window closes.
  const hub = service("hub-server", {
    replicas: 1,
    source,
    build: { builder: "RAILPACK", dockerfilePath: "Dockerfile" },
    deploy: {
      sleepApplication: false,
      requiredMountPath: "/data",
      restartPolicyType: "ALWAYS",
    },
    env: {
      HUB_IMAGE_STAGE: "cutover",
      HUB_TUNNEL_HOST: tunnel.env.RAILWAY_PRIVATE_DOMAIN,
      HUB_ORIGIN: preserve(),
      HUB_DATASET: preserve(),
      HUB_LOG_DEVICE_KEY: preserve(),
      HUB_TLS_CERT_PEM: preserve(),
      HUB_TLS_KEY_PEM: preserve(),
      HUB_DATABASE_URL: preserve(),
    },
  });
  // The SDK drops backupSchedules from volumeMounts. Set it on each attachment.
  hub.volumeAttachments = {
    [data.name]: { volume: data.address, mountPath: "/data", backupSchedules: [] },
  };

  const db = service("hub-db", {
    replicas: 1,
    source: { ...source, rootDirectory: "/deploy/db" },
    build: { builder: "RAILPACK", watchPatterns: ["/deploy/db/**"] },
    deploy: {
      sleepApplication: false,
      requiredMountPath: "/var/lib/postgresql/data",
      restartPolicyType: "ALWAYS",
    },
    // The SDK reads custom domains and TCP proxies from top-level options.
    networking: { serviceDomains: {} },
    domains: [],
    tcp: [],
    env: {
      POSTGRES_PASSWORD: preserve(),
      HUB_OWNER_PASSWORD: preserve(),
      HUB_APP_PASSWORD: preserve(),
      HUB_BACKUP_PASSWORD: preserve(),
    },
  });
  db.volumeAttachments = {
    [pg.name]: { volume: pg.address, mountPath: "/var/lib/postgresql/data", backupSchedules: [] },
  };

  const backup = service("hub-backup", {
    replicas: 1,
    source,
    build: { builder: "DOCKERFILE", dockerfilePath: "Dockerfile" },
    deploy: { sleepApplication: false, restartPolicyType: "ALWAYS" },
    networking: { serviceDomains: {} },
    domains: [],
    tcp: [],
    env: {
      HUB_IMAGE_STAGE: "backup",
      HUB_BACKUP_DATABASE_URL: preserve(),
      HUB_BACKUP_RECIPIENT: preserve(),
      HUB_BACKUP_TARGET: "s3",
      HUB_DATASET: preserve(),
      HUB_ORIGIN: preserve(),
      HUB_R2_ACCOUNT: preserve(),
      HUB_R2_BUCKET: preserve(),
      HUB_R2_ACCESS_KEY_ID: preserve(),
      HUB_R2_SECRET_ACCESS_KEY: preserve(),
    },
  });
  return project(ctx.projectName, { resources: [hub, tunnel, db, backup, data, pg] });
});
