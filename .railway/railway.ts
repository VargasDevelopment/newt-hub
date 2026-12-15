import { defineRailway, github, preserve, project, service, volume } from "railway/iac";

export default defineRailway((ctx) => {
  if (!ctx.projectName) throw new Error("Railway project name is required");
  const repository = "VargasDevelopment/newt-hub";
  const source = {
    branch: "production",
    checkSuites: true,
  };
  const tunnel = service("hub-tunnel", {
    replicas: 1,
    source: github(repository, { ...source, rootDirectory: "/deploy/tunnel" }),
    build: { builder: "DOCKERFILE", watchPatterns: ["/deploy/tunnel/**"] },
    deploy: { sleepApplication: false },
    env: {
      TUNNEL_TOKEN: preserve(),
      TUNNEL_ORIGIN_CA_PEM: preserve(),
      TUNNEL_POST_QUANTUM: preserve(),
    },
  });
  const data = volume("hub-data", { sizeMB: 1024 });
  // Railway passes HUB_IMAGE_STAGE to the Dockerfile as a build argument:
  // "runtime", or "cutover" (runtime plus newt-hub-migrate) from Decision P
  // until its reverse-copy window closes.
  const hub = service("hub-server", {
    replicas: 1,
    source: github(repository, source),
    build: { builder: "DOCKERFILE", dockerfilePath: "Dockerfile" },
    deploy: {
      sleepApplication: false,
      requiredMountPath: "/data",
      restartPolicyType: "ALWAYS",
    },
    volumeMounts: { "/data": data },
    env: {
      HUB_IMAGE_STAGE: "runtime",
      HUB_TUNNEL_HOST: tunnel.env.RAILWAY_PRIVATE_DOMAIN,
      HUB_ORIGIN: preserve(),
      HUB_DATASET: preserve(),
      HUB_LOG_DEVICE_KEY: preserve(),
      HUB_TLS_CERT_PEM: preserve(),
      HUB_TLS_KEY_PEM: preserve(),
      HUB_DATABASE_URL: preserve(),
    },
  });
  const pg = volume("hub-pg", { sizeMB: 1024 });
  const db = service("hub-db", {
    replicas: 1,
    source: github(repository, { ...source, rootDirectory: "/deploy/db" }),
    build: { builder: "DOCKERFILE", watchPatterns: ["/deploy/db/**"] },
    deploy: {
      sleepApplication: false,
      requiredMountPath: "/var/lib/postgresql/data",
      restartPolicyType: "ALWAYS",
    },
    networking: { serviceDomains: {}, customDomains: {}, tcpProxies: {} },
    volumeMounts: { "/var/lib/postgresql/data": { ...pg, backupSchedules: [] } },
    env: {
      POSTGRES_PASSWORD: preserve(),
      HUB_OWNER_PASSWORD: preserve(),
      HUB_APP_PASSWORD: preserve(),
      HUB_BACKUP_PASSWORD: preserve(),
    },
  });
  const backup = service("hub-backup", {
    replicas: 1,
    source: github(repository, source),
    build: { builder: "DOCKERFILE", dockerfilePath: "Dockerfile" },
    deploy: { sleepApplication: false, restartPolicyType: "ALWAYS" },
    networking: { serviceDomains: {}, customDomains: {}, tcpProxies: {} },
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
