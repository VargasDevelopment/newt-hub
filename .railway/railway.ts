import { defineRailway, preserve, project, service, volume } from "railway/iac";

export default defineRailway((ctx) => {
  const tunnel = service("hub-tunnel", {
    replicas: 1,
    build: { builder: "DOCKERFILE" },
    deploy: { sleepApplication: false },
    env: { TUNNEL_TOKEN: preserve(), TUNNEL_ORIGIN_CA_PEM: preserve() },
  });
  const data = volume("hub-data", { sizeMB: 1024 });
  const hub = service("hub-server", {
    replicas: 1,
    build: { builder: "DOCKERFILE" },
    deploy: {
      sleepApplication: false,
      requiredMountPath: "/data",
      restartPolicyType: "ALWAYS",
    },
    volumeMounts: { "/data": data },
    env: {
      HUB_TUNNEL_HOST: tunnel.env.RAILWAY_PRIVATE_DOMAIN,
      HUB_ORIGIN: preserve(),
      HUB_DATASET: preserve(),
      HUB_TLS_CERT_PEM: preserve(),
      HUB_TLS_KEY_PEM: preserve(),
      HUB_BACKUP_RECIPIENT: preserve(),
      HUB_R2_ACCOUNT: preserve(),
      HUB_R2_BUCKET: preserve(),
      HUB_R2_ACCESS_KEY_ID: preserve(),
      HUB_R2_SECRET_ACCESS_KEY: preserve(),
    },
  });
  return project(ctx.projectName, { resources: [hub, tunnel, data] });
});
