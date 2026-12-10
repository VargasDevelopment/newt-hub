import { defineRailway, github, preserve, project, service, volume } from "railway/iac";

export default defineRailway((ctx) => {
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
      HUB_TUNNEL_HOST: tunnel.env.RAILWAY_PRIVATE_DOMAIN,
      HUB_ORIGIN: preserve(),
      HUB_DATASET: preserve(),
      HUB_LOG_DEVICE_KEY: preserve(),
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
