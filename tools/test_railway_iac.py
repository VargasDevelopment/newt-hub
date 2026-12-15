#!/usr/bin/env python3
"""Guard the staged Railway service boundaries without Railway access."""

from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
PRIVATE = """    networking: { serviceDomains: {} },
    domains: [],
    tcp: [],"""
PG_IMAGE = r"postgres:17\.11-bookworm@sha256:[a-f0-9]{64}"
# The server builds the runtime image, or for Decision P the cutover image:
# the same image plus newt-hub-migrate. Never another Dockerfile stage.
SERVER_STAGE = r'^      HUB_IMAGE_STAGE: "(?:runtime|cutover)",$'
SERVICE_ENV = {
    "hub-server": {
        "HUB_IMAGE_STAGE", "HUB_TUNNEL_HOST", "HUB_ORIGIN", "HUB_DATASET", "HUB_LOG_DEVICE_KEY",
        "HUB_TLS_CERT_PEM", "HUB_TLS_KEY_PEM", "HUB_DATABASE_URL",
    },
    "hub-db": {"POSTGRES_PASSWORD", "HUB_OWNER_PASSWORD", "HUB_APP_PASSWORD", "HUB_BACKUP_PASSWORD"},
    "hub-backup": {
        "HUB_IMAGE_STAGE", "HUB_BACKUP_DATABASE_URL", "HUB_BACKUP_RECIPIENT", "HUB_BACKUP_TARGET",
        "HUB_DATASET", "HUB_ORIGIN", "HUB_R2_ACCOUNT", "HUB_R2_BUCKET", "HUB_R2_ACCESS_KEY_ID",
        "HUB_R2_SECRET_ACCESS_KEY",
    },
    "hub-tunnel": {"TUNNEL_TOKEN", "TUNNEL_ORIGIN_CA_PEM", "TUNNEL_POST_QUANTUM"},
}


def service_body(config: str, name: str) -> str:
    match = re.search(rf'^  const \w+ = service\("{name}", \{{\n(.*?)^  \}}\);$', config, re.M | re.S)
    return match[1] if match else ""


def env_names(body: str) -> set[str]:
    block = re.search(r'^    env: \{\n(.*?)^    \},$', body, re.M | re.S)
    if not block:
        return set()
    lines = block[1].splitlines()
    names = re.findall(r'^      ([A-Z_0-9]+): .+,$', block[1], re.M)
    # Keep variable declarations explicit so spreads cannot bypass the guard.
    return set(names) if len(set(names)) == len(lines) else set()


def has_mount(config: str, body: str, service: str, volume: str, path: str) -> bool:
    # The SDK ignores schedules on volumeMounts, so guard the emitted attachment.
    attachment = f"""  {service}.volumeAttachments = {{
    [{volume}.name]: {{ volume: {volume}.address, mountPath: "{path}", backupSchedules: [] }},
  }};"""
    return f'      requiredMountPath: "{path}",' in body.splitlines() and attachment in config


def violations(config: str, dockerfile: str, db_dockerfile: str, compose: str) -> list[str]:
    services = {name: service_body(config, name) for name in SERVICE_ENV}
    hub, db, backup, tunnel = (services[name] for name in ("hub-server", "hub-db", "hub-backup", "hub-tunnel"))
    lines = config.splitlines()
    checks = {
        "manual promotion": (
            '  const source = github("VargasDevelopment/newt-hub", { branch: null, checkSuites: null });' in lines
            and '    source,' in hub.splitlines() and '    source,' in backup.splitlines()
            and '    source: { ...source, rootDirectory: "/deploy/db" },' in db.splitlines()
            and '    source: { ...source, rootDirectory: "/deploy/tunnel" },' in tunnel.splitlines()
        ),
        "service builders": (
            '    build: { builder: "RAILPACK", watchPatterns: ["/deploy/tunnel/**"] },' in tunnel.splitlines()
            and '    build: { builder: "RAILPACK", watchPatterns: ["/deploy/db/**"] },' in db.splitlines()
            and '    build: { builder: "RAILPACK", dockerfilePath: "Dockerfile" },' in hub.splitlines()
            and '    build: { builder: "DOCKERFILE", dockerfilePath: "Dockerfile" },' in backup.splitlines()
        ),
        "project resources": (
            '  return project(ctx.projectName, { resources: [hub, tunnel, db, backup, data, pg] });' in lines
        ),
        "volume regions": (
            '  const region = "us-east4-eqdc4a";' in lines
            and '  const data = volume("hub-data", { sizeMB: 1024, region });' in lines
            and '  const pg = volume("hub-pg", { sizeMB: 1024, region });' in lines
        ),
        "Hub database and control volume": (
            'HUB_DATABASE_URL: preserve()' in hub and has_mount(config, hub, "hub", "data", "/data")
        ),
        **{f"service variables for {name}": env_names(body) == SERVICE_ENV[name] for name, body in services.items()},
        "DB and backup private networking": all(
            PRIVATE in body and not re.search(r'\b(?:networking|domains|tcp|tcpProxies):', body.replace(PRIVATE, ""))
            for body in (db, backup)
        ),
        "DB volume and schedules": has_mount(config, db, "db", "pg", "/var/lib/postgresql/data"),
        "PGDATA subdirectory": bool(re.search(r'^ENV PGDATA=/var/lib/postgresql/data/pgdata\s', db_dockerfile, re.M)),
        "PostgreSQL image parity": (
            (images := re.findall(rf"^FROM ({PG_IMAGE})\s", db_dockerfile, re.M))
            and images == re.findall(rf"^FROM ({PG_IMAGE}) AS postgres-base$", dockerfile, re.M)
            and images == re.findall(rf"^    image: ({PG_IMAGE})$", compose, re.M)
        ),
        "server image stage": (
            bool(re.search(SERVER_STAGE, hub, re.M)) and bool(re.search(r"^FROM runtime AS cutover$", dockerfile, re.M))
        ),
        "backup stage": (
            'HUB_IMAGE_STAGE: "backup"' in backup and 'HUB_BACKUP_TARGET: "s3"' in backup
            and 'ARG HUB_IMAGE_STAGE=runtime\n' in dockerfile and dockerfile.endswith('FROM ${HUB_IMAGE_STAGE}\n')
        ),
    }
    return [description for description, passed in checks.items() if not passed]


class RailwayIaC(unittest.TestCase):
    def setUp(self):
        self.config, *self.inputs = (
            (ROOT / file).read_text()
            for file in (".railway/railway.ts", "Dockerfile", "deploy/db/Dockerfile", "compose.yaml")
        )

    def test_plan_drift_controls(self):
        for name in ("hub-data", "hub-pg"):
            declaration = f'volume("{name}", {{ sizeMB: 1024, region }})'
            for region in ("", ", region: null"):
                with self.subTest(volume=name, region=region):
                    drifted = self.config.replace(declaration, declaration.replace(", region", region))
                    self.assertEqual(violations(drifted, *self.inputs), ["volume regions"])

        for original, replacement, expected in (
            ("us-east4-eqdc4a", "another-region", "volume regions"),
            ("data, pg]", "data]", "project resources"),
            ("branch: null, ", "", "manual promotion"),
            ("branch: null", 'branch: "production"', "manual promotion"),
            (", checkSuites: null", "", "manual promotion"),
            ("checkSuites: null", "checkSuites: true", "manual promotion"),
        ):
            with self.subTest(original=original, replacement=replacement):
                drifted = self.config.replace(original, replacement, 1)
                self.assertEqual(violations(drifted, *self.inputs), [expected])

    def test_service_drift_controls(self):
        for name in SERVICE_ENV:
            body = service_body(self.config, name)
            builder, other = ("DOCKERFILE", "RAILPACK") if name == "hub-backup" else ("RAILPACK", "DOCKERFILE")
            changes = [(builder, other, "service builders")]
            if name in ("hub-db", "hub-tunnel"):
                changes.extend([
                    ("...source,", '...source, branch: "production",', "manual promotion"),
                    (f', rootDirectory: "/deploy/{name.removeprefix("hub-")}"', "", "manual promotion"),
                ])
            else:
                changes.append(("source,", 'source: { ...source, branch: "production" },', "manual promotion"))
            if name in ("hub-db", "hub-backup"):
                changes.extend([
                    ("domains: []", 'domains: ["hub.example.com"]', "DB and backup private networking"),
                    ("tcp: []", "tcp: [5432]", "DB and backup private networking"),
                ])
            for original, replacement, expected in changes:
                with self.subTest(service=name, field=original):
                    drifted = self.config.replace(body, body.replace(original, replacement, 1))
                    self.assertEqual(violations(drifted, *self.inputs), [expected])

    def test_mount_drift_controls(self):
        for path, expected in (
            ("/data", "Hub database and control volume"),
            ("/var/lib/postgresql/data", "DB volume and schedules"),
        ):
            for original, replacement in (
                (f'requiredMountPath: "{path}",', ""),
                (f'mountPath: "{path}", backupSchedules: []', f'mountPath: "{path}", backupSchedules: ["DAILY"]'),
            ):
                with self.subTest(mount=path, field=original):
                    drifted = self.config.replace(original, replacement)
                    self.assertEqual(violations(drifted, *self.inputs), [expected])

    def test_staged_configuration_and_controls(self):
        config = self.config
        dockerfile, db_dockerfile, compose = self.inputs
        self.assertEqual(violations(config, *self.inputs), [])

        for service, anchor, variable in (
            ("hub-server", "HUB_DATABASE_URL: preserve(),", "HUB_R2_SECRET_ACCESS_KEY"),
            ("hub-server", "HUB_DATABASE_URL: preserve(),", "HUB_BACKUP_RECIPIENT"),
            ("hub-backup", "HUB_BACKUP_DATABASE_URL: preserve(),", "HUB_OWNER_PASSWORD"),
            ("hub-backup", "HUB_BACKUP_DATABASE_URL: preserve(),", "HUB_TLS_KEY_PEM"),
        ):
            with self.subTest(leaked_variable=variable):
                leaked = config.replace(anchor, f"{anchor}\n      {variable}: preserve(),")
                self.assertEqual(violations(leaked, dockerfile, db_dockerfile, compose), [f"service variables for {service}"])
        # Whichever allowed stage is checked in, try each declaration in its place.
        selected = re.search(SERVER_STAGE, service_body(config, "hub-server"), re.M)[0].strip()
        for stage, expected in (
            ('"runtime"', []), ('"cutover"', []), ('"backup"', ["server image stage"]),
            ('"verify"', ["server image stage"]), ('"build"', ["server image stage"]),
            ('"Cutover"', ["server image stage"]), ("preserve()", ["server image stage"]),
        ):
            with self.subTest(server_stage=stage):
                drifted = config.replace(selected, f"HUB_IMAGE_STAGE: {stage},")
                self.assertEqual(violations(drifted, dockerfile, db_dockerfile, compose), expected)
        self.assertEqual(
            violations(config.replace(f"\n      {selected}", ""), dockerfile, db_dockerfile, compose),
            ["service variables for hub-server", "server image stage"],
        )
        rebased = dockerfile.replace("FROM runtime AS cutover\n", "FROM backup AS cutover\n")
        self.assertEqual(violations(config, rebased, db_dockerfile, compose), ["server image stage"])
        drifted = re.sub(PG_IMAGE, "postgres:17.11-bookworm@sha256:" + "0" * 64, db_dockerfile)
        self.assertEqual(violations(config, dockerfile, drifted, compose), ["PostgreSQL image parity"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
