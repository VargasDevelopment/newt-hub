//! Run a backup client without putting its connection string in argv.
#![forbid(unsafe_code)]

use std::{
    env,
    ffi::OsStr,
    os::unix::{ffi::OsStrExt, process::CommandExt},
    process::{Command, ExitCode},
};

use postgres::config::{Host, SslMode};

fn client() -> Option<Command> {
    let mut args = env::args_os().skip(1);
    let tool = args.next()?;
    let url = env::var("HUB_BACKUP_DATABASE_URL").ok()?;
    let config: postgres::Config = url.parse().ok()?;

    // Every step of a drill must reach the same PostgreSQL cluster.
    let host = match config.get_hosts() {
        [Host::Tcp(host)] => OsStr::new(host),
        [Host::Unix(path)] => path.as_os_str(),
        _ => return None,
    };
    if host.as_bytes().contains(&b',') {
        return None;
    }
    let port = match config.get_ports() {
        [] => 5432,
        [port] => *port,
        _ => return None,
    };
    if !config.get_hostaddrs().is_empty()
        || !matches!(config.get_ssl_mode(), SslMode::Disable | SslMode::Prefer)
    {
        return None;
    }
    let user = config.get_user()?;
    let dbname = config.get_dbname()?;

    if tool == "db-check" {
        let target = args.next()?;
        let target = target.to_str()?;
        if args.next().is_some()
            || target.is_empty()
            || !target
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return None;
        }
        let url = if url.starts_with("postgres://") || url.starts_with("postgresql://") {
            let separator = match url.split_once('?') {
                None => "?",
                Some((_, query)) if query.is_empty() || query.ends_with('&') => "",
                Some(_) => "&",
            };
            format!("{url}{separator}dbname={target}")
        } else {
            format!("{url} dbname={target}")
        };
        let mut command = Command::new("newt-hub");
        command
            .arg("db-check")
            .env_clear()
            .env("PATH", env::var_os("PATH")?)
            .env("HUB_DATABASE_URL", url)
            .env("HUB_ORIGIN", env::var_os("HUB_ORIGIN")?);
        return Some(command);
    }

    if !matches!(tool.to_str()?, "psql" | "pg_dump" | "createdb" | "dropdb") {
        return None;
    }
    let mut command = Command::new(tool);
    command
        .env_clear()
        .args(args)
        .env("PATH", env::var_os("PATH")?)
        .env("PGHOST", host)
        .env("PGPORT", port.to_string())
        .env("PGUSER", user)
        .env("PGDATABASE", dbname)
        .env(
            "PGPASSWORD",
            OsStr::from_bytes(config.get_password().unwrap_or_default()),
        )
        .env("PGPASSFILE", "/dev/null")
        .env("PGSSLMODE", "disable")
        .env("PGCONNECT_TIMEOUT", "3")
        .env(
            "PGOPTIONS",
            "-c synchronous_commit=on -c default_transaction_read_only=off",
        )
        .env("LC_ALL", "C");
    Some(command)
}

fn main() -> ExitCode {
    if let Some(mut command) = client() {
        let _ = command.exec();
        eprintln!("backup-pg: could not start the client");
    } else {
        eprintln!("backup-pg: invalid backup connection or client command");
    }
    ExitCode::FAILURE
}
