use std::{
    fs::OpenOptions,
    io::{self, Write},
    os::unix::fs::OpenOptionsExt,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

use newt_hub_protocol::hub::{self, Hub};

use crate::{
    Config, SystemEntropy,
    pg::{self, Limits, PgStorage},
    serve,
};

/// Initialize an empty database for `origin` or migrate an older one to this
/// build's schema without serving it. With separate database roles, the
/// owning role runs this before the Hub's role serves. It takes the instance
/// lock, so it refuses while a Hub serves the database: that Hub would run
/// against a schema it doesn't know. Returns the schema version.
pub fn migrate(database: &postgres::Config, origin: &str) -> Result<i64, String> {
    if !hub::valid_origin(origin) {
        return Err("Use a canonical HTTPS origin.".into());
    }
    PgStorage::serve(database, origin, Limits::default())
        .map_err(|error| format!("database: {error}"))?;
    Ok(pg::SCHEMA_VERSION)
}

/// Validate a database for a drill and report the current schema and latch.
pub fn db_check(
    database: &postgres::Config,
    origin: &str,
) -> Result<(i64, pg::RestoreLatch), String> {
    if !hub::valid_origin(origin) {
        return Err("Use a canonical HTTPS origin.".into());
    }
    let latch = PgStorage::check(database, origin).map_err(|error| format!("database: {error}"))?;
    Ok((pg::SCHEMA_VERSION, latch))
}

/// Write the setup file on the Hub, independently of the network listener.
/// Its private access mode is set before any credential bytes are written.
pub fn add_a_newt(config: &Config, destination: &Path) -> Result<(), String> {
    crate::control::guarded(
        config.control_directory.as_deref(),
        crate::control::Access::Enroll,
        || write_invite(config, destination),
    )
    .ok_or_else(|| "Setup is paused.".to_string())?
}

fn write_invite(config: &Config, destination: &Path) -> Result<(), String> {
    if !hub::valid_origin(&config.origin) {
        return Err("Use a canonical HTTPS origin.".into());
    }
    // The official edge serves a managed certificate independently of the
    // private listener. Only this exact origin uses the CA setup profile.
    let pin = if config.origin == "https://hub.readnewt.com" {
        None
    } else {
        Some(serve::tls(config).map_err(|error| error.to_string())?.1)
    };
    // Beside a serving Hub, so never initialize or migrate.
    let (store, origin) = PgStorage::open_existing(&config.database, Limits::default())
        .map_err(|error| format!("database: {error}"))?;
    if origin != config.origin {
        return Err(format!("database: {}", pg::OpenError::Origin(origin)));
    }
    let mut hub =
        Hub::new(&config.origin, store, SystemEntropy).map_err(|_| "Could not open Hub setup.")?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "Check the Hub clock.")?
        .as_secs();
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(destination)
        .map_err(|error| error.to_string())?;
    let mut token = [0; 32];
    let result = hub
        .new_invite(&mut token, now)
        .map_err(|error| match error {
            hub::Error::Refused => {
                "There is an enrollment in progress or this Hub has multiple collections.".into()
            }
            _ => "Could not issue a setup file.".into(),
        })
        .and_then(|first| {
            let purpose = if first { "first" } else { "join" };
            writeln!(file, "newt-sync 1\n{purpose}\n{}", config.origin)
                .and_then(|()| match pin {
                    Some(pin) => hex_line(&mut file, &pin),
                    None => writeln!(file, "ca"),
                })
                .and_then(|()| hex_line(&mut file, &token))
                .and_then(|()| file.sync_all())
                .map_err(|error| error.to_string())
        });
    if result.is_err() {
        drop(file);
        std::fs::remove_file(destination).map_err(|error| error.to_string())?;
    }
    result
}

fn hex_line(output: &mut impl Write, bytes: &[u8]) -> io::Result<()> {
    for byte in bytes {
        write!(output, "{byte:02x}")?;
    }
    writeln!(output)
}
