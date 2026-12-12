//! newt-hub-migrate: move a SQLite Hub database to PostgreSQL and back.
#![forbid(unsafe_code)]

use std::{
    collections::BTreeMap,
    env,
    ffi::OsString,
    io::{self, Write as _},
    path::Path,
    process::ExitCode,
    time::{SystemTime, UNIX_EPOCH},
};

use newt_hub_migrate::{Copy, copy, digest_postgres, digest_sqlite, preflight, reverse, verify};
use newt_hub_protocol::hub::{MAX_RECORDS, valid_origin};

const USAGE: &str = "\
usage: newt-hub-migrate COMMAND FLAGS
  preflight --sqlite PATH --control-dir DIR --origin ORIGIN [--max-records N]
  copy      --sqlite PATH --control-dir DIR --origin ORIGIN [--postgres-url-env VAR]
            [--manifest-out PATH] [--max-records N]
  verify    --sqlite PATH --control-dir DIR --origin ORIGIN [--postgres-url-env VAR]
            [--max-records N]
  digest    --sqlite PATH | --postgres-url-env VAR
  reverse   --sqlite-out PATH --origin ORIGIN [--postgres-url-env VAR]
            [--max-records N]

The PostgreSQL connection string is read from the environment variable that
--postgres-url-env names (default HUB_DATABASE_URL), never from the command
line, and is never printed. Every command prints a JSON digest manifest.";

/// The command's flags, each given at most once. Errors name only the
/// static flag names, never an argument: a misplaced one could be a secret.
struct Flags(BTreeMap<&'static str, String>);

impl Flags {
    fn parse(
        mut args: impl Iterator<Item = String>,
        allowed: &[&'static str],
    ) -> Result<Self, String> {
        let mut flags = BTreeMap::new();
        while let Some(arg) = args.next() {
            let &flag = allowed
                .iter()
                .find(|flag| **flag == arg)
                .ok_or("unknown flag")?;
            let value = args.next().ok_or(format!("{flag} needs a value"))?;
            if flags.insert(flag, value).is_some() {
                return Err(format!("{flag} is given twice"));
            }
        }
        Ok(Self(flags))
    }

    fn get(&self, flag: &str) -> Option<&str> {
        self.0.get(flag).map(String::as_str)
    }

    fn required(&self, flag: &str) -> Result<&str, String> {
        self.get(flag).ok_or(format!("{flag} is required"))
    }

    fn origin(&self) -> Result<&str, String> {
        let origin = self.required("--origin")?;
        valid_origin(origin)
            .then_some(origin)
            .ok_or("--origin needs https://HOST[:PORT]".into())
    }

    fn number<T: std::str::FromStr>(&self, flag: &str, default: T) -> Result<T, String> {
        self.get(flag).map_or(Ok(default), |value| {
            value.parse().map_err(|_| format!("{flag} needs a number"))
        })
    }

    /// The database named by the variable `--postgres-url-env` names.
    /// A given name is not repeated in errors: it could be a misplaced secret.
    fn database(&self) -> Result<postgres::Config, String> {
        let (name, shown) = match self.get("--postgres-url-env") {
            Some(name) => (name, "the variable --postgres-url-env names"),
            None => (newt_hub_server::DATABASE_URL, newt_hub_server::DATABASE_URL),
        };
        let value = env::var_os(name).ok_or(format!("{shown} is not set"))?;
        value
            .to_str()
            .and_then(|value| value.parse().ok())
            .ok_or(format!("{shown} is not a PostgreSQL connection string"))
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

fn run(
    mut args: impl Iterator<Item = String>,
) -> Result<Result<String, newt_hub_migrate::Error>, String> {
    let command = args.next().ok_or("a command is required")?;
    let parse = |allowed: &[&'static str]| Flags::parse(args, allowed);
    Ok(match command.as_str() {
        "preflight" => {
            let flags = parse(&["--sqlite", "--control-dir", "--origin", "--max-records"])?;
            preflight(
                Path::new(flags.required("--sqlite")?),
                Path::new(flags.required("--control-dir")?),
                flags.origin()?,
                now(),
                flags.number("--max-records", MAX_RECORDS)?,
            )
        }
        "copy" => {
            let flags = parse(&[
                "--sqlite",
                "--control-dir",
                "--origin",
                "--postgres-url-env",
                "--manifest-out",
                "--max-records",
            ])?;
            copy(&Copy {
                sqlite: Path::new(flags.required("--sqlite")?),
                control: Path::new(flags.required("--control-dir")?),
                database: &flags.database()?,
                origin: flags.origin()?,
                now: now(),
                max_records: flags.number("--max-records", MAX_RECORDS)?,
                manifest_out: flags.get("--manifest-out").map(Path::new),
            })
        }
        "verify" => {
            let flags = parse(&[
                "--sqlite",
                "--control-dir",
                "--origin",
                "--postgres-url-env",
                "--max-records",
            ])?;
            verify(
                Path::new(flags.required("--sqlite")?),
                Path::new(flags.required("--control-dir")?),
                &flags.database()?,
                flags.origin()?,
                now(),
                flags.number("--max-records", MAX_RECORDS)?,
            )
        }
        "digest" => {
            let flags = parse(&["--sqlite", "--postgres-url-env"])?;
            match (flags.get("--sqlite"), flags.get("--postgres-url-env")) {
                (Some(path), None) => digest_sqlite(Path::new(path)),
                (None, Some(_)) => digest_postgres(&flags.database()?),
                _ => return Err("digest needs --sqlite or --postgres-url-env".into()),
            }
        }
        "reverse" => {
            let flags = parse(&[
                "--sqlite-out",
                "--origin",
                "--postgres-url-env",
                "--max-records",
            ])?;
            reverse(
                &flags.database()?,
                Path::new(flags.required("--sqlite-out")?),
                flags.origin()?,
                now(),
                flags.number("--max-records", MAX_RECORDS)?,
            )
        }
        _ => return Err("unknown command".into()),
    })
}

/// Print `message` to stderr and exit with `code`, even if stderr is closed.
fn report(message: std::fmt::Arguments<'_>, code: ExitCode) -> ExitCode {
    let _ = writeln!(io::stderr(), "newt-hub-migrate: {message}");
    code
}

fn main() -> ExitCode {
    // Not `env::args`, whose panic on a non-UTF-8 argument would print it.
    let args = env::args_os()
        .skip(1)
        .map(OsString::into_string)
        .collect::<Result<Vec<_>, _>>();
    let outcome = match args {
        Ok(args) => run(args.into_iter()),
        Err(_) => Err("arguments must be UTF-8".into()),
    };
    match outcome {
        Ok(Ok(json)) => {
            let mut stdout = io::stdout();
            match stdout
                .write_all(json.as_bytes())
                .and_then(|()| stdout.flush())
            {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => report(
                    format_args!(
                        "the command completed, but printing its manifest failed: {error}"
                    ),
                    ExitCode::FAILURE,
                ),
            }
        }
        Ok(Err(error)) => report(format_args!("{error}"), ExitCode::FAILURE),
        Err(usage) => report(format_args!("{usage}\n{USAGE}"), ExitCode::from(2)),
    }
}
