#![forbid(unsafe_code)]

use std::process::ExitCode;

use newt_hub_server::{Config, Instance, LogDeviceKey};

fn panic_notice(info: &std::panic::PanicHookInfo<'_>) -> String {
    match info.location() {
        Some(at) => format!(
            "newt-hub: panic at {}:{}:{}",
            at.file(),
            at.line(),
            at.column()
        ),
        None => "newt-hub: panic".into(),
    }
}

fn install_panic_hook() {
    // Log only the panic location (never raw panic payloads) and abort so
    // start-hub.sh and Railway restart the service instead of serving 503s.
    std::panic::set_hook(Box::new(|info| {
        use std::io::Write;
        let _ = writeln!(std::io::stderr(), "{}", panic_notice(info));
        std::process::abort();
    }));
}

fn main() -> ExitCode {
    install_panic_hook();
    let mut args = std::env::args().skip(1).peekable();
    if matches!(args.peek().map(String::as_str), Some("--version" | "-V")) {
        println!("newt-hub {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    if args.peek().is_some_and(|arg| arg == "control") {
        args.next();
        return control(args);
    }
    if args.next_if(|arg| arg == "db-check").is_some() {
        return db_check(args);
    }
    let command = args.next_if(|arg| arg == "add-a-newt" || arg == "migrate");
    let database = match newt_hub_server::database_from_env() {
        Ok(database) => database,
        Err(message) => {
            eprintln!("newt-hub: {message}\n\n{}", newt_hub_server::USAGE);
            return ExitCode::from(2);
        }
    };
    if command.as_deref() == Some("migrate") {
        let (Some(origin), None) = (args.next(), args.next()) else {
            eprintln!("{}", newt_hub_server::USAGE);
            return ExitCode::from(2);
        };
        return match newt_hub_server::migrate(&database, &origin) {
            Ok(version) => {
                println!("Newt Hub database is at schema version {version}.");
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("newt-hub migrate: {error}");
                ExitCode::FAILURE
            }
        };
    }
    let mut config = match Config::from_args(args, database) {
        Ok(config) => config,
        Err(message) => {
            eprintln!("{message}\n\n{}", newt_hub_server::USAGE);
            return ExitCode::from(2);
        }
    };
    if command.is_some() {
        return match newt_hub_server::add_a_newt(&config, std::path::Path::new("newt-sync.txt")) {
            Ok(()) => {
                println!(
                    "Copy newt-sync.txt to /Newt/Sync/ on your Newt's card. Use it within 10 minutes."
                );
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("Add a Newt: {error}");
                ExitCode::FAILURE
            }
        };
    }
    if let Some(value) = std::env::var_os("HUB_LOG_DEVICE_KEY") {
        match LogDeviceKey::from_hex(value.to_str().unwrap_or_default()) {
            Ok(key) => config.log_device_key = Some(key),
            Err(message) => {
                eprintln!("newt-hub: {message}");
                return ExitCode::from(2);
            }
        }
    }
    if let Some(value) = std::env::var_os("HUB_ENROLLMENT_CAPACITY") {
        let parsed = value.to_str().and_then(|value| {
            (!value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()))
                .then(|| value.parse::<usize>().ok())
                .flatten()
        });
        let Some(capacity) = parsed else {
            eprintln!("newt-hub: HUB_ENROLLMENT_CAPACITY must be an unsigned integer");
            return ExitCode::from(2);
        };
        config.enrollment_capacity = Some(capacity);
    }
    let instance = match Instance::start(&config) {
        Ok(instance) => instance,
        Err(error) => {
            eprintln!("newt-hub: {error}");
            return ExitCode::FAILURE;
        }
    };
    eprintln!("newt-hub: serving on {}", instance.address());
    instance.wait();
    eprintln!("newt-hub: service loop stopped");
    ExitCode::FAILURE
}

fn db_check(mut args: impl Iterator<Item = String>) -> ExitCode {
    let origin = match (args.next().as_deref(), args.next(), args.next()) {
        (None, None, None) => std::env::var("HUB_ORIGIN").ok(),
        (Some("--origin"), origin, None) => origin,
        _ => None,
    };
    let Some(origin) = origin else {
        eprintln!("newt-hub db-check: set a canonical HTTPS origin with --origin or HUB_ORIGIN");
        return ExitCode::from(2);
    };
    let database = match newt_hub_server::database_from_env() {
        Ok(database) => database,
        Err(message) => {
            eprintln!("newt-hub db-check: {message}");
            return ExitCode::from(2);
        }
    };
    match newt_hub_server::db_check(&database, &origin) {
        Ok((version, latch)) => {
            println!("schema_version={version} restore_latch={latch}");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("newt-hub db-check: {error}");
            ExitCode::FAILURE
        }
    }
}

const CONTROL_USAGE: &str = "usage: newt-hub control COMMAND DIRECTORY
       newt-hub control retire COLLECTION DEVICE DIRECTORY [--expected-origin ORIGIN]
       newt-hub control retire-collection COLLECTION DIRECTORY [--expected-origin ORIGIN]
       newt-hub control purge-collection COLLECTION DIRECTORY --confirm-collection COLLECTION --expected-origin ORIGIN
The retire and purge commands open the database named by HUB_DATABASE_URL.";

fn expected_origin(args: &[String]) -> Option<(&[String], Option<&str>)> {
    match args.iter().position(|arg| arg == "--expected-origin") {
        Some(index) => {
            let [_, origin] = &args[index..] else {
                return None;
            };
            Some((&args[..index], Some(origin)))
        }
        None => Some((args, None)),
    }
}

fn control_usage() -> ExitCode {
    eprintln!("{CONTROL_USAGE}");
    ExitCode::from(2)
}

fn control(mut args: impl Iterator<Item = String>) -> ExitCode {
    let command = args.next();
    let operands: Vec<String> = args.collect();
    let Some((operands, origin)) = expected_origin(&operands) else {
        return control_usage();
    };
    let status = match (command.as_deref(), operands, origin) {
        (Some("retire"), [collection, device, directory], origin) => {
            newt_hub_server::database_from_env()
                .map_err(std::io::Error::other)
                .and_then(|database| {
                    newt_hub_server::retire(
                        directory.as_ref(),
                        &database,
                        collection,
                        device,
                        origin,
                    )
                })
        }
        (Some("retire-collection"), [collection, directory], origin) => {
            newt_hub_server::database_from_env()
                .map_err(std::io::Error::other)
                .and_then(|database| {
                    newt_hub_server::retire_collection(
                        directory.as_ref(),
                        &database,
                        collection,
                        origin,
                    )
                })
        }
        (Some("purge-collection"), [collection, directory, flag, confirm], Some(origin))
            if flag == "--confirm-collection" =>
        {
            newt_hub_server::database_from_env()
                .map_err(std::io::Error::other)
                .and_then(|database| {
                    newt_hub_server::purge_collection(
                        directory.as_ref(),
                        &database,
                        collection,
                        confirm,
                        origin,
                    )
                })
        }
        (Some("status"), [directory], None) => newt_hub_server::control_status(directory.as_ref())
            .map(|(mode, pairing_paused)| {
                let pairing = if pairing_paused { "paused" } else { "enabled" };
                eprintln!("pairing control: {pairing}");
                mode
            }),
        (Some(command), [directory], None)
            if !["retire", "retire-collection", "purge-collection"].contains(&command) =>
        {
            newt_hub_server::control(directory.as_ref(), command)
        }
        _ => return control_usage(),
    };
    match status {
        Ok(status) => {
            println!("{status}");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("newt-hub control: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{expected_origin, install_panic_hook};

    #[test]
    fn expected_origin_is_an_optional_trailing_flag_with_one_value() {
        let args = [
            "collection",
            "directory",
            "--expected-origin",
            "https://hub.example.com",
        ]
        .map(str::to_owned);
        assert_eq!(
            expected_origin(&args),
            Some((&args[..2], Some("https://hub.example.com")))
        );
        assert_eq!(expected_origin(&args[..2]), Some((&args[..2], None)));
        assert!(expected_origin(&args[..3]).is_none());
        let duplicate = args.iter().chain(&args[2..]).cloned().collect::<Vec<_>>();
        assert!(expected_origin(&duplicate).is_none());
    }

    #[test]
    #[ignore = "child process of production_panic_hook_aborts_and_omits_payload"]
    fn panic_hook_child() {
        install_panic_hook();
        panic!("sensitive-request-payload");
    }

    #[test]
    fn production_panic_hook_aborts_and_omits_payload() {
        let exe = std::env::current_exe().unwrap();
        let output = std::process::Command::new(exe)
            .args([
                "--ignored",
                "--exact",
                "tests::panic_hook_child",
                "--nocapture",
            ])
            .output()
            .unwrap();
        assert!(!output.status.success(), "hook must terminate nonzero");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("newt-hub: panic at "), "{stderr}");
        assert!(!stderr.contains("sensitive-request-payload"), "{stderr}");
    }
}
