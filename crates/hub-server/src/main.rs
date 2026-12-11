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
        let Some(command) = args.next() else {
            eprintln!(
                "usage: newt-hub control COMMAND DIRECTORY\n       \
                 newt-hub control retire COLLECTION DEVICE DATABASE DIRECTORY\n       \
                 newt-hub control retire-collection COLLECTION DATABASE DIRECTORY"
            );
            return ExitCode::from(2);
        };
        if command == "retire" {
            let (Some(collection), Some(device), Some(database), Some(directory), None) = (
                args.next(),
                args.next(),
                args.next(),
                args.next(),
                args.next(),
            ) else {
                eprintln!("usage: newt-hub control retire COLLECTION DEVICE DATABASE DIRECTORY");
                return ExitCode::from(2);
            };
            return match newt_hub_server::retire(
                directory.as_ref(),
                database.as_ref(),
                &collection,
                &device,
            ) {
                Ok(status) => {
                    println!("{status}");
                    ExitCode::SUCCESS
                }
                Err(error) => {
                    eprintln!("newt-hub control: {error}");
                    ExitCode::FAILURE
                }
            };
        }
        if command == "retire-collection" {
            let (Some(collection), Some(database), Some(directory), None) =
                (args.next(), args.next(), args.next(), args.next())
            else {
                eprintln!(
                    "usage: newt-hub control retire-collection COLLECTION DATABASE DIRECTORY"
                );
                return ExitCode::from(2);
            };
            return match newt_hub_server::retire_collection(
                directory.as_ref(),
                database.as_ref(),
                &collection,
            ) {
                Ok(status) => {
                    println!("{status}");
                    ExitCode::SUCCESS
                }
                Err(error) => {
                    eprintln!("newt-hub control: {error}");
                    ExitCode::FAILURE
                }
            };
        }
        let (Some(directory), None) = (args.next(), args.next()) else {
            eprintln!("usage: newt-hub control COMMAND DIRECTORY");
            return ExitCode::from(2);
        };
        let status = if command == "status" {
            newt_hub_server::control_status(directory.as_ref()).map(|(mode, pairing_paused)| {
                let pairing = if pairing_paused { "paused" } else { "enabled" };
                eprintln!("pairing control: {pairing}");
                mode
            })
        } else {
            newt_hub_server::control(directory.as_ref(), &command)
        };
        return match status {
            Ok(status) => {
                println!("{status}");
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("newt-hub control: {error}");
                ExitCode::FAILURE
            }
        };
    }
    if args.peek().is_some_and(|arg| arg == "downgrade-v6") {
        args.next();
        let (Some(database), None) = (args.next(), args.next()) else {
            eprintln!("usage: newt-hub downgrade-v6 DATABASE");
            return ExitCode::from(2);
        };
        return match newt_hub_server::sqlite::downgrade_v6(database.as_ref()) {
            Ok(()) => {
                println!("Newt Hub database downgraded to schema v6.");
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("newt-hub downgrade-v6: {error}");
                ExitCode::FAILURE
            }
        };
    }
    let add = args.peek().is_some_and(|arg| arg == "add-a-newt");
    if add {
        args.next();
    }
    let mut config = match Config::from_args(args) {
        Ok(config) => config,
        Err(message) => {
            eprintln!("{message}\n\n{}", newt_hub_server::USAGE);
            return ExitCode::from(2);
        }
    };
    if add {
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

#[cfg(test)]
mod tests {
    use super::install_panic_hook;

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
