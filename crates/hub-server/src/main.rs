use std::process::ExitCode;

use newt_hub_server::{Config, Instance};

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1).peekable();
    let add = args.peek().is_some_and(|arg| arg == "add-a-newt");
    if add {
        args.next();
    }
    let config = match Config::from_args(args) {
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
    let instance = match Instance::start(&config) {
        Ok(instance) => instance,
        Err(error) => {
            eprintln!("newt-hub: {error}");
            return ExitCode::FAILURE;
        }
    };
    eprintln!(
        "newt-hub: serving {} on {}",
        config.origin,
        instance.address()
    );
    instance.wait();
    eprintln!("newt-hub: the accept loop stopped");
    ExitCode::FAILURE
}
