use std::process::ExitCode;

use newt_hub_server::{Config, Instance};

fn main() -> ExitCode {
    let config = match Config::from_args(std::env::args().skip(1)) {
        Ok(config) => config,
        Err(message) => {
            eprintln!("{message}\n\n{}", newt_hub_server::USAGE);
            return ExitCode::from(2);
        }
    };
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
