//! `cl-node`: see [`cl_node::cli::USAGE`].

use std::process::ExitCode;

use cl_node::cli::{parse, write_units, Command, USAGE};
use cl_node::units::generate;

fn main() -> ExitCode {
    // The message, and the exit status for it.
    let result: Result<(), (String, u8)> = match parse(std::env::args_os().skip(1)) {
        Ok(Command::Help) => {
            println!("{USAGE}");
            Ok(())
        }
        Ok(Command::Units { out, config }) => {
            write_units(&out, &generate(&config)).map_err(|e| (e.to_string(), 1))
        }
        #[cfg(target_os = "linux")]
        Ok(Command::Launch(launch)) => {
            cl_node::launch::run(&launch).map_err(|e| (e.message, e.code))
        }
        #[cfg(not(target_os = "linux"))]
        Ok(Command::Launch(_)) => Err(("launch runs on Linux only".into(), 1)),
        Ok(Command::WaitReady { pid, health }) => {
            cl_node::ready::wait_ready(pid, &health).map_err(|e| (e, 1))
        }
        Err(e) => {
            eprintln!("cl-node: {e}\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err((e, status)) => {
            eprintln!("cl-node: {e}");
            ExitCode::from(status)
        }
    }
}
