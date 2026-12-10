use std::io;
use std::process::Command;

#[test]
fn version_flags_work_without_server_configuration() -> io::Result<()> {
    let expected = concat!("newt-hub ", env!("CARGO_PKG_VERSION"), "\n");
    for flag in ["--version", "-V"] {
        let output = Command::new(env!("CARGO_BIN_EXE_newt-hub"))
            .arg(flag)
            .env_clear()
            .output()?;
        assert_eq!(output.status.code(), Some(0), "{flag}");
        assert_eq!(output.stdout, expected.as_bytes(), "{flag}");
        assert!(output.stderr.is_empty(), "{flag}");
    }
    Ok(())
}
