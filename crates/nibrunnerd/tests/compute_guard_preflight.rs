use std::path::Path;
use std::process::Command;

#[test]
fn preflight_requires_a_configured_and_healthy_helper() -> std::io::Result<()> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deploy/config.example.toml");
    for (helper, expected) in [
        (None, false),
        (Some("/bin/false"), false),
        (Some("/bin/true"), true),
    ] {
        let mut candidate = Command::new(env!("CARGO_BIN_EXE_nibrunnerd"));
        candidate
            .arg("check-compute-guard")
            .env("NIBRUNNER_CONFIG", &path)
            .env_remove("NIBRUNNER_COMPUTE_GUARD");
        if let Some(path) = helper {
            candidate.env("NIBRUNNER_COMPUTE_GUARD", path);
        }
        let result = candidate.output()?;
        assert_eq!(
            result.status.success(),
            expected,
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
    }
    Ok(())
}
