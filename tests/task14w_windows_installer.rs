//! Real Windows filesystem semantics; no installed Endpoint or user configuration.
#[cfg(windows)]
#[test]
fn verified_local_installer_preserves_old_files_and_rolls_back() {
    let temp = tempfile::tempdir().unwrap();
    let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/windows_managed_installer.ps1");
    let output = std::process::Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-File"])
        .arg(script)
        .arg("-FixtureRoot")
        .arg(temp.path())
        .output()
        .unwrap();
    // Fixtures are synthetic, but retain only fixed result lines in evidence.
    assert!(output.status.success(), "native installer fixture failed");
    assert!(
        String::from_utf8_lossy(&output.stdout)
            .contains("windows_managed_filesystem_tests_passed=10")
    );
}
