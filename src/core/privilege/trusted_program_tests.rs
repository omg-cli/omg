use super::*;
#[test]
fn lookup_ignores_hostile_path_and_rejects_writable_program() -> anyhow::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let directory = tempfile::tempdir()?;
    let fake = directory.path().join("sudo");
    std::fs::write(&fake, "#!/bin/sh\nexit 77\n")?;
    std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755))?;
    assert!(trusted_executable_path(&fake).is_err());
    let command = system_command("sudo")?;
    assert!(std::path::Path::new(command.get_program()).is_absolute());
    assert_eq!(
        command
            .get_envs()
            .find(|(key, _)| *key == "PATH")
            .unwrap()
            .1
            .unwrap(),
        SYSTEM_PATH
    );
    Ok(())
}
#[cfg(target_os = "linux")]
#[test]
fn elevation_uses_the_running_inode() -> anyhow::Result<()> {
    use std::os::unix::fs::MetadataExt;
    let selected = std::fs::metadata(elevation_executable()?)?;
    let running = std::fs::metadata(format!("/proc/{}/exe", std::process::id()))?;
    assert_eq!(
        (selected.dev(), selected.ino()),
        (running.dev(), running.ino())
    );
    Ok(())
}
