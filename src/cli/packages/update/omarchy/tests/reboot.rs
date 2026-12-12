use anyhow::Result;

use super::super::{RebootInspection, reboot_reason_at};
use super::fixtures::private_directory;

#[test]
fn reboot_inspection_distinguishes_kernel_marker_and_replaced_executable() -> Result<()> {
    let owner = private_directory();
    let root = owner.path().join("root");
    let processes = owner.path().join("proc");
    let home = owner.path().join("home");
    std::fs::create_dir_all(processes.join("sys/kernel"))?;
    std::fs::write(processes.join("sys/kernel/osrelease"), "fixture-kernel\n")?;
    let modules = root.join("usr/lib/modules/fixture-kernel/modules.builtin");
    std::fs::create_dir_all(modules.parent().expect("module directory"))?;
    std::fs::write(&modules, "fixture module inventory\n")?;
    let paths = RebootInspection {
        root: &root,
        processes: &processes,
        home: Some(&home),
        uid: rustix::process::getuid().as_raw(),
    };
    let owns_running_modules = std::cell::Cell::new(false);
    let owns_modules = |_: &str| Ok(owns_running_modules.get());
    assert_eq!(
        reboot_reason_at(&paths, owns_modules)?,
        Some("The installed kernel differs from the running kernel.")
    );
    owns_running_modules.set(true);
    assert_eq!(reboot_reason_at(&paths, owns_modules)?, None);
    std::os::unix::fs::symlink(owner.path().join("exited-process"), processes.join("124"))?;
    assert_eq!(reboot_reason_at(&paths, owns_modules)?, None);
    let marker = home.join(".local/state/omarchy/reboot-required");
    std::fs::create_dir_all(marker.parent().expect("marker directory"))?;
    std::fs::write(&marker, "reboot requested\n")?;
    assert_eq!(
        reboot_reason_at(&paths, owns_modules)?,
        Some("Omarchy marked this update as requiring a reboot.")
    );
    std::fs::remove_file(marker)?;
    let hyprland = processes.join("123");
    std::fs::create_dir(&hyprland)?;
    std::fs::write(hyprland.join("comm"), "Hyprland\n")?;
    std::os::unix::fs::symlink("/inert/Hyprland", hyprland.join("exe"))?;
    assert_eq!(reboot_reason_at(&paths, owns_modules)?, None);
    std::fs::remove_file(hyprland.join("exe"))?;
    std::os::unix::fs::symlink("/inert/Hyprland (deleted)", hyprland.join("exe"))?;
    assert_eq!(
        reboot_reason_at(&paths, owns_modules)?,
        Some("The running Hyprland executable was replaced during the update.")
    );
    let other_user = RebootInspection {
        uid: paths.uid.checked_add(1).expect("test uid fits"),
        ..paths
    };
    assert_eq!(reboot_reason_at(&other_user, owns_modules)?, None);
    std::fs::remove_file(modules)?;
    assert_eq!(
        reboot_reason_at(&paths, owns_modules)?,
        Some("The installed kernel differs from the running kernel.")
    );
    Ok(())
}

#[test]
fn reboot_inspection_rejects_invalid_kernel_data_and_tolerates_process_churn() -> Result<()> {
    use std::cell::Cell;
    use std::os::unix::ffi::OsStringExt;
    let owner = private_directory();
    let root = owner.path().join("root");
    let processes = owner.path().join("proc");
    std::fs::create_dir_all(processes.join("sys/kernel"))?;
    let release = processes.join("sys/kernel/osrelease");
    let paths = RebootInspection {
        root: &root,
        processes: &processes,
        home: None,
        uid: rustix::process::getuid().as_raw(),
    };
    let queries = Cell::new(0);
    let owns = |_: &str| {
        queries.set(queries.get() + 1);
        Ok(true)
    };
    assert!(reboot_reason_at(&paths, owns).is_err());
    for invalid in [b"".as_slice(), b"../escape", b"/absolute", b"\xff"] {
        std::fs::write(&release, invalid)?;
        assert!(reboot_reason_at(&paths, owns).is_err());
        assert_eq!(
            queries.get(),
            0,
            "invalid kernel data must not query native ownership"
        );
    }
    std::fs::write(&release, "fixture\n")?;
    let modules = root.join("usr/lib/modules/fixture/modules.builtin");
    std::fs::create_dir_all(modules.parent().expect("module directory"))?;
    std::fs::write(modules, "inert module inventory")?;
    std::fs::write(processes.join("not-a-process"), "ignored")?;
    std::fs::write(
        processes.join(std::ffi::OsString::from_vec(vec![0xff])),
        "ignored",
    )
    .expect("non-UTF8 process fixture entry");
    std::os::unix::fs::symlink(
        owner.path().join("disappeared-process"),
        processes.join("123"),
    )
    .expect("disappearing process fixture entry");
    assert_eq!(reboot_reason_at(&paths, owns)?, None);
    assert_eq!(queries.get(), 1);
    let result = reboot_reason_at(&paths, |_| {
        std::fs::remove_dir_all(&processes)?;
        Ok(true)
    });
    assert_eq!(
        result
            .expect_err("lost process inventory must remain an error")
            .downcast_ref::<std::io::Error>()
            .expect("filesystem cause")
            .kind(),
        std::io::ErrorKind::NotFound
    );
    Ok(())
}
