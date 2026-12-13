use std::path::{Path, PathBuf};
use std::process::Stdio;

use anyhow::Result;

use super::super::{OmarchyRuntime, parse_configured_omarchy_root};
use super::fixtures::{fixture_success, private_directory};

#[test]
fn dev_link_uses_the_literal_path_written_by_omarchy() -> Result<()> {
    let config = r#"export OMARCHY_PATH="/home/dev/checkout with \$ and \"quotes\"""#;
    assert_eq!(
        parse_configured_omarchy_root(config)?,
        Path::new(r#"/home/dev/checkout with $ and "quotes""#),
    );
    for invalid in [
        r#"export OMARCHY_PATH="checkout""#,
        r#"export OMARCHY_PATH="/home/$USER/checkout""#,
        "export OMARCHY_PATH=\"/home/dev\"\ntrue\n",
        "export OMARCHY_PATH=\"/home/dev`true`\"\n",
    ] {
        assert!(parse_configured_omarchy_root(invalid).is_err());
    }
    let invalid = "export OMARCHY_PATH=\"/home/dev\tcheckout\"";
    assert!(
        parse_configured_omarchy_root(invalid)
            .expect_err("a control character must refuse the configured path")
            .to_string()
            .contains("Invalid character in Omarchy dev-link path")
    );
    Ok(())
}

fn check_runtime_environment(mode: &str) {
    use std::os::unix::fs::PermissionsExt;
    let owner = private_directory();
    let checkout = owner.path().join("caller-checkout");
    std::fs::create_dir_all(checkout.join("bin")).expect("private caller checkout");
    std::fs::create_dir(owner.path().join("markers")).expect("private migration markers");
    let sentinel = checkout.join("bin/omarchy-migrate");
    std::fs::write(
        &sentinel,
        "#!/bin/sh\nprintf executed > \"$OMARCHY_PATH/executed\"\nexit 88\n",
    )
    .expect("caller checkout executable sentinel");
    std::fs::set_permissions(&sentinel, std::fs::Permissions::from_mode(0o700))
        .expect("caller sentinel mode");
    let output = std::process::Command::new(std::env::current_exe().expect("test executable"))
        .args([
            "--exact",
            "cli::packages::update::omarchy::tests::runtime_environment_fixture",
            "--nocapture",
            "--test-threads=1",
        ])
        .current_dir(owner.path())
        .env("OMG_OMARCHY_RUNTIME_ENV_FIXTURE", mode)
        .env("OMARCHY_PATH", &checkout)
        .env("OMARCHY_MIGRATION_STATE", "markers")
        .stdin(Stdio::null())
        .output()
        .expect("isolated inert runtime observation");
    assert!(
        !checkout.join("executed").exists(),
        "caller checkout executable must never run"
    );
    fixture_success(
        &output,
        format_args!("{mode} runtime environment observation failed: "),
    )
    .expect("owned fixture must succeed");
}

#[test]
fn stage_children_receive_selected_runtime_instead_of_caller_checkout() {
    check_runtime_environment("stage");
}

#[test]
fn coordinator_child_receives_selected_runtime_instead_of_caller_checkout() {
    check_runtime_environment("coordinator");
}

#[test]
fn runtime_layout_binds_packaged_and_trusted_checkout_helpers_without_mixing_roots() {
    let packaged = OmarchyRuntime::root_for_migrate(Path::new("/usr/bin/omarchy-migrate"))
        .expect("packaged migration layout");
    assert_eq!(packaged, Path::new("/usr/share/omarchy"));
    let runtime = OmarchyRuntime {
        root: packaged,
        migration_state: PathBuf::from("/private/markers"),
    };
    runtime
        .check_helper_layout(
            "omarchy-update-stay-awake",
            Path::new("/usr/bin/omarchy-update-stay-awake"),
        )
        .expect("packaged protected helper layout");
    assert!(
        runtime
            .check_helper_layout(
                "omarchy-update-stay-awake",
                Path::new("/opt/other/bin/omarchy-update-stay-awake")
            )
            .is_err()
    );
    let checkout =
        OmarchyRuntime::root_for_migrate(Path::new("/opt/trusted-omarchy/bin/omarchy-migrate"))
            .expect("trusted selected executable can define its own checkout layout");
    assert_eq!(checkout, Path::new("/opt/trusted-omarchy"));
    let runtime = OmarchyRuntime {
        root: checkout,
        migration_state: PathBuf::from("/private/markers"),
    };
    runtime
        .check_helper_layout(
            "omarchy-update-stay-awake",
            Path::new("/opt/trusted-omarchy/bin/omarchy-update-stay-awake"),
        )
        .expect("same selected checkout layout");
    assert!(
        runtime
            .check_helper_layout(
                "omarchy-update-stay-awake",
                Path::new("/usr/bin/omarchy-update-stay-awake")
            )
            .is_err()
    );
    for invalid in [
        "omarchy-migrate",
        "/opt/omarchy/tools/omarchy-migrate",
        "/opt/omarchy/bin/other",
    ] {
        assert!(
            OmarchyRuntime::root_for_migrate(Path::new(invalid)).is_err(),
            "{invalid}"
        );
    }
    let private = private_directory();
    assert!(
        OmarchyRuntime::validate_root_directory(private.path()).is_err(),
        "a user-writable ancestor cannot become a trusted runtime root"
    );
}

#[test]
fn selected_runtime_migrations_are_scanned_instead_of_the_caller_checkout() {
    for (selected_forbidden, empty) in [
        (false, None),
        (true, None),
        (false, Some("OMARCHY_PATH")),
        (false, Some("OMARCHY_MIGRATION_STATE")),
    ] {
        let owner = private_directory();
        let selected = owner.path().join("selected-runtime");
        let caller = owner.path().join("caller-checkout");
        for path in [
            selected.join("migrations"),
            caller.join("migrations"),
            caller.join("bin"),
            owner.path().join("markers"),
        ] {
            std::fs::create_dir_all(path).expect("private split-runtime directory");
        }
        let (selected_text, caller_text) = if selected_forbidden {
            (
                "omarchy-pkg-aur-add forbidden-fixture\n",
                "echo inert migration\n",
            )
        } else {
            (
                "echo inert migration\n",
                "omarchy-pkg-aur-add forbidden-caller-fixture\n",
            )
        };
        std::fs::write(selected.join("migrations/0001.sh"), selected_text)
            .expect("selected runtime migration");
        std::fs::write(caller.join("migrations/0001.sh"), caller_text).expect("caller migration");
        std::fs::write(
            caller.join("bin/omarchy-migrate"),
            "#!/bin/sh\nprintf executed > \"$OMARCHY_PATH/executed\"\nexit 88\n",
        )
        .expect("caller executable sentinel");
        let mut command =
            std::process::Command::new(std::env::current_exe().expect("test executable"));
        command
            .args([
                "--exact",
                "cli::packages::update::omarchy::tests::selected_migration_runtime_fixture",
                "--nocapture",
                "--test-threads=1",
            ])
            .current_dir(owner.path())
            .env("OMG_OMARCHY_SELECTED_RUNTIME_FIXTURE", &selected)
            .env("OMARCHY_PATH", &caller)
            .env("OMARCHY_MIGRATION_STATE", "markers")
            .env_remove("OMG_OMARCHY_SELECTED_FORBIDDEN_FIXTURE")
            .env_remove("OMG_OMARCHY_EMPTY_VARIABLE_FIXTURE");
        if selected_forbidden {
            command.env("OMG_OMARCHY_SELECTED_FORBIDDEN_FIXTURE", "1");
        }
        if let Some(variable) = empty {
            command
                .env("OMG_OMARCHY_EMPTY_VARIABLE_FIXTURE", variable)
                .env(variable, "");
        }
        let output = command
            .output()
            .expect("isolated split-runtime migration data check");
        fixture_success(
            &output,
            format_args!("selected_forbidden={selected_forbidden}, empty={empty:?}: "),
        )
        .expect("owned fixture must succeed");
        assert!(
            !caller.join("executed").exists(),
            "caller checkout program must never execute"
        );
    }
}
