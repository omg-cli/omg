use anyhow::Result;

use super::super::migrations::{
    MAX_MIGRATION_BYTES, MigrationExecutor, PendingMigration, ensure_migrations_use_native_aur,
    migration_digest, pending_migrations, run_migration_plan,
};
use super::super::{Commands, OmarchyRuntime, Stage, StageExecutor};
use super::fixtures::{fixture_success, private_directory};

#[test]
fn user_checkout_migration_data_passes_preflight_without_executing_checkout_programs() {
    use std::os::unix::fs::PermissionsExt;
    let owner = private_directory();
    let root = owner.path().join("omarchy");
    let markers = owner.path().join("markers");
    for path in [root.join("migrations"), root.join("bin"), markers.clone()] {
        std::fs::create_dir_all(path).expect("private checkout directories");
    }
    std::fs::write(
        root.join("migrations/0001.sh"),
        "echo native configuration\n",
    )
    .expect("inert native migration");
    let executable = root.join("bin/omarchy-migrate");
    std::fs::write(
        &executable,
        "#!/bin/sh\nprintf executed > \"$OMARCHY_PATH/executed\"\nexit 88\n",
    )
    .expect("checkout executable sentinel");
    std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o700))
        .expect("user checkout executable permissions");
    for empty_variable in [None, Some("OMARCHY_PATH"), Some("OMARCHY_MIGRATION_STATE")] {
        let mut command =
            std::process::Command::new(std::env::current_exe().expect("test executable"));
        command
            .args([
                "--exact",
                "cli::packages::update::omarchy::tests::checkout_migration_fixture",
                "--nocapture",
            ])
            .current_dir(owner.path())
            .env("OMG_OMARCHY_CHECKOUT_FIXTURE", &root)
            .env("OMARCHY_PATH", &root)
            .env("OMARCHY_MIGRATION_STATE", &markers)
            .env_remove("OMG_OMARCHY_EMPTY_VARIABLE_FIXTURE");
        if let Some(variable) = empty_variable {
            command
                .env("OMG_OMARCHY_EMPTY_VARIABLE_FIXTURE", variable)
                .env(variable, "");
        }
        let output = command
            .output()
            .expect("isolated checkout migration preflight");
        fixture_success(&output, format_args!("empty variable {empty_variable:?}: "))
            .expect("owned fixture must succeed");
    }
}

#[test]
fn standard_updates_refuse_pending_external_aur_helpers() {
    let owner = private_directory();
    let root = owner.path().join("omarchy");
    let migrations = root.join("migrations");
    let markers = owner.path().join("markers");
    let config = owner.path().join("config");
    for path in [&migrations, &markers, &config] {
        std::fs::create_dir_all(path).expect("private migration directories");
    }
    std::fs::write(
        migrations.join("0001.sh"),
        "omarchy-pkg-aur-add brave-origin-bin\n",
    )
    .expect("inert known external helper payload");
    std::fs::write(
        config.join("config.toml"),
        toml::to_string(&crate::config::Settings::default()).expect("serialize Standard config"),
    )
    .expect("private Standard config");
    let output = std::process::Command::new(std::env::current_exe().expect("test executable"))
        .args([
            "--exact",
            "cli::packages::update::omarchy::tests::standard_migration_fixture",
            "--nocapture",
        ])
        .env("OMG_OMARCHY_MIGRATION_FIXTURE", "1")
        .env("OMG_CONFIG_DIR", config)
        .env("OMARCHY_PATH", root)
        .env("OMARCHY_MIGRATION_STATE", markers)
        .output()
        .expect("isolated Standard migration admission test");
    fixture_success(
        &output,
        format_args!("Standard migration admission failed: "),
    )
    .expect("owned fixture must succeed");
}

#[tokio::test]
async fn invalid_migration_state_directory_prevents_every_action() -> Result<()> {
    struct Recorder {
        calls: usize,
    }
    impl MigrationExecutor for Recorder {
        async fn execute_migration(&mut self, _migration: &PendingMigration) -> Result<()> {
            self.calls += 1;
            Ok(())
        }
    }
    let owner = private_directory();
    let migrations = owner.path().join("migrations");
    let state = owner.path().join("state-file");
    std::fs::create_dir(&migrations)?;
    std::fs::write(migrations.join("0001.sh"), "echo configuration\n")?;
    std::fs::write(&state, "preserve state file\n")?;
    let plan = pending_migrations(&migrations, &state)?;
    let mut executor = Recorder { calls: 0 };
    run_migration_plan(&plan, &state, &mut executor)
        .await
        .expect_err("state must be writable before package/configuration actions");
    assert_eq!(
        executor.calls, 0,
        "invalid state must not permit a partial update"
    );
    assert_eq!(std::fs::read_to_string(&state)?, "preserve state file\n");
    std::fs::remove_file(&state)?;
    run_migration_plan(&plan, &state, &mut executor).await?;
    assert_eq!(
        executor.calls, 1,
        "repairing state permits exactly one action"
    );
    assert!(state.join("0001.sh").is_file());
    run_migration_plan(&plan, &state, &mut executor).await?;
    assert_eq!(executor.calls, 1, "the repaired migration remains complete");
    Ok(())
}

#[tokio::test]
async fn native_migration_commands_reject_untrusted_inventory_without_spawning() -> Result<()> {
    let owner = private_directory();
    let runtime = OmarchyRuntime {
        root: owner.path().join("runtime"),
        migration_state: owner.path().join("markers"),
    };
    std::fs::create_dir(&runtime.root)?;
    std::fs::write(runtime.root.join("migrations"), "invalid directory\n")?;
    let mut commands = Commands::new(true, runtime);
    let error = commands
        .execute(Stage::Migrations)
        .await
        .expect_err("invalid inventory");
    assert!(format!("{error:#}").contains("Cannot inspect pending Omarchy migrations"));
    let script = owner.path().join("0001.sh");
    std::fs::write(&script, "echo must-not-run > observed\n")?;
    let migration = PendingMigration {
        path: script,
        digest: migration_digest("echo must-not-run > observed\n"),
        native: None,
    };
    let error = commands
        .execute_migration(&migration)
        .await
        .expect_err("user-owned runtime");
    assert!(format!("{error:#}").contains("root-controlled"));
    assert!(commands.active.is_none());
    assert!(!owner.path().join("observed").exists());
    assert!(!owner.path().join("markers").exists());
    Ok(())
}

#[tokio::test]
async fn migration_source_changes_never_create_a_completion_marker() -> Result<()> {
    struct ChangingExecutor {
        calls: usize,
        rewrite: bool,
    }
    impl MigrationExecutor for ChangingExecutor {
        async fn execute_migration(&mut self, migration: &PendingMigration) -> Result<()> {
            self.calls += 1;
            if self.rewrite {
                std::fs::write(&migration.path, "echo changed during execution\n")?;
            }
            Ok(())
        }
    }
    let owner = private_directory();
    let migrations = owner.path().join("migrations");
    let markers = owner.path().join("markers");
    std::fs::create_dir(&migrations)?;
    let path = migrations.join("0001.sh");
    std::fs::write(&path, "echo initial\n")?;
    let plan = pending_migrations(&migrations, &markers)?;
    let mut executor = ChangingExecutor {
        calls: 0,
        rewrite: true,
    };
    std::fs::write(&path, "echo changed before execution\n")?;
    let error = run_migration_plan(&plan, &markers, &mut executor)
        .await
        .expect_err("changed preflight source");
    assert!(error.to_string().contains("changed after preflight"));
    assert_eq!(executor.calls, 0);
    let plan = pending_migrations(&migrations, &markers)?;
    let error = run_migration_plan(&plan, &markers, &mut executor)
        .await
        .expect_err("changed running source");
    assert!(error.to_string().contains("changed during execution"));
    assert_eq!(executor.calls, 1);
    assert!(
        !markers.join("0001.sh").exists(),
        "neither changed script is marked complete"
    );
    let repaired = pending_migrations(&migrations, &markers)?;
    executor.rewrite = false;
    run_migration_plan(&repaired, &markers, &mut executor).await?;
    assert_eq!(
        executor.calls, 2,
        "freshly reviewed source may complete once"
    );
    assert!(markers.join("0001.sh").is_file());
    run_migration_plan(&repaired, &markers, &mut executor).await?;
    assert_eq!(
        executor.calls, 2,
        "completed repaired migration is not repeated"
    );
    Ok(())
}

#[test]
fn known_external_aur_migrations_are_refused_until_marked_complete() {
    let owner = private_directory();
    let migrations = owner.path().join("migrations");
    let markers = owner.path().join("markers");
    std::fs::create_dir(&migrations).expect("migration directory");
    std::fs::create_dir(&markers).expect("marker directory");
    std::fs::write(migrations.join("0001.sh"), "echo native configuration\n")
        .expect("inert migration");
    ensure_migrations_use_native_aur(&migrations, &markers).expect("ordinary vendor migration");
    for command in [
        "omarchy-pkg-aur-add brave-origin-bin\n",
        "yay -Sua\n",
        "aura -Au\n",
        "paru -Sua\n",
        "sudo pacman -Syu\n",
        "pacman-key --populate\n",
        "paccache -rk2\n",
        "omarchy-pkg-add package\n",
        "omarchy-pkg-drop package\n",
        "omarchy-pkg-present package\n",
        "omarchy-pkg-missing package\n",
    ] {
        std::fs::write(migrations.join("0002.sh"), command)
            .expect("inert helper-bearing migration");
        let error = ensure_migrations_use_native_aur(&migrations, &markers)
            .expect_err("known external AUR helper");
        assert!(error.to_string().contains("0002.sh"));
    }
    std::fs::write(markers.join("0002.sh"), b"").expect("upstream completion marker");
    ensure_migrations_use_native_aur(&migrations, &markers)
        .expect("completed migration is not rerun");
    ensure_migrations_use_native_aur(&owner.path().join("absent"), &markers)
        .expect("no migrations");
    std::fs::write(
        migrations.join("0003.sh"),
        vec![b'x'; MAX_MIGRATION_BYTES as usize + 1],
    )
    .expect("oversized inert payload");
    assert!(ensure_migrations_use_native_aur(&migrations, &markers).is_err());
}

#[test]
fn pending_migration_helper_names_do_not_depend_on_shell_spacing() -> Result<()> {
    let owner = private_directory();
    let migrations = owner.path().join("migrations");
    let state = owner.path().join("markers");
    std::fs::create_dir(&migrations)?;
    let source = migrations.join("0001.sh");
    for contents in [
        "aura",
        "paru",
        "yay",
        "aura\n",
        "paru\n",
        "yay\t-Syu\n",
        "aura\t-Au\n",
        "paru\t-Sua\n",
        "sudo /usr/bin/yay\n",
        "\"/usr/bin/aura\" -Au\n",
        "'paru' -Sua\n",
        "yay;-Sua\n",
        "$(aura)\n",
        "exec yay\r\n",
    ] {
        std::fs::write(&source, contents)?;
        let result = pending_migrations(&migrations, &state);
        assert!(
            result.is_err(),
            "external helper must be refused: {contents:?}"
        );
        assert_eq!(std::fs::read_to_string(&source)?, contents);
        assert!(
            !state.exists(),
            "inspection must not create completion markers"
        );
    }
    for contents in [
        "echo 'railway configuration'\n",
        "printf 'aurora'\n",
        "echo not_yay_helper\n",
    ] {
        std::fs::write(&source, contents)?;
        let pending = pending_migrations(&migrations, &state)?;
        assert_eq!(
            pending.len(),
            1,
            "unrelated words are not package helper names"
        );
        assert_eq!(pending[0].native, None);
    }
    Ok(())
}

#[test]
fn migration_inventory_errors_cannot_admit_an_uninspected_update() {
    let owner = private_directory();
    let inventory = owner.path().join("inventory");
    let markers = owner.path().join("markers");
    std::fs::write(&inventory, b"not a directory").expect("invalid inventory fixture");
    let error = ensure_migrations_use_native_aur(&inventory, &markers)
        .expect_err("a non-directory inventory must fail closed");
    assert!(
        error
            .to_string()
            .contains("Cannot inspect pending Omarchy migrations")
    );
    assert!(error.downcast_ref::<std::io::Error>().is_some());
}

#[test]
fn migration_preflight_ignores_non_scripts_but_refuses_unreadable_scripts() {
    let owner = private_directory();
    let inventory = owner.path().join("migrations");
    let markers = owner.path().join("markers");
    std::fs::create_dir(&inventory).expect("private migration inventory");
    for name in ["README", "notes.txt", "0001.SH"] {
        std::fs::write(inventory.join(name), b"yay -Sua\n")
            .expect("non-script helper documentation");
    }
    ensure_migrations_use_native_aur(&inventory, &markers)
        .expect("non-shell entries are not pending migrations");
    let script = inventory.join("0002.sh");
    std::fs::create_dir(&script).expect("directory masquerading as a script");
    let error = ensure_migrations_use_native_aur(&inventory, &markers)
        .expect_err("a shell migration must be a regular file");
    assert!(error.to_string().contains("0002.sh"));
    std::fs::remove_dir(&script).expect("retire private directory fixture");
    std::os::unix::fs::symlink(owner.path().join("absent"), &script)
        .expect("dangling migration link");
    let error = ensure_migrations_use_native_aur(&inventory, &markers)
        .expect_err("missing migration contents must fail closed");
    assert_eq!(
        error
            .downcast_ref::<std::io::Error>()
            .expect("symlink refusal")
            .raw_os_error(),
        Some(nix::libc::ELOOP)
    );
    std::fs::remove_file(&script).expect("retire dangling link");
    std::fs::write(&script, [0xff, 0xfe]).expect("non-UTF8 shell contents");
    let error = ensure_migrations_use_native_aur(&inventory, &markers)
        .expect_err("uninspectable shell contents must fail closed");
    assert_eq!(
        error
            .downcast_ref::<std::io::Error>()
            .expect("decoding error")
            .kind(),
        std::io::ErrorKind::InvalidData
    );
}
