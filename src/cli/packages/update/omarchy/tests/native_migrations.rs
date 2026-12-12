use std::path::Path;

use anyhow::Result;

#[cfg(target_arch = "x86_64")]
use super::super::migrations::qualcomm_migration_for_machine;
use super::super::migrations::{
    MigrationExecutor, NativeMigration, PendingMigration, ensure_migrations_use_native_aur,
    migration_digest, pending_migrations, remove_shipped_media_launchers, run_migration_plan,
};
use super::super::{Commands, MigrationTestOverrides, NativeMigrationFixture, OmarchyRuntime};
use super::fixtures::private_directory;
use crate::package_managers::arch::NativeOmarchyOperation;

fn native_package_migration_fixtures() -> [(&'static str, &'static str); 3] {
    [
        (
            "1794518371.sh",
            r#"echo "Install xrandr so Wine tray menus open at the pointer"

# omarchy-tray-context-menu reads Xwayland's monitor layout with xrandr to
# place a Wine app's own tray menu where it was right-clicked.
omarchy-pkg-add xorg-xrandr
"#,
        ),
        (
            "1794675791.sh",
            r#"echo "Give the HP OmniBook 3 working speakers and microphones"

# See install/hardware/hp/fix-hp-omnibook-3-speakers.sh. The sound card comes
# with linux-omarchy-dtbs' OmniBook 3 tree, so it comes up from the next boot.
# Migrations run once per user, so a later user finds the package installed
# and leaves the machine as it is.
if ! omarchy-hw-aarch64-qualcomm || ! omarchy-hw-match "OmniBook 3 Laptop" || omarchy-pkg-present hp-omnibook-3-audio; then
  exit 0
fi

omarchy-pkg-add hp-omnibook-3-audio
omarchy-state set reboot-required
"#,
        ),
        (
            "1794774234.sh",
            r#"echo "Replace imv and mpv with Omaview"

omarchy-pkg-add omaview

# Omarchy's own Image Viewer (imv) and Media Player (mpv) launchers give way to
# Omaview's Media Viewer. Only a copy still as Omarchy shipped it goes, so one
# the user changed, or linked from their dotfiles, stays theirs.
applications="$HOME/.local/share/applications"
for entry in imv.desktop mpv.desktop; do
  file="$applications/$entry"
  [[ -f $file && ! -L $file ]] || continue
  case $(sha256sum <"$file") in
    120d30326a77e1f23d050e52293d0acf1aeb9499bf9cd47b93996d6e2be99480* | \
      a7a75999f161c6a409ff4c5da26ad9c79fc1ffdd4e633aac87f972ad72fc85d4* | \
      d105a16b60ecc1c67f6cc37e5bb7831ca8a08d0e602cb64dd4a1386703362385* | \
      9844e9d22d1b4b9801965afea1eb250103cfc6f12e6e62e542ac47abd4b8094d*)
      rm -f "$file"
      ;;
  esac
done
if [[ -d $applications ]]; then
  update-desktop-database "$applications"
fi

# imv and mpv-mpris go. mpv stays, as Omarchy's wallpaper engine, owe, plays
# video wallpapers through it. A mimeapps.list line naming imv.desktop stops
# resolving, and Omarchy's default, Omaview, opens those files instead.
omarchy-pkg-drop imv mpv-mpris
"#,
        ),
    ]
}

#[test]
fn deployed_package_migrations_have_native_equivalents() {
    let owner = private_directory();
    let migrations = owner.path().join("migrations");
    let markers = owner.path().join("markers");
    std::fs::create_dir(&migrations).expect("migration directory");
    for (name, contents) in native_package_migration_fixtures() {
        std::fs::write(migrations.join(name), contents).expect("deployed migration fixture");
    }
    ensure_migrations_use_native_aur(&migrations, &markers)
        .expect("all exact deployed scripts must use native package equivalents");
    assert!(!markers.exists(), "preflight must not claim completion");
}

#[test]
fn media_viewer_migration_keeps_custom_and_linked_launchers() -> Result<()> {
    let owner = private_directory();
    let applications = owner.path().join("applications");
    assert!(!remove_shipped_media_launchers(&applications, &[])?);
    std::fs::create_dir(&applications)?;
    let imv = applications.join("imv.desktop");
    let mpv = applications.join("mpv.desktop");
    let dotfile = owner.path().join("mpv.desktop");
    let shipped = "unmodified vendor launch command\n";
    let digest = hex::encode(migration_digest(shipped));
    std::fs::write(&imv, shipped)?;
    std::fs::write(&mpv, "modified launcher\n")?;
    assert!(remove_shipped_media_launchers(&applications, &[&digest])?);
    assert!(!imv.exists());
    assert_eq!(std::fs::read_to_string(&mpv)?, "modified launcher\n");
    std::fs::remove_file(&mpv)?;
    std::fs::write(&dotfile, shipped)?;
    std::os::unix::fs::symlink(&dotfile, &mpv)?;
    assert!(remove_shipped_media_launchers(&applications, &[&digest])?);
    assert_eq!(std::fs::read_link(&mpv)?, dotfile);
    assert_eq!(std::fs::read_to_string(dotfile)?, shipped);
    Ok(())
}

#[test]
fn media_launcher_cleanup_refuses_unreadable_locations_and_keeps_non_files() -> Result<()> {
    let owner = private_directory();
    let applications = owner.path().join("applications");
    std::fs::write(&applications, "not a directory")?;
    assert!(!remove_shipped_media_launchers(&applications, &[])?);
    assert!(
        remove_shipped_media_launchers(&applications.join("nested"), &[])
            .expect_err("path beneath a file must fail")
            .to_string()
            .contains("Cannot inspect the desktop application directory")
    );

    std::fs::remove_file(&applications)?;
    std::fs::create_dir(&applications)?;
    let launcher = applications.join("imv.desktop");
    std::fs::create_dir(&launcher)?;
    assert!(remove_shipped_media_launchers(&applications, &[])?);
    assert!(launcher.is_dir());
    std::fs::remove_dir(&launcher)?;

    let socket = std::os::unix::net::UnixListener::bind(&launcher)?;
    assert!(
        remove_shipped_media_launchers(&applications, &[])
            .expect_err("a launcher socket must not be opened")
            .to_string()
            .contains("Cannot inspect imv.desktop")
    );
    drop(socket);
    Ok(())
}

#[tokio::test]
async fn native_media_migration_removes_legacy_packages_only_after_install_and_refresh()
-> Result<()> {
    use NativeOmarchyOperation::{InstallMediaViewer, RemoveLegacyMediaViewers};

    let owner = private_directory();
    let home = owner.path().join("home");
    let applications = home.join(".local/share/applications");
    for (present, updater, failure, expected) in [
        (
            false,
            "true",
            Some(InstallMediaViewer),
            &[InstallMediaViewer][..],
        ),
        (
            false,
            "false",
            None,
            &[InstallMediaViewer, RemoveLegacyMediaViewers][..],
        ),
        (true, "false", None, &[InstallMediaViewer][..]),
        (
            true,
            "true",
            None,
            &[InstallMediaViewer, RemoveLegacyMediaViewers][..],
        ),
    ] {
        if present {
            std::fs::create_dir_all(&applications)?;
        }
        let runtime = OmarchyRuntime {
            root: owner.path().to_path_buf(),
            migration_state: owner.path().join("markers"),
        };
        let mut commands = Commands::new(false, runtime);
        commands.native_fixture = Some(NativeMigrationFixture {
            operations: Vec::new(),
            failure,
            desktop_database_program: updater,
        });
        let result = commands
            .run_native_migration(NativeMigration::MediaViewer, Some(home.clone()))
            .await;
        assert_eq!(
            result.is_ok(),
            failure.is_none() && (!present || updater == "true")
        );
        assert_eq!(
            commands
                .native_fixture
                .expect("native fixture is retained")
                .operations,
            expected
        );
    }
    Ok(())
}

#[test]
fn native_migration_equivalents_require_the_exact_name_and_contents() {
    let owner = private_directory();
    let migrations = owner.path().join("migrations");
    let markers = owner.path().join("markers");
    std::fs::create_dir(&migrations).expect("migration directory");
    for (name, contents) in native_package_migration_fixtures() {
        for (filename, text) in [
            (name, format!("{contents}\n")),
            ("other.sh", contents.to_owned()),
            (name, format!("{contents}omarchy-pkg-add extra-package\n")),
        ] {
            let path = migrations.join(filename);
            std::fs::write(&path, text).expect("changed migration");
            ensure_migrations_use_native_aur(&migrations, &markers)
                .expect_err("a changed or renamed package script has no native equivalent");
            std::fs::remove_file(path).expect("remove changed migration");
        }
    }
    assert!(!markers.exists());
}

#[tokio::test]
async fn native_migration_plan_preserves_order_and_retries_only_unfinished_actions() -> Result<()> {
    struct Recorder {
        calls: Vec<String>,
        fail: bool,
    }
    impl MigrationExecutor for Recorder {
        async fn execute_migration(&mut self, migration: &PendingMigration) -> Result<()> {
            self.calls.push(
                migration
                    .path
                    .file_name()
                    .expect("migration name")
                    .to_string_lossy()
                    .into_owned(),
            );
            anyhow::ensure!(
                !self.fail || migration.native != Some(NativeMigration::OmnibookAudio),
                "fixture installation refused"
            );
            Ok(())
        }
    }
    let owner = private_directory();
    let migrations = owner.path().join("migrations");
    let markers = owner.path().join("markers");
    std::fs::create_dir(&migrations)?;
    for (name, contents) in native_package_migration_fixtures().into_iter().rev() {
        std::fs::write(migrations.join(name), contents)?;
    }
    for name in ["9999999999.sh", "0000000000.sh"] {
        std::fs::write(migrations.join(name), "echo configuration\n")?;
    }
    let plan = pending_migrations(&migrations, &markers)?;
    let mut recorder = Recorder {
        calls: Vec::new(),
        fail: true,
    };
    let error = run_migration_plan(&plan, &markers, &mut recorder)
        .await
        .expect_err("failed package action stays pending");
    assert!(error.to_string().contains("fixture installation refused"));
    assert_eq!(
        recorder.calls,
        ["0000000000.sh", "1794518371.sh", "1794675791.sh"]
    );
    assert!(markers.join("0000000000.sh").is_file());
    assert!(markers.join("1794518371.sh").is_file());
    assert!(!markers.join("1794675791.sh").exists());
    assert!(!markers.join("1794774234.sh").exists());
    assert!(!markers.join("9999999999.sh").exists());
    recorder.calls.clear();
    recorder.fail = false;
    run_migration_plan(&plan, &markers, &mut recorder).await?;
    assert_eq!(
        recorder.calls,
        ["1794675791.sh", "1794774234.sh", "9999999999.sh"]
    );
    assert!(pending_migrations(&migrations, &markers)?.is_empty());
    recorder.calls.clear();
    run_migration_plan(&plan, &markers, &mut recorder).await?;
    assert!(
        recorder.calls.is_empty(),
        "completed migrations are not repeated"
    );
    Ok(())
}

#[cfg(target_arch = "x86_64")]
#[tokio::test]
async fn published_qualcomm_migrations_are_inapplicable_only_on_x86_64() -> Result<()> {
    let owner = private_directory();
    let migrations = owner.path().join("migrations");
    let markers = owner.path().join("markers");
    std::fs::create_dir(&migrations)?;
    let mut commands = Commands::new(
        false,
        OmarchyRuntime {
            root: owner.path().to_path_buf(),
            migration_state: markers.clone(),
        },
    );
    commands.native_fixture = Some(NativeMigrationFixture {
        operations: Vec::new(),
        failure: None,
        desktop_database_program: "false",
    });
    for (name, script) in [
        (
            "1794909082.sh",
            r#"echo "Show the Samsung Galaxy Book4 Edge 14's disk unlock prompt and add its keyboard and Bluetooth support"

# See install/hardware/samsung/galaxy-book4-edge-14.sh. The initramfs hook and
# the kernel command line are in the boot image, so they take a rebuild. The
# marker records the rebuild as owed before the setup runs, so a retry rebuilds
# even when the files are already there.
if ! omarchy-hw-aarch64-qualcomm || ! omarchy-hw-match-device-tree samsung,galaxy-book4-edge-14; then
  exit 0
fi

drop_in=/etc/limine-entry-tool.d/samsung-galaxy-book4-edge-14.conf
hook=/etc/initcpio/install/samsung-galaxy-book4-edge-14
rebuild_pending=/var/lib/omarchy/migrations/1794909082-rebuild-pending
if [[ -e $rebuild_pending ]] || [[ ! -f $hook ]] ||
  ! grep -q 'usbcore.autosuspend=-1' "$drop_in" 2>/dev/null ||
  omarchy-pkg-missing samsung-galaxy-book4-edge-14-support; then
  sudo install -Dm644 /dev/null "$rebuild_pending" || exit 1
  sudo env PATH="$PATH" OMARCHY_PATH="$OMARCHY_PATH" bash -euo pipefail -c '
    source "$OMARCHY_PATH/install/hardware/samsung/galaxy-book4-edge-14.sh"
  '
fi

if [[ -e $rebuild_pending ]]; then
  rebuild_log=$(mktemp)
  trap 'rm -f "$rebuild_log"' EXIT
  sudo limine-mkinitcpio 2>&1 | tee "$rebuild_log"

  # limine-mkinitcpio reports a kernel it could not rebuild and still exits 0.
  if grep -q 'mkinitcpio failed for kernel' "$rebuild_log"; then
    echo "A boot image was not rebuilt. Fix the error above, then run omarchy-migrate again before rebooting." >&2
    exit 1
  fi

  # Ask for the reboot before clearing the marker, so a run cut short in
  # between still asks on the next one.
  omarchy-state set reboot-required
  sudo rm -f "$rebuild_pending"
fi
"#,
        ),
        (
            "1795274792.sh",
            r#"echo "Show the disk unlock prompt on Snapdragon X laptops"

# See install/hardware/qualcomm/hamoa-display.sh. The prompt needs the display
# chain in the boot image, so it takes a rebuild. The Surface Laptop 7 13.8"
# needs its keyboard there as well, which microsoft/surface-laptop-7.sh adds
# and no earlier migration ran for it. A machine-wide marker, written only
# after a rebuild, records that this one is done, and a retry after a failed
# rebuild runs the setup and the rebuild again.
if ! omarchy-hw-aarch64-qualcomm || ! omarchy-hw-match-device-tree qcom,x1e80100 qcom,x1p42100; then
  exit 0
fi

done_marker=/var/lib/omarchy/migrations/1795274792-done
if [[ -e $done_marker ]]; then
  exit 0
fi

sudo env PATH="$PATH" OMARCHY_PATH="$OMARCHY_PATH" bash -euo pipefail -c '
  source "$OMARCHY_PATH/install/hardware/qualcomm/hamoa-display.sh"
  if omarchy-hw-match-device-tree microsoft,romulus13; then
    source "$OMARCHY_PATH/install/hardware/microsoft/surface-laptop-7.sh"
  fi
' || exit 1

rebuild_log=$(mktemp)
trap 'rm -f "$rebuild_log"' EXIT
sudo limine-mkinitcpio 2>&1 | tee "$rebuild_log"

# limine-mkinitcpio reports a kernel it could not rebuild and still exits 0.
if grep -q 'mkinitcpio failed for kernel' "$rebuild_log"; then
  echo "A boot image was not rebuilt. Fix the error above, then run omarchy-migrate again before rebooting." >&2
  exit 1
fi

sudo install -Dm644 /dev/null "$done_marker"
omarchy-state set reboot-required
"#,
        ),
    ] {
        let path = migrations.join(name);
        std::fs::write(&path, script)?;
        let plan = pending_migrations(&migrations, &markers)?;
        assert_eq!(plan.len(), 1);
        let migration = plan[0].native.expect("published hardware migration");
        assert_eq!(migration, NativeMigration::SkipQualcommHardware);
        assert!(!markers.exists(), "preflight must not claim completion");
        commands.run_native_migration(migration, None).await?;
        assert!(
            commands.active.is_none()
                && commands
                    .native_fixture
                    .as_ref()
                    .unwrap()
                    .operations
                    .is_empty(),
            "x86_64 requires no hardware or package action"
        );

        let arm_error = qualcomm_migration_for_machine("aarch64".as_ref(), &path)
            .expect_err("the hardware update needs a native ARM implementation");
        assert!(arm_error.to_string().contains("native ARM equivalent"));
        std::fs::write(&path, format!("{script}# modified\n"))?;
        let changed_error = pending_migrations(&migrations, &markers)
            .expect_err("the published filename cannot authorize changed bytes");
        assert!(changed_error.to_string().contains("reviewed script"));
        std::fs::remove_file(path)?;
    }
    Ok(())
}

// Run fixtures that write and execute helpers in an isolated process.
// A parallel test can fork during the write and keep the descriptor
// open until exec, making Linux reject our stage launch with ETXTBSY.
fn write_test_executable(path: &Path, body: &str) {
    use std::os::unix::fs::PermissionsExt;

    std::fs::write(path, body).expect("write test executable");
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755))
        .expect("chmod test executable");
}

pub(super) async fn check_facetimehd_installation() {
    let owner = private_directory();
    let runtime = OmarchyRuntime {
        root: owner.path().to_path_buf(),
        migration_state: owner.path().join("markers"),
    };

    let bare = Commands::new(false, runtime.clone());
    let _ = bare.sudo_command();
    let _ = bare.resolve_migration_helper("sh");
    let _ = bare.resolve_optional_helper("sh");
    let _ = bare.is_package_installed("nonexistent-omg-pkg");

    let empty_fixture = || NativeMigrationFixture {
        operations: Vec::new(),
        failure: None,
        desktop_database_program: "false",
    };

    let hw_miss = owner.path().join("hw-miss");
    write_test_executable(&hw_miss, "#!/bin/sh\nexit 1\n");
    let mut unmatched = Commands::new(false, runtime.clone());
    unmatched.native_fixture = Some(empty_fixture());
    unmatched.migration_overrides = Some(MigrationTestOverrides {
        helper_overrides: std::collections::BTreeMap::from([("omarchy-hw-facetimehd", hw_miss)]),
        ..Default::default()
    });
    unmatched
        .run_native_migration(NativeMigration::FacetimeHdCamera, None)
        .await
        .expect("non-facetimehd hardware exits early cleanly");
    assert!(
        unmatched
            .native_fixture
            .as_ref()
            .unwrap()
            .operations
            .is_empty()
    );

    let hw_hit = owner.path().join("hw-hit");
    write_test_executable(&hw_hit, "#!/bin/sh\nexit 0\n");
    let state_ok = owner.path().join("omarchy-state");
    write_test_executable(&state_ok, "#!/bin/sh\nexit 0\n");
    let sudo_ok = owner.path().join("sudo-ok");
    write_test_executable(&sudo_ok, "#!/bin/sh\nexit 0\n");
    let mut matched = Commands::new(false, runtime.clone());
    matched.native_fixture = Some(empty_fixture());
    matched.migration_overrides = Some(MigrationTestOverrides {
        helper_overrides: std::collections::BTreeMap::from([
            ("omarchy-hw-facetimehd", hw_hit.clone()),
            ("omarchy-state", state_ok),
        ]),
        installed_packages: Some(std::collections::BTreeSet::from([
            "facetimehd-firmware-fetcher",
        ])),
        sudo_program: Some(sudo_ok.clone()),
        ..Default::default()
    });
    matched
        .run_native_migration(NativeMigration::FacetimeHdCamera, None)
        .await
        .expect("matched facetimehd hardware installs driver and units");
    assert_eq!(
        matched.native_fixture.as_ref().unwrap().operations,
        vec![NativeOmarchyOperation::InstallFacetimeHd]
    );

    let mut preinstalled = Commands::new(false, runtime);
    preinstalled.native_fixture = Some(empty_fixture());
    preinstalled.migration_overrides = Some(MigrationTestOverrides {
        helper_overrides: std::collections::BTreeMap::from([("omarchy-hw-facetimehd", hw_hit)]),
        installed_packages: Some(std::collections::BTreeSet::from([
            "bcwc-pcie",
            "facetimehd-firmware",
        ])),
        sudo_program: Some(sudo_ok),
        ..Default::default()
    });
    preinstalled
        .run_native_migration(NativeMigration::FacetimeHdCamera, None)
        .await
        .expect("preinstalled facetimehd hardware skips package install and fetcher service");
    assert!(
        preinstalled
            .native_fixture
            .as_ref()
            .unwrap()
            .operations
            .is_empty()
    );
}

pub(super) async fn check_pi_and_kmscon_installation() {
    let owner = private_directory();
    let runtime = OmarchyRuntime {
        root: owner.path().to_path_buf(),
        migration_state: owner.path().join("markers"),
    };
    let empty_fixture = || NativeMigrationFixture {
        operations: Vec::new(),
        failure: None,
        desktop_database_program: "false",
    };

    let mut kmscon = Commands::new(false, runtime.clone());
    kmscon.native_fixture = Some(empty_fixture());
    kmscon.migration_overrides = Some(MigrationTestOverrides::default());
    let _ = kmscon.resolve_optional_helper("sh");
    kmscon
        .run_native_migration(NativeMigration::Kmscon, None)
        .await
        .expect("kmscon migration runs native package install");
    kmscon
        .run_native_migration(NativeMigration::PodmanAndCrun, None)
        .await
        .expect("podman and crun migration runs native package install");
    assert_eq!(
        kmscon.native_fixture.as_ref().unwrap().operations,
        vec![
            NativeOmarchyOperation::InstallKmscon,
            NativeOmarchyOperation::InstallPodmanAndCrun,
        ]
    );

    let default_tools = owner.path().join("omarchy-mise-default-tools");
    write_test_executable(&default_tools, "#!/bin/sh\nprintf 'node\\n'\n");
    let mise_cleanup = owner.path().join("mise-cleanup");
    write_test_executable(
        &mise_cleanup,
        "#!/bin/sh\nif [ \"$1\" = ls ]; then printf '[{\"version\":\"1.0\",\"source\":null}]'; fi\nexit 0\n",
    );
    let mut pi_cleanup = Commands::new(false, runtime.clone());
    pi_cleanup.native_fixture = Some(empty_fixture());
    pi_cleanup.migration_overrides = Some(MigrationTestOverrides {
        helper_overrides: std::collections::BTreeMap::from([
            ("omarchy-mise-default-tools", default_tools.clone()),
            ("mise", mise_cleanup),
        ]),
        ..Default::default()
    });
    pi_cleanup
        .run_native_migration(NativeMigration::PiCodingAgent, None)
        .await
        .expect("pi migration removes non-user-declared mise tool");
    assert_eq!(
        pi_cleanup.native_fixture.as_ref().unwrap().operations,
        vec![NativeOmarchyOperation::InstallPiCodingAgent]
    );

    let mise_declared = owner.path().join("mise-declared");
    write_test_executable(
        &mise_declared,
        "#!/bin/sh\nprintf '[{\"version\":\"1.0\",\"source\":{\"type\":\"mise.toml\"}}]'\n",
    );
    let mut pi_declared = Commands::new(false, runtime.clone());
    pi_declared.native_fixture = Some(empty_fixture());
    pi_declared.migration_overrides = Some(MigrationTestOverrides {
        helper_overrides: std::collections::BTreeMap::from([
            ("omarchy-mise-default-tools", default_tools.clone()),
            ("mise", mise_declared),
        ]),
        ..Default::default()
    });
    pi_declared
        .run_native_migration(NativeMigration::PiCodingAgent, None)
        .await
        .expect("pi migration keeps user-declared mise tool");

    let mise_empty = owner.path().join("mise-empty");
    write_test_executable(
        &mise_empty,
        "#!/bin/sh\nif [ \"$1\" = ls ]; then printf '[]'; fi\nexit 0\n",
    );
    let mut pi_empty = Commands::new(false, runtime.clone());
    pi_empty.native_fixture = Some(empty_fixture());
    pi_empty.migration_overrides = Some(MigrationTestOverrides {
        helper_overrides: std::collections::BTreeMap::from([
            ("omarchy-mise-default-tools", default_tools.clone()),
            ("mise", mise_empty),
        ]),
        ..Default::default()
    });
    pi_empty
        .run_native_migration(NativeMigration::PiCodingAgent, None)
        .await
        .expect("pi migration skips uninstall when mise list is empty");

    let mise_fail = owner.path().join("mise-fail");
    write_test_executable(&mise_fail, "#!/bin/sh\nexit 1\n");
    let mut pi_mise_fail = Commands::new(false, runtime.clone());
    pi_mise_fail.native_fixture = Some(empty_fixture());
    pi_mise_fail.migration_overrides = Some(MigrationTestOverrides {
        helper_overrides: std::collections::BTreeMap::from([
            ("omarchy-mise-default-tools", default_tools.clone()),
            ("mise", mise_fail),
        ]),
        ..Default::default()
    });
    pi_mise_fail
        .run_native_migration(NativeMigration::PiCodingAgent, None)
        .await
        .expect("pi migration tolerates non-zero mise ls exit");

    let mut pi_no_mise = Commands::new(false, runtime);
    pi_no_mise.native_fixture = Some(empty_fixture());
    pi_no_mise.migration_overrides = Some(MigrationTestOverrides {
        helper_overrides: std::collections::BTreeMap::from([(
            "omarchy-mise-default-tools",
            default_tools,
        )]),
        absent_optional_helpers: std::collections::BTreeSet::from(["mise"]),
        ..Default::default()
    });
    pi_no_mise
        .run_native_migration(NativeMigration::PiCodingAgent, None)
        .await
        .expect("pi migration succeeds when mise is absent");
}

#[test]
fn published_surface_and_podman_migrations_resolve_to_native_equivalents() {
    let owner = private_directory();
    let migrations = owner.path().join("migrations");
    let markers = owner.path().join("markers");
    std::fs::create_dir(&migrations).expect("create migrations dir");
    std::fs::write(
            migrations.join("1794864665.sh"),
            concat!(
                "echo \"Install the Surface Laptop 7 15\\\"'s support package on installs made before it existed\"\n\n",
                "# microsoft-surface-laptop-7-support reads the battery pack's cycle count from\n",
                "# the Surface controller (surface-laptop-7-battery) and keeps the infrared\n",
                "# camera out of camera pickers. Its timer checks for this laptop itself and\n",
                "# starts at the next boot.\n",
                "if ! omarchy-hw-aarch64-qualcomm || ! omarchy-hw-match-device-tree microsoft,romulus15; then\n",
                "  exit 0\n",
                "fi\n\n",
                "omarchy-pkg-add microsoft-surface-laptop-7-support\n",
            ),
        )
        .expect("write 1794864665.sh");
    std::fs::write(
            migrations.join("1795337583.sh"),
            concat!(
                "echo \"Install the Surface Laptop 7 13.8\\\"'s Wi-Fi and Bluetooth addresses, iptsd and camera relay\"\n\n",
                "# See install/hardware/microsoft/surface-laptop-7.sh. Without the addresses\n",
                "# Bluetooth has no controller, iptsd gives the touchpad its gestures and runs\n",
                "# the touchscreen, and microsoft-surface-laptop-7-support relays the front\n",
                "# camera to a webcam device. Packages already installed are skipped.\n",
                "if ! omarchy-hw-aarch64-qualcomm || ! omarchy-hw-match-device-tree microsoft,romulus13; then\n",
                "  exit 0\n",
                "fi\n\n",
                "omarchy-pkg-add microsoft-surface-snapdragon-addresses iptsd microsoft-surface-laptop-7-support\n",
            ),
        )
        .expect("write 1795337583.sh");
    std::fs::write(
        migrations.join("1795284903.sh"),
        r#"echo "Install the FaceTime HD camera driver on Intel Macs that have one"

# Fresh installs get this from install/hardware/apple/fix-facetimehd.sh. Existing
# Macs only pick it up on omarchy update via this migration.
if omarchy-hw-facetimehd; then
  source "$OMARCHY_PATH/install/hardware/apple/fix-facetimehd.sh"

  # The module only loads at boot, so the camera stays missing until then.
  (( ${#packages[@]} == 0 )) || omarchy-state set reboot-required

  # The leaf only enables the fetch for the next boot; on a running system it can start now.
  if pacman -Q facetimehd-firmware-fetcher &>/dev/null; then
    sudo systemctl start --no-block facetimehd-firmware-fetcher.service
  fi
fi
"#,
    )
    .expect("write 1795284903.sh");
    std::fs::write(
        migrations.join("1795318856.sh"),
        r#"echo "Install Pi as a package instead of a mise tool"

# The settings package drops Pi's mise declaration. Until it has, stay pending:
# the declaration would only install Pi through mise again.
if omarchy-mise-default-tools list | grep -qx pi; then
  echo "Waiting for the omarchy-settings package that drops Pi from the default mise tools" >&2
  exit 75
fi

omarchy-pkg-add pi-coding-agent

# mise's shims come before /usr/bin on PATH, and the shim left by the dropped
# declaration fails rather than falling through to the package. A Pi the user
# declared in a mise config of their own is theirs and stays.
if ! mise ls pi --json | jq -e 'any(.[]; .source)' >/dev/null; then
  mise uninstall --all pi
  mise reshim
fi
"#,
    )
    .expect("write 1795318856.sh");
    std::fs::write(
        migrations.join("1795354955.sh"),
        r#"echo "Install kmscon, which setup after a factory reset is drawn in"

omarchy-pkg-add kmscon
"#,
    )
    .expect("write 1795354955.sh");
    std::fs::write(
            migrations.join("1795354646.sh"),
            concat!(
                "echo \"Install Podman and crun, which run local models, on machines installed before they were base packages\"\n\n",
                "omarchy-pkg-add podman crun\n",
            ),
        )
        .expect("write 1795354646.sh");

    let pending = pending_migrations(&migrations, &markers).expect("resolve published migrations");
    assert_eq!(pending.len(), 6);
    assert_eq!(
        pending[0].native,
        Some(NativeMigration::SkipQualcommHardware)
    );
    assert_eq!(pending[1].native, Some(NativeMigration::FacetimeHdCamera));
    assert_eq!(pending[2].native, Some(NativeMigration::PiCodingAgent));
    assert_eq!(
        pending[3].native,
        Some(NativeMigration::SkipQualcommHardware)
    );
    assert_eq!(pending[4].native, Some(NativeMigration::PodmanAndCrun));
    assert_eq!(pending[5].native, Some(NativeMigration::Kmscon));
}
