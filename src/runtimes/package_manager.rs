//! Selected managed-runtime authority retained through package installation.

use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result, ensure};

use super::common::{RuntimeLease, get_current_version, try_lock_runtime_use};
use super::security::{ReviewMode, RuntimeAdmission, RuntimeSecurity};

pub(crate) trait ReviewedTool {
    fn verify(&self, prefix: &Path) -> Result<()>;
}

pub(super) fn managed_versions(tools_dir: &Path, runtime: &str) -> Result<PathBuf> {
    let data_root = tools_dir
        .parent()
        .context("Tools directory has no OMG data root")?
        .canonicalize()?;
    let versions_root = data_root.join("versions");
    ensure!(
        std::fs::symlink_metadata(&versions_root)?.is_dir()
            && versions_root.canonicalize()?.parent() == Some(data_root.as_path()),
        "Managed runtime versions escape the OMG data root"
    );
    let versions = versions_root.join(runtime);
    ensure!(
        std::fs::symlink_metadata(&versions)?.is_dir()
            && versions.canonicalize()?.parent() == Some(versions_root.as_path()),
        "Managed {runtime} versions escape the OMG versions tree"
    );
    Ok(versions)
}

pub(super) struct SelectedRuntime {
    runtime: String,
    versions: PathBuf,
    version: String,
    root: PathBuf,
    _lease: RuntimeLease,
}

impl SelectedRuntime {
    pub(super) fn open(
        runtime: &str,
        tools_dir: &Path,
        missing_context: Option<&str>,
    ) -> Result<Self> {
        let versions = match missing_context {
            Some(message) => managed_versions(tools_dir, runtime).context(message.to_owned())?,
            None => managed_versions(tools_dir, runtime)?,
        };
        let lease = try_lock_runtime_use(&versions)?;
        let version = match missing_context {
            Some(message) => get_current_version(&versions).context(message.to_owned())?,
            None => get_current_version(&versions).with_context(|| {
                format!(
                    "Package installation requires a selected OMG-managed {runtime}; run omg use {runtime} <version> first"
                )
            })?,
        };
        crate::core::security::validate_runtime_version(&version)?;
        let root = versions.join(&version).canonicalize()?;
        ensure!(
            root.parent() == Some(versions.as_path()),
            "Selected managed {runtime} escapes its versions tree"
        );
        Ok(Self {
            runtime: runtime.to_owned(),
            versions,
            version,
            root,
            _lease: lease,
        })
    }

    pub(super) fn version(&self) -> &str {
        &self.version
    }

    pub(super) fn root(&self) -> &Path {
        &self.root
    }

    pub(super) fn verify_selection(&self) -> Result<()> {
        ensure!(
            get_current_version(&self.versions).as_deref() == Some(self.version.as_str())
                && self.versions.join(&self.version).canonicalize()? == self.root,
            "Selected managed {} changed after advisory review",
            self.runtime
        );
        Ok(())
    }

    pub(super) fn bin_dir(&self) -> Result<PathBuf> {
        let bin = self.root.join("bin").canonicalize()?;
        ensure!(
            bin.starts_with(&self.root) && bin.is_dir(),
            "Managed {} executable directory escapes its runtime",
            self.runtime
        );
        Ok(bin)
    }

    pub(super) fn resolve_contained_bin_entry(&self, name: &str) -> Result<PathBuf> {
        let mut components = Path::new(name).components();
        ensure!(
            matches!(components.next(), Some(Component::Normal(_))) && components.next().is_none(),
            "Managed command must be a single executable name"
        );
        let command = self.bin_dir()?.join(name).canonicalize()?;
        ensure!(
            command.starts_with(&self.root),
            "Managed {} command escapes its runtime",
            self.runtime
        );
        Ok(command)
    }
}

pub(crate) struct ManagedRuntime {
    selected: SelectedRuntime,
    admission: RuntimeAdmission,
}

impl ManagedRuntime {
    pub(crate) fn open(
        runtime: &str,
        tools_dir: &Path,
        security: &RuntimeSecurity,
    ) -> Result<Self> {
        ensure!(
            matches!(runtime, "rust" | "go" | "python" | "ruby" | "node"),
            "Unsupported package-manager runtime: {runtime}"
        );
        let selected = SelectedRuntime::open(runtime, tools_dir, None)?;
        let admission = security.installed(runtime, selected.root(), ReviewMode::FreshAttended)?;
        let managed = Self {
            selected,
            admission,
        };
        // `security.installed` already verified the runtime tree under the
        // shared use lease (flock(2)); only re-check selection here instead of
        // hashing the tree twice back-to-back.
        managed.verify_selection()?;
        Ok(managed)
    }

    pub(crate) fn command_path(&self, name: &str) -> Result<PathBuf> {
        let command = self.selected.resolve_contained_bin_entry(name)?;
        let metadata = std::fs::metadata(&command)?;
        ensure!(metadata.is_file(), "Managed command is not a regular file");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            ensure!(
                metadata.permissions().mode() & 0o111 != 0,
                "Managed command is not executable"
            );
        }
        // The shared `RuntimeLease` prevents concurrent runtime mutation and
        // `open`/`verify`/`identity_context` hash the full tree; checking
        // selection here avoids re-hashing up to 8 GiB on every executable lookup.
        self.verify_selection()?;
        Ok(command)
    }

    fn verify_selection(&self) -> Result<()> {
        self.selected.verify_selection()
    }

    pub(crate) fn verify(&self) -> Result<()> {
        self.verify_selection()?;
        self.admission.verify(self.selected.root())
    }

    pub(crate) fn identity_context(&self) -> Result<String> {
        self.verify_selection()?;
        // The admission rechecks the installed tree when it builds its identity.
        Ok(serde_json::json!({
            "runtime": self.selected.runtime,
            "version": self.selected.version,
            "root": self.selected.root,
            "admission": self.admission.identity_context()?,
        })
        .to_string())
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::{PermissionsExt, symlink};

    fn fixture(runtime: &str, commands: &[&str]) -> Result<(tempfile::TempDir, PathBuf)> {
        let owner = tempfile::tempdir()?;
        let root = owner.path().join("versions").join(runtime).join("1.78.0");
        fs::create_dir_all(root.join("bin"))?;
        fs::create_dir_all(root.join("lib"))?;
        for command in commands {
            fs::write(
                root.join("bin").join(command),
                b"controlled fixture executable",
            )
            .expect("write controlled managed command");
            fs::set_permissions(
                root.join("bin").join(command),
                fs::Permissions::from_mode(0o755),
            )
            .expect("mark controlled managed command executable");
        }
        fs::write(
            root.join("lib/implementation"),
            b"controlled implementation",
        )
        .expect("write controlled imported runtime implementation");
        super::super::security::fixture_prepare(runtime, "1.78.0", &root, &root)?;
        symlink(
            "1.78.0",
            root.parent()
                .context("Missing fixture parent")?
                .join("current"),
        )
        .expect("select the controlled managed runtime");
        Ok((owner, root))
    }

    #[test]
    fn selected_package_runtimes_share_use_and_exclude_mutation() -> Result<()> {
        let (owner, root) = fixture("rust", &["cargo", "rustc"])?;
        let tools = owner.path().join("tools");
        let first = ManagedRuntime::open("rust", &tools, &RuntimeSecurity::fixture())?;
        let second = ManagedRuntime::open("rust", &tools, &RuntimeSecurity::fixture())?;
        assert_eq!(first.selected.root(), root.canonicalize()?.as_path());
        assert_eq!(
            first.command_path("cargo")?,
            root.join("bin/cargo").canonicalize()?
        );
        assert!(
            super::super::common::try_lock_runtime_file(root.parent().unwrap(), ".mutation.lock")
                .is_err()
        );
        drop(first);
        assert!(
            super::super::common::try_lock_runtime_file(root.parent().unwrap(), ".mutation.lock")
                .is_err()
        );
        drop(second);
        let _mutation =
            super::super::common::try_lock_runtime_file(root.parent().unwrap(), ".mutation.lock")?;
        Ok(())
    }

    #[test]
    fn package_runtime_rechecks_imported_content_and_selected_version() -> Result<()> {
        let (owner, root) = fixture("go", &["go"])?;
        let managed = ManagedRuntime::open(
            "go",
            &owner.path().join("tools"),
            &RuntimeSecurity::fixture(),
        )
        .expect("open the admitted Go fixture");
        let context = managed.identity_context()?;
        assert_eq!(context, managed.identity_context()?);
        let encoded: serde_json::Value =
            serde_json::from_str(&context).expect("managed runtime context must remain valid JSON");
        assert_eq!(
            context,
            serde_json::to_string(&encoded).expect("serialize the controlled JSON value")
        );
        fs::write(root.join("lib/implementation"), b"changed implementation")?;
        assert!(managed.verify().is_err());
        assert!(managed.identity_context().is_err());
        fs::write(
            root.join("lib/implementation"),
            b"controlled implementation",
        )
        .expect("restore the reviewed runtime implementation");
        managed.verify()?;
        fs::remove_file(root.parent().unwrap().join("current"))?;
        assert!(managed.command_path("go").is_err());
        assert!(managed.identity_context().is_err());
        Ok(())
    }

    #[test]
    fn package_runtime_never_falls_back_to_an_ambient_or_external_selection() -> Result<()> {
        let owner = tempfile::tempdir()?;
        fs::create_dir_all(owner.path().join("versions/go"))?;
        assert!(
            ManagedRuntime::open(
                "go",
                &owner.path().join("tools"),
                &RuntimeSecurity::fixture()
            )
            .is_err()
        );
        let external = tempfile::tempdir()?;
        fs::create_dir(external.path().join("1.78.0"))?;
        symlink(
            external.path().join("1.78.0"),
            owner.path().join("versions/go/current"),
        )
        .expect("create the external-selection refusal control");
        assert!(
            ManagedRuntime::open(
                "go",
                &owner.path().join("tools"),
                &RuntimeSecurity::fixture()
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn package_commands_reject_missing_nonregular_escaping_and_nonexecutable_targets() -> Result<()>
    {
        let (owner, root) = fixture("python", &["python3"])?;
        fs::create_dir(root.join("bin/directory"))?;
        fs::write(root.join("bin/not-executable"), b"not executable")?;
        fs::set_permissions(
            root.join("bin/not-executable"),
            fs::Permissions::from_mode(0o644),
        )
        .expect("mark nonexecutable command control");
        let outside = owner.path().join("outside");
        fs::write(&outside, b"external executable")?;
        fs::set_permissions(&outside, fs::Permissions::from_mode(0o755))?;
        symlink(&outside, root.join("bin/escaping"))?;
        // Escaping content is rejected by the full runtime admission before any command can run.
        assert!(
            ManagedRuntime::open(
                "python",
                &owner.path().join("tools"),
                &RuntimeSecurity::fixture()
            )
            .is_err()
        );
        fs::remove_file(root.join("bin/escaping"))?;
        super::super::security::fixture_prepare("python", "1.78.0", &root, &root)?;
        let managed = ManagedRuntime::open(
            "python",
            &owner.path().join("tools"),
            &RuntimeSecurity::fixture(),
        )
        .expect("open the Python command-validation fixture");
        assert!(managed.command_path("missing").is_err());
        assert!(managed.command_path("directory").is_err());
        assert!(managed.command_path("not-executable").is_err());
        assert!(managed.command_path("../outside").is_err());
        assert!(managed.command_path("/usr/bin/python3").is_err());
        Ok(())
    }

    #[test]
    fn python_command_may_resolve_a_contained_publisher_link() -> Result<()> {
        let (owner, root) = fixture("python", &["python3"])?;
        symlink("python3", root.join("bin/python"))?;
        super::super::security::fixture_prepare("python", "1.78.0", &root, &root)?;
        let managed = ManagedRuntime::open(
            "python",
            &owner.path().join("tools"),
            &RuntimeSecurity::fixture(),
        )
        .expect("open the contained Python-link fixture");
        assert_eq!(
            managed.command_path("python")?,
            root.join("bin/python3").canonicalize()?
        );
        Ok(())
    }

    #[test]
    fn package_runtime_refuses_redirected_versions_roots_and_unsupported_managers() -> Result<()> {
        let owner = tempfile::tempdir()?;
        let external = tempfile::tempdir()?;
        let tools = owner.path().join("tools");
        fs::create_dir(external.path().join("go"))?;
        symlink(external.path(), owner.path().join("versions"))?;
        assert!(ManagedRuntime::open("go", &tools, &RuntimeSecurity::fixture()).is_err());
        fs::remove_file(owner.path().join("versions"))?;
        fs::create_dir(owner.path().join("versions"))?;
        symlink(external.path().join("go"), owner.path().join("versions/go"))?;
        assert!(ManagedRuntime::open("go", &tools, &RuntimeSecurity::fixture()).is_err());
        assert!(ManagedRuntime::open("unknown", &tools, &RuntimeSecurity::fixture()).is_err());
        assert!(ManagedRuntime::open("go", Path::new("/"), &RuntimeSecurity::fixture()).is_err());
        Ok(())
    }

    #[test]
    fn managed_runtime_accepts_node_and_resolves_bin_entries() -> Result<()> {
        let (owner, root) = fixture("node", &["node", "npm"])?;
        let managed = ManagedRuntime::open(
            "node",
            &owner.path().join("tools"),
            &RuntimeSecurity::fixture(),
        )?;
        assert_eq!(
            managed.command_path("node")?,
            root.join("bin/node").canonicalize()?
        );
        Ok(())
    }
}
