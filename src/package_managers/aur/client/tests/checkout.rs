use std::path::PathBuf;

pub(super) struct TaintedCheckout {
    pub(super) remote: PathBuf,
    pub(super) checkout: PathBuf,
    pub(super) outside: PathBuf,
    pub(super) marker: PathBuf,
}

pub(super) fn tainted(temp: &tempfile::TempDir) -> TaintedCheckout {
    let remote = temp.path().join("remote.git");
    let seed = temp.path().join("seed");
    let checkout = temp.path().join("checkout");

    let git = |args: &[&std::ffi::OsStr]| {
        std::process::Command::new("git")
            .args(args)
            .output()
            .unwrap()
    };
    assert!(
        git(&["init".as_ref(), "--bare".as_ref(), remote.as_os_str()])
            .status
            .success()
    );
    assert!(
        git(&[
            "-C".as_ref(),
            remote.as_os_str(),
            "config".as_ref(),
            "uploadpack.allowFilter".as_ref(),
            "true".as_ref(),
        ])
        .status
        .success()
    );
    assert!(git(&["init".as_ref(), seed.as_os_str()]).status.success());
    assert!(
        git(&[
            "-C".as_ref(),
            seed.as_os_str(),
            "config".as_ref(),
            "user.email".as_ref(),
            "test@example.invalid".as_ref(),
        ])
        .status
        .success()
    );
    assert!(
        git(&[
            "-C".as_ref(),
            seed.as_os_str(),
            "config".as_ref(),
            "user.name".as_ref(),
            "OMG test".as_ref(),
        ])
        .status
        .success()
    );
    assert!(
        git(&[
            "-C".as_ref(),
            seed.as_os_str(),
            "config".as_ref(),
            "commit.gpgsign".as_ref(),
            "false".as_ref(),
        ])
        .status
        .success()
    );
    std::fs::write(seed.join("PKGBUILD"), "pkgver=1\n").unwrap();
    assert!(
        git(&[
            "-C".as_ref(),
            seed.as_os_str(),
            "add".as_ref(),
            "PKGBUILD".as_ref(),
        ])
        .status
        .success()
    );
    assert!(
        git(&[
            "-C".as_ref(),
            seed.as_os_str(),
            "commit".as_ref(),
            "-m".as_ref(),
            "initial".as_ref(),
        ])
        .status
        .success()
    );
    assert!(
        git(&[
            "-C".as_ref(),
            seed.as_os_str(),
            "remote".as_ref(),
            "add".as_ref(),
            "origin".as_ref(),
            remote.as_os_str(),
        ])
        .status
        .success()
    );
    assert!(
        git(&[
            "-C".as_ref(),
            seed.as_os_str(),
            "push".as_ref(),
            "-u".as_ref(),
            "origin".as_ref(),
            "HEAD".as_ref(),
        ])
        .status
        .success()
    );
    assert!(
        git(&["clone".as_ref(), remote.as_os_str(), checkout.as_os_str(),])
            .status
            .success()
    );
    std::fs::write(checkout.join("PKGBUILD"), "pkgver=2\n").unwrap();

    // Taint the checkout the way a sandboxed PKGBUILD can. Each vector
    // reaches Git state that `git clean -fd` never removes, so an in-place
    // refresh would execute the filter on the host.
    let marker = temp.path().join("filter-executed");
    let filter = format!("touch {}; cat", marker.display());
    assert!(
        git(&[
            "-C".as_ref(),
            checkout.as_os_str(),
            "config".as_ref(),
            "filter.hostile.smudge".as_ref(),
            filter.as_ref()
        ])
        .status
        .success()
    );
    // 1. Work-tree attributes (the only vector the previous test covered).
    std::fs::write(checkout.join(".gitattributes"), "* filter=hostile\n").unwrap();
    // 2. Repository-local attributes, which outrank the work tree.
    std::fs::create_dir_all(checkout.join(".git/info")).unwrap();
    std::fs::write(checkout.join(".git/info/attributes"), "* filter=hostile\n").unwrap();
    // 3. A config-selected attributes file outside the work tree.
    let external_attributes = temp.path().join("external-attributes");
    std::fs::write(&external_attributes, "* filter=hostile\n").unwrap();
    assert!(
        git(&[
            "-C".as_ref(),
            checkout.as_os_str(),
            "config".as_ref(),
            "core.attributesFile".as_ref(),
            external_attributes.as_os_str(),
        ])
        .status
        .success()
    );
    // 4. A config-selected working tree pointing outside the checkout.
    let outside = temp.path().join("outside");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("precious.txt"), "keep\n").unwrap();
    assert!(
        git(&[
            "-C".as_ref(),
            checkout.as_os_str(),
            "config".as_ref(),
            "core.worktree".as_ref(),
            outside.as_os_str(),
        ])
        .status
        .success()
    );
    TaintedCheckout {
        remote,
        checkout,
        outside,
        marker,
    }
}

pub(super) fn with_new_commit(temp: &tempfile::TempDir) -> (PathBuf, PathBuf) {
    let remote = temp.path().join("remote.git");
    let seed = temp.path().join("seed");
    let checkout = temp.path().join("pkg");

    let git = |args: &[&std::ffi::OsStr]| {
        std::process::Command::new("git")
            .args(args)
            .output()
            .unwrap()
    };
    assert!(
        git(&["init".as_ref(), "--bare".as_ref(), remote.as_os_str()])
            .status
            .success()
    );
    assert!(
        git(&[
            "-C".as_ref(),
            remote.as_os_str(),
            "config".as_ref(),
            "uploadpack.allowFilter".as_ref(),
            "true".as_ref(),
        ])
        .status
        .success()
    );
    assert!(git(&["init".as_ref(), seed.as_os_str()]).status.success());
    for (key, value) in [
        ("user.email", "test@example.invalid"),
        ("user.name", "OMG test"),
        ("commit.gpgsign", "false"),
    ] {
        assert!(
            git(&[
                "-C".as_ref(),
                seed.as_os_str(),
                "config".as_ref(),
                key.as_ref(),
                value.as_ref(),
            ])
            .status
            .success()
        );
    }
    std::fs::write(seed.join("PKGBUILD"), "pkgver=1\n").unwrap();
    assert!(
        git(&[
            "-C".as_ref(),
            seed.as_os_str(),
            "add".as_ref(),
            "PKGBUILD".as_ref(),
        ])
        .status
        .success()
    );
    assert!(
        git(&[
            "-C".as_ref(),
            seed.as_os_str(),
            "commit".as_ref(),
            "-m".as_ref(),
            "initial".as_ref(),
        ])
        .status
        .success()
    );
    assert!(
        git(&[
            "-C".as_ref(),
            seed.as_os_str(),
            "remote".as_ref(),
            "add".as_ref(),
            "origin".as_ref(),
            remote.as_os_str(),
        ])
        .status
        .success()
    );
    assert!(
        git(&[
            "-C".as_ref(),
            seed.as_os_str(),
            "push".as_ref(),
            "-u".as_ref(),
            "origin".as_ref(),
            "HEAD".as_ref(),
        ])
        .status
        .success()
    );
    assert!(
        git(&["clone".as_ref(), remote.as_os_str(), checkout.as_os_str()])
            .status
            .success()
    );
    std::fs::write(seed.join("new-file"), "from-origin\n").unwrap();
    assert!(
        git(&[
            "-C".as_ref(),
            seed.as_os_str(),
            "add".as_ref(),
            "new-file".as_ref(),
        ])
        .status
        .success()
    );
    assert!(
        git(&[
            "-C".as_ref(),
            seed.as_os_str(),
            "commit".as_ref(),
            "-m".as_ref(),
            "add-file".as_ref(),
        ])
        .status
        .success()
    );
    assert!(
        git(&[
            "-C".as_ref(),
            seed.as_os_str(),
            "push".as_ref(),
            "origin".as_ref(),
            "HEAD".as_ref(),
        ])
        .status
        .success()
    );
    (remote, checkout)
}
