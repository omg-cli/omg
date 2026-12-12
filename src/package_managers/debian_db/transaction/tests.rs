use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use super::archive::{unpack_deb_standalone, with_decompressed_tar};
use super::extract::{
    PartialExtractionError, extract_tar_stream, extract_tar_stream_to_root_at,
    track_partial_extraction,
};
use super::guards::{
    DpkgTransactionJournalGuard, JOURNAL_NAME, acquire_dpkg_locks_at, stale_transaction_journal,
};
use super::info::{
    copy_control_file, dpkg_info_candidates, remove_package_files_from_paths, write_dpkg_file_list,
};
use super::removal::removal_on_blocking_pool;
use super::removal_plan::plan_debian_removal;
use super::rollback::{remove_file_if_present, restore_backup};
use super::scripts::run_maintainer_script_with_timeout;
use super::status::merge_status_entries;
use super::*;
use crate::runtimes::common::{BudgetedReader, BudgetedSink, BudgetedWriter, decode_xz_to};

/// Detect the compression format of a `.tar.<ext>` payload and return a
/// reader over the decompressed tar bytes. Every decoder is wrapped so the
/// decompressed-size budget is enforced while bytes are produced; a bomb
/// aborts mid-stream instead of exhausting memory.
fn tar_payload_reader(data: &[u8]) -> Result<Box<dyn Read + '_>> {
    tar_payload_reader_with_budget(data, BudgetedSink::max_budget())
}

/// [`tar_payload_reader`] with an explicit budget; tests use a small budget
/// so the abort path is exercisable without gigabyte allocations.
fn tar_payload_reader_with_budget(data: &[u8], budget: u64) -> Result<Box<dyn Read + '_>> {
    if data.len() > 4 && data.starts_with(b"\x28\xb5\x2f\xfd") {
        // Zstd: Fast decompression, good compression
        let decoder = ruzstd::decoding::StreamingDecoder::new(std::io::Cursor::new(data))
            .map_err(|e| anyhow::anyhow!("Failed to create zstd decoder: {e}"))?;
        return Ok(Box::new(BudgetedReader::new(decoder, budget)));
    }

    if data.len() > 6 && data.starts_with(b"\xfd7zXZ\x00") {
        // Bound output while the shared decoder verifies the full stream.
        let mut sink = BudgetedSink::with_budget(budget);
        decode_xz_to(std::io::Cursor::new(data), &mut sink)
            .map_err(|e| anyhow::anyhow!("Failed to decompress XZ payload: {e}"))?;
        return Ok(Box::new(std::io::Cursor::new(sink.into_inner())));
    }

    if data.len() > 2 && data[0] == 0x1f && data[1] == 0x8b {
        // Gzip: legacy packages
        let decoder = flate2::read::GzDecoder::new(data);
        return Ok(Box::new(BudgetedReader::new(decoder, budget)));
    }

    // Uncompressed tar
    Ok(Box::new(std::io::Cursor::new(data)))
}

fn extract_tar_to_root_at(root: &Path, data: &[u8]) -> Result<Vec<PathBuf>> {
    let mut reader = tar_payload_reader(data)?;
    track_partial_extraction(|files| extract_tar_stream_to_root_at(root, reader.as_mut(), files))
        .map(|files| files.rollback_paths)
}

fn path_exists_without_following_symlinks(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error).with_context(|| format!("Failed to inspect {}", path.display())),
    }
}

fn external_record_lock_available(path: &Path) -> bool {
    let output = Command::new("python3")
        .args([
            "-c",
            "import fcntl,sys\nf=open(sys.argv[1], 'r+')\ntry: fcntl.lockf(f, fcntl.LOCK_EX | fcntl.LOCK_NB)\nexcept BlockingIOError: sys.exit(1)",
        ])
        .arg(path)
        .output()
        .expect("external POSIX lock probe");
    match output.status.code() {
        Some(0) => true,
        Some(1) => false,
        code => panic!("lock probe failed ({code:?}): {:?}", output.stderr),
    }
}

async fn test_guards(
    directory: &Path,
    mutex: &Arc<tokio::sync::Mutex<()>>,
    action: &'static str,
) -> TransactionGuards {
    TransactionGuards::acquire_at(
        Arc::clone(mutex),
        directory.to_path_buf(),
        action,
        vec!["fixture".to_string()],
    )
    .await
    .expect("transaction guards")
}

async fn wait_for_fifo_reader(path: &Path) -> fs::File {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match fs::OpenOptions::new()
                .write(true)
                .custom_flags(nix::libc::O_NONBLOCK)
                .open(path)
            {
                Ok(writer) => break writer,
                Err(error) if error.raw_os_error() == Some(nix::libc::ENXIO) => {
                    tokio::task::yield_now().await;
                }
                Err(error) => panic!("opening worker FIFO failed: {error}"),
            }
        }
    })
    .await
    .expect("worker did not read FIFO")
}

fn assert_worker_owns_guards(directory: &Path, mutex: &tokio::sync::Mutex<()>) {
    assert!(mutex.try_lock().is_err());
    assert!(!external_record_lock_available(
        &directory.join("lock-frontend")
    ));
    assert!(!external_record_lock_available(&directory.join("lock")));
    assert!(
        stale_transaction_journal(&directory.join(JOURNAL_NAME))
            .unwrap()
            .is_some()
    );
}

async fn wait_for_worker_release(directory: &Path, mutex: &tokio::sync::Mutex<()>) {
    let _finished = tokio::time::timeout(Duration::from_secs(5), mutex.lock())
        .await
        .expect("worker did not release process lock");
    assert!(external_record_lock_available(
        &directory.join("lock-frontend")
    ));
    assert!(external_record_lock_available(&directory.join("lock")));
}

#[tokio::test]
async fn cancelled_lock_wait_releases_frontend_while_database_stays_busy() -> Result<()> {
    use std::process::Stdio;

    let directory = tempfile::tempdir()?;
    let frontend = directory.path().join("lock-frontend");
    let database = directory.path().join("lock");
    // A different process must hold the record lock. Hold it until after
    // the abandoned worker has exited, so F_SETLKW would fail this test.
    let mut holder = Command::new("python3")
        .args(["-c", "import fcntl,sys,select\nf=open(sys.argv[1],'w')\nfcntl.lockf(f,fcntl.LOCK_EX)\nprint('1',flush=True)\nselect.select([sys.stdin],[],[],15)"])
        .arg(&database)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    holder.stdout.take().unwrap().read_exact(&mut [0])?;
    let mutex = Arc::new(tokio::sync::Mutex::new(()));
    let waiter = tokio::spawn(TransactionGuards::acquire_at(
        Arc::clone(&mutex),
        directory.path().to_owned(),
        "install-upgrade",
        vec![],
    ));
    tokio::time::timeout(Duration::from_secs(5), async {
        while !frontend.exists() || external_record_lock_available(&frontend) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("worker did not take frontend lock");
    assert!(mutex.try_lock().is_err());
    waiter.abort();
    assert!(waiter.await.is_err_and(|error| error.is_cancelled()));
    let _finished = tokio::time::timeout(Duration::from_secs(5), mutex.lock()).await?;
    assert!(external_record_lock_available(&frontend));
    assert!(!external_record_lock_available(&database));
    assert!(!directory.path().join(JOURNAL_NAME).exists());
    drop(holder.stdin.take());
    assert!(holder.wait()?.success());
    Ok(())
}

#[derive(Clone, Copy)]
enum RemovalOutcome {
    Success,
    Failure,
    Panic,
}

async fn check_removal_guard_lifetime(cancel_waiter: bool, outcome: RemovalOutcome) {
    let directory = tempfile::tempdir().expect("removal fixture");
    let frontend = directory.path().join("lock-frontend");
    let database = directory.path().join("lock");
    let journal_path = directory.path().join(JOURNAL_NAME);
    let finalized = directory.path().join("finalized");
    let process_mutex = Arc::new(tokio::sync::Mutex::new(()));
    let guards = test_guards(directory.path(), &process_mutex, "remove").await;
    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    let (finished_tx, finished_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let final_path = finalized.clone();
    let waiter = tokio::spawn(removal_on_blocking_pool(guards, move |begin_mutation| {
        started_tx.send(()).expect("worker started");
        release_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("release worker");
        begin_mutation();
        fs::write(final_path, b"finalized")?;
        finished_tx.send(()).expect("worker finalized");
        match outcome {
            RemovalOutcome::Success => Ok(()),
            RemovalOutcome::Failure => anyhow::bail!("fixture removal failed"),
            RemovalOutcome::Panic => panic!("fixture removal panicked"),
        }
    }));
    tokio::time::timeout(Duration::from_secs(5), started_rx)
        .await
        .expect("worker start timeout")
        .expect("worker start");
    if cancel_waiter {
        waiter.abort();
    }
    // Capture observations before releasing the worker, but assert after
    // release so a regression cannot leave the blocking pool hung.
    if cancel_waiter {
        assert!(waiter.await.expect_err("cancelled waiter").is_cancelled());
        let process_held = process_mutex.try_lock().is_err();
        let journal_visible = stale_transaction_journal(&journal_path)
            .expect("read journal")
            .is_some();
        let frontend_held = !external_record_lock_available(&frontend);
        let database_held = !external_record_lock_available(&database);
        release_tx.send(()).expect("release worker");
        tokio::time::timeout(Duration::from_secs(5), finished_rx)
            .await
            .expect("worker finalization timeout")
            .expect("worker finalization");
        let _completed = tokio::time::timeout(Duration::from_secs(5), process_mutex.lock())
            .await
            .expect("worker completion timeout");
        assert!(
            process_held,
            "cancelled waiter released process lock before worker completion: journal_visible={journal_visible}, frontend_held={frontend_held}, database_held={database_held}"
        );
        assert!(
            journal_visible,
            "cancelled waiter cleared in-flight journal"
        );
        assert!(
            frontend_held,
            "cancelled waiter released frontend record lock"
        );
        assert!(
            database_held,
            "cancelled waiter released database record lock"
        );
    } else {
        assert!(process_mutex.try_lock().is_err());
        assert!(journal_path.exists());
        assert!(!external_record_lock_available(&frontend));
        assert!(!external_record_lock_available(&database));
        release_tx.send(()).expect("release worker");
        let result = waiter.await.expect("worker waiter");
        match outcome {
            RemovalOutcome::Success => result.expect("normal removal completion"),
            RemovalOutcome::Failure => assert_eq!(
                result.expect_err("worker failure").to_string(),
                "fixture removal failed"
            ),
            RemovalOutcome::Panic => assert!(
                result
                    .expect_err("worker panic")
                    .downcast_ref::<tokio::task::JoinError>()
                    .is_some_and(tokio::task::JoinError::is_panic)
            ),
        }
    }
    assert!(
        finalized.exists(),
        "worker must finalize before releasing guards"
    );
    if matches!(outcome, RemovalOutcome::Success) {
        assert!(!journal_path.exists());
    } else {
        assert!(stale_transaction_journal(&journal_path).unwrap().is_some());
        assert!(DpkgTransactionJournalGuard::acquire_at(&journal_path, "remove", &[]).is_err());
    }
    assert!(process_mutex.try_lock().is_ok());
    assert!(external_record_lock_available(&frontend));
    assert!(external_record_lock_available(&database));
}

#[tokio::test]
async fn removal_cancelled_waiter_retains_guards_until_success() {
    check_removal_guard_lifetime(true, RemovalOutcome::Success).await;
}

#[tokio::test]
async fn removal_cancelled_waiter_retains_guards_until_failure() {
    check_removal_guard_lifetime(true, RemovalOutcome::Failure).await;
}

#[tokio::test]
async fn removal_cancelled_waiter_keeps_journal_after_worker_panic() {
    check_removal_guard_lifetime(true, RemovalOutcome::Panic).await;
}

#[tokio::test]
async fn removal_normal_completion_releases_guards() {
    check_removal_guard_lifetime(false, RemovalOutcome::Success).await;
}

#[tokio::test]
async fn removal_worker_failure_releases_guards_and_returns_error() {
    check_removal_guard_lifetime(false, RemovalOutcome::Failure).await;
}

#[tokio::test]
async fn removal_worker_panic_keeps_journal_and_releases_locks() {
    check_removal_guard_lifetime(false, RemovalOutcome::Panic).await;
}

#[tokio::test]
async fn removal_validation_failure_clears_journal_before_mutation() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let mutex = Arc::new(tokio::sync::Mutex::new(()));
    let guards = test_guards(directory.path(), &mutex, "remove").await;
    let error = removal_on_blocking_pool(guards, |_| {
        Transaction::require_package_installed("fixture", false)
    })
    .await
    .expect_err("fixture validation must fail");
    assert_eq!(error.to_string(), "package fixture is not installed");
    assert!(!directory.path().join(JOURNAL_NAME).exists());
    wait_for_worker_release(directory.path(), &mutex).await;
    Ok(())
}

async fn configure_on_test_locks(transaction: &mut Transaction) -> Result<()> {
    let lock_directory = tempfile::tempdir().expect("lock directory");
    let mutex = Arc::new(tokio::sync::Mutex::new(()));
    let guards = test_guards(lock_directory.path(), &mutex, "install-upgrade").await;
    transaction
        .install_on_worker(guards, lock_directory.path().to_owned(), |_| async {
            Vec::new()
        })
        .await
}

/// Wave-8 durability fix: an interrupted transaction leaves a recovery
/// marker; the next transaction must refuse until the operator resolves.
#[test]
fn journal_acquire_blocks_until_cleared_and_round_trips() {
    let temp = tempfile::TempDir::new().unwrap();
    let path = temp.path().join("omg-transaction-journal.json");

    // Fresh directory: acquire writes the marker.
    let guard = DpkgTransactionJournalGuard::acquire_at(
        &path,
        "install-upgrade",
        &["vim".to_string(), "curl".to_string()],
    )
    .expect("acquire on clean state");
    assert!(path.exists());

    // While the marker exists, a second transaction is refused with a
    // remediation hint.
    let refusal =
        DpkgTransactionJournalGuard::acquire_at(&path, "install-upgrade", &["other".to_string()]);
    let message = refusal.expect_err("stale journal must block").to_string();
    assert!(message.contains("interrupted"), "got: {message}");
    assert!(message.contains("dpkg --configure -a"), "got: {message}");

    // Dropping the guard clears the marker and unblocks the next run.
    drop(guard);
    assert!(!path.exists());
    assert!(DpkgTransactionJournalGuard::acquire_at(&path, "remove", &["vim".to_string()]).is_ok());
}

/// A corrupt journal means unknown state: the next transaction must still
/// refuse (fail-safe), with a message pointing at the file.
#[test]
fn journal_corrupt_marker_blocks_with_remediation() {
    let temp = tempfile::TempDir::new().unwrap();
    let path = temp.path().join("omg-transaction-journal.json");
    std::fs::write(&path, b"{ not valid json").unwrap();
    let refusal =
        DpkgTransactionJournalGuard::acquire_at(&path, "install-upgrade", &["vim".to_string()]);
    assert!(refusal.is_err(), "corrupt marker must block");
}

#[test]
fn journal_invalid_utf8_blocks_acquisition_and_preserves_marker() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let marker = temp.path().join("journal.json");
    let original = [0xff, 0x00, 0x7f];
    fs::write(&marker, original)?;

    let error = DpkgTransactionJournalGuard::acquire_at(&marker, "remove", &[])
        .expect_err("invalid marker must block the transaction");
    let message = error.to_string();
    assert!(message.contains("interrupted"), "{message}");
    assert!(message.contains(&marker.display().to_string()), "{message}");
    assert_eq!(fs::read(&marker)?, original);
    Ok(())
}

#[test]
fn journal_dangling_symlink_is_preserved_and_blocks_acquisition() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let marker = temp.path().join("journal.json");
    let target = temp.path().join("missing");
    std::os::unix::fs::symlink(&target, &marker)?;

    let error = DpkgTransactionJournalGuard::acquire_at(&marker, "remove", &[])
        .expect_err("a dangling symlink is an existing marker");
    assert!(
        error
            .to_string()
            .contains("regular dpkg transaction journal")
    );
    assert_eq!(fs::read_link(&marker)?, target);
    assert!(!target.exists());
    Ok(())
}

#[test]
fn maintainer_scripts_receive_the_dpkg_environment_contract() {
    let directory = tempfile::tempdir().expect("tempdir");
    let script = directory.path().join("demo.postinst");
    let body = format!(
        "#!/bin/sh\n\
         [ \"$DPKG_ROOT\" = \"\" ] || exit 10\n\
         [ \"$DPKG_ADMINDIR\" = \"/var/lib/dpkg\" ] || exit 11\n\
         [ \"$DPKG_MAINTSCRIPT_PACKAGE\" = \"demo\" ] || exit 12\n\
         [ \"$DPKG_MAINTSCRIPT_ARCH\" = \"{}\" ] || exit 13\n\
         [ \"$DPKG_MAINTSCRIPT_NAME\" = \"postinst\" ] || exit 14\n\
         [ \"$DPKG_MAINTSCRIPT_DEBUG\" = \"0\" ] || exit 15\n\
         [ \"$1\" = \"configure\" ] || exit 16\n",
        super::super::debian_arch()
    );
    fs::write(&script, body).expect("write maintainer script");

    run_maintainer_script_with_timeout(&script, "demo", "configure", Duration::from_secs(2))
        .expect("maintainer script contract");
}

#[test]
fn timed_out_maintainer_script_is_terminated() {
    let directory = tempfile::tempdir().expect("tempdir");
    let script = directory.path().join("demo.postinst");
    fs::write(&script, "#!/bin/sh\nexec sleep 5\n").expect("write maintainer script");

    let error = run_maintainer_script_with_timeout(
        &script,
        "demo",
        "configure",
        Duration::from_millis(100),
    )
    .expect_err("hung maintainer script must time out");

    assert!(error.to_string().contains("timed out"), "{error:#}");
}

#[test]
fn dpkg_file_list_records_files_and_directories_for_removal() {
    let temp = tempfile::tempdir().expect("tempdir");
    let info_dir = temp.path().join("info");
    let installed_dir = temp.path().join("usr/share/example");
    let installed_file = installed_dir.join("payload");
    fs::create_dir_all(&installed_dir).expect("installed dir");
    fs::write(&installed_file, b"payload").expect("installed file");

    let mut transaction = Transaction::new();
    write_dpkg_file_list(
        &info_dir,
        "example",
        &[installed_dir.clone(), installed_file.clone()],
        &mut transaction.installed_files,
    )
    .expect("write dpkg file list");
    let list_path = info_dir.join("example.list");
    assert_eq!(
        fs::metadata(&list_path).expect("list").permissions().mode() & 0o777,
        0o644
    );
    let contents = fs::read_to_string(list_path).expect("read file list");

    assert!(contents.contains(&format!("{}/\n", installed_dir.display())));
    assert!(contents.contains(&format!("{}\n", installed_file.display())));
    transaction.rollback().expect("remove new info directory");
    assert!(!info_dir.exists());
    assert!(installed_file.exists());
}

#[test]
fn test_transaction_new() {
    let tx = Transaction::new();
    assert_eq!(tx.state, TransactionState::Pending);
    assert!(tx.to_install.is_empty());
    assert!(tx.to_remove.is_empty());
}

#[test]
fn transaction_steps_reject_missing_private_workspace() {
    let mut transaction = Transaction::new();
    let directory = tempfile::tempdir().expect("temporary root");

    let error = transaction
        .configure_packages(directory.path())
        .expect_err("uninitialized transaction must fail closed");
    assert!(
        error
            .to_string()
            .contains("temporary directory is not initialized"),
        "unexpected error: {error:#}"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn configuration_returns_the_complete_transaction_from_the_worker() {
    let mut transaction = Transaction::new();
    transaction.state = TransactionState::Configuring;
    transaction.temp_dir = Some(TempDir::new().expect("workspace"));

    configure_on_test_locks(&mut transaction)
        .await
        .expect("empty configuration");

    assert_eq!(transaction.state, TransactionState::Completed);
    assert!(transaction.temp_dir.is_some());
}

#[tokio::test(flavor = "current_thread")]
async fn configure_rejects_packages_without_control_metadata() {
    let workspace = TempDir::new().expect("workspace");
    fs::create_dir_all(workspace.path().join("broken/DEBIAN")).expect("control dir");
    let mut transaction = Transaction {
        state: TransactionState::Configuring,
        to_install: vec![PackageAction {
            name: "broken".to_string(),
            version: "1.0".to_string(),
            deb_path: None,
            url: None,
            size: 0,
            sha256: None,
        }],
        to_remove: Vec::new(),
        to_upgrade: Vec::new(),
        temp_dir: Some(workspace),
        backups: HashMap::new(),
        installed_files: Vec::new(),
        installed_files_by_package: HashMap::from([("broken".to_string(), Vec::new())]),
    };

    let error = configure_on_test_locks(&mut transaction)
        .await
        .expect_err("missing control metadata must fail the transaction");

    assert!(
        error.to_string().contains("preparing dpkg status entry"),
        "{error}"
    );
    assert_eq!(transaction.to_install[0].name, "broken");
    assert!(transaction.temp_dir.is_some());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelled_configuration_keeps_locks_until_rollback_finishes() {
    let workspace = TempDir::new().expect("workspace");
    let control_dir = workspace.path().join("broken/DEBIAN");
    fs::create_dir_all(&control_dir).expect("control dir");
    let control_path = control_dir.join("control");
    nix::unistd::mkfifo(
        &control_path,
        nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR,
    )
    .expect("control fifo");
    let lock_directory = tempfile::tempdir().expect("lock directory");
    fs::create_dir_all(lock_directory.path().join("var/lib/dpkg")).expect("fixture dpkg directory");
    let installed_file = lock_directory.path().join("installed-by-transaction");
    fs::write(&installed_file, b"payload").expect("installed file");
    let transaction = Transaction {
        state: TransactionState::Configuring,
        to_install: vec![PackageAction {
            name: "broken".to_string(),
            version: "1.0".to_string(),
            deb_path: None,
            url: None,
            size: 0,
            sha256: None,
        }],
        to_remove: Vec::new(),
        to_upgrade: Vec::new(),
        temp_dir: Some(workspace),
        backups: HashMap::new(),
        installed_files: vec![installed_file.clone()],
        installed_files_by_package: HashMap::from([("broken".to_string(), Vec::new())]),
    };
    let mutex = Arc::new(tokio::sync::Mutex::new(()));
    let guards = test_guards(lock_directory.path(), &mutex, "install-upgrade").await;
    let root = lock_directory.path().to_owned();
    let task = tokio::spawn(async move {
        let mut transaction = transaction;
        transaction
            .install_on_worker(guards, root, |_| async { Vec::new() })
            .await
    });

    let fifo_writer = wait_for_fifo_reader(&control_path).await;

    task.abort();
    task.await
        .expect_err("configuration waiter must be cancelled");
    assert_worker_owns_guards(lock_directory.path(), &mutex);
    drop(fifo_writer);
    wait_for_worker_release(lock_directory.path(), &mutex).await;
    assert!(
        !installed_file.exists(),
        "blocking worker did not roll back"
    );
    assert!(!lock_directory.path().join(JOURNAL_NAME).exists());
}

fn write_fixture_deb(workspace: &Path, name: &str, payload_path: &str) -> Result<PathBuf> {
    let deb = workspace.join(format!("{name}.deb"));
    let control = build_tar(|builder| {
        append_regular_file(
            builder,
            "./control",
            format!("Package: {name}\n").as_bytes(),
        );
        Ok(())
    });
    let data = build_tar(|builder| {
        append_regular_file(builder, payload_path, b"payload");
        Ok(())
    });
    let mut package = ar::Builder::new(Vec::new());
    for (name, contents) in [("control.tar", control), ("data.tar", data)] {
        let header = ar::Header::new(name.as_bytes().to_vec(), contents.len() as u64);
        package.append(&header, contents.as_slice())?;
    }
    fs::write(&deb, package.into_inner()?)?;
    Ok(deb)
}

#[test]
fn completed_downloads_drain_every_queued_package_before_configuring() -> Result<()> {
    use std::io::Write;

    // Pause extraction while the producer needs Tokio's only blocking
    // thread to write the second package. Both must make progress.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .max_blocking_threads(1)
        .enable_time()
        .build()?;
    runtime.block_on(async {
        let directory = tempfile::tempdir()?;
        let root = directory.path().join("root");
        let state = root.join("var/lib/dpkg");
        fs::create_dir_all(&state)?;
        fs::write(state.join("status"), b"")?;
        let workspace = tempfile::tempdir_in(directory.path())?;
        let first_bytes = fs::read(write_fixture_deb(workspace.path(), "first", "./new/first")?)?;
        let first = workspace.path().join("first.fifo");
        nix::unistd::mkfifo(
            &first,
            nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR,
        )?;
        let fifo = first.clone();
        let second = write_fixture_deb(workspace.path(), "second", "./new/second")?;
        let second_bytes = fs::read(&second)?;
        fs::remove_file(&second)?;
        let mut transaction = Transaction {
            temp_dir: Some(workspace),
            to_install: ["first", "second"]
                .into_iter()
                .map(|name| PackageAction {
                    name: name.to_string(),
                    version: "1".to_string(),
                    deb_path: None,
                    url: None,
                    size: 0,
                    sha256: None,
                })
                .collect(),
            ..Transaction::new()
        };
        let mutex = Arc::new(tokio::sync::Mutex::new(()));
        let guards = test_guards(&state, &mutex, "install-upgrade").await;
        let (opened, reader_waiting) = tokio::sync::oneshot::channel();
        let (queued, packages_ready) = tokio::sync::oneshot::channel();
        let install = transaction.install_on_worker(guards, root.clone(), move |tx| async move {
            tx.try_send((first.clone(), "first".to_string())).unwrap();
            reader_waiting.await.unwrap();
            tokio::fs::write(&second, second_bytes).await.unwrap();
            tx.try_send((second.clone(), "second".to_string())).unwrap();
            queued.send(()).unwrap();
            vec![Ok((0, first)), Ok((1, second))]
        });
        let feed_first = async {
            let mut writer = wait_for_fifo_reader(&fifo).await;
            opened.send(()).unwrap();
            packages_ready.await?;
            writer.write_all(&first_bytes)?;
            Ok::<(), anyhow::Error>(())
        };
        tokio::time::timeout(Duration::from_secs(5), async {
            tokio::try_join!(install, feed_first)
        })
        .await??;
        for name in ["first", "second"] {
            assert_eq!(fs::read(root.join("new").join(name))?, b"payload");
            assert!(state.join("info").join(format!("{name}.list")).exists());
        }
        assert!(!state.join(JOURNAL_NAME).exists());
        assert_eq!(transaction.state, TransactionState::Completed);
        assert_eq!(transaction.package_count(), 2);
        assert_eq!(transaction.to_install[0].name, "first");
        assert!(
            transaction
                .to_install
                .iter()
                .all(|action| action.deb_path.is_some())
        );
        assert!(transaction.installed_files.is_empty());
        assert!(transaction.installed_files_by_package.is_empty());
        assert!(transaction.backups.is_empty());
        // Simulate a later owner replacing both payload and status. The
        // completed transaction no longer holds locks or rollback rights.
        let replaced = root.join("new/first");
        fs::remove_file(&replaced)?;
        fs::write(&replaced, b"new owner")?;
        fs::write(state.join("status"), b"newer status")?;
        transaction
            .rollback()
            .expect_err("committed plan cannot roll back");
        assert!(transaction.validate_action_identifiers().is_err());
        assert_eq!(fs::read(&replaced)?, b"new owner");
        assert_eq!(fs::read(state.join("status"))?, b"newer status");
        assert_eq!(transaction.state, TransactionState::Completed);
        Ok(())
    })
}

#[tokio::test]
async fn cancelled_unpack_retains_guards_and_rolls_back_completed_package() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let root = directory.path().join("root");
    fs::create_dir(&root)?;
    let workspace = tempfile::tempdir_in(directory.path())?;
    let workspace_path = workspace.path().to_owned();
    let deb = write_fixture_deb(workspace.path(), "first", "./new/file")?;
    let fifo = workspace.path().join("second.deb");
    nix::unistd::mkfifo(
        &fifo,
        nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR,
    )?;
    let mutex = Arc::new(tokio::sync::Mutex::new(()));
    let guards = test_guards(directory.path(), &mutex, "install-upgrade").await;
    let target = root.clone();
    let blocked = fifo.clone();
    let mut transaction = Transaction {
        temp_dir: Some(workspace),
        to_install: vec![PackageAction {
            name: "first".to_string(),
            version: "1".to_string(),
            deb_path: None,
            url: None,
            size: 0,
            sha256: None,
        }],
        ..Transaction::new()
    };
    let mut install =
        Box::pin(
            transaction.install_on_worker(guards, target, move |tx| async move {
                tx.send((deb, "first".to_string())).await.unwrap();
                tx.send((blocked, "second".to_string())).await.unwrap();
                std::future::pending().await
            }),
        );
    let writer = tokio::select! {
        result = &mut install => panic!("worker exited early: {result:?}"),
        writer = wait_for_fifo_reader(&fifo) => writer,
    };
    assert_eq!(fs::read(root.join("new/file"))?, b"payload");
    drop(install);
    assert_eq!(transaction.state, TransactionState::InFlight);
    assert_eq!(transaction.to_install[0].name, "first");
    assert!(transaction.validate_action_identifiers().is_err());
    assert!(transaction.rollback().is_err());
    assert_worker_owns_guards(directory.path(), &mutex);
    assert!(workspace_path.is_dir());
    drop(writer);
    wait_for_worker_release(directory.path(), &mutex).await;
    assert!(!root.join("new").exists());
    assert!(!directory.path().join(JOURNAL_NAME).exists());
    Ok(())
}

#[test]
fn test_transaction_sizes() {
    let mut tx = Transaction::new();
    tx.to_install = vec![
        PackageAction {
            name: "pkg1".to_string(),
            version: "1.0".to_string(),
            deb_path: None,
            url: Some("https://example.invalid/pkg1.deb".to_string()),
            size: 1000,
            sha256: Some("0".repeat(64)),
        },
        PackageAction {
            name: "pkg2".to_string(),
            version: "1.0".to_string(),
            deb_path: None,
            url: Some("https://example.invalid/pkg2.deb".to_string()),
            size: 2000,
            sha256: Some("1".repeat(64)),
        },
    ];
    assert_eq!(tx.total_download_size(), 3000);
    assert_eq!(tx.package_count(), 2);
}

#[test]
fn test_require_installed_version_rejects_missing_and_empty() {
    assert_eq!(
        Transaction::require_installed_version("vim", Some("9.0".into())).unwrap(),
        "9.0"
    );
    let missing = Transaction::require_installed_version("vim", None).unwrap_err();
    assert!(
        missing.to_string().contains("no version in dpkg status"),
        "got: {missing}"
    );
    let empty = Transaction::require_installed_version("vim", Some(String::new())).unwrap_err();
    assert!(
        empty.to_string().contains("no version in dpkg status"),
        "got: {empty}"
    );
}

#[test]
fn test_require_package_installed_rejects_missing() {
    Transaction::require_package_installed("vim", true).expect("installed package is valid");
    let error = Transaction::require_package_installed("vim", false)
        .expect_err("not-installed removal must not succeed");
    assert!(
        error.to_string().contains("package vim is not installed"),
        "got: {error}"
    );
}

#[test]
fn test_dpkg_info_candidates_prefer_arch_qualified_name() {
    let [debian_arch, rust_arch, unqualified] = dpkg_info_candidates("curl", "list");
    assert!(debian_arch.ends_with(format!(
        "curl:{}.list",
        crate::package_managers::debian_db::debian_arch()
    )));
    assert!(rust_arch.ends_with(format!("curl:{}.list", std::env::consts::ARCH)));
    assert!(unqualified.ends_with("curl.list"));
}

#[test]
fn test_dry_run() {
    let result = ResolutionResult {
        to_install: vec!["vim".to_string(), "git".to_string()],
        to_upgrade: vec![("curl".to_string(), "1.0".to_string(), "2.0".to_string())],
        to_remove: Vec::new(),
        download_size: 10240,
        installed_size: 51200,
    };

    let output = dry_run(&result);
    assert!(output.contains("vim"));
    assert!(output.contains("git"));
    assert!(output.contains("curl"));
    assert!(output.contains("10240"));
}

#[test]
fn remove_file_if_present_allows_missing() {
    remove_file_if_present(Path::new("/no/such/rollback/file"))
        .expect("missing installed file is already gone");
}

#[test]
fn remove_file_if_present_deletes_existing() {
    let dir = tempfile::TempDir::new().expect("temp dir");
    let path = dir.path().join("installed");
    std::fs::write(&path, b"pkg").expect("installed file");
    remove_file_if_present(&path).expect("rollback remove");
    assert!(!path.exists());
}

#[test]
fn dangling_symlinks_are_present_for_package_removal() {
    let dir = tempfile::TempDir::new().expect("temp dir");
    let link = dir.path().join("dangling-link");
    std::os::unix::fs::symlink(dir.path().join("missing-target"), &link)
        .expect("create dangling symlink");

    assert!(!link.exists(), "Path::exists follows the missing target");
    assert!(
        path_exists_without_following_symlinks(&link).expect("inspect symlink"),
        "package removal must still unlink dangling symlinks"
    );
}

#[test]
fn restore_backup_copies_file() {
    let dir = tempfile::TempDir::new().expect("temp dir");
    let backup = dir.path().join("backup");
    let original = dir.path().join("original");
    std::fs::write(&backup, b"old").expect("backup");
    restore_backup(&backup, &original).expect("restore");
    assert_eq!(std::fs::read(&original).expect("restored"), b"old");
}

#[test]
fn dpkg_lock_files_are_created_and_locked() {
    let directory = tempfile::tempdir().expect("temp dir");
    let frontend = directory.path().join("lock-frontend");
    let database = directory.path().join("lock");

    let guard = acquire_dpkg_locks_at(
        &frontend,
        &database,
        &tokio_util::sync::CancellationToken::new(),
    )
    .expect("dpkg locks");

    assert!(frontend.is_file());
    assert!(database.is_file());
    assert!(!external_record_lock_available(&frontend));
    assert!(!external_record_lock_available(&database));
    drop(guard);
    assert!(external_record_lock_available(&frontend));
    assert!(external_record_lock_available(&database));
}

#[test]
fn pending_dpkg_update_fragments_block_transactions() {
    let directory = tempfile::tempdir().expect("temp dir");
    std::fs::write(directory.path().join("0000"), b"Package: pending\n")
        .expect("pending update fragment");

    let error = ensure_no_pending_dpkg_updates_at(directory.path())
        .expect_err("pending dpkg updates must block a transaction");
    assert!(error.to_string().contains("dpkg --configure -a"));
}

#[test]
fn empty_or_missing_dpkg_updates_directories_are_clean() {
    let directory = tempfile::tempdir().expect("temp dir");
    ensure_no_pending_dpkg_updates_at(directory.path()).expect("empty updates directory");
    ensure_no_pending_dpkg_updates_at(&directory.path().join("missing"))
        .expect("missing updates directory");
}

#[test]
fn restore_backup_rejects_missing() {
    let dir = tempfile::TempDir::new().expect("temp dir");
    let error = restore_backup(
        &dir.path().join("missing-backup"),
        &dir.path().join("original"),
    )
    .expect_err("missing backup must not look restored");
    assert!(
        error.to_string().contains("Failed to restore backup"),
        "got: {error}"
    );
}

#[test]
fn copy_control_file_rejects_missing_source() {
    let dir = tempfile::TempDir::new().expect("temp dir");
    let mut rollback_paths = Vec::new();
    let error = copy_control_file(
        &dir.path().join("src"),
        &dir.path().join("dest"),
        &mut rollback_paths,
    )
    .expect_err("missing control file must not look copied");
    assert!(rollback_paths.is_empty());
    assert!(
        error
            .to_string()
            .contains("Failed to copy dpkg control file"),
        "got: {error}"
    );
}

#[test]
fn copy_control_file_writes_destination() {
    let dir = tempfile::TempDir::new().expect("temp dir");
    let src = dir.path().join("src");
    let dest = dir.path().join("dest");
    std::fs::write(&src, b"/etc/foo.conf\n").expect("conffiles");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&src, std::fs::Permissions::from_mode(0o755))
            .expect("source permissions");
    }

    let mut rollback_paths = Vec::new();
    copy_control_file(&src, &dest, &mut rollback_paths).expect("copy");
    assert_eq!(rollback_paths, std::slice::from_ref(&dest));

    assert_eq!(std::fs::read(&dest).expect("copied"), b"/etc/foo.conf\n");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&dest).unwrap().permissions().mode() & 0o777,
            0o755
        );
    }
}

#[test]
fn dpkg_info_collisions_leave_only_new_metadata_in_rollback() -> Result<()> {
    let info = tempfile::tempdir()?;
    let old_list = info.path().join("old.list");
    let control = info.path().join("example.conffiles");
    let source = info.path().join("source");
    fs::write(&old_list, b"/old/path\n")?;
    fs::write(&control, b"/etc/old.conf\n")?;
    fs::write(&source, b"/etc/new.conf\n")?;
    let mut transaction = Transaction::new();
    let paths = &mut transaction.installed_files;
    write_dpkg_file_list(info.path(), "old", &[], paths)
        .expect_err("must preserve an existing list");
    assert!(paths.is_empty());
    write_dpkg_file_list(info.path(), "example", &[], paths)?;
    let new_list = info.path().join("example.list");
    assert!(new_list.is_file());
    copy_control_file(&source, &control, paths)
        .expect_err("must preserve existing control metadata");
    assert_eq!(paths.as_slice(), std::slice::from_ref(&new_list));

    transaction.rollback()?;
    assert!(!new_list.exists());
    assert_eq!(fs::read(&old_list)?, b"/old/path\n");
    assert_eq!(fs::read(&control)?, b"/etc/old.conf\n");
    assert_eq!(fs::read_dir(info.path())?.count(), 3);
    Ok(())
}

#[test]
fn dpkg_info_publication_preserves_live_and_dangling_symlinks() -> Result<()> {
    for populated in [true, false] {
        let info = tempfile::tempdir()?;
        let target = info.path().join("target");
        if populated {
            fs::write(&target, b"preserve")?;
        }
        let source = info.path().join("source");
        fs::write(&source, b"metadata")?;
        let control = info.path().join("example.md5sums");
        let list = info.path().join("example.list");
        std::os::unix::fs::symlink(&target, &control)?;
        std::os::unix::fs::symlink(&target, &list)?;
        let mut paths = Vec::new();
        write_dpkg_file_list(info.path(), "example", &[], &mut paths)
            .expect_err("list path is occupied");
        copy_control_file(&source, &control, &mut paths).expect_err("control path is occupied");
        assert!(paths.is_empty());
        assert_eq!(fs::read_link(&list)?, target);
        assert_eq!(fs::read_link(&control)?, target);
        if populated {
            assert_eq!(fs::read(&target)?, b"preserve");
        } else {
            assert!(!target.try_exists()?);
        }
    }
    Ok(())
}

// ─── data.tar extraction hardening ───

/// Build an uncompressed tar with a callback so tests can append
/// arbitrary entries (files, links, special types).
fn build_tar(append: impl FnOnce(&mut tar::Builder<Vec<u8>>) -> std::io::Result<()>) -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    append(&mut builder).expect("tar fixture");
    builder.into_inner().expect("tar finish")
}

fn append_regular_file(builder: &mut tar::Builder<Vec<u8>>, name: &str, body: &[u8]) {
    let mut header = tar::Header::new_gnu();
    header.set_size(body.len() as u64);
    header.set_mode(0o644);
    header.set_cksum();
    builder
        .append_data(&mut header, name, body)
        .expect("append file");
}

#[test]
fn control_archive_cannot_replace_a_staged_file_or_install_a_link() -> Result<()> {
    let workspace = tempfile::tempdir()?;
    let control = workspace.path().join("control");
    let duplicate = build_tar(|builder| {
        append_regular_file(builder, "control", b"first");
        append_regular_file(builder, "./control", b"second");
        Ok(())
    });
    extract_tar_stream(&mut duplicate.as_slice(), workspace.path())
        .expect_err("the second entry must not replace the first");
    assert_eq!(fs::read(&control)?, b"first");

    let linked = build_tar(|builder| {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Symlink);
        header.set_size(0);
        builder.append_link(&mut header, "postinst", "control")
    });
    extract_tar_stream(&mut linked.as_slice(), workspace.path())
        .expect_err("a control script must be a regular file");
    assert!(!path_exists_without_following_symlinks(
        &workspace.path().join("postinst")
    )?);
    Ok(())
}

#[test]
fn absolute_symlink_target_is_rerooted_onto_extraction_root() {
    // dpkg semantics: an absolute target inside a package is relative to
    // the target filesystem root, so `/usr/share/foo -> /etc/bar` must
    // install and resolve to <root>/etc/bar (in production root == `/`,
    // which is exactly dpkg's behavior).
    let temp = tempfile::tempdir().expect("tempdir");

    let data = build_tar(|builder| {
        let mut dir_header = tar::Header::new_gnu();
        dir_header.set_entry_type(tar::EntryType::Directory);
        dir_header.set_size(0);
        dir_header.set_mode(0o755);
        dir_header.set_cksum();
        builder.append_data(&mut dir_header, "./usr/share", std::io::empty())?;

        let mut link_header = tar::Header::new_gnu();
        link_header.set_entry_type(tar::EntryType::Symlink);
        link_header.set_size(0);
        link_header.set_cksum();
        builder.append_link(&mut link_header, "./usr/share/foo", "/etc/bar")
    });

    extract_tar_to_root_at(temp.path(), &data)
        .expect("absolute symlink target must be re-rooted, not rejected");

    let link = temp.path().join("usr/share/foo");
    let link_metadata = fs::symlink_metadata(&link).expect("symlink exists");
    assert!(
        link_metadata.file_type().is_symlink(),
        "recreated as symlink"
    );
    assert_eq!(
        std::fs::read_link(&link).expect("read link"),
        temp.path().join("etc/bar"),
        "absolute target must be re-rooted onto the extraction root"
    );
}

#[test]
fn absolute_symlink_target_escaping_the_root_is_rejected() {
    // `/../outside` re-roots onto the extraction root and then pops above
    // it; the same escape guard that rejects relative `..` must apply.
    let temp = tempfile::tempdir().expect("tempdir");

    let data = build_tar(|builder| {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Symlink);
        header.set_size(0);
        header.set_cksum();
        builder.append_link(&mut header, "./out", "/../outside")
    });

    let error = extract_tar_to_root_at(temp.path(), &data)
        .expect_err("escaping absolute symlink target must be rejected");

    assert!(
        error.to_string().contains("escapes the extraction"),
        "{error}"
    );
    assert!(!temp.path().join("out").exists());
}

#[test]
fn absolute_symlink_target_resolving_to_extraction_root_is_rejected() {
    let temp = tempfile::tempdir().expect("tempdir");

    for target in ["/", "/usr/.."] {
        let data = build_tar(|builder| {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Symlink);
            header.set_size(0);
            header.set_cksum();
            builder.append_link(&mut header, "./out", target)
        });

        let error = extract_tar_to_root_at(temp.path(), &data)
            .expect_err("absolute target that re-roots onto the extraction root must be rejected");
        assert!(
            error
                .to_string()
                .contains("resolves to the extraction root"),
            "{error}"
        );
        assert!(!temp.path().join("out").exists());
    }
}

#[test]
fn relative_symlink_escaping_the_root_is_rejected() {
    let temp = tempfile::tempdir().expect("tempdir");

    // Link sits one directory below the root, so three `..` steps escape
    // the extraction root even though every component is relative.
    let data = build_tar(|builder| {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Symlink);
        header.set_size(0);
        header.set_cksum();
        builder.append_link(&mut header, "./out", "../../../outside")
    });

    let error =
        extract_tar_to_root_at(temp.path(), &data).expect_err("escaping symlink must be rejected");

    assert!(
        error.to_string().contains("escapes the extraction"),
        "{error}"
    );
    assert!(!temp.path().join("outside").exists());
    // Nothing was created outside the root either.
    let outside = temp
        .path()
        .parent()
        .expect("tempdir parent")
        .join("outside");
    assert!(!outside.exists());
}

#[test]
fn file_written_after_symlink_cannot_traverse_it() {
    // The attack: ship `./lib -> <relative escape>` and `./lib/secret`.
    // The escaping link is rejected during the scan, so nothing is
    // written anywhere; a regular-file write can never traverse a link
    // defined by the same archive because links are only created after
    // every regular file exists.
    let temp = tempfile::tempdir().expect("tempdir");

    let data = build_tar(|builder| {
        let mut link_header = tar::Header::new_gnu();
        link_header.set_entry_type(tar::EntryType::Symlink);
        link_header.set_size(0);
        link_header.set_cksum();
        // Relative target that resolves outside the extraction root:
        // the link lives at <root>/lib, so two `..` steps leave the root.
        builder.append_link(&mut link_header, "./lib", "../../pwned")?;

        append_regular_file(builder, "./lib/secret", b"pwned");
        Ok(())
    });

    let error = extract_tar_to_root_at(temp.path(), &data)
        .expect_err("escaping symlink must fail the install loudly");

    assert!(
        error.to_string().contains("escapes the extraction"),
        "{error}"
    );
    // Neither the escaped location nor the in-root payload exists.
    let escaped = temp.path().parent().expect("tempdir parent").join("pwned");
    assert!(!escaped.exists(), "nothing may land outside the root");
    assert!(!temp.path().join("lib").exists());
}

#[cfg(unix)]
#[test]
fn archive_directory_modes_are_applied() {
    let temp = tempfile::tempdir().expect("tempdir");
    let data = build_tar(|builder| {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Directory);
        header.set_size(0);
        header.set_mode(0o750);
        header.set_cksum();
        builder.append_data(&mut header, "./private", std::io::empty())
    });

    extract_tar_to_root_at(temp.path(), &data).expect("directory extraction");

    use std::os::unix::fs::PermissionsExt;
    let mode = fs::metadata(temp.path().join("private"))
        .expect("directory metadata")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o750);
}

#[cfg(unix)]
#[test]
fn regular_file_preserves_preexisting_leaf_symlinks_and_their_targets() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let root = temp.path().join("root");
    fs::create_dir(&root)?;
    let victim = temp.path().join("victim");
    let link = root.join("tool");
    std::os::unix::fs::symlink(&victim, &link)?;
    let data = build_tar(|builder| {
        append_regular_file(builder, "./tool", b"package payload");
        Ok(())
    });

    extract_tar_to_root_at(&root, &data).expect_err("dangling link occupies the path");
    assert_eq!(fs::read_link(&link)?, victim);
    assert!(!victim.try_exists()?);
    fs::write(&victim, b"sentinel")?;
    extract_tar_to_root_at(&root, &data).expect_err("live link occupies the path");
    assert_eq!(fs::read_link(&link)?, victim);
    assert_eq!(fs::read(&victim)?, b"sentinel");
    assert_eq!(fs::read_dir(&root)?.count(), 1);
    Ok(())
}

#[test]
fn payload_collision_rolls_back_new_paths_and_preserves_existing_hard_links() -> Result<()> {
    use std::os::unix::fs::MetadataExt;

    let root = tempfile::tempdir()?;
    let old = root.path().join("old");
    let alias = root.path().join("alias");
    fs::write(&old, b"old contents")?;
    fs::hard_link(&old, &alias)?;
    let inode = fs::metadata(&old)?.ino();
    let data = build_tar(|builder| {
        append_regular_file(builder, "new/file", b"new contents");
        append_regular_file(builder, "old", b"replacement");
        Ok(())
    });

    let error = extract_tar_to_root_at(root.path(), &data)
        .expect_err("payload may not replace an existing file");
    let partial = error.downcast::<PartialExtractionError>()?;
    assert_eq!(
        partial
            .source
            .downcast_ref::<std::io::Error>()
            .map(std::io::Error::kind),
        Some(std::io::ErrorKind::AlreadyExists)
    );
    assert_eq!(fs::read(root.path().join("new/file"))?, b"new contents");
    assert!(!partial.installed_files.contains(&old));
    let mut transaction = Transaction {
        installed_files: partial.installed_files,
        ..Transaction::new()
    };
    transaction.rollback()?;
    assert!(!root.path().join("new").exists());
    assert_eq!(fs::metadata(&old)?.ino(), inode);
    assert_eq!(fs::metadata(&alias)?.ino(), inode);
    assert_eq!(fs::read(&old)?, b"old contents");
    assert_eq!(fs::read_dir(root.path())?.count(), 2);
    Ok(())
}

#[cfg(unix)]
#[test]
fn preexisting_parent_symlink_cannot_escape_the_extraction_root() {
    let temp = tempfile::tempdir().expect("tempdir");
    let root = temp.path().join("root");
    let outside = temp.path().join("outside");
    fs::create_dir(&root).expect("root");
    fs::create_dir(&outside).expect("outside");
    std::os::unix::fs::symlink(&outside, root.join("usr")).expect("parent symlink");
    let data = build_tar(|builder| {
        append_regular_file(builder, "./usr/payload", b"must remain confined");
        Ok(())
    });

    let error = extract_tar_to_root_at(&root, &data)
        .expect_err("preexisting parent symlinks must be rejected");

    assert!(error.to_string().contains("not a directory"), "{error}");
    assert!(!outside.join("payload").exists());
}

#[test]
fn hard_link_target_must_be_a_regular_file_from_the_same_archive() {
    let temp = tempfile::tempdir().expect("tempdir");
    fs::create_dir_all(temp.path().join("etc")).expect("etc");
    fs::write(temp.path().join("etc/shadow"), b"preexisting").expect("preexisting target");
    let data = build_tar(|builder| {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Link);
        header.set_size(0);
        header.set_cksum();
        builder.append_link(&mut header, "./copy", "./etc/shadow")
    });

    let error = extract_tar_to_root_at(temp.path(), &data)
        .expect_err("hard links may not target preexisting files");

    assert!(
        error
            .to_string()
            .contains("not extracted from this archive"),
        "{error}"
    );
    assert!(!temp.path().join("copy").exists());
}

#[test]
fn benign_links_are_recreated_and_recorded_for_rollback() {
    let temp = tempfile::tempdir().expect("tempdir");

    let data = build_tar(|builder| {
        append_regular_file(builder, "./usr/share/doc/pkg/readme", b"hello");

        let mut sym_header = tar::Header::new_gnu();
        sym_header.set_entry_type(tar::EntryType::Symlink);
        sym_header.set_size(0);
        sym_header.set_cksum();
        builder.append_link(&mut sym_header, "./usr/share/doc/pkg/latest", "readme")?;

        let mut hard_header = tar::Header::new_gnu();
        hard_header.set_entry_type(tar::EntryType::Link);
        hard_header.set_size(0);
        hard_header.set_cksum();
        builder.append_link(
            &mut hard_header,
            "./usr/share/doc/pkg/dup",
            "./usr/share/doc/pkg/readme",
        )
    });

    let installed =
        extract_tar_to_root_at(temp.path(), &data).expect("benign archive must extract");

    let readme = temp.path().join("usr/share/doc/pkg/readme");
    let latest = temp.path().join("usr/share/doc/pkg/latest");
    let dup = temp.path().join("usr/share/doc/pkg/dup");

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let link_metadata = std::fs::symlink_metadata(&latest).expect("symlink exists");
        assert!(
            link_metadata.file_type().is_symlink(),
            "recreated as symlink"
        );
        assert_eq!(
            std::fs::read_link(&latest).expect("link target"),
            Path::new("readme")
        );

        // Hard link shares the inode of its target.
        let meta = std::fs::metadata(&readme).expect("readme");
        let dup_meta = std::fs::metadata(&dup).expect("dup");
        assert_eq!((meta.dev(), meta.ino()), (dup_meta.dev(), dup_meta.ino()));
    }

    for path in [&readme, &latest, &dup] {
        assert!(
            installed.contains(path),
            "{} must be recorded for rollback",
            path.display()
        );
    }
}

#[test]
fn parent_component_in_data_tar_path_is_rejected() {
    let temp = tempfile::tempdir().expect("tempdir");

    // The tar Builder validates paths, so craft the hostile entry through
    // a raw ustar header: an entry literally named `./share/../evil`.
    let data = build_tar(|builder| {
        let mut header = tar::Header::new_gnu();
        {
            // Bypass Builder path validation: this fixture needs an entry
            // whose NAME carries a `..` component, which is exactly what
            // the extractor must reject.
            let old = header.as_old_mut();
            let mut name = [0u8; 100];
            let hostile = b"./share/../evil";
            name[..hostile.len()].copy_from_slice(hostile);
            old.name = name;
        }
        header.set_entry_type(tar::EntryType::Regular);
        header.set_size(4);
        header.set_mode(0o644);
        header.set_cksum();
        builder.append(&header, &b"nope"[..])
    });

    let error =
        extract_tar_to_root_at(temp.path(), &data).expect_err("parent components must be rejected");

    assert!(error.to_string().contains("parent component"), "{error}");
    assert!(!temp.path().join("evil").exists());
}

#[test]
fn special_entries_fail_the_install_explicitly() {
    let temp = tempfile::tempdir().expect("tempdir");

    let data = build_tar(|builder| {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Fifo);
        header.set_size(0);
        header.set_mode(0o644);
        header.set_cksum();
        builder.append_data(&mut header, "./run/pipe", std::io::empty())
    });

    let error = extract_tar_to_root_at(temp.path(), &data).expect_err("FIFO must be rejected");

    assert!(
        error.to_string().contains("Unsupported special entry"),
        "{error}"
    );
}

#[test]
fn rollback_removal_handles_dirs_and_links() {
    let temp = tempfile::tempdir().expect("tempdir");
    let dir = temp.path().join("usr");
    let nested = dir.join("bin");
    std::fs::create_dir_all(&nested).expect("dirs");
    let file = nested.join("tool");
    std::fs::write(&file, b"x").expect("file");
    #[cfg(unix)]
    std::os::unix::fs::symlink("tool", nested.join("tool-link")).expect("link");

    // Recorded order mirrors real archive entry order (parents appear
    // before children in data.tar); removal walks in reverse so the
    // deepest entries go first.
    let mut recorded = vec![dir.clone(), nested.clone(), file.clone()];
    #[cfg(unix)]
    recorded.push(nested.join("tool-link"));

    for path in recorded.iter().rev() {
        remove_file_if_present(path).expect("reverse-order removal");
    }

    assert!(!nested.exists(), "nested dir removed after its children");
    assert!(!dir.exists(), "top dir removed last");
    // Re-running removal is a no-op (rollback idempotence).
    remove_file_if_present(&file).expect("missing path tolerated");
}

#[test]
fn uncompressed_deb_member_is_consumed_lazily() {
    let mut payload = std::io::Cursor::new(vec![0_u8; 4096]);
    let temp = tempfile::tempdir().expect("temp dir");

    let byte = with_decompressed_tar(&mut payload, "data.tar", temp.path(), |reader| {
        let mut byte = [0_u8; 1];
        reader.read_exact(&mut byte)?;
        Ok(byte[0])
    })
    .expect("consume first byte");

    assert_eq!(byte, 0);
    assert_eq!(payload.position(), 1, "member must not be buffered eagerly");
}

#[test]
fn deb_tar_member_accepts_sha256_checked_xz() {
    let fixture = include_bytes!("../../../../tests/data/xz-subset/single-block-sha256.tar.xz");
    let temp = tempfile::tempdir().expect("temp dir");
    let files = with_decompressed_tar(
        std::io::Cursor::new(fixture),
        "data.tar.xz",
        temp.path(),
        |reader| {
            let mut archive = tar::Archive::new(reader);
            let mut files = 0;
            for entry in archive.entries()? {
                let mut entry = entry?;
                if entry.header().entry_type().is_file() {
                    let mut content = String::new();
                    entry.read_to_string(&mut content)?;
                    anyhow::ensure!(content.starts_with("omg xz fixture file"));
                    files += 1;
                }
            }
            Ok(files)
        },
    )
    .expect("verified XZ data member");
    assert_eq!(files, 3);
}

#[test]
fn budgeted_writer_rejects_output_before_exceeding_limit() {
    use std::io::Write as _;

    let mut writer = BudgetedWriter::new(Vec::new(), 4);
    writer.write_all(b"1234").expect("write within budget");
    let error = writer
        .write_all(b"5")
        .expect_err("write beyond budget must fail");
    assert_eq!(error.kind(), std::io::ErrorKind::Other);
    assert_eq!(writer.into_inner(), b"1234");
}

#[test]
fn gzipped_payload_bomb_is_bounded_during_streaming() {
    use flate2::write::GzEncoder;

    // 64 MiB of zeros compresses to ~60 KiB.
    let mut encoder = GzEncoder::new(Vec::new(), flate2::Compression::best());
    std::io::copy(
        &mut std::io::repeat(0u8).take(64 * 1024 * 1024),
        &mut encoder,
    )
    .expect("compress");
    let bomb = encoder.finish().expect("finish");

    // A 1 MiB budget: far below the 64 MiB expansion, so the abort must
    // fire mid-stream, long before the full payload is produced.
    const TEST_BUDGET_BYTES: u64 = 1024 * 1024;
    let mut reader =
        tar_payload_reader_with_budget(&bomb, TEST_BUDGET_BYTES).expect("gzip detection");
    let mut sink = Vec::new();
    let error = reader
        .read_to_end(&mut sink)
        .expect_err("budget must abort the stream mid-decompression");

    assert!(error.to_string().contains("exceeds"), "{error}");
    assert!(
        error
            .to_string()
            .contains("configured limit of 1048576 bytes"),
        "{error}"
    );
    // The sink stopped at the budget instead of expanding to 64 MiB.
    assert!(
        sink.len() as u64 <= TEST_BUDGET_BYTES,
        "sink grew to {} bytes, past the {TEST_BUDGET_BYTES}-byte budget",
        sink.len()
    );
}
#[test]
fn merge_status_entries_replaces_existing_paragraph() {
    let current = "Package: vim\nStatus: install ok installed\nVersion: 1.0\n\nPackage: git\nStatus: install ok installed\nVersion: 2.0\n";
    let entries = vec![(
        "vim".to_string(),
        "Package: vim\nStatus: install ok installed\nVersion: 9.9\n".to_string(),
    )];

    let merged = merge_status_entries(current, &entries).expect("valid dpkg status merge");

    assert!(merged.contains("Version: 9.9"), "{merged}");
    assert!(
        !merged.contains("Version: 1.0\n"),
        "old paragraph must be replaced: {merged}"
    );
    // Untouched package survives exactly once.
    assert_eq!(merged.matches("Package: git").count(), 1);
    assert_eq!(merged.matches("Package: vim").count(), 1);
    assert!(merged.ends_with('\n'));
}

#[test]
fn merge_status_entries_appends_new_packages() {
    let current = "Package: git\nStatus: install ok installed\nVersion: 2.0\n";
    let entries = vec![(
        "curl".to_string(),
        "Package: curl\nStatus: install ok installed\nVersion: 8.0\n".to_string(),
    )];

    let merged = merge_status_entries(current, &entries).expect("valid dpkg status merge");

    assert!(merged.contains("Package: curl"), "{merged}");
    assert!(merged.contains("Package: git"), "{merged}");
    assert_eq!(merged.matches("Package: ").count(), 2);
}

#[test]
fn merge_status_entries_into_empty_status_writes_only_new_entries() {
    let entries = vec![(
        "curl".to_string(),
        "Package: curl\nStatus: install ok installed\nVersion: 8.0\n".to_string(),
    )];

    let merged = merge_status_entries("", &entries).expect("valid dpkg status merge");
    assert_eq!(
        merged,
        "Package: curl\nStatus: install ok installed\nVersion: 8.0\n\n"
    );
}

#[test]
fn merge_status_entries_preserves_both_architectures_for_one_package() {
    let entries = vec![
        (
            "libexample".to_string(),
            "Package: libexample\nStatus: install ok installed\nVersion: 1.0\nArchitecture: amd64\n".to_string(),
        ),
        (
            "libexample".to_string(),
            "Package: libexample\nStatus: install ok installed\nVersion: 1.0\nArchitecture: i386\n".to_string(),
        ),
    ];

    let merged = merge_status_entries("", &entries).expect("valid dpkg status merge");

    assert_eq!(merged.matches("Package: libexample\n").count(), 2);
    assert!(merged.contains("Architecture: amd64\n"), "{merged}");
    assert!(merged.contains("Architecture: i386\n"), "{merged}");
}

#[test]
fn merge_status_entries_keeps_an_existing_different_architecture() {
    let current =
        "Package: libexample\nStatus: install ok installed\nVersion: 1.0\nArchitecture: amd64\n\n";
    let entries = vec![(
        "libexample".to_string(),
        "Package: libexample\nStatus: install ok installed\nVersion: 2.0\nArchitecture: i386\n"
            .to_string(),
    )];

    let merged = merge_status_entries(current, &entries).expect("valid dpkg status merge");

    assert!(
        merged.contains("Version: 1.0\nArchitecture: amd64\n"),
        "{merged}"
    );
    assert!(
        merged.contains("Version: 2.0\nArchitecture: i386\n"),
        "{merged}"
    );
    assert_eq!(merged.matches("Package: libexample\n").count(), 2);
}

#[test]
fn merge_status_entries_upgrades_one_architecture_and_preserves_the_other() {
    let current = "Package: libexample\nStatus: install ok installed\nVersion: 1.0\nArchitecture: amd64\n\nPackage: libexample\nStatus: install ok installed\nVersion: 1.0\nArchitecture: i386\n";
    let entries = vec![(
        "libexample".to_string(),
        "Package: libexample\nStatus: install ok installed\nVersion: 2.0\nArchitecture: i386\n"
            .to_string(),
    )];

    let merged = merge_status_entries(current, &entries).expect("valid dpkg status merge");

    assert!(
        merged.contains("Version: 1.0\nArchitecture: amd64\n"),
        "{merged}"
    );
    assert!(
        merged.contains("Version: 2.0\nArchitecture: i386\n"),
        "{merged}"
    );
    assert!(
        !merged.contains("Version: 1.0\nArchitecture: i386\n"),
        "{merged}"
    );
    assert_eq!(merged.matches("Package: libexample\n").count(), 2);
}

#[test]
fn merge_status_entries_replaces_an_architecture_all_package_by_name() {
    let current =
        "Package: shared-data\nStatus: install ok installed\nVersion: 1.0\nArchitecture: all\n";
    let entries = vec![(
        "shared-data".to_string(),
        "Package: shared-data\nStatus: install ok installed\nVersion: 2.0\nArchitecture: all\n"
            .to_string(),
    )];

    let merged = merge_status_entries(current, &entries).expect("valid dpkg status merge");

    assert!(
        merged.contains("Version: 2.0\nArchitecture: all\n"),
        "{merged}"
    );
    assert!(!merged.contains("Version: 1.0\n"), "{merged}");
    assert_eq!(merged.matches("Package: shared-data\n").count(), 1);
}

#[test]
fn merge_status_entries_keeps_only_the_latest_update_for_an_identity() {
    let current = "Package: libexample\nVersion: 1.0\nARCHITECTURE:\tamd64\n\nPackage: libexample\nVersion: 1.0\nArchitecture: i386\n";
    let entries = ["2.0", "3.0"].map(|version| {
        (
            "libexample".to_string(),
            format!("Package: libexample\nVersion: {version}\nArchitecture: amd64\n"),
        )
    });

    let merged = merge_status_entries(current, &entries).expect("valid dpkg status merge");

    assert_eq!(merged.matches("Package: libexample\n").count(), 2);
    assert!(merged.contains("Version: 3.0\nArchitecture: amd64\n"));
    assert!(merged.contains("Version: 1.0\nArchitecture: i386\n"));
    assert!(!merged.contains("Version: 2.0"));
}

#[test]
fn merge_status_entries_replaces_native_and_all_in_both_directions() {
    let native = super::super::debian_arch();
    for (old, new) in [("all", native), (native, "all")] {
        let current = format!(
            "Package: shared-data\nStatus: install ok installed\nVersion: 1.0\nArchitecture: {old}\n"
        );
        let entry = format!(
            "Package: shared-data\nStatus: install ok installed\nVersion: 2.0\nArchitecture: {new}\n"
        );
        let merged = merge_status_entries(&current, &[("shared-data".to_owned(), entry.clone())])
            .expect("single-instance architecture transition");
        assert_eq!(merged, format!("{entry}\n"));
    }
}

#[test]
fn merge_status_entries_reinstalls_over_native_legacy_archless_record() {
    let native = super::super::debian_arch();
    let current = "Package: shared-data\nStatus: deinstall ok config-files\nVersion: 1.0\n";
    let entry = format!(
        "Package: shared-data\nStatus: install ok installed\nVersion: 2.0\nArchitecture: {native}\n"
    );
    let merged = merge_status_entries(current, &[("shared-data".to_owned(), entry.clone())])
        .expect("native reinstall replaces the legacy record");
    assert_eq!(merged, format!("{entry}\n"));
}

#[test]
fn merge_status_entries_rejects_all_with_a_foreign_sibling() {
    let foreign = if super::super::debian_arch() == "i386" {
        "amd64"
    } else {
        "i386"
    };
    let current = format!(
        "Package: shared-data\nStatus: install ok installed\nVersion: 1.0\nArchitecture: {foreign}\nMulti-Arch: same\n"
    );
    let entry =
        "Package: shared-data\nStatus: install ok installed\nVersion: 2.0\nArchitecture: all\n";
    let error = merge_status_entries(&current, &[("shared-data".to_owned(), entry.to_owned())])
        .expect_err("adding all must not retain or delete the foreign sibling silently");
    assert!(error.to_string().contains("other instances of shared-data"));
}

#[test]
fn merge_status_entries_keeps_an_all_tombstone_with_a_foreign_upgrade() {
    let foreign = if super::super::debian_arch() == "i386" {
        "amd64"
    } else {
        "i386"
    };
    let tombstone = "Package: shared-data\nStatus: purge ok not-installed\nArchitecture: all\n";
    let current = format!(
        "{tombstone}\nPackage: shared-data\nStatus: install ok installed\nVersion: 1.0\nArchitecture: {foreign}\nMulti-Arch: same\n"
    );
    let entry = format!(
        "Package: shared-data\nStatus: install ok installed\nVersion: 2.0\nArchitecture: {foreign}\nMulti-Arch: same\n"
    );
    let merged = merge_status_entries(&current, &[("shared-data".to_owned(), entry.clone())])
        .expect("dpkg accepts a retained tombstone alongside the foreign package");
    assert_eq!(merged, format!("{tombstone}\n{entry}\n"));
}

// ─── wave-3 fixes ───

#[tokio::test]
async fn transaction_rejects_hostile_repository_identifiers_before_side_effects() {
    let mut install = Transaction::new();
    install.to_install.push(PackageAction {
        name: "../../escape".to_string(),
        version: "1.0".to_string(),
        deb_path: None,
        url: Some("https://example.invalid/package.deb".to_string()),
        size: 1,
        sha256: Some("0".repeat(64)),
    });
    let error = install
        .execute()
        .await
        .expect_err("hostile package names must fail before download");
    assert!(
        error.to_string().contains("Invalid Debian package name"),
        "{error}"
    );
    assert!(
        install.temp_dir.is_none(),
        "validation must precede temp-dir creation"
    );

    let mut removal = Transaction::new();
    removal.add_remove("../outside".to_string());
    let error = removal
        .execute_removal()
        .await
        .expect_err("hostile removal names must fail before dpkg paths are built");
    assert!(
        error.to_string().contains("Invalid Debian package name"),
        "{error}"
    );
}

#[test]
fn removal_plan_rejects_protected_and_required_packages() {
    let status = "Package: core\nStatus: install ok installed\nEssential: yes\n\nPackage: client\nStatus: install ok installed\nDepends: core\n";

    let protected = plan_debian_removal(status, &["core".to_string()])
        .expect_err("essential package removal must fail");
    assert!(protected.to_string().contains("protected"), "{protected:#}");

    let required = plan_debian_removal(status, &["client".to_string(), "core".to_string()])
        .expect_err("essential packages remain protected even with dependents selected");
    assert!(required.to_string().contains("protected"), "{required:#}");
}

#[test]
fn removal_plan_blocks_live_reverse_dependencies_and_honors_alternatives() {
    let blocked = "Package: library\nStatus: install ok installed\n\nPackage: client\nStatus: install ok installed\nDepends: library\n";
    let error = plan_debian_removal(blocked, &["library".to_string()])
        .expect_err("live reverse dependency must block removal");
    assert!(error.to_string().contains("client"), "{error:#}");

    let alternative = "Package: library\nStatus: install ok installed\n\nPackage: replacement\nStatus: install ok installed\n\nPackage: client\nStatus: install ok installed\nDepends: library | replacement\n";
    assert_eq!(
        plan_debian_removal(alternative, &["library".to_string()]).unwrap(),
        ["library"]
    );
}

#[test]
fn removal_plan_orders_dependents_before_dependencies() {
    let status = "Package: library\nStatus: install ok installed\n\nPackage: client\nStatus: install ok installed\nDepends: library\n";

    let order = plan_debian_removal(status, &["library".to_string(), "client".to_string()])
        .expect("complete dependent set can be removed");

    assert_eq!(order, ["client", "library"]);
}

#[tokio::test]
async fn execute_removal_completes_for_empty_transaction() {
    let mut tx = Transaction::new();
    tx.execute_removal()
        .await
        .expect("removing nothing must succeed");
}

#[tokio::test]
async fn execute_removal_reports_unknown_package_as_failure() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let calls = Arc::new(AtomicUsize::new(0));
    let sentinel = |calls: Arc<AtomicUsize>| {
        move |names: Vec<String>| {
            calls.fetch_add(1, Ordering::SeqCst);
            assert_eq!(names, ["synthetic-installed"]);
            std::future::ready(Err(anyhow::anyhow!("synthetic continuation reached")))
        }
    };
    let mut tx = Transaction::new();
    tx.add_remove("synthetic-missing".to_string());
    let error = tx
        .execute_removal_with(
            |name| Ok(name == "synthetic-installed"),
            sentinel(calls.clone()),
        )
        .await
        .expect_err("unknown package must fail loudly");
    assert_eq!(
        error.to_string(),
        "package synthetic-missing is not installed"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    let mut installed = Transaction::new();
    installed.add_remove("synthetic-installed".to_string());
    let error = installed
        .execute_removal_with(
            |name| Ok(name == "synthetic-installed"),
            sentinel(calls.clone()),
        )
        .await
        .expect_err("the synthetic continuation must be reached");
    assert_eq!(error.to_string(), "synthetic continuation reached");
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    let mut failed_lookup = Transaction::new();
    failed_lookup.add_remove("synthetic-installed".to_string());
    let error = failed_lookup
        .execute_removal_with(
            |_| Err(anyhow::anyhow!("synthetic lookup failure")),
            sentinel(calls.clone()),
        )
        .await
        .expect_err("lookup errors must be propagated");
    assert_eq!(error.to_string(), "synthetic lookup failure");
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    let empty = Transaction::new();
    empty
        .execute_removal_with(|_| Ok(true), sentinel(calls.clone()))
        .await
        .expect("empty removal must be a no-op");
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[test]
fn late_deb_member_error_keeps_the_completed_data_manifest_for_rollback() -> Result<()> {
    let workspace = tempfile::tempdir()?;
    let root = tempfile::tempdir()?;
    let deb = workspace.path().join("demo.deb");
    let control = build_tar(|builder| {
        append_regular_file(builder, "./control", b"Package: demo\n");
        Ok(())
    });
    let data = build_tar(|builder| {
        append_regular_file(builder, "./new/file", b"payload");
        Ok(())
    });
    let mut package = ar::Builder::new(Vec::new());
    for (name, contents) in [
        ("control.tar", &control),
        ("data.tar", &data),
        ("data.tar", &data),
    ] {
        let header = ar::Header::new(name.as_bytes().to_vec(), contents.len() as u64);
        package.append(&header, contents.as_slice())?;
    }
    fs::write(&deb, package.into_inner()?)?;

    let error = unpack_deb_standalone(&deb, "demo", workspace.path(), root.path())
        .expect_err("second data member must be rejected");
    assert!(
        error.to_string().contains("multiple data members"),
        "{error}"
    );
    assert_eq!(fs::read(root.path().join("new/file"))?, b"payload");
    let partial = error.downcast::<PartialExtractionError>()?;
    let mut transaction = Transaction {
        installed_files: partial.installed_files,
        ..Transaction::new()
    };
    transaction.rollback()?;
    assert!(!root.path().join("new").exists());
    Ok(())
}

#[test]
fn explicit_directory_mode_applies_after_a_child_created_the_parent() -> Result<()> {
    let root = tempfile::tempdir()?;
    let private = root.path().join("private");
    let payload = private.join("file");
    let data = build_tar(|builder| {
        append_regular_file(builder, "private/file", b"payload");
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Directory);
        header.set_size(0);
        header.set_mode(0o700);
        builder.append_data(&mut header, "./private/", std::io::empty())
    });

    let files = track_partial_extraction(|files| {
        extract_tar_stream_to_root_at(root.path(), &mut data.as_slice(), files)
    })?;
    assert_eq!(fs::metadata(&private)?.permissions().mode() & 0o777, 0o700);
    assert_eq!(fs::read(&payload)?, b"payload");
    assert!(files.existing_directories.is_empty());
    assert_eq!(files.rollback_paths, [private.clone(), payload]);

    let mut transaction = Transaction {
        installed_files: files.rollback_paths,
        ..Transaction::new()
    };
    transaction.rollback()?;
    assert!(!private.exists());
    Ok(())
}

#[test]
fn existing_directory_is_kept_in_package_metadata_and_out_of_rollback() -> Result<()> {
    let root = tempfile::tempdir()?;
    let shared = root.path().join("shared");
    fs::create_dir(&shared)?;
    fs::set_permissions(&shared, fs::Permissions::from_mode(0o750))?;
    let data = build_tar(|builder| {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Directory);
        header.set_size(0);
        header.set_mode(0o755);
        builder.append_data(&mut header, "shared", std::io::empty())?;
        append_regular_file(builder, "shared/new", b"payload");
        Ok(())
    });
    let files = track_partial_extraction(|files| {
        extract_tar_stream_to_root_at(root.path(), &mut data.as_slice(), files)
    })?;
    assert_eq!(
        files.existing_directories.as_slice(),
        std::slice::from_ref(&shared)
    );
    let mut transaction = Transaction {
        installed_files: files.rollback_paths,
        ..Transaction::new()
    };
    transaction.rollback()?;
    assert_eq!(fs::metadata(&shared)?.permissions().mode() & 0o777, 0o750);
    assert!(!shared.join("new").exists());
    Ok(())
}

#[test]
fn failed_link_creation_only_rolls_back_published_links() -> Result<()> {
    let root = tempfile::tempdir()?;
    let existing = root.path().join("existing");
    fs::write(&existing, b"preserve")?;
    let data = build_tar(|builder| {
        append_regular_file(builder, "payload", b"file");
        for name in ["new", "existing"] {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Symlink);
            header.set_size(0);
            builder.append_link(&mut header, name, "payload")?;
        }
        Ok(())
    });
    let error = extract_tar_to_root_at(root.path(), &data)
        .expect_err("link cannot replace an existing file");
    assert!(
        error
            .to_string()
            .contains("Failed to create archive symlink"),
        "{error}"
    );
    let new_link = root.path().join("new");
    assert!(new_link.is_symlink());
    let partial = error.downcast::<PartialExtractionError>()?;
    let mut transaction = Transaction {
        installed_files: partial.installed_files,
        ..Transaction::new()
    };
    transaction.rollback()?;
    assert_eq!(fs::read(&existing)?, b"preserve");
    assert!(!new_link.is_symlink());
    assert!(!root.path().join("payload").exists());
    Ok(())
}

#[test]
fn extraction_panic_preserves_partial_rollback_manifest() {
    let written = PathBuf::from("/already-written");
    let error = track_partial_extraction(|files| {
        files.rollback_paths.push(written.clone());
        panic!("decoder panic");
    })
    .expect_err("extraction panics must become tracked failures");

    let partial = error
        .downcast_ref::<PartialExtractionError>()
        .expect("partial extraction error");
    assert_eq!(partial.installed_files, vec![written]);
    assert!(partial.source.to_string().contains("panicked"));
}

#[test]
fn status_backup_refuses_to_replace_links_or_create_a_missing_database() -> Result<()> {
    let root = tempfile::tempdir()?;
    let workspace = tempfile::tempdir()?;
    let mut transaction = Transaction::new();
    let status = root.path().join("status");
    let target = root.path().join("target");
    let entries = [("example".to_string(), "Package: example\n".to_string())];
    let mut reject = || {
        transaction
            .record_dpkg_status_entries_at(&status, &entries, workspace.path())
            .expect_err("status must be restorable");
        assert!(transaction.backups.is_empty());
    };
    reject();
    assert!(!status.try_exists()?);
    std::os::unix::fs::symlink(&target, &status)?;
    reject();
    fs::write(&target, b"Package: original\n")?;
    reject();
    assert_eq!(fs::read_link(&status)?, target);
    fs::remove_file(&status)?;
    fs::hard_link(&target, &status)?;
    reject();
    assert_eq!(fs::read(&status)?, b"Package: original\n");
    assert_eq!(fs::read_dir(workspace.path())?.count(), 0);
    Ok(())
}

#[test]
fn status_rollback_keeps_the_first_snapshot() -> Result<()> {
    let root = tempfile::tempdir()?;
    let workspace = tempfile::tempdir()?;
    let mut transaction = Transaction::new();
    let status = root.path().join("status");
    let original = b"Package: original\n";
    fs::write(&status, original)?;
    let entries = [("example".to_string(), "Package: example\n".to_string())];
    transaction.record_dpkg_status_entries_at(&status, &entries, workspace.path())?;
    assert!(fs::read_to_string(&status)?.contains("Package: example"));
    transaction
        .record_dpkg_status_entries_at(&status, &entries, workspace.path())
        .expect_err("must not overwrite the only rollback copy");
    transaction.rollback()?;
    assert_eq!(fs::read(&status)?, original);
    Ok(())
}

#[test]
fn rollback_restores_dpkg_status_even_when_a_path_cannot_be_removed() {
    let dir = tempfile::TempDir::new().expect("temp dir");
    let original = dir.path().join("status");
    std::fs::write(&original, b"after-transaction").expect("post-tx status");
    let backup = dir.path().join("status.pre-transaction");
    std::fs::write(&backup, b"pre-transaction").expect("backup status");

    // A directory that still holds foreign content cannot be removed by
    // rollback; that must not prevent the integrity-critical restore.
    let stuck = dir.path().join("shared");
    std::fs::create_dir_all(stuck.join("foreign")).expect("stubborn dir");

    let mut tx = Transaction {
        state: TransactionState::Configuring,
        to_install: Vec::new(),
        to_remove: Vec::new(),
        to_upgrade: Vec::new(),
        temp_dir: None,
        backups: HashMap::from([(original.clone(), backup)]),
        installed_files: vec![stuck],
        installed_files_by_package: HashMap::new(),
    };

    let error = tx
        .rollback()
        .expect_err("stuck path must be reported as incomplete rollback");
    assert!(error.to_string().contains("Rollback incomplete"), "{error}");
    assert_eq!(
        std::fs::read(&original).expect("restored status"),
        b"pre-transaction",
        "dpkg status must be restored despite the removal failure"
    );
}

#[test]
fn rollback_retry_touches_only_unresolved_paths_and_backups() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let removed = dir.path().join("removed");
    let blocked = dir.path().join("blocked");
    let restored = dir.path().join("restored");
    let absent = dir.path().join("absent");
    let backup = dir.path().join("backup");
    let delayed = dir.path().join("delayed");
    fs::write(&removed, b"payload")?;
    fs::create_dir_all(blocked.join("foreign"))?;
    fs::write(&backup, b"original")?;
    let mut transaction = Transaction {
        state: TransactionState::Configuring,
        installed_files: vec![removed.clone(), blocked.clone()],
        backups: HashMap::from([
            (restored.clone(), backup),
            (absent.clone(), delayed.clone()),
        ]),
        ..Transaction::new()
    };
    transaction.rollback().expect_err("partial failure");
    assert_ne!(transaction.state, TransactionState::RolledBack);
    assert_eq!(transaction.installed_files, vec![blocked.clone()]);
    assert_eq!(
        transaction.backups,
        HashMap::from([(absent.clone(), delayed.clone())])
    );
    assert_eq!(fs::read(&restored)?, b"original");
    fs::write(&removed, b"foreign")?;
    fs::write(&restored, b"newer")?;
    fs::write(&delayed, b"delayed")?;
    fs::remove_dir(blocked.join("foreign"))?;
    transaction.rollback()?;
    assert!(transaction.installed_files.is_empty());
    assert!(transaction.backups.is_empty());
    assert_eq!(transaction.state, TransactionState::RolledBack);
    assert_eq!(fs::read(&absent)?, b"delayed");
    assert!(!blocked.exists());
    fs::write(&blocked, b"new owner")?;
    transaction.rollback()?;
    assert_eq!(fs::read(&blocked)?, b"new owner");
    assert_eq!(fs::read(&removed)?, b"foreign");
    assert_eq!(fs::read(&restored)?, b"newer");
    Ok(())
}

#[tokio::test]
async fn abandoned_failed_rollback_leaves_journal_and_backup_for_recovery() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let workspace = tempfile::tempdir_in(directory.path())?;
    let backup = workspace.path().join("dpkg-status.pre-transaction");
    fs::write(&backup, b"recoverable snapshot")?;
    let blocked = directory.path().join("blocked");
    fs::create_dir_all(blocked.join("foreign"))?;
    // A directory cannot be replaced with an atomic file restore.
    let status = directory.path().join("status");
    fs::create_dir(&status)?;
    let mut transaction = Transaction {
        temp_dir: Some(workspace),
        installed_files: vec![blocked.clone()],
        backups: HashMap::from([(status.clone(), backup.clone())]),
        ..Transaction::new()
    };
    let mutex = Arc::new(tokio::sync::Mutex::new(()));
    let guards = test_guards(directory.path(), &mutex, "install-upgrade").await;
    let root = directory.path().to_owned();
    let (started, ready) = tokio::sync::oneshot::channel();
    let waiter = tokio::spawn(async move {
        transaction
            .install_on_worker(guards, root, move |_tx| async move {
                started.send(()).unwrap();
                std::future::pending().await
            })
            .await
    });
    tokio::time::timeout(Duration::from_secs(5), ready).await??;
    waiter.abort();
    assert!(waiter.await.is_err_and(|error| error.is_cancelled()));
    wait_for_worker_release(directory.path(), &mutex).await;
    let journal = directory.path().join(JOURNAL_NAME);
    let recovery: serde_json::Value = serde_json::from_slice(&fs::read(&journal)?)?;
    assert_eq!(recovery["remaining_paths"], serde_json::json!([blocked]));
    assert_eq!(
        recovery["remaining_backups"][status.to_str().unwrap()],
        serde_json::json!(backup)
    );
    assert_eq!(fs::read(&backup)?, b"recoverable snapshot");
    assert!(DpkgTransactionJournalGuard::acquire_at(&journal, "remove", &[]).is_err());
    Ok(())
}

#[test]
fn implicit_parent_directories_are_recorded_for_rollback() {
    let temp = tempfile::tempdir().expect("tempdir");

    let data = build_tar(|builder| {
        append_regular_file(builder, "./n1/n2/file", b"payload");
        Ok(())
    });

    let installed = extract_tar_to_root_at(temp.path(), &data).expect("extraction must succeed");

    let n1 = temp.path().join("n1");
    let n2 = n1.join("n2");
    let file = n2.join("file");
    for path in [&n1, &n2, &file] {
        assert!(
            installed.contains(path),
            "{} must be recorded",
            path.display()
        );
    }

    // Reverse-order removal (as rollback does) unwinds the whole chain.
    for path in installed.iter().rev() {
        remove_file_if_present(path).expect("reverse removal");
    }
    assert!(!n1.exists(), "implicit parent chain fully removed");
}

#[test]
fn remove_package_files_handles_unslashed_dirs_and_preserves_conffiles() {
    let temp = tempfile::tempdir().expect("tempdir");
    let app_dir = temp.path().join("usr").join("share").join("demo");
    let sub_dir = app_dir.join("sub");
    let etc_dir = temp.path().join("etc");
    std::fs::create_dir_all(&sub_dir).expect("create app dirs");
    std::fs::create_dir_all(&etc_dir).expect("create etc dir");

    let bin_file = app_dir.join("data.txt");
    let conf_file = etc_dir.join("demo.conf");
    let missing_file = app_dir.join("already-gone.txt");
    std::fs::write(&bin_file, b"payload").expect("write data");
    std::fs::write(&conf_file, b"keep=1").expect("write conffile");

    let list_path = temp.path().join("demo.list");
    let conffiles_path = temp.path().join("demo.conffiles");
    std::fs::write(
        &list_path,
        format!(
            "\n{}\n{}/\n{}\n{}\n{}\n{}\n",
            app_dir.display(),
            sub_dir.display(),
            bin_file.display(),
            conf_file.display(),
            missing_file.display(),
            etc_dir.display(),
        ),
    )
    .expect("write list");
    std::fs::write(&conffiles_path, format!("{}\n", conf_file.display())).expect("write conffiles");

    let removed = remove_package_files_from_paths(&list_path, Some(&conffiles_path))
        .expect("removal must succeed for unslashed dirs");
    assert_eq!(removed, 1);
    assert!(!bin_file.exists());
    assert!(!sub_dir.exists());
    assert!(!app_dir.exists());
    assert!(conf_file.exists(), "conffile must be preserved");
    assert!(etc_dir.exists(), "non-empty dir must be preserved");

    // Also exercise the no-conffiles path.
    let empty_list = temp.path().join("empty.list");
    std::fs::write(&empty_list, "").expect("write empty list");
    assert_eq!(
        remove_package_files_from_paths(&empty_list, None).expect("empty removal"),
        0
    );
}
