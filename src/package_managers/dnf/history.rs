//! Correlate native DNF history with the operation being recorded by OMG.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::path::Path;

use anyhow::{Context, Result};

use super::{DnfPackageManager, NativeTransactionPackage};
use crate::core::is_root;

pub(super) const DNF_HISTORY_DATABASE: &str = "transaction_history.sqlite";

#[derive(Debug, serde::Deserialize)]
pub(super) struct NativeTransaction {
    id: u64,
    pub(super) comment: String,
    status: String,
    /// `dnf5 history info --json` records the command line that started the
    /// transaction as `description` (dnf5 history(8), JSON Output).
    #[serde(default)]
    description: String,
    packages: Vec<NativeTransactionPackage>,
}

#[derive(Default)]
struct NativeVersionChanges {
    removed: BTreeSet<String>,
    added: BTreeSet<String>,
}

#[derive(Debug)]
pub(super) enum NativeOutcome {
    NoTransaction,
    Committed(Vec<crate::core::history::PackageChange>),
    Failed,
    /// libdnf5 left a journal row in a non-terminal state. This is not proof
    /// of committed package changes; retain its identity for diagnosis only.
    Interrupted {
        id: u64,
        comment: String,
        status: String,
        actions: usize,
        command: String,
    },
}

impl DnfPackageManager {
    async fn native_history(since: Option<u64>) -> Result<Vec<NativeTransaction>> {
        let range = since.map_or_else(|| "last".to_owned(), |id| format!("{}..last", id.max(1)));
        // DNF can initialize its journal as root; an ordinary caller cannot.
        // Avoid an error message on a fresh default installation, but still ask
        // DNF for its effective path before deciding that there is no journal.
        let unprivileged = !is_root();
        let check_before_query = unprivileged
            && !Path::new("/usr/lib/sysimage/libdnf5")
                .join(DNF_HISTORY_DATABASE)
                .exists();
        if check_before_query
            && Self::native_history_is_missing()
                .await
                .is_ok_and(|missing| missing)
        {
            return Ok(Vec::new());
        }
        let mut command: tokio::process::Command = Self::native_package_command("dnf")?.into();
        command.args(["history", "info", "--json", &range]);
        let output = match Self::query_output(command).await {
            Err(_)
                if unprivileged
                    && !check_before_query
                    && Self::native_history_is_missing()
                        .await
                        .is_ok_and(|missing| missing) =>
            {
                return Ok(Vec::new());
            }
            result => result?,
        };
        let transactions: Vec<NativeTransaction> =
            serde_json::from_slice(&output).context("Invalid native DNF history")?;
        anyhow::ensure!(
            transactions.iter().all(|transaction| transaction.id > 0),
            "Invalid native transaction ID"
        );
        Ok(transactions)
    }

    async fn native_history_is_missing() -> Result<bool> {
        let mut command: tokio::process::Command = Self::native_package_command("dnf")?.into();
        command.arg("--dump-main-config");
        let config = Self::query_output(command).await?;
        Self::history_is_missing(std::str::from_utf8(&config)?)
    }

    pub(super) fn history_is_missing(config: &str) -> Result<bool> {
        let effective = |key: &str| -> Result<&str> {
            let mut values = config.lines().filter_map(|line| {
                let (name, value) = line.split_once('=')?;
                (name.trim() == key).then(|| value.trim())
            });
            let value = values
                .next()
                .with_context(|| format!("Missing DNF {key}"))?;
            anyhow::ensure!(values.next().is_none(), "Ambiguous DNF {key}");
            Ok(value)
        };
        anyhow::ensure!(
            effective("installroot")? == "/",
            "Unexpected DNF install root"
        );
        let directory = Path::new(effective("transaction_history_dir")?);
        anyhow::ensure!(directory.is_absolute(), "Relative DNF history directory");
        match directory.join(DNF_HISTORY_DATABASE).symlink_metadata() {
            Ok(_) => Ok(false),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(true),
            Err(error) => Err(error).context("Cannot verify DNF history path"),
        }
    }

    pub(super) fn native_outcome(
        transactions: &[NativeTransaction],
        comment: &str,
    ) -> Result<NativeOutcome> {
        let mut matching = transactions
            .iter()
            .filter(|transaction| transaction.comment == comment);
        let Some(transaction) = matching.next() else {
            return Ok(NativeOutcome::NoTransaction);
        };
        anyhow::ensure!(
            matching.next().is_none(),
            "Duplicate DNF transaction correlation"
        );
        match transaction.status.as_str() {
            "Ok" => Ok(NativeOutcome::Committed(Self::native_changes(
                &transaction.packages,
            )?)),
            "Error" => Ok(NativeOutcome::Failed),
            status => {
                // libdnf5 inserts a transaction row as STARTED and only replaces
                // that state from finish(OK|ERROR)
                // (libdnf5/transaction/transaction.hpp: TransactionState
                // { STARTED = 1, OK = 2, ERROR = 3 }, start(), finish()).
                // A row still marked STARTED was interrupted before it could
                // finish. Redo creates a separate transaction, not a terminal
                // state on this row, and can change packages/reasons again.
                // Do not infer success or initiate repair from this row.
                let command = if transaction.description.is_empty() {
                    "not recorded".to_owned()
                } else {
                    transaction.description.clone()
                };
                tracing::warn!(
                    "DNF transaction {} is still '{status}' after {} package action(s); \
                     recorded command: {command}",
                    transaction.id,
                    transaction.packages.len()
                );
                Ok(NativeOutcome::Interrupted {
                    id: transaction.id,
                    comment: transaction.comment.clone(),
                    status: status.to_owned(),
                    actions: transaction.packages.len(),
                    command,
                })
            }
        }
    }

    pub(super) fn native_changes(
        packages: &[NativeTransactionPackage],
    ) -> Result<Vec<crate::core::history::PackageChange>> {
        use crate::core::history::PackageChange;
        let mut grouped: BTreeMap<(&str, &str), NativeVersionChanges> = BTreeMap::new();
        for package in packages {
            anyhow::ensure!(
                !package
                    .nevra
                    .chars()
                    .any(|ch| ch.is_whitespace() || ch.is_control()),
                "Invalid native NEVRA"
            );
            let (nvr, architecture) = package
                .nevra
                .rsplit_once('.')
                .context("Native NEVRA has no architecture")?;
            let (nv, release) = nvr
                .rsplit_once('-')
                .context("Native NEVRA has no release")?;
            let (name, version) = nv.rsplit_once('-').context("Native NEVRA has no version")?;
            anyhow::ensure!(
                [name, version, release, architecture]
                    .iter()
                    .all(|field| !field.is_empty()),
                "Native NEVRA has an empty field"
            );
            let evr = &nvr[name.len() + 1..];
            let changes = grouped.entry((name, architecture)).or_default();
            match package.action.as_str() {
                "Install" | "Upgrade" | "Downgrade" => {
                    changes.added.insert(evr.to_owned());
                }
                "Remove" | "Replaced" => {
                    changes.removed.insert(evr.to_owned());
                }
                "Reinstall" => {
                    changes.removed.insert(evr.to_owned());
                    changes.added.insert(evr.to_owned());
                }
                "Reason Change" => {}
                action => anyhow::bail!("Unsupported native DNF action '{action}'"),
            }
        }
        let mut result = Vec::new();
        for ((name, architecture), changes) in grouped {
            let change = |old_version, new_version| PackageChange {
                name: name.to_owned(),
                architecture: Some(architecture.to_owned()),
                old_version,
                new_version,
                source: "dnf".to_owned(),
            };
            if changes.removed.len() == 1 && changes.added.len() == 1 {
                result.push(change(
                    changes.removed.into_iter().next(),
                    changes.added.into_iter().next(),
                ));
            } else {
                result.extend(
                    changes
                        .removed
                        .into_iter()
                        .map(|version| change(Some(version), None)),
                );
                result.extend(
                    changes
                        .added
                        .into_iter()
                        .map(|version| change(None, Some(version))),
                );
            }
        }
        Ok(result)
    }

    pub(super) async fn recorded_mutation(
        &self,
        kind: crate::core::history::TransactionType,
        args: Vec<String>,
        history: Option<&crate::core::history::HistoryManager>,
    ) -> Result<Option<usize>> {
        Self::record_native_mutation(kind, history, |comment| {
            let mut args = args;
            if let Some(comment) = comment {
                args.insert(0, comment);
            }
            self.execute_dnf(args)
        })
        .await
    }

    pub(super) async fn record_native_mutation<F>(
        kind: crate::core::history::TransactionType,
        history: Option<&crate::core::history::HistoryManager>,
        operation: impl FnOnce(Option<String>) -> F,
    ) -> Result<Option<usize>>
    where
        F: Future<Output = Result<()>>,
    {
        let Some(history) = history.filter(|_| !crate::core::privilege::parent_owns_history())
        else {
            return operation(None).await.map(|()| None);
        };
        let before = Self::native_history(None)
            .await?
            .iter()
            .map(|transaction| transaction.id)
            .max()
            .unwrap_or(0);
        let comment = format!("omg-{}", uuid::Uuid::new_v4());
        let operation = operation(Some(format!("--comment={comment}"))).await;
        let observed = match Self::native_history(Some(before)).await {
            Ok(transactions) => Self::native_outcome(&transactions, &comment),
            Err(error) => Err(error),
        };
        // Observing a non-terminal journal row must not initiate another
        // package mutation. A redo would need its own correlation and native
        // state proof, plus explicit confirmation/elevation/deadline policy.
        Self::record_native_result(kind, history, operation, observed).map(Some)
    }

    pub(super) fn record_native_result(
        kind: crate::core::history::TransactionType,
        history: &crate::core::history::HistoryManager,
        operation: Result<()>,
        observed: Result<NativeOutcome>,
    ) -> Result<usize> {
        let persistence = match observed {
            Ok(NativeOutcome::NoTransaction) if operation.is_ok() => Ok(0),
            Ok(NativeOutcome::NoTransaction | NativeOutcome::Failed) => history
                .add_transaction(kind, Vec::new(), false)
                .and_then(|()| {
                    anyhow::ensure!(
                        operation.is_err(),
                        "DNF reported a failed journal transaction after command success"
                    );
                    Ok(0)
                }),
            Ok(NativeOutcome::Committed(changes)) => {
                let count = changes.len();
                history.add_transaction(kind, changes, true).map(|()| count)
            }
            Ok(NativeOutcome::Interrupted {
                id,
                comment,
                status,
                actions,
                command,
            }) => Err(anyhow::anyhow!(
                "DNF transaction {id} with comment '{comment}' has unresolved status '{status}' for {actions} \
                 package action(s); recorded command: {command}. Automatic recovery was not attempted; \
                 inspect native DNF history and package state before deciding on recovery"
            )),
            Err(error) => Err(error),
        };
        match (operation, persistence) {
            (Ok(()), Ok(count)) => Ok(count),
            (Err(error), Ok(_)) => Err(error),
            (Ok(()), Err(error)) => {
                Err(error.context("DNF operation succeeded but its history could not be recorded"))
            }
            (Err(operation), Err(history)) => anyhow::bail!(
                "DNF operation failed: {operation:#}; history recording also failed: {history:#}"
            ),
        }
    }
}
