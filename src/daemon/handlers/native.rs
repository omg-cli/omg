//! Lifecycle of native package manager workers and their request leases.

use std::sync::Arc;

use anyhow::Context;

use super::{DaemonState, internal_error};
use crate::daemon::protocol::{RequestId, Response, ResponseResult};
#[cfg(feature = "arch")]
use crate::package_managers::alpm_worker::AlpmWorker;

pub(super) enum SystemBackendAccess {
    Isolated,
    Production {
        #[cfg(feature = "arch")]
        alpm_worker: Option<std::sync::Arc<AlpmWorker>>,
    },
}

impl SystemBackendAccess {
    #[allow(
        clippy::unnecessary_wraps,
        reason = "constructor is fallible when the Arch backend initializes its ALPM worker"
    )]
    pub(super) fn production() -> anyhow::Result<Self> {
        Ok(Self::Production {
            #[cfg(feature = "arch")]
            alpm_worker: if crate::package_managers::resolve_backend()?
                == crate::package_managers::Backend::Arch
            {
                Some(std::sync::Arc::new(AlpmWorker::new()?))
            } else {
                None
            },
        })
    }

    pub(super) fn is_production(&self) -> bool {
        matches!(self, Self::Production { .. })
    }

    fn retire(self) {
        #[cfg(feature = "arch")]
        if let Self::Production {
            alpm_worker: Some(alpm_worker),
        } = self
        {
            retire_alpm_worker(alpm_worker, pause_native_retirement);
        }
        #[cfg(not(feature = "arch"))]
        let _ = self;
    }

    #[cfg(feature = "arch")]
    pub(super) fn has_alpm_worker(&self) -> bool {
        matches!(
            self,
            Self::Production {
                alpm_worker: Some(_)
            }
        )
    }
}

#[cfg(feature = "arch")]
pub(super) fn pause_native_retirement() {
    std::thread::sleep(std::time::Duration::from_millis(1));
}

#[cfg(feature = "arch")]
pub(super) fn retire_alpm_worker(alpm_worker: Arc<AlpmWorker>, mut wait_for_lease: impl FnMut()) {
    let mut retained = alpm_worker;
    loop {
        match Arc::try_unwrap(retained) {
            Ok(worker) => {
                drop(worker);
                break;
            }
            Err(shared) => {
                // Retain the final owner so an async request releasing its
                // lease cannot inherit the native thread's blocking join.
                retained = shared;
                wait_for_lease();
            }
        }
    }
}

impl DaemonState {
    /// Swap in freshly constructed system backends so libalpm reloads the
    /// sync databases from disk. Called by RefreshIndex (after `omg sync`):
    /// without this, a worker created before the sync serves its frozen
    /// in-memory update list until daemon restart.
    pub(super) async fn refresh_system_backends(
        &self,
        refresh_guard: tokio::sync::OwnedMutexGuard<()>,
        #[cfg(feature = "arch")] expected_epoch: Option<
            crate::package_managers::pacman_db::AlpmCatalogEpoch,
        >,
    ) -> anyhow::Result<tokio::sync::OwnedMutexGuard<()>> {
        anyhow::ensure!(
            !self.native_tasks.is_closed(),
            "Native backends are shutting down"
        );
        if !self.uses_production_backends() {
            return Ok(refresh_guard);
        }
        let backends = Arc::clone(&self.system_backends);
        let lifecycle = self.native_tasks.clone();
        self.native_tasks
            .spawn_blocking(move || {
                // This task owns serialization even if its awaiting request is
                // cancelled during uninterruptible native initialization/retirement.
                let replacement = SystemBackendAccess::production()?;
                anyhow::ensure!(!lifecycle.is_closed(), "Native backends are shutting down");
                #[cfg(feature = "arch")]
                if let Some(epoch) = expected_epoch {
                    epoch.ensure_unchanged(
                        crate::package_managers::pacman_db::AlpmCatalogEpoch::observe()?,
                    )?;
                }
                let retired = {
                    let mut current = backends
                        .write()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    std::mem::replace(&mut *current, replacement)
                };
                retired.retire();
                Ok(refresh_guard)
            })
            .await
            .context("Native backend refresh task panicked")?
    }

    /// Retire native backends and drain the tracked catalog and status writes
    /// whose async callers may already have exited.
    pub(in crate::daemon) async fn drain_native_backends(
        &self,
        deadline: std::time::Duration,
    ) -> anyhow::Result<()> {
        self.native_tasks.close();
        if !self.uses_production_backends() && self.native_tasks.is_empty() {
            return Ok(());
        }
        tokio::time::timeout(deadline, async {
            let refresh_guard = Arc::clone(&self.refresh_lock).lock_owned().await;
            let backends = Arc::clone(&self.system_backends);
            self.native_tasks.spawn_blocking(move || {
                let retired = {
                    let mut current = backends.write()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    std::mem::replace(&mut *current, SystemBackendAccess::Isolated)
                };
                retired.retire();
                drop(refresh_guard);
            }).await.context("Native backend retirement task panicked")?;
            self.native_tasks.wait().await;
            anyhow::Ok(())
        }).await.context(
            "Native backend shutdown exceeded its deadline; native work or cache writes may still be running"
        )?
    }

    pub(super) fn uses_production_backends(&self) -> bool {
        self.system_backends
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_production()
    }
}

/// Handle list updates request using the hot ALPM worker (zero ALPM init overhead)
pub(super) async fn handle_list_updates(state: Arc<DaemonState>, id: RequestId) -> Response {
    #[cfg(feature = "arch")]
    let updates_result = {
        // Clone the worker handle under the lock, then release the guard
        // before awaiting (std RwLock guards are not Send).
        let alpm_worker = {
            let backends = state
                .system_backends
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match &*backends {
                SystemBackendAccess::Production { alpm_worker } => {
                    alpm_worker.as_ref().map(std::sync::Arc::clone)
                }
                SystemBackendAccess::Isolated => None,
            }
        };
        match alpm_worker {
            Some(worker) => worker.list_updates().await,
            None => state.package_manager.list_updates().await,
        }
    };

    #[cfg(not(feature = "arch"))]
    let updates_result = state.package_manager.list_updates().await;

    // The worker rebuilds its configured handle when the catalog changes.
    // collect_updates applies both installed and candidate ignore rules.
    match updates_result {
        Ok(updates) => Response::Success {
            id,
            result: ResponseResult::ListUpdates(updates),
        },
        Err(error) => internal_error(id, format!("Failed to list updates: {error}")),
    }
}
