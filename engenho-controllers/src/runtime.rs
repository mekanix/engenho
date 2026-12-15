//! `ControllerRuntime` — runs N [`Controller`] impls on a shared
//! tokio runtime with per-controller intervals.
//!
//! An embedder instantiates one [`ControllerRuntime`], registers
//! controllers, and calls [`ControllerRuntime::spawn`], which spawns one
//! interval tick loop per controller. Each loop logs how every tick ended.
//!
//! The daemon does not run controllers this way: it runs each one under a
//! [`WatchDriver`](crate::WatchDriver) as a child of engenho-runtime's
//! closed catalog (see [`ControllerRuntime::spawn`]).

use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use tokio::task::JoinHandle;

use crate::controller::Controller;
use crate::watch_driver::{ConsecutiveFailures, log_tick, next_wake};

#[derive(Clone, Copy, Debug)]
pub struct RuntimeConfig {
    /// Default reconcile interval if a controller doesn't specify one.
    pub default_interval: Duration,
}

impl Default for RuntimeConfig {
    fn default() -> Self {
        Self {
            default_interval: Duration::from_secs(10),
        }
    }
}

/// Wire engenho-config's top-level `ControllersConfig` into the runtime.
/// The single `fallback_interval_seconds` becomes `default_interval` —
/// individual controllers can still override per-registration.
impl From<&engenho_config::ControllersConfig> for RuntimeConfig {
    fn from(top: &engenho_config::ControllersConfig) -> Self {
        // Every field is named, so a field added to ControllersConfig does
        // not compile here (E0027) until someone decides whether this
        // runtime reads it.
        let engenho_config::ControllersConfig {
            // Not read: this runtime has no per-controller gate, no
            // namespace scope and no event debounce. It ticks whatever is
            // registered, on an interval.
            enable: _,
            namespace: _,
            debounce_milliseconds: _,
            job_selector: _,
            reconcilers: _,
            fallback_interval_seconds,
        } = top;
        Self {
            default_interval: Duration::from_secs(u64::from(*fallback_interval_seconds)),
        }
    }
}

impl From<engenho_config::ControllersConfig> for RuntimeConfig {
    fn from(top: engenho_config::ControllersConfig) -> Self {
        (&top).into()
    }
}

pub struct ControllerRuntime {
    /// The interval a controller registered without one ticks at.
    default_interval: Duration,
    controllers: Vec<(Arc<dyn Controller>, Duration)>,
}

impl ControllerRuntime {
    #[must_use]
    pub fn new(config: RuntimeConfig) -> Self {
        // Destructured with no `..`: a field added to RuntimeConfig does
        // not compile here (E0027) until this constructor consumes it.
        let RuntimeConfig { default_interval } = config;
        Self {
            default_interval,
            controllers: Vec::new(),
        }
    }

    /// Register a controller with the default interval.
    pub fn register<C: Controller + 'static>(&mut self, controller: C) -> &mut Self {
        let interval = self.default_interval;
        self.controllers.push((Arc::new(controller), interval));
        self
    }

    /// Register a controller with an explicit interval.
    pub fn register_with_interval<C: Controller + 'static>(
        &mut self,
        controller: C,
        interval: Duration,
    ) -> &mut Self {
        self.controllers.push((Arc::new(controller), interval));
        self
    }

    /// Spawn the per-controller tick loops. Returns one `JoinHandle`
    /// per controller. The caller can abort each handle to stop a
    /// controller individually.
    ///
    /// ★ NOT A PRODUCTION PATH. The daemon runs every controller as a
    /// `Child` of engenho-runtime's closed catalog, owned by one child set
    /// that `main` watches; nothing in the daemon calls this. It stays for
    /// embedders and tests that want interval-only ticking — and its loops
    /// are `-> Infallible` like a `WatchDriver`'s, so a loop that returns is
    /// a type error here too. A controller that belongs in the daemon gets
    /// a catalog row, not a spawn through this.
    #[must_use]
    pub fn spawn(self) -> Vec<JoinHandle<Infallible>> {
        self.controllers
            .into_iter()
            .map(|(controller, interval)| tokio::spawn(tick_forever(controller, interval)))
            .collect()
    }

    /// Number of registered controllers (for testing + telemetry).
    #[must_use]
    pub fn len(&self) -> usize {
        self.controllers.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.controllers.is_empty()
    }
}

/// One controller's interval loop. It never returns.
async fn tick_forever(controller: Arc<dyn Controller>, interval: Duration) -> Infallible {
    // This controller's failed ticks in a row: its Transient retries grow on
    // the same curve as a WatchDriver's.
    let mut failures = ConsecutiveFailures::default();
    loop {
        // The interval-only path consumes the typed outcome through the SAME
        // decision as the WatchDriver (`next_wake`): a requeue or a Transient
        // error re-ticks at its delay, capped at the interval (never wait
        // LONGER than the fallback would); `Done` and a Declarative error
        // wait the normal interval. One sequential sleep is this loop's one
        // requeue slot.
        let result = controller.tick().await;
        let wake = next_wake(&result, &mut failures);
        log_tick(controller.name(), &result, wake);
        let next_delay = wake.map_or(interval, |after| after.min(interval));
        tokio::time::sleep(next_delay).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::controller::{Controller, ReconcileOutcome, ReconcileReport};
    use crate::error::ControllerError;
    use async_trait::async_trait;

    struct Counter {
        name: &'static str,
    }

    #[async_trait]
    impl Controller for Counter {
        fn name(&self) -> &'static str {
            self.name
        }
        async fn tick(&self) -> Result<ReconcileOutcome, ControllerError> {
            Ok(ReconcileReport {
                objects_examined: 1,
                ..Default::default()
            }
            .into())
        }
    }

    /// A controller that always fails Transiently, recording when each
    /// tick started.
    struct AlwaysTransient {
        starts: Arc<std::sync::Mutex<Vec<tokio::time::Instant>>>,
    }

    #[async_trait]
    impl Controller for AlwaysTransient {
        fn name(&self) -> &'static str {
            "always_transient"
        }
        async fn tick(&self) -> Result<ReconcileOutcome, ControllerError> {
            self.starts
                .lock()
                .unwrap()
                .push(tokio::time::Instant::now());
            Err(ControllerError::Store(
                engenho_store::StoreError::ClientWriteFailed("no leader".into()),
            ))
        }
    }

    /// The interval-only loop owns a failure streak too: its Transient
    /// retries grow on the same curve as a `WatchDriver`'s, capped at the
    /// interval, instead of re-ticking at a flat second.
    #[tokio::test(start_paused = true)]
    async fn runtime_transient_retries_grow_up_to_the_interval() {
        let interval = Duration::from_secs(30);
        let starts = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut rt = ControllerRuntime::new(RuntimeConfig {
            default_interval: interval,
        });
        rt.register(AlwaysTransient {
            starts: starts.clone(),
        });
        let handles = rt.spawn();
        tokio::time::sleep(Duration::from_secs(180)).await;
        for h in handles {
            h.abort();
        }
        let at = starts.lock().unwrap().clone();
        let gaps: Vec<u64> = at
            .windows(2)
            .map(|w| u64::try_from((w[1] - w[0]).as_millis()).unwrap())
            .collect();
        assert_eq!(
            gaps.get(..6),
            Some(&[1_000, 2_000, 4_000, 8_000, 16_000, 30_000][..]),
            "retry gaps must double from 1 s and stop at the interval: {gaps:?}"
        );
        assert!(
            gaps[5..].iter().all(|g| *g == 30_000),
            "past the cap the interval holds: {gaps:?}"
        );
    }

    #[test]
    fn runtime_starts_empty() {
        let rt = ControllerRuntime::new(RuntimeConfig::default());
        assert!(rt.is_empty());
        assert_eq!(rt.len(), 0);
    }

    #[test]
    fn runtime_config_from_engenho_config_carries_fallback_interval() {
        use engenho_config::{ControllerEnable, ControllersConfig};
        let top = ControllersConfig {
            enable: ControllerEnable {
                replicaset: true,
                deployment: true,
                statefulset: true,
                daemonset: true,
                job: true,
                cronjob: true,
                endpoints: true,
                service_routing: true,
                gc: true,
                crd: true,
                namespace: true,
                pv_binder: true,
                pdb: true,
                hpa: false,
            },
            namespace: String::new(),
            fallback_interval_seconds: 45,
            debounce_milliseconds: 100,
            job_selector: engenho_config::JobSelector::Generated,
            reconcilers: engenho_config::ReconcilersConfig::prescribed_default(),
        };
        let runtime: RuntimeConfig = (&top).into();
        assert_eq!(runtime.default_interval, Duration::from_secs(45));
        // From-owned variant works too.
        let runtime_owned: RuntimeConfig = top.into();
        assert_eq!(runtime_owned.default_interval, Duration::from_secs(45));
    }

    #[test]
    fn runtime_registers_multiple_controllers() {
        let mut rt = ControllerRuntime::new(RuntimeConfig::default());
        rt.register(Counter { name: "a" });
        rt.register(Counter { name: "b" });
        rt.register_with_interval(Counter { name: "c" }, Duration::from_secs(60));
        assert_eq!(rt.len(), 3);
    }

    #[tokio::test]
    async fn runtime_spawn_runs_at_least_one_tick() {
        let mut rt = ControllerRuntime::new(RuntimeConfig {
            default_interval: Duration::from_millis(10),
        });
        rt.register(Counter { name: "t" });
        let handles = rt.spawn();
        // Let it tick a few times.
        tokio::time::sleep(Duration::from_millis(50)).await;
        for h in handles {
            h.abort();
        }
    }
}
