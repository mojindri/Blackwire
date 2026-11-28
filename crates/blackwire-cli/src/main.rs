//! blackwire — command-line entry point.
//!
//! This binary is the "front door" to the entire proxy platform. Starting the
//! proxy, validating a MySQL revision, and generating cryptographic keys all
//! go through the subcommands defined here.
//!
//! # Subcommands
//!
//! | Command            | What it does                                              |
//! |--------------------|-----------------------------------------------------------|
//! | `run`              | Reconcile MySQL configuration and start the proxy.        |
//! | `db validate`      | Reconstruct and validate the desired database revision.   |
//! | `x25519`           | Generate a new X25519 key pair (for REALITY).             |
//! | `uuid`             | Generate a random UUID v4 (for VLESS user IDs).           |
//! | `version`          | Print the binary version and quit.                        |
//!
//! # How startup works
//!
//! `run`:
//!   1. Initialise the tracing/logging subsystem.
//!   2. Load the desired typed revision from MySQL.
//!   3. Start database reconciliation for later revisions.
//!   4. Build the proxy `Instance` from the config.
//!   5. Install signal handlers for SIGTERM / SIGINT.
//!   6. Wait for either the instance to exit or a shutdown signal.

#[cfg(all(feature = "jemalloc", feature = "mimalloc", not(windows)))]
compile_error!("enable at most one allocator feature: jemalloc or mimalloc");

#[cfg(all(feature = "jemalloc", not(windows)))]
#[global_allocator]
static GLOBAL_ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[cfg(feature = "mimalloc")]
#[global_allocator]
static GLOBAL_ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
#[cfg(feature = "latency-lab")]
use std::time::Instant;

use anyhow::{Context as _, Result};
use clap::{Parser, Subcommand};
use tracing::{error, info, warn};
use validator::Validate;

use blackwire_config::schema::{
    explain_cost, validate_fast_profile, Config, ProfileMode, ProfileViolation,
};
use blackwire_core::{requires_instance_handover, Instance};
use blackwire_store::Database;

struct RunningInstance {
    config: Arc<Config>,
    instance: Instance,
}

struct RuntimeServices {
    metrics_addr: Option<String>,
    metrics_task: Option<tokio::task::JoinHandle<()>>,
}

impl RuntimeServices {
    fn start(config: &Config) -> Result<Self> {
        let metrics_addr = config.metrics_addr.clone();
        let metrics_task = start_runtime_metrics(metrics_addr.as_deref())?;
        Ok(Self {
            metrics_addr,
            metrics_task,
        })
    }

    async fn apply(&mut self, config: &Config) -> Result<()> {
        let next_metrics = config.metrics_addr.clone();
        if next_metrics == self.metrics_addr {
            return Ok(());
        }

        let previous_metrics = self.metrics_addr.clone();
        if let Some(task) = self.metrics_task.take() {
            task.abort();
            let _ = task.await;
        }

        match start_runtime_metrics(next_metrics.as_deref()) {
            Ok(metrics_task) => {
                self.metrics_addr = next_metrics;
                self.metrics_task = metrics_task;
                Ok(())
            }
            Err(error) => {
                self.metrics_task = start_runtime_metrics(previous_metrics.as_deref())?;
                self.metrics_addr = previous_metrics;
                Err(error)
            }
        }
    }
}

fn start_runtime_metrics(addr: Option<&str>) -> Result<Option<tokio::task::JoinHandle<()>>> {
    addr.map(blackwire_app::metrics::start_metrics_server)
        .transpose()
}

// ── Top-level CLI struct ──────────────────────────────────────────────────────

/// A production-grade, v2ray-compatible proxy platform.
///
/// Run `blackwire help <COMMAND>` for detailed usage of any subcommand.
#[derive(Parser)]
#[command(
    name    = "blackwire",
    version = env!("CARGO_PKG_VERSION"),
    about   = "A v2ray-compatible proxy platform written in pure Rust.",
    long_about = None,
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Start the proxy from the desired MySQL configuration revision.
    ///
    /// The proxy runs until you press Ctrl-C or send SIGTERM/SIGINT and
    /// reconciles desired MySQL revisions while it is running.
    Run(RunArgs),

    /// Initialize, migrate, inspect, validate, seed, or roll back MySQL state.
    #[command(subcommand)]
    Db(DbCommand),

    /// Generate a new X25519 key pair for use with REALITY transport.
    ///
    /// Prints the private key and public key as hex strings.
    X25519,

    /// Generate a new random UUID v4 for use as a VLESS user ID.
    ///
    /// Prints the UUID in the standard `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx` format.
    Uuid,

    /// Inspect or close active in-process connections.
    Connections(ConnectionsArgs),

    /// Explain the hot-path cost of a config and suggest lower-cost changes.
    ExplainCost(ExplainCostArgs),

    /// Run a native Hysteria2 UDP datagram benchmark.
    #[cfg(feature = "latency-lab")]
    Hy2UdpBench(Hy2UdpBenchArgs),

    /// Run a mixed Hysteria2 UDP benchmark with DNS, interactive, and bulk flows.
    #[cfg(feature = "latency-lab")]
    Hy2UdpMixBench(Hy2UdpMixBenchArgs),

    /// Print the build version and quit.
    Version,
}

/// Arguments for the `run` subcommand.
#[derive(clap::Args)]
struct RunArgs {
    /// Override the operating profile (`compat` or `fast`).
    ///
    /// Overrides the profile stored in MySQL. `fast` enforces a
    /// latency-first subset: VLESS+TCP only, no sniffing, no FakeIP.
    ///
    /// Example: `blackwire run --profile fast`
    #[arg(long = "profile", value_name = "PROFILE")]
    profile: Option<ProfileMode>,
}

#[derive(Subcommand)]
enum DbCommand {
    /// Create or migrate the MySQL schema and idle baseline revision.
    Init,
    /// Apply pending versioned schema migrations.
    Migrate,
    /// Validate the desired relational configuration revision.
    Validate,
    /// Print schema and desired/active revision status.
    Status,
    /// Print recent immutable configuration revisions.
    History {
        #[arg(long, default_value_t = 20)]
        limit: u32,
    },
    /// Create a new desired revision from a named relational preset.
    Seed {
        #[arg(value_name = "PRESET")]
        preset: String,
    },
    /// Import a validated bootstrap fixture into an empty MySQL control plane.
    ///
    /// This is intended for interoperability labs. The runtime still reads
    /// only relational state from MySQL.
    ImportFixture {
        #[arg(value_name = "FILE")]
        path: PathBuf,
        /// Replace existing endpoints in this explicitly disposable lab database.
        #[arg(long)]
        replace: bool,
    },
    /// Create a new desired revision restoring a historical snapshot.
    Rollback {
        #[arg(value_name = "REVISION")]
        revision: i64,
    },
}

/// Arguments for the `explain-cost` subcommand.
#[derive(clap::Args)]
struct ExplainCostArgs {
    /// Override the operating profile before calculating cost.
    #[arg(long = "profile", value_name = "PROFILE")]
    profile: Option<ProfileMode>,
}

/// Arguments for the `hy2-udp-bench` subcommand.
#[cfg(feature = "latency-lab")]
#[derive(clap::Args)]
struct Hy2UdpBenchArgs {
    /// Hysteria2 server UDP socket, e.g. `server-host:10310`.
    #[arg(long = "server", value_name = "ADDR")]
    server: std::net::SocketAddr,

    /// TLS SNI for the Hysteria2 connection.
    #[arg(long = "server-name", value_name = "NAME")]
    server_name: String,

    /// Hysteria2 shared password.
    #[arg(long = "auth", value_name = "PASSWORD")]
    auth: String,

    /// Skip TLS certificate validation. Intended for lab self-signed certs only.
    #[arg(long = "skip-cert-verify", default_value_t = false)]
    skip_cert_verify: bool,

    /// UDP destination host as seen by the Hysteria2 server.
    #[arg(long = "dest-host", value_name = "HOST")]
    dest_host: String,

    /// UDP destination port as seen by the Hysteria2 server.
    #[arg(long = "dest-port", value_name = "PORT")]
    dest_port: u16,

    /// Number of sequential UDP probes.
    #[arg(long = "count", default_value_t = 500)]
    count: usize,

    /// Maximum number of in-flight UDP probes.
    #[arg(long = "concurrency", default_value_t = 1)]
    concurrency: usize,

    /// Probe payload size in bytes.
    #[arg(long = "payload-bytes", default_value_t = 64)]
    payload_bytes: usize,

    /// Per-probe response timeout in milliseconds.
    #[arg(long = "timeout-ms", default_value_t = 3000)]
    timeout_ms: u64,

    /// Hysteria2 congestion mode.
    #[arg(long = "mode", default_value = "badnet-low-latency")]
    mode: String,

    /// Upload Mbps.
    #[arg(long = "up-mbps", default_value_t = 100)]
    up_mbps: u64,

    /// Download Mbps.
    #[arg(long = "down-mbps", default_value_t = 100)]
    down_mbps: u64,

    /// Hysteria2 endpoint shards.
    #[arg(long = "endpoint-shards", default_value_t = 4)]
    endpoint_shards: usize,

    /// Datagram policy: standard or h2-plus.
    #[arg(long = "datagram-policy", default_value = "h2-plus")]
    datagram_policy: String,

    /// Enable DNS fast retry in h2-plus mode.
    #[arg(long = "fast-dns-retry", default_value_t = false)]
    fast_dns_retry: bool,

    /// DNS fast retry delay in milliseconds.
    #[arg(long = "fast-dns-retry-delay-ms", default_value_t = 20)]
    fast_dns_retry_delay_ms: u64,

    /// FEC mode: off, xor1-of-n, reed-solomon, raptor-like, auto.
    #[arg(long = "fec-mode", default_value = "off")]
    fec_mode: String,

    /// FEC overhead cap percent.
    #[arg(long = "fec-overhead-percent", default_value_t = 20)]
    fec_overhead_percent: u8,

    /// Variant label emitted in JSON output.
    #[arg(long = "variant", default_value = "blackwire-candidate-hy2-udp")]
    variant: String,

    /// Scenario label emitted in JSON output.
    #[arg(long = "scenario", default_value = "hysteria2-udp-dns")]
    scenario: String,
}

/// Arguments for the `hy2-udp-mix-bench` subcommand.
#[cfg(feature = "latency-lab")]
#[derive(clap::Args)]
struct Hy2UdpMixBenchArgs {
    #[command(flatten)]
    common: Hy2UdpBenchArgs,

    /// DNS echo destination port.
    #[arg(long = "dns-port", default_value_t = 5353)]
    dns_port: u16,

    /// Interactive echo destination port.
    #[arg(long = "interactive-port", default_value_t = 1054)]
    interactive_port: u16,

    /// Bulk echo destination port.
    #[arg(long = "bulk-port", default_value_t = 1055)]
    bulk_port: u16,

    /// Number of DNS probes.
    #[arg(long = "dns-count", default_value_t = 200)]
    dns_count: usize,

    /// Number of interactive probes.
    #[arg(long = "interactive-count", default_value_t = 200)]
    interactive_count: usize,

    /// Number of bulk probes.
    #[arg(long = "bulk-count", default_value_t = 400)]
    bulk_count: usize,

    /// Bulk payload size.
    #[arg(long = "bulk-payload-bytes", default_value_t = 1200)]
    bulk_payload_bytes: usize,
}

#[derive(clap::Args)]
struct ConnectionsArgs {
    #[command(subcommand)]
    command: ConnectionsCommand,
}

#[derive(Subcommand)]
enum ConnectionsCommand {
    /// List active connections.
    List,

    /// Show active connections sorted by bytes or age.
    Top {
        #[arg(long = "sort", value_enum, default_value_t = ConnectionSort::Bytes)]
        sort: ConnectionSort,
    },

    /// Close active connections by id, user, inbound, or outbound.
    Close(ConnectionCloseArgs),
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum ConnectionSort {
    Bytes,
    Age,
}

#[derive(clap::Args)]
struct ConnectionCloseArgs {
    #[arg(long = "id", conflicts_with_all = ["user", "inbound", "outbound"])]
    id: Option<u64>,

    #[arg(long = "user", conflicts_with_all = ["id", "inbound", "outbound"])]
    user: Option<String>,

    #[arg(long = "inbound", conflicts_with_all = ["id", "user", "outbound"])]
    inbound: Option<String>,

    #[arg(long = "outbound", conflicts_with_all = ["id", "user", "inbound"])]
    outbound: Option<String>,
}

// ── Entry point ───────────────────────────────────────────────────────────────

fn main() {
    let cli = Cli::parse();

    match cli.command {
        Command::Run(args) => {
            // Build the async runtime first, then hand control to `run_proxy`.
            // We use 2× CPU cores: relay tasks are I/O-bound and yield frequently,
            // but at high PPS spare threads let new-connection tasks run without
            // waiting behind an active relay task's local queue.
            let rt = match tokio::runtime::Builder::new_multi_thread()
                .worker_threads(num_cpus::get() * 2)
                .enable_all()
                .build()
            {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("Error: failed to build Tokio runtime: {e}");
                    std::process::exit(1);
                }
            };

            // `block_on` runs the async function to completion on this thread.
            // It returns only when the proxy exits (Ctrl-C or error).
            if let Err(e) = rt.block_on(run_proxy(args)) {
                // Print a human-readable error chain, e.g.:
                //   Error: failed to start proxy
                //     caused by: building VLESS outbound 'out-vless'
                //     caused by: invalid VLESS server address '999.0.0.1:443'
                eprintln!("Error: {e:#}");
                std::process::exit(1);
            }
        }

        Command::Db(command) => {
            let rt = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("Error: failed to build Tokio runtime: {e}");
                    std::process::exit(1);
                }
            };

            if let Err(e) = rt.block_on(cmd_db(command)) {
                eprintln!("Database error: {e:#}");
                std::process::exit(1);
            }
        }

        Command::X25519 => cmd_x25519(),
        Command::Uuid => cmd_uuid(),
        Command::Connections(args) => cmd_connections(args),
        Command::ExplainCost(args) => {
            let rt = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("Error: failed to build Tokio runtime: {e}");
                    std::process::exit(1);
                }
            };

            if let Err(e) = rt.block_on(cmd_explain_cost(args)) {
                eprintln!("Error: {e:#}");
                std::process::exit(1);
            }
        }
        #[cfg(feature = "latency-lab")]
        Command::Hy2UdpBench(args) => {
            let rt = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("Error: failed to build Tokio runtime: {e}");
                    std::process::exit(1);
                }
            };

            if let Err(e) = rt.block_on(cmd_hy2_udp_bench(args)) {
                eprintln!("Error: {e:#}");
                std::process::exit(1);
            }
        }
        #[cfg(feature = "latency-lab")]
        Command::Hy2UdpMixBench(args) => {
            let rt = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("Error: failed to build Tokio runtime: {e}");
                    std::process::exit(1);
                }
            };

            if let Err(e) = rt.block_on(cmd_hy2_udp_mix_bench(args)) {
                eprintln!("Error: {e:#}");
                std::process::exit(1);
            }
        }

        Command::Version => {
            println!("blackwire {}", env!("CARGO_PKG_VERSION"));
        }
    }
}

// ── `run` subcommand ──────────────────────────────────────────────────────────

/// Load config, build the Instance, run until a shutdown signal arrives.
///
/// This is an `async fn` so it can use `.await` for Tokio-based I/O.
async fn run_proxy(args: RunArgs) -> Result<()> {
    // Step 1: Initialise logging.
    // We do this before anything else so all startup messages are captured.
    init_tracing();

    info!(
        version = env!("CARGO_PKG_VERSION"),
        "blackwire starting from MySQL control plane"
    );

    // Step 2: Load and validate the desired immutable database revision.
    let database = Database::connect_from_env()
        .await
        .context("connecting to MySQL control plane")?;
    database
        .verify_schema()
        .await
        .context("checking MySQL schema; run `blackwire db init` or `blackwire db migrate`")?;
    let stored = database
        .load_desired_config()
        .await
        .context("loading desired configuration revision")?;
    let initial_revision = stored.revision;
    let initial_config = Arc::new(stored.config);

    // Apply CLI profile override and run Fast Profile validation.
    let profile_override = args.profile;
    apply_profile_override_and_validate(&initial_config, profile_override)?;

    // Step 4: Build the proxy Instance.
    // `Instance::from_config()` reads the current config snapshot, builds
    // all inbound/outbound handlers, and starts all TCP listener tasks.
    let config = effective_config(initial_config, profile_override);
    let runtime_config = instance_runtime_config(&config);
    let instance = Arc::new(tokio::sync::Mutex::new(Some(RunningInstance {
        config: Arc::clone(&config),
        instance: Instance::from_config(runtime_config)
            .await
            .context("building proxy instance from config")?,
    })));
    database
        .mark_active(initial_revision)
        .await
        .context("recording active MySQL revision")?;
    let runtime_id = std::env::var("BLACKWIRE_INSTANCE_ID")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| uuid::Uuid::new_v4().to_string());
    database.heartbeat(&runtime_id, initial_revision).await?;

    let services = Arc::new(tokio::sync::Mutex::new(RuntimeServices::start(&config)?));

    // Reconcile desired revisions. Hot-swappable state uses atomic reload;
    // listener changes prepare a replacement instance before old accept loops
    // are stopped. Spawned connection tasks are not owned by the accept loop,
    // so established connections continue draining after handover.
    {
        let live_instance = Arc::clone(&instance);
        let database = database.clone();
        let runtime_id = runtime_id.clone();
        let live_services = Arc::clone(&services);
        tokio::spawn(async move {
            let mut observed_revision = initial_revision;
            let mut counter_tick = 0u8;
            loop {
                tokio::time::sleep(Duration::from_secs(1)).await;
                let state = match database.state().await {
                    Ok(state) => state,
                    Err(error) => {
                        warn!(%error, "MySQL unavailable; retaining active in-memory revision");
                        continue;
                    }
                };
                let active_revision = state.active_revision.unwrap_or(observed_revision);
                if let Err(error) = database.heartbeat(&runtime_id, active_revision).await {
                    warn!(%error, "failed to record runtime heartbeat");
                }
                counter_tick = counter_tick.wrapping_add(1);
                if counter_tick >= 5 {
                    counter_tick = 0;
                    let (users, inbounds) = runtime_counter_snapshots();
                    if let Err(error) = database.persist_runtime_counters(&users, &inbounds).await {
                        warn!(%error, "failed to persist runtime traffic counters");
                    }
                }
                if state.desired_revision == observed_revision {
                    continue;
                }
                let stored = match database.load_config(state.desired_revision).await {
                    Ok(stored) => stored,
                    Err(error) => {
                        let _ = database
                            .record_activation_failure(state.desired_revision, &error.to_string())
                            .await;
                        observed_revision = state.desired_revision;
                        error!(revision = state.desired_revision, %error, "revision reconstruction failed");
                        continue;
                    }
                };
                if let Err(error) = stored
                    .config
                    .validate()
                    .map_err(|error| anyhow::anyhow!(error))
                    .and_then(|_| {
                        apply_profile_override_and_validate(&stored.config, profile_override)
                    })
                {
                    let _ = database
                        .record_activation_failure(stored.revision, &error.to_string())
                        .await;
                    observed_revision = stored.revision;
                    error!(revision = stored.revision, %error, "revision validation failed");
                    continue;
                }
                let effective = effective_config(Arc::new(stored.config), profile_override);
                let new_config = instance_runtime_config(&effective);

                let needs_handover = {
                    let guard = live_instance.lock().await;
                    let Some(running) = guard.as_ref() else {
                        break;
                    };
                    requires_instance_handover(&running.config, &effective)
                };

                if needs_handover {
                    let previous_config = {
                        let guard = live_instance.lock().await;
                        let Some(running) = guard.as_ref() else {
                            break;
                        };
                        Arc::clone(&running.config)
                    };
                    let replacement = match prepare_instance_handover(
                        &live_instance,
                        Arc::clone(&new_config),
                    )
                    .await
                    {
                        Ok(instance) => instance,
                        Err(error) => {
                            let _ = database
                                .record_activation_failure(stored.revision, &error.to_string())
                                .await;
                            observed_revision = stored.revision;
                            error!(revision = stored.revision, %error, "listener replacement preparation failed; active instance retained");
                            continue;
                        }
                    };
                    if let Err(error) = live_services.lock().await.apply(&effective).await {
                        let failure = match restore_after_service_failure(
                            &live_instance,
                            replacement,
                            previous_config,
                        )
                        .await
                        {
                            Ok(()) => error,
                            Err(restore_error) => error.context(format!(
                                "last-known-good instance restoration failed: {restore_error:#}"
                            )),
                        };
                        let _ = database
                            .record_activation_failure(stored.revision, &format!("{failure:#}"))
                            .await;
                        observed_revision = stored.revision;
                        error!(revision = stored.revision, error = %failure, "runtime service handover failed");
                        continue;
                    }
                    let old = {
                        let mut guard = live_instance.lock().await;
                        guard.replace(RunningInstance {
                            config: Arc::clone(&effective),
                            instance: replacement,
                        })
                    };
                    if let Some(old) = old {
                        drop(old);
                    }
                } else {
                    let reload = {
                        let guard = live_instance.lock().await;
                        let Some(running) = guard.as_ref() else {
                            break;
                        };
                        running.instance.reload.clone()
                    };
                    if let Err(error) = reload.apply(&new_config) {
                        let _ = database
                            .record_activation_failure(stored.revision, &error.to_string())
                            .await;
                        observed_revision = stored.revision;
                        error!(revision = stored.revision, %error, "atomic revision reload failed; active state retained");
                        continue;
                    }
                    let mut guard = live_instance.lock().await;
                    if let Some(running) = guard.as_mut() {
                        running.config = effective;
                    }
                }
                if let Err(error) = database.mark_active(stored.revision).await {
                    error!(revision = stored.revision, %error, "runtime activated but active revision marker could not be updated");
                }
                if let Err(error) = database.prune_revision_history().await {
                    warn!(%error, "failed to prune revision history");
                }
                observed_revision = stored.revision;
            }
        });
    }

    info!("blackwire started — waiting for connections");

    // Step 5: Wait for a shutdown signal or for all listeners to exit.
    // We listen for Ctrl-C (SIGINT) plus SIGTERM on Unix (what systemd sends).
    shutdown_signal(instance).await;

    Ok(())
}

async fn prepare_instance_handover(
    live_instance: &Arc<tokio::sync::Mutex<Option<RunningInstance>>>,
    new_config: Arc<Config>,
) -> Result<Instance> {
    match Instance::from_config(Arc::clone(&new_config)).await {
        Ok(instance) => return Ok(instance),
        Err(error) if !is_exclusive_bind_conflict(&error) => return Err(error),
        Err(error) => {
            warn!(%error, "prepared handover hit an exclusive OS resource; retrying in-process after releasing the old listener");
        }
    }

    let previous = live_instance
        .lock()
        .await
        .take()
        .context("active instance disappeared during exclusive handover")?;
    let previous_config = Arc::clone(&previous.config);
    drop(previous);
    tokio::time::sleep(Duration::from_millis(50)).await;

    match Instance::from_config(new_config).await {
        Ok(instance) => Ok(instance),
        Err(error) => {
            let restored = Instance::from_config(instance_runtime_config(&previous_config))
                .await
                .context("new instance and last-known-good restoration both failed")?;
            live_instance.lock().await.replace(RunningInstance {
                config: previous_config,
                instance: restored,
            });
            Err(error)
        }
    }
}

/// Release the uncommitted replacement before restoring an exclusive listener.
/// Prepared non-exclusive handovers still have their old instance in the slot.
async fn restore_after_service_failure(
    live_instance: &Arc<tokio::sync::Mutex<Option<RunningInstance>>>,
    replacement: Instance,
    previous_config: Arc<Config>,
) -> Result<()> {
    drop(replacement);
    let mut guard = live_instance.lock().await;
    if guard.is_none() {
        let restored = Instance::from_config(instance_runtime_config(&previous_config)).await?;
        guard.replace(RunningInstance {
            config: previous_config,
            instance: restored,
        });
    }
    Ok(())
}

fn is_exclusive_bind_conflict(error: &anyhow::Error) -> bool {
    let message = format!("{error:#}").to_ascii_lowercase();
    message.contains("address already in use")
        || message.contains("device or resource busy")
        || message.contains("resource busy")
        || message.contains("already attached")
}

type RuntimeCounterSnapshot = Vec<(String, u64, u64)>;

fn runtime_counter_snapshots() -> (RuntimeCounterSnapshot, RuntimeCounterSnapshot) {
    let mut users = HashMap::<String, (u64, u64)>::new();
    let mut inbounds = HashMap::<String, (u64, u64)>::new();
    for (name, value) in blackwire_app::runtime_stats::query(">>>traffic>>>", false) {
        let parts: Vec<_> = name.split(">>>").collect();
        if parts.len() != 4 || parts[2] != "traffic" {
            continue;
        }
        let value = value.max(0) as u64;
        let target = match parts[0] {
            "user" => users.entry(parts[1].to_string()).or_default(),
            "inbound" => inbounds.entry(parts[1].to_string()).or_default(),
            _ => continue,
        };
        match parts[3] {
            "uplink" => target.0 = value,
            "downlink" => target.1 = value,
            _ => {}
        }
    }
    (
        users
            .into_iter()
            .map(|(name, (up, down))| (name, up, down))
            .collect(),
        inbounds
            .into_iter()
            .map(|(name, (up, down))| (name, up, down))
            .collect(),
    )
}

/// Wait for a shutdown signal or for all listeners to exit.
///
/// On Unix, listens for both SIGINT (Ctrl-C) and SIGTERM (systemd stop).
/// On other platforms, only SIGINT.
async fn shutdown_signal(instance: Arc<tokio::sync::Mutex<Option<RunningInstance>>>) {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = match signal(SignalKind::terminate()) {
            Ok(v) => Some(v),
            Err(e) => {
                info!("SIGTERM handler unavailable ({e}); waiting for SIGINT/listener exit");
                None
            }
        };

        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                info!("received SIGINT — shutting down");
            }
            _ = async {
                if let Some(sigterm) = sigterm.as_mut() {
                    sigterm.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {
                info!("received SIGTERM — shutting down");
            }
        }
    }

    #[cfg(not(unix))]
    {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                info!("received SIGINT — shutting down");
            }
        }
    }

    let mut guard = instance.lock().await;
    guard.take();
}

async fn cmd_db(command: DbCommand) -> Result<()> {
    let database = Database::connect_from_env()
        .await
        .context("connecting to MySQL control plane")?;
    match command {
        DbCommand::Init | DbCommand::Migrate => {
            database
                .migrate()
                .await
                .context("applying MySQL migrations")?;
            database.verify_schema().await?;
            println!("MySQL schema is ready");
        }
        DbCommand::Validate => {
            database.verify_schema().await?;
            let stored = database.load_desired_config().await?;
            stored
                .config
                .validate()
                .map_err(|error| anyhow::anyhow!("configuration validation error: {error}"))?;
            println!("Revision {} is valid", stored.revision);
        }
        DbCommand::Status => {
            database.verify_schema().await?;
            let state = database.state().await?;
            println!("schema={}", blackwire_store::EXPECTED_SCHEMA_VERSION);
            println!("desired_revision={}", state.desired_revision);
            println!(
                "active_revision={}",
                state
                    .active_revision
                    .map_or_else(|| "none".into(), |v| v.to_string())
            );
            println!("state={:?}", state.activation_state);
            if let Some(error) = state.last_error {
                println!("last_error={error}");
            }
        }
        DbCommand::History { limit } => {
            database.verify_schema().await?;
            for revision in database.history(limit).await? {
                println!(
                    "{}\t{}\t{:?}\t{}\t{}",
                    revision.revision,
                    revision.created_at.to_rfc3339(),
                    revision.activation_class,
                    revision.actor,
                    revision.summary
                );
            }
        }
        DbCommand::Seed { preset } => {
            database.verify_schema().await?;
            match preset.as_str() {
                "socks-local" => {
                    let expected = database.state().await?.desired_revision;
                    let result = database.save_inbound("blackwire-cli", expected, blackwire_store::InboundWrite {
                        id: None, tag: "socks-local".into(), listen: "127.0.0.1".into(), port: 1080,
                        protocol: "socks".into(), enabled: true, transport: "tcp".into(), security: "none".into(),
                        settings: None, stream_settings: None, sniffing: None, limits: None,
                    }).await?;
                    println!("created revision {} ({:?})", result.revision, result.state);
                }
                "vless-local" | "trojan-local" | "shadowsocks-local" => {
                    let (protocol, credential_kind, method, port) = match preset.as_str() {
                        "vless-local" => ("vless", "uuid", None, 1081),
                        "trojan-local" => ("trojan", "password", None, 1082),
                        _ => ("shadowsocks", "password", Some("2022-blake3-aes-256-gcm".to_string()), 1083),
                    };
                    let tag = preset.clone();
                    let expected = database.state().await?.desired_revision;
                    database.save_inbound("blackwire-cli", expected, blackwire_store::InboundWrite {
                        id: None, tag: tag.clone(), listen: "127.0.0.1".into(), port,
                        protocol: protocol.into(), enabled: true, transport: "tcp".into(), security: "none".into(),
                        settings: None, stream_settings: None, sniffing: None, limits: None,
                    }).await?;
                    let revision = database.state().await?.desired_revision;
                    let inbound = database.list_inbounds(revision).await?.into_iter()
                        .find(|inbound| inbound.tag == tag).context("seeded inbound missing")?;
                    let uuid = uuid::Uuid::new_v4().to_string();
                    let password = uuid::Uuid::new_v4().simple().to_string();
                    let token = uuid::Uuid::new_v4().simple().to_string();
                    let result = database.save_user("blackwire-cli", revision, blackwire_store::UserWrite {
                        id: None, inbound_id: inbound.id, email: format!("{preset}@blackwire.local"), enabled: true,
                        flow: String::new(), note: "Generated by db seed".into(), traffic_limit_bytes: None,
                        expiry_at: None, subscription_token: token.clone(), credential_kind: credential_kind.into(),
                        uuid: Some(uuid.clone()), password: (credential_kind == "password").then_some(password.clone()),
                        method, auth: None,
                    }).await?;
                    println!("created revision {} ({:?})", result.revision, result.state);
                    println!("subscription_token={token}");
                    if credential_kind == "uuid" { println!("uuid={uuid}"); } else { println!("password={password}"); }
                }
                other => anyhow::bail!("unknown seed preset '{other}'; available: socks-local, vless-local, trojan-local, shadowsocks-local"),
            }
        }
        DbCommand::ImportFixture { path, replace } => {
            import_bootstrap_fixture(&database, &path, replace).await?;
        }
        DbCommand::Rollback { revision } => {
            database.verify_schema().await?;
            let result = database.rollback(revision, "blackwire-cli").await?;
            println!("{}", result.message);
        }
    }
    Ok(())
}

async fn import_bootstrap_fixture(
    database: &Database,
    path: &std::path::Path,
    replace: bool,
) -> Result<()> {
    use blackwire_config::schema::{EndpointUser, Protocol};
    use blackwire_store::{CoreSettings, InboundWrite, OutboundWrite, UserWrite};

    database.verify_schema().await?;
    let bytes = std::fs::read(path)
        .with_context(|| format!("reading bootstrap fixture {}", path.display()))?;
    let config: Config = serde_json::from_slice(&bytes)
        .with_context(|| format!("parsing bootstrap fixture {}", path.display()))?;
    config
        .validate()
        .map_err(|error| anyhow::anyhow!("configuration validation error: {error}"))?;
    if config.routing.is_some() {
        anyhow::bail!(
            "db import-fixture does not accept custom routing; use the control-plane APIs"
        );
    }

    let existing = database.state().await?.desired_revision;
    let existing_inbounds = database.list_inbounds(existing).await?;
    let existing_outbounds = database.list_outbounds(existing).await?;
    let has_only_idle_baseline = existing_inbounds.is_empty()
        && existing_outbounds.len() == 1
        && existing_outbounds[0].tag == "freedom"
        && existing_outbounds[0].protocol == "freedom";
    if !replace && !has_only_idle_baseline {
        anyhow::bail!(
            "db import-fixture requires an empty control plane; use a fresh lab database or pass --replace"
        );
    }
    let mut revision = existing;
    if replace {
        for inbound in existing_inbounds {
            revision = database
                .delete_inbound("blackwire-db-import", revision, inbound.id)
                .await?
                .revision;
        }
    }
    let core = CoreSettings {
        profile: config.profile,
        fast: config.fast.clone(),
        vision: config.vision,
        first_packet_boost: config.first_packet_boost,
        metrics_addr: config.metrics_addr.clone(),
        stats: config.stats.clone(),
        limits: config.limits.clone(),
        quic: config.quic.clone(),
    };
    revision = database
        .save_core_settings("blackwire-db-import", revision, core)
        .await?
        .revision;

    // A new database contains a baseline `freedom` outbound. Remove all
    // existing outbounds before recreating the fixture so its first outbound
    // remains the runtime default. Clear routing references first so endpoint
    // deletion cannot leave dangling foreign keys.
    let mut routing = database.routing_dns(revision).await?;
    routing.rules.clear();
    routing.balancers.clear();
    revision = database
        .save_routing_dns(
            "blackwire-db-import",
            revision,
            blackwire_store::RoutingDnsWrite {
                domain_strategy: routing.domain_strategy.clone(),
                geoip_file: routing.geoip_file.clone(),
                geosite_file: routing.geosite_file.clone(),
                dns_servers: routing.dns_servers.clone(),
                dns_fallback: Some(routing.dns_fallback),
                dns_query: Some(routing.dns_query),
                rules: vec![],
                balancers: vec![],
            },
        )
        .await?
        .revision;
    for outbound in database.list_outbounds(revision).await? {
        revision = database
            .delete_outbound("blackwire-db-import", revision, outbound.id)
            .await?
            .revision;
    }

    for outbound in &config.outbounds {
        let transport = outbound
            .stream_settings
            .as_ref()
            .map(|stream| enum_name(&stream.network))
            .transpose()?
            .unwrap_or_else(|| "tcp".into());
        let security = outbound
            .stream_settings
            .as_ref()
            .map(|stream| enum_name(&stream.security))
            .transpose()?
            .unwrap_or_else(|| "none".into());
        revision = database
            .save_outbound(
                "blackwire-db-import",
                revision,
                OutboundWrite {
                    id: None,
                    tag: outbound.tag.clone(),
                    protocol: enum_name(&outbound.protocol)?,
                    enabled: true,
                    address: outbound
                        .settings
                        .address
                        .clone()
                        .or_else(|| outbound.settings.server.clone()),
                    port: outbound.settings.port,
                    transport,
                    security,
                    settings: Some(outbound.settings.clone()),
                    stream_settings: outbound.stream_settings.clone(),
                },
            )
            .await?
            .revision;
    }

    for inbound in &config.inbounds {
        let transport = inbound
            .stream_settings
            .as_ref()
            .map(|stream| enum_name(&stream.network))
            .transpose()?
            .unwrap_or_else(|| "tcp".into());
        let security = inbound
            .stream_settings
            .as_ref()
            .map(|stream| enum_name(&stream.security))
            .transpose()?
            .unwrap_or_else(|| "none".into());
        revision = database
            .save_inbound(
                "blackwire-db-import",
                revision,
                InboundWrite {
                    id: None,
                    tag: inbound.tag.clone(),
                    listen: inbound.listen.to_string(),
                    port: inbound.port,
                    protocol: enum_name(&inbound.protocol)?,
                    enabled: true,
                    transport,
                    security,
                    settings: Some(inbound.settings.clone()),
                    stream_settings: inbound.stream_settings.clone(),
                    sniffing: inbound.sniffing.clone(),
                    limits: inbound.limits.clone(),
                },
            )
            .await?
            .revision;
        let inbound_id = database
            .list_inbounds(revision)
            .await?
            .into_iter()
            .find(|record| record.tag == inbound.tag)
            .context("imported inbound is missing")?
            .id;

        let mut users: Vec<EndpointUser> = inbound
            .settings
            .clients
            .iter()
            .chain(&inbound.settings.users)
            .cloned()
            .collect();
        if users.is_empty()
            && (inbound.settings.uuid.is_some()
                || inbound.settings.password.is_some()
                || inbound.settings.auth.is_some())
        {
            users.push(EndpointUser {
                id: inbound.settings.uuid.clone(),
                password: inbound.settings.password.clone(),
                auth: inbound.settings.auth.clone(),
                email: inbound.settings.email.clone(),
                name: inbound.settings.name.clone(),
                flow: inbound.settings.flow.clone(),
                up_mbps: inbound.settings.up_mbps,
                down_mbps: inbound.settings.down_mbps,
            });
        }
        for (position, user) in users.into_iter().enumerate() {
            let credential_kind = match inbound.protocol {
                Protocol::Vless | Protocol::Vmess | Protocol::Tuic => "uuid",
                Protocol::Hysteria2 => "auth",
                _ => "password",
            };
            revision = database
                .save_user(
                    "blackwire-db-import",
                    revision,
                    UserWrite {
                        id: None,
                        inbound_id,
                        email: user
                            .label()
                            .map(str::to_owned)
                            .unwrap_or_else(|| format!("{}-{position}@interop.local", inbound.tag)),
                        enabled: true,
                        flow: user.flow,
                        note: "Imported bootstrap fixture".into(),
                        traffic_limit_bytes: None,
                        expiry_at: None,
                        subscription_token: uuid::Uuid::new_v4().simple().to_string(),
                        credential_kind: credential_kind.into(),
                        uuid: user.id,
                        password: user.password,
                        method: inbound.settings.method.clone(),
                        auth: user.auth,
                    },
                )
                .await?
                .revision;
        }
    }

    if let Some(dns) = &config.dns {
        routing.dns_servers.clone_from(&dns.servers);
        routing.dns_fallback = dns.fallback;
        routing.dns_query = dns.query;
    }
    revision = database
        .save_routing_dns(
            "blackwire-db-import",
            revision,
            blackwire_store::RoutingDnsWrite {
                domain_strategy: routing.domain_strategy,
                geoip_file: routing.geoip_file,
                geosite_file: routing.geosite_file,
                dns_servers: routing.dns_servers,
                dns_fallback: Some(routing.dns_fallback),
                dns_query: Some(routing.dns_query),
                rules: vec![],
                balancers: vec![],
            },
        )
        .await?
        .revision;

    let stored = database.load_config(revision).await?;
    stored
        .config
        .validate()
        .map_err(|error| anyhow::anyhow!("imported configuration validation error: {error}"))?;
    println!("imported revision {revision} from {}", path.display());
    Ok(())
}

fn enum_name<T: serde::Serialize>(value: &T) -> Result<String> {
    serde_json::to_value(value)?
        .as_str()
        .map(str::to_owned)
        .context("expected a string-valued configuration enum")
}

async fn cmd_explain_cost(args: ExplainCostArgs) -> Result<()> {
    let database = Database::connect_from_env().await?;
    database.verify_schema().await?;
    let stored = database.load_desired_config().await?;
    let config = effective_config(Arc::new(stored.config), args.profile);
    let report = explain_cost(&config);
    print!("{}", report.render_text());
    Ok(())
}

#[cfg(feature = "latency-lab")]
async fn cmd_hy2_udp_bench(args: Hy2UdpBenchArgs) -> Result<()> {
    let datagram_mode = parse_datagram_priority_mode(&args.datagram_policy)?;
    let fec_mode = parse_fec_mode(&args.fec_mode)?;
    let congestion_mode = args
        .mode
        .parse::<blackwire_transport::CongestionMode>()
        .map_err(anyhow::Error::msg)?;
    let dest = parse_hy2_udp_destination(&args.dest_host, args.dest_port);
    let config = hy2_udp_bench_config(&args, congestion_mode, datagram_mode, fec_mode);

    let session = blackwire_transport::Hysteria2UdpSession::connect(&config)
        .await
        .map_err(|e| anyhow::anyhow!("Hysteria2 UDP connect failed: {e}"))?;
    let stats = run_udp_probe_set(
        &session,
        dest,
        args.count,
        args.payload_bytes,
        args.concurrency,
        Duration::from_millis(args.timeout_ms.max(1)),
        0,
    )
    .await?;
    let fec_snapshot = session.fec_snapshot();

    let row = serde_json::json!({
        "variant": args.variant,
        "scenario": args.scenario,
        "protocol": "hysteria2",
        "transport": "quic-datagram",
        "profile": args.mode,
        "payload_size": args.payload_bytes,
        "concurrency": args.concurrency.max(1),
        "requests": args.count,
        "ok": stats.ok(),
        "errors": stats.errors,
        "stale_replies": stats.stale_replies,
        "requests_per_sec": stats.rps(),
        "duration_secs": stats.duration_secs,
        "latency_p50_ms": percentile_ms(&stats.latencies_us, 50.0),
        "latency_p90_ms": percentile_ms(&stats.latencies_us, 90.0),
        "latency_p95_ms": percentile_ms(&stats.latencies_us, 95.0),
        "latency_p99_ms": percentile_ms(&stats.latencies_us, 99.0),
        "latency_p999_ms": percentile_ms(&stats.latencies_us, 99.9),
        "bytes_up": stats.bytes_up,
        "bytes_down": stats.bytes_down,
        "datagram_policy": format!("{:?}", datagram_mode),
        "fast_dns_retry": args.fast_dns_retry,
        "fec_mode": format!("{:?}", fec_mode),
        "fec_overhead_percent": args.fec_overhead_percent,
        "fec_client_parity_packets": fec_snapshot.parity_packets,
        "fec_client_overhead_bytes": fec_snapshot.overhead_bytes,
        "fec_client_recovered_packets": fec_snapshot.recovered_packets,
        "fec_client_stale_drops": fec_snapshot.stale_drops,
        "fec_client_duplicate_safe_skips": fec_snapshot.duplicate_safe_skips,
    });
    println!("{}", serde_json::to_string(&row)?);
    Ok(())
}

#[cfg(feature = "latency-lab")]
async fn cmd_hy2_udp_mix_bench(args: Hy2UdpMixBenchArgs) -> Result<()> {
    let datagram_mode = parse_datagram_priority_mode(&args.common.datagram_policy)?;
    let fec_mode = parse_fec_mode(&args.common.fec_mode)?;
    let congestion_mode = args
        .common
        .mode
        .parse::<blackwire_transport::CongestionMode>()
        .map_err(anyhow::Error::msg)?;
    let config = hy2_udp_bench_config(&args.common, congestion_mode, datagram_mode, fec_mode);
    let session = blackwire_transport::Hysteria2UdpSession::connect(&config)
        .await
        .map_err(|e| anyhow::anyhow!("Hysteria2 UDP connect failed: {e}"))?;

    let stats = run_udp_mixed_probe_set(&session, &args).await?;
    let fec_snapshot = session.fec_snapshot();
    let row = serde_json::json!({
        "variant": args.common.variant,
        "scenario": args.common.scenario,
        "protocol": "hysteria2",
        "transport": "quic-datagram",
        "profile": args.common.mode,
        "concurrency": args.common.concurrency.max(1),
        "dns_requests": args.dns_count,
        "dns_ok": stats.dns.ok(),
        "dns_errors": stats.dns.errors,
        "dns_stale_replies": stats.dns.stale_replies,
        "dns_rps": stats.dns.rps(),
        "dns_latency_p95_ms": percentile_ms(&stats.dns.latencies_us, 95.0),
        "dns_latency_p99_ms": percentile_ms(&stats.dns.latencies_us, 99.0),
        "interactive_requests": args.interactive_count,
        "interactive_ok": stats.interactive.ok(),
        "interactive_errors": stats.interactive.errors,
        "interactive_stale_replies": stats.interactive.stale_replies,
        "interactive_rps": stats.interactive.rps(),
        "interactive_latency_p95_ms": percentile_ms(&stats.interactive.latencies_us, 95.0),
        "interactive_latency_p99_ms": percentile_ms(&stats.interactive.latencies_us, 99.0),
        "bulk_requests": args.bulk_count,
        "bulk_ok": stats.bulk.ok(),
        "bulk_errors": stats.bulk.errors,
        "bulk_stale_replies": stats.bulk.stale_replies,
        "bulk_rps": stats.bulk.rps(),
        "bulk_latency_p95_ms": percentile_ms(&stats.bulk.latencies_us, 95.0),
        "bulk_latency_p99_ms": percentile_ms(&stats.bulk.latencies_us, 99.0),
        "bytes_up": stats.dns.bytes_up + stats.interactive.bytes_up + stats.bulk.bytes_up,
        "bytes_down": stats.dns.bytes_down + stats.interactive.bytes_down + stats.bulk.bytes_down,
        "datagram_policy": format!("{:?}", datagram_mode),
        "fast_dns_retry": args.common.fast_dns_retry,
        "fec_mode": format!("{:?}", fec_mode),
        "fec_overhead_percent": args.common.fec_overhead_percent,
        "fec_client_parity_packets": fec_snapshot.parity_packets,
        "fec_client_overhead_bytes": fec_snapshot.overhead_bytes,
        "fec_client_recovered_packets": fec_snapshot.recovered_packets,
        "fec_client_stale_drops": fec_snapshot.stale_drops,
        "fec_client_duplicate_safe_skips": fec_snapshot.duplicate_safe_skips,
    });
    println!("{}", serde_json::to_string(&row)?);
    Ok(())
}

#[cfg(feature = "latency-lab")]
fn hy2_udp_bench_config(
    args: &Hy2UdpBenchArgs,
    congestion_mode: blackwire_transport::CongestionMode,
    datagram_mode: blackwire_transport::DatagramPriorityMode,
    fec_mode: blackwire_transport::FecMode,
) -> blackwire_transport::Hysteria2ClientConfig {
    blackwire_transport::Hysteria2ClientConfig {
        server: args.server,
        server_name: args.server_name.clone(),
        password: args.auth.clone(),
        up_mbps: args.up_mbps,
        down_mbps: args.down_mbps,
        skip_cert_verify: args.skip_cert_verify,
        congestion: blackwire_transport::CongestionConfig {
            mode: congestion_mode,
            up_mbps: args.up_mbps,
            down_mbps: args.down_mbps,
            min_ack_rate: 0.9,
            max_queue_delay: Duration::from_millis(50),
            pacing_gain: 0.9,
            loss_compensation: true,
        },
        endpoint_shards: args.endpoint_shards,
        socket: blackwire_transport::QuicSocketConfig::default(),
        datagram_enabled: true,
        fec: blackwire_transport::FecPolicy {
            mode: fec_mode,
            max_overhead_percent: args.fec_overhead_percent,
            group_size: (100usize.div_ceil(args.fec_overhead_percent.max(1) as usize))
                .max(2)
                .min(u8::MAX as usize) as u8,
            ..blackwire_transport::FecPolicy::default()
        },
        datagram_policy: blackwire_transport::DatagramPolicy {
            mode: datagram_mode,
            max_queue_delay_ms: 25,
            fast_dns_retry: args.fast_dns_retry,
            fast_dns_retry_delay_ms: args.fast_dns_retry_delay_ms,
        },
    }
}

#[cfg(feature = "latency-lab")]
#[derive(Default)]
struct UdpBenchStats {
    latencies_us: Vec<u64>,
    errors: usize,
    stale_replies: usize,
    bytes_up: usize,
    bytes_down: usize,
    duration_secs: f64,
}

#[cfg(feature = "latency-lab")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum BenchClass {
    Dns,
    Interactive,
    Bulk,
}

#[cfg(feature = "latency-lab")]
#[derive(Default)]
struct UdpMixedBenchStats {
    dns: UdpBenchStats,
    interactive: UdpBenchStats,
    bulk: UdpBenchStats,
}

#[cfg(feature = "latency-lab")]
impl UdpMixedBenchStats {
    fn by_class_mut(&mut self, class: BenchClass) -> &mut UdpBenchStats {
        match class {
            BenchClass::Dns => &mut self.dns,
            BenchClass::Interactive => &mut self.interactive,
            BenchClass::Bulk => &mut self.bulk,
        }
    }
}

#[cfg(feature = "latency-lab")]
struct InFlightProbe {
    class: BenchClass,
    sent_at: Instant,
}

#[cfg(feature = "latency-lab")]
async fn run_udp_mixed_probe_set(
    session: &blackwire_transport::Hysteria2UdpSession,
    args: &Hy2UdpMixBenchArgs,
) -> Result<UdpMixedBenchStats> {
    let dns_dest = parse_hy2_udp_destination(&args.common.dest_host, args.dns_port);
    let interactive_dest = parse_hy2_udp_destination(&args.common.dest_host, args.interactive_port);
    let bulk_dest = parse_hy2_udp_destination(&args.common.dest_host, args.bulk_port);
    let timeout_per_probe = Duration::from_millis(args.common.timeout_ms.max(1));
    let concurrency = args.common.concurrency.max(1);
    let started = Instant::now();
    let mut stats = UdpMixedBenchStats::default();
    stats.dns.bytes_up = args
        .dns_count
        .saturating_mul(args.common.payload_bytes.max(8));
    stats.interactive.bytes_up = args
        .interactive_count
        .saturating_mul(args.common.payload_bytes.max(8));
    stats.bulk.bytes_up = args
        .bulk_count
        .saturating_mul(args.bulk_payload_bytes.max(8));

    let mut sent_dns = 0usize;
    let mut sent_interactive = 0usize;
    let mut sent_bulk = 0usize;
    let mut next_seq = 1u64;
    let mut class_cursor = 0usize;
    let h2_plus_mix = parse_datagram_priority_mode(&args.common.datagram_policy)?
        == blackwire_transport::DatagramPriorityMode::H2Plus;
    let mut in_flight: HashMap<u64, InFlightProbe> = HashMap::new();

    while sent_dns < args.dns_count
        || sent_interactive < args.interactive_count
        || sent_bulk < args.bulk_count
        || !in_flight.is_empty()
    {
        let priority_pending =
            h2_plus_mix && (sent_dns < args.dns_count || sent_interactive < args.interactive_count);
        let send_limit = if priority_pending {
            concurrency.min(16)
        } else {
            concurrency
        };
        while in_flight.len() < send_limit {
            let mut next = None;
            let order = if h2_plus_mix { [1, 0, 2] } else { [0, 1, 2] };
            for _ in 0..3 {
                let class_idx = if h2_plus_mix {
                    order
                        .iter()
                        .copied()
                        .find(|idx| match idx {
                            0 => sent_dns < args.dns_count,
                            1 => sent_interactive < args.interactive_count,
                            2 => sent_bulk < args.bulk_count,
                            _ => false,
                        })
                        .unwrap_or(order[class_cursor % 3])
                } else {
                    order[class_cursor % 3]
                };
                match class_idx {
                    0 if sent_dns < args.dns_count => {
                        sent_dns += 1;
                        next = Some((BenchClass::Dns, dns_dest.clone(), args.common.payload_bytes));
                    }
                    1 if sent_interactive < args.interactive_count => {
                        sent_interactive += 1;
                        next = Some((
                            BenchClass::Interactive,
                            interactive_dest.clone(),
                            args.common.payload_bytes,
                        ));
                    }
                    2 if sent_bulk < args.bulk_count => {
                        sent_bulk += 1;
                        next = Some((BenchClass::Bulk, bulk_dest.clone(), args.bulk_payload_bytes));
                    }
                    _ => {}
                }
                class_cursor += 1;
                if next.is_some() {
                    break;
                }
            }
            let Some((class, dest, payload_bytes)) = next else {
                break;
            };
            let seq = next_seq;
            next_seq += 1;
            let payload = bench_payload(seq, payload_bytes);
            session
                .send(dest, bytes::Bytes::from(payload))
                .map_err(|e| anyhow::anyhow!("Hysteria2 UDP mixed send failed: {e}"))?;
            in_flight.insert(
                seq,
                InFlightProbe {
                    class,
                    sent_at: Instant::now(),
                },
            );
        }

        let now = Instant::now();
        let expired: Vec<u64> = in_flight
            .iter()
            .filter_map(|(seq, probe)| {
                (now.duration_since(probe.sent_at) >= timeout_per_probe).then_some(*seq)
            })
            .collect();
        for seq in expired {
            if let Some(probe) = in_flight.remove(&seq) {
                stats.by_class_mut(probe.class).errors += 1;
            }
        }
        if in_flight.is_empty() {
            continue;
        }

        let remaining = in_flight
            .values()
            .map(|probe| timeout_per_probe.saturating_sub(probe.sent_at.elapsed()))
            .min()
            .unwrap_or(timeout_per_probe)
            .max(Duration::from_millis(1));

        if let Ok(Ok(reply)) = tokio::time::timeout(remaining, session.recv()).await {
            if let Some(seq) = bench_payload_seq(reply.data.as_ref()) {
                if let Some(probe) = in_flight.remove(&seq) {
                    let class_stats = stats.by_class_mut(probe.class);
                    class_stats
                        .latencies_us
                        .push(probe.sent_at.elapsed().as_micros() as u64);
                    class_stats.bytes_down += reply.data.len();
                } else {
                    stats.bulk.stale_replies += 1;
                }
            } else {
                stats.bulk.stale_replies += 1;
            }
        }
    }

    let elapsed = started.elapsed().as_secs_f64().max(0.000_001);
    for class in [BenchClass::Dns, BenchClass::Interactive, BenchClass::Bulk] {
        let class_stats = stats.by_class_mut(class);
        class_stats.duration_secs = elapsed;
        class_stats.latencies_us.sort_unstable();
    }
    Ok(stats)
}

#[cfg(feature = "latency-lab")]
impl UdpBenchStats {
    fn ok(&self) -> usize {
        self.latencies_us.len()
    }

    fn rps(&self) -> f64 {
        self.ok() as f64 / self.duration_secs.max(0.000_001)
    }
}

#[cfg(feature = "latency-lab")]
async fn run_udp_probe_set(
    session: &blackwire_transport::Hysteria2UdpSession,
    dest: blackwire_transport::UdpDestination,
    count: usize,
    payload_bytes: usize,
    concurrency: usize,
    timeout_per_probe: Duration,
    seq_base: u64,
) -> Result<UdpBenchStats> {
    let started = Instant::now();
    let mut stats = UdpBenchStats {
        latencies_us: Vec::with_capacity(count),
        bytes_up: count.saturating_mul(payload_bytes.max(8)),
        ..UdpBenchStats::default()
    };

    let concurrency = concurrency.max(1);
    let mut next_seq = 0usize;
    let mut in_flight: HashMap<u64, Instant> = HashMap::new();

    while next_seq < count || !in_flight.is_empty() {
        while next_seq < count && in_flight.len() < concurrency {
            let seq = next_seq as u64;
            let wire_seq = seq_base + seq;
            let payload = bench_payload(wire_seq, payload_bytes);
            let sent_at = Instant::now();
            session
                .send(dest.clone(), bytes::Bytes::from(payload))
                .map_err(|e| anyhow::anyhow!("Hysteria2 UDP send failed: {e}"))?;
            in_flight.insert(seq, sent_at);
            next_seq += 1;
        }

        let now = Instant::now();
        let expired: Vec<u64> = in_flight
            .iter()
            .filter_map(|(seq, sent_at)| {
                (now.duration_since(*sent_at) >= timeout_per_probe).then_some(*seq)
            })
            .collect();
        for seq in expired {
            if in_flight.remove(&seq).is_some() {
                stats.errors += 1;
            }
        }
        if in_flight.is_empty() {
            continue;
        }

        let remaining = in_flight
            .values()
            .map(|sent_at| timeout_per_probe.saturating_sub(sent_at.elapsed()))
            .min()
            .unwrap_or(timeout_per_probe)
            .max(Duration::from_millis(1));

        match tokio::time::timeout(remaining, session.recv()).await {
            Ok(Ok(reply)) => {
                if let Some(seq) = bench_payload_seq(reply.data.as_ref()) {
                    if let Some(sent_at) = in_flight.remove(&seq.saturating_sub(seq_base)) {
                        stats
                            .latencies_us
                            .push(sent_at.elapsed().as_micros() as u64);
                        stats.bytes_down += reply.data.len();
                    } else {
                        stats.stale_replies += 1;
                    }
                } else {
                    stats.stale_replies += 1;
                }
            }
            Ok(Err(_)) => {}
            Err(_) => {}
        }
    }
    stats.duration_secs = started.elapsed().as_secs_f64().max(0.000_001);
    stats.latencies_us.sort_unstable();
    Ok(stats)
}

#[cfg(feature = "latency-lab")]
fn parse_hy2_udp_destination(host: &str, port: u16) -> blackwire_transport::UdpDestination {
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        return blackwire_transport::UdpDestination::V4(ip, port);
    }
    if let Ok(ip) = host.parse::<std::net::Ipv6Addr>() {
        return blackwire_transport::UdpDestination::V6(ip, port);
    }
    blackwire_transport::UdpDestination::Domain(host.to_string(), port)
}

#[cfg(feature = "latency-lab")]
fn parse_datagram_priority_mode(value: &str) -> Result<blackwire_transport::DatagramPriorityMode> {
    match value {
        "standard" => Ok(blackwire_transport::DatagramPriorityMode::Standard),
        "h2-plus" | "h2plus" | "h2_plus" => Ok(blackwire_transport::DatagramPriorityMode::H2Plus),
        other => anyhow::bail!("unknown datagram policy '{other}'"),
    }
}

#[cfg(feature = "latency-lab")]
fn parse_fec_mode(value: &str) -> Result<blackwire_transport::FecMode> {
    match value {
        "off" => Ok(blackwire_transport::FecMode::Off),
        "xor1-of-n" | "xor1OfN" | "xor" => Ok(blackwire_transport::FecMode::Xor1OfN),
        "reed-solomon" | "reedSolomon" => Ok(blackwire_transport::FecMode::ReedSolomon),
        "raptor-like" | "raptorLike" => Ok(blackwire_transport::FecMode::RaptorLike),
        "auto" => Ok(blackwire_transport::FecMode::Auto),
        other => anyhow::bail!("unknown FEC mode '{other}'"),
    }
}

#[cfg(feature = "latency-lab")]
fn bench_payload(seq: u64, payload_bytes: usize) -> Vec<u8> {
    let len = payload_bytes.max(8);
    let mut payload = vec![0u8; len];
    payload[..8].copy_from_slice(&seq.to_be_bytes());
    for (idx, byte) in payload[8..].iter_mut().enumerate() {
        *byte = (idx as u8).wrapping_mul(31).wrapping_add(17);
    }
    payload
}

#[cfg(feature = "latency-lab")]
fn bench_payload_seq(payload: &[u8]) -> Option<u64> {
    let seq_bytes: [u8; 8] = payload.get(..8)?.try_into().ok()?;
    Some(u64::from_be_bytes(seq_bytes))
}

#[cfg(feature = "latency-lab")]
fn percentile_ms(sorted_us: &[u64], percentile: f64) -> f64 {
    if sorted_us.is_empty() {
        return 0.0;
    }
    let rank = ((percentile / 100.0) * sorted_us.len() as f64).ceil() as usize;
    let idx = rank.saturating_sub(1).min(sorted_us.len() - 1);
    sorted_us[idx] as f64 / 1000.0
}

// ── Profile helpers ───────────────────────────────────────────────────────────

/// Return an `Arc<Config>` with the CLI profile override applied (if any).
fn effective_config(
    base: Arc<blackwire_config::schema::Config>,
    override_: Option<ProfileMode>,
) -> Arc<Config> {
    let Some(profile) = override_ else {
        return base;
    };
    if base.profile == profile {
        return base;
    }
    let mut cfg = (*base).clone();
    cfg.profile = profile;
    Arc::new(cfg)
}

/// The server CLI owns Prometheus and never starts client-only TUN capture.
/// Strip both before handing config to core.
fn instance_runtime_config(base: &Arc<Config>) -> Arc<Config> {
    if base.metrics_addr.is_none() && base.tun.is_none() {
        return Arc::clone(base);
    }
    let mut cfg = base.as_ref().clone();
    cfg.metrics_addr = None;
    cfg.tun = None;
    Arc::new(cfg)
}

/// Run Fast Profile validation on `config`, printing warnings and returning an
/// error if any hard violations are present.
fn apply_profile_override_and_validate(
    config: &blackwire_config::schema::Config,
    override_: Option<ProfileMode>,
) -> Result<()> {
    // Build effective config for validation (clone only if override is set).
    let effective_profile = override_.unwrap_or(config.profile);
    if effective_profile != ProfileMode::Fast {
        return Ok(());
    }

    // Temporarily override profile in a clone for validation.
    let validated = if override_.is_some() && config.profile != effective_profile {
        let mut c = config.clone();
        c.profile = effective_profile;
        std::borrow::Cow::Owned(c)
    } else {
        std::borrow::Cow::Borrowed(config)
    };

    let violations = validate_fast_profile(&validated);

    for v in &violations {
        match v {
            ProfileViolation::Warning(msg) => {
                eprintln!("Fast Profile warning: {msg}");
            }
            ProfileViolation::Error(_) => {}
        }
    }

    let errors: Vec<&str> = violations
        .iter()
        .filter(|v| v.is_error())
        .map(|v| v.message())
        .collect();

    if !errors.is_empty() {
        let mut msg = format!(
            "config rejected by Fast Profile ({} error(s)):\n",
            errors.len()
        );
        for e in errors {
            msg.push_str(&format!("  • {e}\n"));
        }
        anyhow::bail!("{}", msg.trim_end());
    }

    Ok(())
}

// ── `x25519` subcommand ───────────────────────────────────────────────────────

/// Generate a fresh X25519 key pair and print it.
///
/// X25519 is the elliptic-curve Diffie-Hellman algorithm used in REALITY.
/// The server holds the private key; the public key goes in client configs.
fn cmd_x25519() {
    use x25519_dalek::{PublicKey, StaticSecret};

    // `StaticSecret` is a long-term key suitable for REALITY configuration.
    // It is generated from the OS CSPRNG and can be serialised to bytes.
    let secret = StaticSecret::random();
    let public = PublicKey::from(&secret);

    // Print as hex for Black UI's typed REALITY fields and client profiles.
    // The private key stays on the server; the public key goes to clients.
    println!(
        "Private key (server config): {}",
        hex::encode(secret.to_bytes())
    );
    println!(
        "Public key  (client config): {}",
        hex::encode(public.as_bytes())
    );
}

// ── `uuid` subcommand ─────────────────────────────────────────────────────────

/// Generate a random UUID v4 and print it in the standard dashed format.
///
/// UUID v4 is entirely random (122 random bits). It is used as a VLESS
/// user identifier — each user gets a unique UUID that acts as an
/// authentication token.
fn cmd_uuid() {
    // `uuid::Uuid::new_v4()` generates cryptographically random bytes using
    // the OS CSPRNG and formats them with the version (4) and variant bits set.
    let id = uuid::Uuid::new_v4();
    println!("{id}");
}

// ── `connections` subcommand ─────────────────────────────────────────────────

fn cmd_connections(args: ConnectionsArgs) {
    match args.command {
        ConnectionsCommand::List => print_connections(blackwire_connmgr::global_manager().list()),
        ConnectionsCommand::Top { sort } => {
            let mut snapshots = blackwire_connmgr::global_manager().list();
            match sort {
                ConnectionSort::Bytes => {
                    snapshots.sort_by_key(|snapshot| std::cmp::Reverse(snapshot.total_bytes()));
                }
                ConnectionSort::Age => {
                    snapshots.sort_by(|a, b| {
                        b.age_secs
                            .partial_cmp(&a.age_secs)
                            .unwrap_or(std::cmp::Ordering::Equal)
                    });
                }
            }
            print_connections(snapshots);
        }
        ConnectionsCommand::Close(args) => {
            let selector = if let Some(id) = args.id {
                blackwire_connmgr::CloseSelector::Id(id)
            } else if let Some(user) = args.user {
                blackwire_connmgr::CloseSelector::User(user)
            } else if let Some(inbound) = args.inbound {
                blackwire_connmgr::CloseSelector::Inbound(inbound)
            } else if let Some(outbound) = args.outbound {
                blackwire_connmgr::CloseSelector::Outbound(outbound)
            } else {
                eprintln!("Error: specify one of --id, --user, --inbound, or --outbound");
                std::process::exit(2);
            };
            let result = blackwire_connmgr::global_manager().close(selector);
            println!("closed {}", result.matched);
        }
    }
}

fn print_connections(snapshots: Vec<blackwire_connmgr::ConnectionSnapshot>) {
    println!(
        "{:<8} {:<14} {:<14} {:<18} {:<9} {:<10} {:>10} {:>10} {:>8}",
        "id", "inbound", "outbound", "user", "protocol", "transport", "up", "down", "age_s"
    );
    for snapshot in snapshots {
        println!(
            "{:<8} {:<14} {:<14} {:<18} {:<9} {:<10} {:>10} {:>10} {:>8.1}",
            snapshot.id,
            snapshot.inbound,
            snapshot.outbound,
            snapshot.user.as_deref().unwrap_or("-"),
            snapshot.protocol.as_str(),
            snapshot.transport.as_str(),
            snapshot.bytes_up,
            snapshot.bytes_down,
            snapshot.age_secs,
        );
    }
}

// ── Logging setup ─────────────────────────────────────────────────────────────

/// Initialise the tracing subscriber for structured logging.
///
/// Log level is controlled by the `RUST_LOG` environment variable.
/// Default level is `info` if `RUST_LOG` is not set.
///
/// Examples:
///   `RUST_LOG=debug blackwire run`   — very verbose
///   `RUST_LOG=warn  blackwire run`   — warnings only
fn init_tracing() {
    use tracing_subscriber::{fmt, EnvFilter};

    // `EnvFilter::try_from_default_env()` reads `RUST_LOG`.
    // If that env var is not set, fall back to "info".
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));

    fmt()
        .with_env_filter(filter)
        // Print timestamps, log level, target module, and the message.
        .with_target(true)
        .with_line_number(false)
        .init();
}

#[cfg(test)]
mod handover_tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn config(port: u16) -> Arc<Config> {
        Arc::new(
            serde_json::from_value(serde_json::json!({
                "inbounds": [{"tag": "socks", "listen": "127.0.0.1",
                    "port": port, "protocol": "socks", "settings": {}}],
                "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}}]
            }))
            .unwrap(),
        )
    }

    async fn socks_ready(port: u16) {
        tokio::time::timeout(Duration::from_secs(2), async {
            let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .unwrap();
            stream.write_all(&[5, 1, 0]).await.unwrap();
            let mut reply = [0; 2];
            stream.read_exact(&mut reply).await.unwrap();
            assert_eq!(reply, [5, 0]);
        })
        .await
        .expect("last-known-good listener must serve new connections");
    }

    fn free_port() -> u16 {
        std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    #[tokio::test]
    async fn service_failure_keeps_prepared_handover_old_instance() {
        let port = free_port();
        let previous = config(port);
        let instance = Instance::from_config(Arc::clone(&previous)).await.unwrap();
        let dispatcher = instance.dispatcher();
        let live = Arc::new(tokio::sync::Mutex::new(Some(RunningInstance {
            config: Arc::clone(&previous),
            instance,
        })));
        let mut next = (*previous).clone();
        next.inbounds.clear();
        next.metrics_addr = Some("invalid-metrics-address".into());
        let next = Arc::new(next);
        let replacement = prepare_instance_handover(&live, instance_runtime_config(&next))
            .await
            .unwrap();
        let mut services = RuntimeServices::start(&previous).unwrap();
        assert!(services.apply(&next).await.is_err());
        restore_after_service_failure(&live, replacement, Arc::clone(&previous))
            .await
            .unwrap();
        let guard = live.lock().await;
        let running = guard.as_ref().unwrap();
        assert!(Arc::ptr_eq(&running.config, &previous));
        assert!(Arc::ptr_eq(&running.instance.dispatcher(), &dispatcher));
        drop(guard);
        socks_ready(port).await;
    }

    #[tokio::test]
    async fn service_failure_restores_released_listener_and_drops_replacement() {
        let port = free_port();
        let previous = config(port);
        let instance = Instance::from_config(Arc::clone(&previous)).await.unwrap();
        let live = Arc::new(tokio::sync::Mutex::new(Some(RunningInstance {
            config: Arc::clone(&previous),
            instance,
        })));
        // Model the slot after exclusive preparation has released the old
        // listener. No privileged TUN or OS-specific busy resource is required.
        drop(live.lock().await.take());
        tokio::time::sleep(Duration::from_millis(50)).await;
        let mut next = (*previous).clone();
        next.metrics_addr = Some("invalid-metrics-address".into());
        let next = Arc::new(next);
        let replacement = Instance::from_config(instance_runtime_config(&next))
            .await
            .unwrap();
        let mut services = RuntimeServices::start(&previous).unwrap();
        assert!(services.apply(&next).await.is_err());
        restore_after_service_failure(&live, replacement, Arc::clone(&previous))
            .await
            .unwrap();
        assert!(Arc::ptr_eq(
            &live.lock().await.as_ref().unwrap().config,
            &previous
        ));
        socks_ready(port).await;
        drop(live.lock().await.take());
        tokio::time::sleep(Duration::from_millis(50)).await;
        let _released = std::net::TcpListener::bind(("127.0.0.1", port)).unwrap();
    }
}
