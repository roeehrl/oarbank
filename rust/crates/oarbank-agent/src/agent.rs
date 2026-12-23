//! The agent's session with its coordinator: prove the coordinator's identity, enroll with a CSR, then hello and
//! heartbeat, acting on directives (docs/protocol.md, "Session").

use crate::api::{Api, ApiError};
use crate::config::Config;
use crate::paths::Layout;
use crate::release::Release;
use crate::runtime::Runtime;
use crate::signing::Signing;
use crate::jobs::{JobState, Stop, Table};
use crate::{doctor, facts, identity, jobs, keys, outbox, release, staging, tls};
use std::sync::Arc;
use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use std::time::Duration;
use tracing::{info, warn};

pub const VERSION: &str = crate::VERSION;

/// How long a stopping agent gives its runners to stop, or to checkpoint first, before it kills them (each runner's
/// own `stop_grace_s` or `checkpoint_grace_s` when shorter).
pub const STOP_GRACE: Duration = Duration::from_secs(15);
/// After that, how long it waits for the attempts' releases (and a last checkpoint's upload) to reach the coordinator.
/// The two fit, with the services' stops, in the service managers' stop timeouts the launcher sets (60 s: launchd
/// `ExitTimeOut`, systemd `TimeoutStopSec`, the Windows launcher's wait before it ends the agent).
pub const STOP_REPORT: Duration = Duration::from_secs(10);
/// The end reason of an attempt the agent releases because it is stopping (`AGENT_STOPPED`, no charge to the job or
/// the node).
pub const AGENT_STOP: &str = "agent_stop";

/// An enrollment that cannot go on (the code was refused, the owner declined the machine): the agent goes back to
/// waiting for a code. `.0` is the status error code.
#[derive(Debug)]
pub struct EnrollmentEnded(pub &'static str, pub String);

impl std::fmt::Display for EnrollmentEnded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.0, self.1)
    }
}

impl std::error::Error for EnrollmentEnded {}

pub struct Agent {
    pub layout: Layout,
    pub cfg: Config,
    pub api: Option<Arc<Api>>,
    pub boot_id: String,
    pub seq: u64,
    pub node_id: Option<String>,
    pub directives: Value,
    pub hooks: Box<dyn Hooks + Send>,
    pub runtime: Option<Runtime>,
    pub release: Option<Release>,
    /// The latest doctor report, sent with the next heartbeat.
    pub doctor: Option<Value>,
    pub signing: Signing,
    pub last_release_error: Option<String>,
    /// Send hello instead of the next heartbeat (a new release is installed: the coordinator records it at hello).
    pub need_hello: bool,
    pub table: Table,
    /// Modules whose runner started in the current release: their doctor printed a DoctorOutput, healthy or not (offered
    /// in claims; the coordinator decides which of their stages run here: docs/design/stage-gating.md).
    pub offered: Vec<String>,
    pub draining: bool,
    pub prot: Option<crate::prot::Protection>,
    /// Serve session helpers (`run --session-hub`: a system install's service).
    pub session_hub: bool,
    facts: Value,
    pub update: crate::selfupdate::SelfUpdate,
    /// Whole-package updates through the root update runner (nodeupdate.rs; fleet-updates.md, D57).
    pub node_update: crate::nodeupdate::NodeUpdate,
    /// What happened to the pending coordinator move, for the heartbeat (`coordinator_move_state`).
    pub move_state: Value,
    /// When to read the owner's rescue locations (rescue.rs).
    pub rescue: crate::rescue::RescueWatch,
    /// The coordinator's clock as of its last answer: moves' time locks and expiries are in its time (clock.rs).
    pub coord_clock: crate::clock::CoordClock,
    pub containers: Option<crate::container_runtime::Containers>,
    /// When the runtime runs (the owner's `containers` setting) and what the agent measured of it (containers_gate.rs).
    pub gate: crate::containers_gate::Gate,
    /// The VM size settings the runtimes were made with (a change restarts an idle VM at the new size).
    containers_caps: Option<crate::container_runtime::Caps>,
    /// The containers an earlier run left were looked for (`reap_containers`: once, when this run first has a runtime).
    reaped: bool,
    /// The heartbeat's `containers`: the runtime's mode, state, startable pools and VM size.
    containers_report: Value,
    /// What a stopped runtime misses to start, looked up at most every RUNTIME_REPROBE.
    prerequisites: Option<(std::time::Instant, Vec<Value>)>,
    /// Makes the runtimes in place of this platform's (tests: fakes, no VM).
    pub make_runtime: Option<RuntimeFactory>,
    /// When the container runtimes were last re-probed (`reprobe_runtimes`).
    runtimes_probed: Option<std::time::Instant>,
    /// Verifies container set images for every attempt (verified digests are remembered for the agent's lifetime).
    images: Option<Arc<crate::imageset::Verifier>>,
    /// The node statement this node applies (folders and added tool paths), and what it found for each folder (folders.rs).
    pub folders: crate::folders::Folders,
    /// Module services and probes (service protocol 1), created with the first release.
    pub services: Option<Arc<std::sync::Mutex<crate::services::ServiceManager>>>,
    /// What the services were last configured with: release id, policy, limits.
    services_seen: (String, Value, Value),
    /// Capabilities services and probes provide; a change re-runs the doctors (modules' `requires`).
    services_caps: Vec<String>,
    rerun_doctors: bool,
    /// The host-session helper's last status (hostsession.rs) and when it was asked: asked every 10 s.
    host_session: Option<(std::time::Instant, Result<Value, String>)>,
    /// The root job's last result for declared pools (hostsession.rs `read_result`), read on the same tick.
    host_session_result: Option<Value>,
    /// The macOS guest images ready on this node and whether their program is installed (guests.rs), read on that tick.
    macos_guests: (Vec<crate::guests::Image>, bool),
    /// What the request to the root job was last synced under (signing mode, pools kept local): a change syncs it again
    /// on the tick, as does every accepted statement; None (start, a failed write) syncs at the next tick.
    host_session_gate: Option<(bool, bool)>,
    /// The GPU APIs this node provides, from the latest probe (gpuapi.rs): `{host, containers, evidence}`.
    gpu_apis: Value,
    pub coord_install: crate::coordinstall::CoordInstall,
    /// Services were stopped because the node is not active and has no work (a drain); resumed when it is again.
    services_halted: bool,
    /// The status document (status.rs): joining, pending, connected, and errors with their codes.
    pub status: crate::status::Status,
    /// The host tools this node detected (tools.rs), reported in hello and every heartbeat; Null before the first run.
    pub tools: Value,
    /// The `tool_pins` directive: paths chosen among what this node found, per module (tools.rs `granted`).
    tool_pins: Value,
    /// Detect again at the next chance: asked by the coordinator, a new statement, or never yet.
    detect_due: bool,
    detected: Option<std::time::Instant>,
    /// The coordinator's settings revision this agent applied and the keys it refused (`settings` in heartbeats).
    pub settings_report: Value,
    /// The `policy` and `limits` as applied from the coordinator (or the table's defaults), before this machine's
    /// managed settings tighten them: what a refused or missing key keeps, and what a change of managed policy re-applies to.
    settings_base: Value,
    /// This machine's managed settings (policy.rs `Settings`), raw, and who manages it (`ManagedByOrganizationName`).
    pub managed: serde_json::Map<String, Value>,
    pub managed_by: Option<String>,
    /// When the managed policy was last read: at most once a minute, since a read runs plutil or reg.
    managed_read: Option<std::time::Instant>,
    /// Workloads (docs/design/workloads.md), made before the first hello (it adopts what an earlier agent left).
    pub workloads: Option<Arc<std::sync::Mutex<crate::workloads::WorkloadManager>>>,
    /// What the workloads were last configured with: release id, policy, disabled modules.
    workloads_seen: (String, Value, Value),
    /// The boot clock when the request the next directives answer was sent (a seat lease runs from then).
    sent_boot: f64,
    /// Inbound listeners and their router mappings (listeners.rs).
    pub listeners: crate::listeners::Hub,
    /// Module cleanup (cleanup.rs): what the latest directives asked and the agent last reported.
    tidy: Tidy,
}

/// What module cleanup works from between sweeps (cleanup.rs).
#[derive(Default)]
struct Tidy {
    /// Directives from the coordinator arrived in this run: before that the agent knows of nothing to delete.
    heard: bool,
    /// When the agent last looked.
    swept: Option<std::time::Instant>,
    /// Look again at the next chance: a module turned off, purged or gone with a new release.
    now: bool,
    /// The modules the owner purged on this node (`module_purge`).
    purge: std::collections::BTreeSet<String>,
    /// The datasets pending work wants here (`prefetch`): the cache keeps them.
    wanted: std::collections::BTreeSet<String>,
    /// The heartbeat's `module_storage`.
    report: Value,
}

/// Directives before the coordinator's first answer: the settings table's defaults, nothing else.
/// Makes the container runtimes at the owner's VM size (the agent's own is this platform's: `make_containers`).
pub type RuntimeFactory = Arc<dyn Fn(crate::container_runtime::Caps) -> Option<crate::container_runtime::Containers> + Send + Sync>;

pub fn initial_directives() -> Value {
    use oarbank_protection::settings::{defaults, Section};
    json!({"policy": defaults(Section::Policy), "limits": defaults(Section::Limits)})
}

/// What the session asks of the rest of the agent each round (releases, jobs, protection), so the session logic can
/// be tested without them.
pub trait Hooks {
    fn hello_extra(&mut self) -> Value { json!({}) }
    fn heartbeat_extra(&mut self) -> Value { json!({}) }
    fn on_directives(&mut self, _d: &Value) {}
}

pub struct NoHooks;
impl Hooks for NoHooks {}

impl Agent {
    pub fn open(layout: Layout, coordinator: Option<&str>) -> Result<Agent> {
        layout.ensure()?;
        let cfg = match (Config::load(&layout.config())?, coordinator) {
            (Some(mut c), Some(url)) if c.coordinator != url.trim_end_matches('/') => {
                c.coordinator = url.trim_end_matches('/').to_string();
                c
            }
            (Some(c), _) => c,
            (None, Some(url)) => Config::new(url),
            (None, None) => bail!("no agent.json yet: pass --coordinator https://<host>:7443"),
        };
        cfg.save(&layout.config())?;
        let release = release::current(&layout);
        let layout_home = layout.home.clone();
        let signing = Signing { pinned_key: cfg.release_pubkey.clone(), release_seq: cfg.release_seq, agent_seq: cfg.agent_seq };
        let mut a = Agent { node_id: cfg.node_id.clone(), cfg, api: None, boot_id: identity::new_nonce(), seq: 0,
                   directives: initial_directives(), hooks: Box::new(NoHooks), runtime: None, release, doctor: None, signing,
                   last_release_error: None, need_hello: false, table: Table::default(), offered: vec![],
                   draining: false, prot: None, session_hub: false, facts: Value::Null, update: crate::selfupdate::SelfUpdate::open(&layout),
                   node_update: crate::nodeupdate::NodeUpdate::open(&layout), move_state: Value::Null,
                   rescue: Default::default(), coord_clock: Default::default(),
                   containers: None, gate: Default::default(), containers_caps: None, reaped: false, containers_report: Value::Null,
                   prerequisites: None, make_runtime: None, runtimes_probed: None, images: None,
                   services: None, services_seen: Default::default(), services_caps: vec![], gpu_apis: Value::Null,
                   folders: crate::folders::Folders::load(&layout.state().join("folders.json")),
            rerun_doctors: true,                 // a release installed before a restart: its doctors run again before any claim
            host_session: None, host_session_result: None, macos_guests: Default::default(), host_session_gate: None,
            services_halted: false, coord_install: Default::default(), status: Default::default(), layout,
            tools: Value::Null, tool_pins: json!({}), detect_due: true, detected: None, settings_report: Value::Null,
            settings_base: initial_directives(), managed: Default::default(), managed_by: None, managed_read: None,
            workloads: None, workloads_seen: Default::default(), sent_boot: 0.0,
            listeners: crate::listeners::Hub::new(Layout::new(layout_home.clone()), crate::listeners::Env::from_env()),
            tidy: Tidy::default() };
        a.refresh_managed();                    // the defaults the agent starts from are tightened, too
        // the containers mode of the last run, until the coordinator answers: an on-demand or off node starts no VM now
        a.gate.load(&a.layout.home);
        a.gate.configure(&json!({}));           // no earlier run: the table's defaults, but no runtime before it answers
        a.configure_gate();                     // a machine's managed policy may turn containers off before that
        // macOS: the container runtime's report of an earlier run is stale (its VM may be gone); until a release wants
        // containers the facts show what the agent finds now
        #[cfg(target_os = "macos")]
        let _ = std::fs::remove_file(crate::colima::report_file(&a.layout.home));
        // folder entries a statement or a release no longer grants are removed when the agent starts, too
        #[cfg(windows)]
        crate::sandbox_windows::reconcile_folder_grants(&a.layout, a.release.as_ref(), &a.folders);
        Ok(a)
    }

    /// Fetch and check the identity proof; on first use pin the key, fleet and CA. Returns the CA PEM it vouches for.
    pub async fn prove_identity(&mut self) -> Result<String> {
        let nonce = identity::new_nonce();
        let boot = tls::bootstrap_client()?;
        let url = format!("{}/v1/identity?nonce={nonce}", self.cfg.coordinator);
        let ans: Value = boot.get(&url).send().await.context("identity: coordinator unreachable")?
            .error_for_status()?.json().await?;
        let proof = identity::check(&ans, &nonce, &self.cfg.coordinator_trust)?;
        if proof.role == "handed_off" {
            self.catch_up_move(&boot).await;
        }
        if proof.role != "active" {
            bail!("identity: the coordinator is {}, not active", proof.role);
        }
        let pin = proof.ca_spki_sha256.clone().context("identity: the coordinator names no TLS CA pin")?;
        if let Some(pre) = &self.cfg.coordinator_trust.ca_spki_sha256 {
            // pinned beforehand (a join code, or an earlier session): the coordinator must name exactly that CA
            if pre != &pin && proof.ca_next_spki_sha256.as_deref() != Some(pre.as_str())
                && self.cfg.coordinator_trust.ca_next_spki_sha256.as_deref() != Some(pin.as_str()) {
                bail!("identity: the coordinator's CA is not the pinned one");
            }
        }
        let ca_pem = ans["ca_pem"].as_str().context("identity: no CA certificate offered")?.to_string();
        let ca_der = tls::certs_from_pem(&ca_pem)?.remove(0);
        let got = tls::spki_sha256(&ca_der)?;
        if got != pin && proof.ca_next_spki_sha256.as_deref() != Some(got.as_str()) {
            bail!("identity: the offered CA does not match the signed pin");
        }
        identity::apply(&mut self.cfg.coordinator_trust, &proof);
        self.cfg.save(&self.layout.config())?;
        Ok(ca_pem)
    }

    /// The coordinator this node trusts proved it handed off, and no move is pending here: the node missed the statement
    /// (it was away through the time lock, or the cutover froze the coordinator before a heartbeat carried it). Read
    /// the committed chain there and record the next move, which the session loop then follows; the statement is
    /// verified like one from a directive, so the unpinned client is enough.
    async fn catch_up_move(&mut self, client: &reqwest::Client) {
        if self.cfg.coordinator_trust.pending_move.is_some() {
            return;
        }
        let url = format!("{}/v1/coordinator/moves?since_epoch={}", self.cfg.coordinator, self.cfg.coordinator_trust.max_epoch);
        match async { client.get(&url).send().await?.error_for_status()?.json::<Value>().await }.await {
            Ok(c) => match c["moves"].get(0) {
                Some(next) => self.observe_moves(&json!({"coordinator_move": next})),
                None => warn!("the coordinator handed off but lists no move after this node's epoch"),
            },
            Err(e) => warn!(error = %e, "the coordinator handed off; its move chain is unreadable"),
        }
    }

    fn mtls(&self) -> Result<Arc<Api>> {
        let ca = std::fs::read_to_string(self.layout.ca_cert())?;
        let cert = std::fs::read_to_string(self.layout.node_cert())?;
        let key = std::fs::read_to_string(self.layout.node_key())?;
        let client = tls::pinned_client(&ca, &identity::pins(&self.cfg.coordinator_trust), Some((&cert, &key)))?;
        Ok(Arc::new(Api::new(&self.cfg.coordinator, client, self.cfg.coordinator_trust.max_epoch)))
    }

    /// Ask for enrollment: prove the coordinator's identity, then send a CSR for the node's own key with the join code's
    /// secret (kept until the coordinator answers, so a request lost on the way is sent again with it) or, joining by
    /// address, the device code this node shows its person. A code the coordinator refuses is final.
    pub async fn request_enrollment(&mut self) -> std::result::Result<Value, crate::join::EnrollError> {
        use crate::join::EnrollError;
        use crate::status::{JOINING, PENDING, ERROR};
        let ca_pem = self.prove_identity().await?;
        let key = keys::ensure_key(&self.layout)?;
        let pins = identity::pins(&self.cfg.coordinator_trust);
        let anon = Api::new(&self.cfg.coordinator, tls::pinned_client(&ca_pem, &pins, None)?, self.cfg.coordinator_trust.max_epoch);
        if self.cfg.join_secret.is_none() && self.cfg.user_code.is_none() {
            self.cfg.user_code = Some(crate::join::new_user_code());
        }
        let user_code = if self.cfg.join_secret.is_some() { None } else { self.cfg.user_code.clone() };
        let body = json!({"hostname": facts::hostname(), "facts": facts::collect(&self.layout.home),
                          "csr": keys::csr_pem(&key, &facts::hostname())?, "join": self.cfg.join_secret,
                          "name": self.cfg.name, "user_code": user_code});
        let r = anon.post("/v1/agent/enroll", &body).await.map_err(|e| EnrollError::Other(anyhow::anyhow!("{e}")))?;
        self.cfg.join_secret = None;
        if r["join"] == "refused" {
            self.cfg.save(&self.layout.config())?;
            let f = crate::join::refusal(r["join_error"].as_str().unwrap_or(""));
            self.status.fail(ERROR, f.code, &f.message, json!({}));
            return Err(EnrollError::Refused(f));
        }
        let e = r["enrollment_id"].as_str().context("enroll: no enrollment id")?.to_string();
        self.cfg.enrollment_id = Some(e.clone());
        self.cfg.save(&self.layout.config())?;
        let approved = r["status"] == "approved";
        self.status.set(if approved { JOINING } else { PENDING }, json!({
            "coordinator": self.cfg.coordinator, "enrollment_id": e, "key_fingerprint": keys::fingerprint(&key),
            "user_code": user_code, "name": self.cfg.name,
            "fingerprint": self.cfg.coordinator_trust.ca_spki_sha256.as_deref().map(|p| &p[..16.min(p.len())])}));
        if !approved {
            info!(enrollment = %e, "enrollment requested: approve it on the coordinator{}",
                  user_code.map(|c| format!(" (Fleet, Approve a machine by its code: {c})")).unwrap_or_default());
        }
        Ok(r)
    }

    /// Enroll: request it if not done yet, wait for the owner's approval, store the certificate.
    pub async fn enroll(&mut self, poll: Duration, max_wait: Option<Duration>) -> Result<()> {
        if self.cfg.enrollment_id.is_none() {
            match self.request_enrollment().await {
                Ok(_) => {}
                Err(crate::join::EnrollError::Refused(f)) => bail!(EnrollmentEnded(f.code, f.message)),
                Err(crate::join::EnrollError::Other(e)) => return Err(e),
            }
        }
        let ca_pem = self.prove_identity().await?;
        let pins = identity::pins(&self.cfg.coordinator_trust);
        let anon = Api::new(&self.cfg.coordinator, tls::pinned_client(&ca_pem, &pins, None)?, self.cfg.coordinator_trust.max_epoch);
        let eid = self.cfg.enrollment_id.clone().context("no enrollment")?;
        let started = std::time::Instant::now();
        loop {
            let st = match anon.get(&format!("/v1/agent/enroll/{eid}")).await {
                Ok(st) => st,
                Err(e) if e.code() == "not_found" => {
                    // the coordinator lost the request (restored from a backup, or another coordinator): ask again
                    self.cfg.enrollment_id = None;
                    self.cfg.save(&self.layout.config())?;
                    bail!("the coordinator no longer knows enrollment {eid}: requesting again");
                }
                Err(e) => return Err(anyhow::anyhow!("{e}")),
            };
            match st["status"].as_str() {
                Some("approved") => {
                    let cert = st["cert_pem"].as_str().context("enroll: approved without a certificate")?;
                    let ca = st["ca_pem"].as_str().unwrap_or(&ca_pem);
                    keys::store_cert(&self.layout, cert, ca, None)?;
                    self.cfg.node_id = st["node_id"].as_str().map(str::to_string);
                    self.node_id = self.cfg.node_id.clone();
                    self.cfg.enrollment_id = None;
                    self.cfg.user_code = None;
                    self.cfg.save(&self.layout.config())?;
                    self.status.set(crate::status::JOINED, json!({"node_id": self.node_id, "enrollment_id": null,
                                                                  "user_code": null, "coordinator": self.cfg.coordinator}));
                    info!(node = ?self.node_id, "enrolled");
                    return Ok(());
                }
                Some("rejected") => {
                    self.cfg.enrollment_id = None;
                    self.cfg.save(&self.layout.config())?;
                    let m = "The owner declined this machine in the console.";
                    self.status.fail(crate::status::ERROR, "E_APPROVAL_DENIED", m, json!({"enrollment_id": null}));
                    bail!(EnrollmentEnded("E_APPROVAL_DENIED", m.into()));
                }
                Some("claimed") => {
                    self.cfg.enrollment_id = None;
                    self.cfg.save(&self.layout.config())?;
                    bail!("this enrollment's certificate was already collected; enroll again");
                }
                _ => {}
            }
            if max_wait.is_some_and(|m| started.elapsed() > m) {
                bail!("enrollment {eid} is still pending");
            }
            tokio::time::sleep(poll).await;
        }
    }

    pub async fn connect(&mut self) -> Result<()> {
        self.prove_identity().await?;
        let api = self.mtls()?;
        crate::uplink::global().set_api(api.clone());                // transfer leases at the node's site
        self.api = Some(api);
        Ok(())
    }

    fn api(&self) -> Result<&Api> {
        self.api.as_deref().context("not connected")
    }

    pub async fn hello(&mut self) -> Result<Value, ApiError> {
        let mut body = json!({"agent_version": VERSION, "boot_id": self.boot_id, "facts": facts::collect(&self.layout.home),
                              "ready_datasets": staging::ready(&self.layout), "tools": self.tools,
                              "live_attempts": self.table.lock().unwrap().keys().cloned().collect::<Vec<_>>(),
                              "release_id": self.release.as_ref().map(|r| r.id.clone()), "clock": doctor::now()});
        facts::warn_unknown_levels(&body["facts"]["cpu"]);
        body["facts"]["listeners"] = crate::listeners::Hub::facts();   // inbound listeners, and a dial-back prober
        // host sessions (hostsession.rs): what the protection tick last learned from the root helper
        if let Some(h) = self.facts.get("host_session").filter(|h| !h.is_null()) {
            body["facts"]["host_session"] = h.clone();
        }
        merge(&mut body, self.hooks.hello_extra());
        merge(&mut body, self.update.report());
        merge(&mut body, self.node_update.report());
        merge(&mut body, self.trust_report());
        merge(&mut body, self.workload_report());
        self.sent_boot = crate::workloads::boot::now_s();
        let d = self.api().map_err(io_err)?.post("/v1/agent/hello", &body).await?;
        self.rescue.contact(doctor::now());
        self.after_directives(&d).await;
        Ok(d)
    }

    pub async fn heartbeat(&mut self) -> Result<Value, ApiError> {
        self.seq += 1;
        let (capacity, telemetry, journal, processes, ab_runs) = match self.prot.as_mut() {
            Some(p) => (p.capacity.as_ref().map(|c| c.to_json()), p.telemetry.clone(), p.journal_out(), p.processes(&self.table),
                        p.ab_report()),
            None => (None, json!({}), json!([]), None, json!([])),
        };
        let mut telemetry = telemetry;
        if telemetry.is_object() {
            telemetry["uplink"] = crate::uplink::global().report();  // its transfers, holds and leases (sites.md)
        }
        // agent_version on every heartbeat too: what the coordinator shows as running is never older than this process
        let mut body = json!({"seq": self.seq, "agent_version": VERSION, "attempts": jobs::attempts(&self.table), "doctor": self.doctor.take(),
                              "capacity": capacity, "telemetry": telemetry, "journal": journal, "processes": processes,
                              "ab_runs": ab_runs,
                              "ready_datasets": staging::ready(&self.layout), "folders": self.folders.report(), "tools": self.tools,
                              "release_id": self.release.as_ref().map(|r| r.id.clone()), "clock": doctor::now()});
        if let Some(svc) = &self.services {
            merge(&mut body, svc.lock().unwrap().report());              // `services` and `probes`
        }
        if !self.settings_report.is_null() {
            body["settings"] = self.settings_report.clone();
        }
        if !self.containers_report.is_null() {
            body["containers"] = self.containers_report.clone();       // containers_gate.rs
        }
        // what modules keep here and when what is leaving goes, and the deletions not yet acknowledged (cleanup.rs)
        if !self.tidy.report.is_null() {
            body["module_storage"] = self.tidy.report.clone();
        }
        let done = crate::cleanup::load(&self.layout).done;
        if !done.is_empty() {
            body["module_cleanup"] = json!(done);
        }
        merge(&mut body, self.listeners.report());                      // `listeners`, `portmaps`, `network`, `probe_results`
        merge(&mut body, self.hooks.heartbeat_extra());
        merge(&mut body, self.coord_install.report());
        merge(&mut body, self.update.report());
        merge(&mut body, self.node_update.report());
        merge(&mut body, self.trust_report());
        merge(&mut body, self.workload_report());
        self.sent_boot = crate::workloads::boot::now_s();
        let d = self.api().map_err(io_err)?.post("/v1/agent/heartbeat", &body).await?;
        self.rescue.contact(doctor::now());
        self.after_directives(&d).await;
        Ok(d)
    }

    /// Read this machine's managed policy again when a minute has passed since the last read.
    fn refresh_managed(&mut self) {
        if self.managed_read.is_some_and(|t| t.elapsed() < Duration::from_secs(60)) {
            return;
        }
        self.managed_read = Some(std::time::Instant::now());
        let p = crate::policy::read();
        self.set_managed(p.settings, p.managed_by);
    }

    /// Take new managed settings; they tighten the directives in force at once (and every directive after).
    pub fn set_managed(&mut self, settings: serde_json::Map<String, Value>, by: Option<String>) {
        if settings == self.managed && by == self.managed_by {
            return;
        }
        let (_, _, _, refused) = self.with_managed();
        let before: Vec<String> = refused.into_iter().map(|r| r.key).collect();
        self.managed = settings;
        self.managed_by = by;
        let (policy, limits, _, refused) = self.with_managed();
        let keys: Vec<String> = refused.into_iter().map(|r| r.key).collect();
        if !keys.is_empty() && keys != before {
            // the keys only: values stay out of logs (policy.rs)
            warn!(keys = %keys.join(", "), "this machine's managed policy sets settings it may not set, or invalid values; they are ignored");
        }
        if self.directives.is_object() {
            self.directives["policy"] = policy;
            self.directives["limits"] = limits;
        }
        self.configure_gate();
    }

    /// The containers mode in force: the coordinator's (once it answered) with this machine's managed settings laid over;
    /// before the coordinator answers, the last run's, unless a managed policy turns containers off. With neither (no
    /// earlier run of 2.11 or later) the mode is not known yet, and no runtime is made before the coordinator answers.
    fn configure_gate(&mut self) {
        let policy = &self.directives["policy"];
        if self.settings_report.is_null() && crate::containers_gate::Mode::of(policy) != crate::containers_gate::Mode::Off {
            return;
        }
        self.gate.configure(policy);
        self.gate.known = true;
        self.gate.save(&self.layout.home);
    }

    /// The settings in force: the coordinator's (`settings_base`) with this machine's managed settings laid over, each
    /// only tightening. (policy, limits, the managed keys, the managed keys refused.)
    fn with_managed(&self) -> (Value, Value, Vec<oarbank_protection::settings::Managed>, Vec<oarbank_protection::settings::Rejected>) {
        use oarbank_protection::settings::{apply_managed, report_managed, unknown_managed, Section};
        let (policy, mut set, mut refused) = apply_managed(Section::Policy, &self.settings_base["policy"], &self.managed);
        let (limits, more_set, more_refused) = apply_managed(Section::Limits, &self.settings_base["limits"], &self.managed);
        set.extend(more_set);
        refused.extend(more_refused);
        let (coord_set, coord_refused) = report_managed(&self.managed);       // the coordinator's keys: reported only
        set.extend(coord_set);
        refused.extend(coord_refused);
        refused.extend(unknown_managed(&self.managed));
        (policy, limits, set, refused)
    }

    /// The directive's `policy` and `limits` checked against the settings table (docs/design/settings.md): a refused
    /// or missing key keeps the value it had and is reported, with the revision, in the next heartbeat. This machine's
    /// managed settings then tighten them ("Managed on this machine"), reported only when the policy sets any.
    fn apply_settings(&mut self, d: &Value) -> Value {
        use oarbank_protection::settings::{validate, Section};
        let mut out = d.clone();
        if !d.is_object() || (d.get("policy").is_none() && d.get("limits").is_none()) {
            return out;
        }
        let (policy, mut rejected) = validate(Section::Policy, &d["policy"], &self.settings_base["policy"]);
        let (limits, more) = validate(Section::Limits, &d["limits"], &self.settings_base["limits"]);
        rejected.extend(more);
        for r in &rejected {
            warn!(key = %r.key, reason = %r.reason, "a setting from the coordinator was refused; the node keeps its previous value");
        }
        self.settings_base = json!({"policy": policy, "limits": limits});
        let (policy, limits, set, refused) = self.with_managed();
        out["policy"] = policy;
        out["limits"] = limits;
        if let Some(rev) = d["settings_rev"].as_i64() {
            let mut rep = json!({"applied_rev": rev,
                "rejected": rejected.iter().map(|r| json!({"key": r.key, "reason": r.reason})).collect::<Vec<_>>()});
            if !self.managed.is_empty() {
                rep["managed"] = set.iter().map(|m| json!({"key": m.key, "value": m.value, "binding": m.binding})).collect();
                if !refused.is_empty() {
                    rep["managed_refused"] = refused.iter().map(|r| json!({"key": r.key, "reason": r.reason})).collect();
                }
                if let Some(by) = &self.managed_by {
                    rep["managed_by"] = json!(by);
                }
            }
            self.settings_report = rep;
        }
        out
    }

    async fn after_directives(&mut self, d: &Value) {
        self.refresh_managed();
        let applied = self.apply_settings(d);
        let d = &applied;
        if let Some(n) = d["node_id"].as_str() {
            self.node_id = Some(n.to_string());
        }
        if let Some(s) = d["heartbeat_s"].as_f64() {
            self.cfg.heartbeat_s = s.clamp(1.0, 300.0);
        }
        if let Some(p) = &self.prot {
            p.ack(d);
        }
        crate::uplink::global().apply_directive(d);                  // the node's site and its hold (docs/design/sites.md)
        self.observe_moves(d);
        if let Err(e) = self.signing.observe_key(d["release_pubkey"].as_str()) {
            warn!(error = %e, "release key");
        }
        if self.signing.pinned_key.is_some() && self.cfg.release_pubkey != self.signing.pinned_key {
            self.cfg.release_pubkey = self.signing.pinned_key.clone();
            let _ = self.cfg.save(&self.layout.config());
        }
        if !d["tool_pins"].is_null() && d["tool_pins"] != self.tool_pins {
            self.tool_pins = d["tool_pins"].clone();
            self.rerun_doctors = true;                          // the tools files change with the pins
        }
        if d["detect_tools"].as_bool() == Some(true) {
            self.detect_due = true;
            self.retry_runtimes();                              // Re-detect: what the runtime missed may be installed now
        }
        if d["statement"].is_object() {
            self.observe_statement(&d["statement"].clone());
        }
        if d["release"].is_object() {
            self.install_release(&d["release"].clone()).await;
        }
        for (key, stop) in [("cancel", Stop::Cancel), ("revoke", Stop::Revoke), ("kill", Stop::Revoke)] {
            for aid in d[key].as_array().cloned().unwrap_or_default().iter().filter_map(Value::as_i64) {
                if let Some(j) = self.table.lock().unwrap().get_mut(&aid) {
                    j.stop.get_or_insert(stop.clone());
                    j.wake.notify_one();
                }
            }
        }
        // a dataset cache over its disk_gb cap takes nothing ahead of need (cleanup.rs reports it)
        let full = self.tidy.report["cache"]["over_cap"].as_bool() == Some(true);
        if let (Some(api), Some(list), false) = (self.api.clone(), d["prefetch"].as_array(), full) {
            let ready = staging::ready(&self.layout);
            for did in list.iter().filter_map(Value::as_str).filter(|x| !ready.iter().any(|r| r == x) && !staging::staging_now(x)).take(4) {
                let (api, l, did) = (api.clone(), Layout::new(self.layout.home.clone()), did.to_string());
                tokio::spawn(async move {
                    if let Err(e) = staging::stage(&api, &l, &did).await {
                        warn!(dataset = %did, error = %e, "prefetch failed");
                    }
                });
            }
        }
        if d["run_doctor"].as_bool() == Some(true) {
            // the owner's doctor run: the container runtime looks again first (2.10.3 ran the doctors on its old report,
            // so a prerequisite installed since stayed `missing` until a restart)
            self.retry_runtimes();
            if self.doctor.is_none() {
                let policy = self.with_grants(&d["policy"]);
                self.run_doctors(&policy).await;
                // probes run again after doctor-triggering events too (spec/service-protocol.md, "Probes")
                if let Some(s) = &self.services {
                    s.lock().unwrap().refresh_now();
                }
            }
        }
        // a whole-package update (D57) and the agent-only self-update never run at once: a staged agent build goes
        // first, and no agent update starts while a package update is under way
        if let Some(api) = self.api.clone() {
            self.node_update.handle(&api, &d["node_update"], &self.cfg.coordinator_trust, self.update.staged.is_some());
        }
        if d["agent_update"].is_object() && !self.node_update.busy() {
            if let Some(api) = self.api.clone() {
                let l = Layout::new(self.layout.home.clone());
                if self.update.handle(&api, &l, &d["agent_update"], &self.signing).await {
                    self.draining = true;
                }
            }
        } else if self.update.staged.is_some() && d.get("agent_update").is_some() {
            self.update.staged = None;                     // the assignment changed before the swap: abandon it
            self.update.state = json!({"state": "idle"});
            self.draining = false;
        }
        if d["install_coordinator"].is_object() {
            if let Some(api) = self.api.clone() {
                self.coord_install.handle(&api, &d["install_coordinator"], &self.signing, &self.cfg.coordinator_trust);
            }
        }
        if d["renew_cert"].as_bool() == Some(true) {
            if let Err(e) = self.renew_cert().await {
                warn!(error = %e, "certificate renewal failed; retrying on the next heartbeat");
            }
        }
        self.hooks.on_directives(d);
        self.observe_cleanup(d);
        self.directives = d.clone();
        crate::opennet::configure(d);           // the open network kill switch and setting (D70)
        self.configure_gate();
        // the coordinator's hint for an on-demand runtime: container work this node could run waits (containers_gate.rs)
        self.gate.wanted = d["containers_wanted"].as_bool().unwrap_or(false);
        self.sync_services();
        // after the services: a listen_fd listener's socket must exist before its service's first start
        self.listeners.configure(self.release.as_ref(), &self.folders, d, self.services.clone(), self.node_id.as_deref());
        if let Some(w) = self.workloads.clone() {
            let mut w = w.lock().unwrap();
            w.set_wanted(&d["workloads"], self.sent_boot);
            w.ack_reports(&d["workload_reports_ack"]);
        }
    }

    /// The modules turned off on this node (`modules_disabled`): nothing of theirs runs here, doctors and probes
    /// included, and cleanup.rs deletes what they left after the retention.
    fn modules_off(&self) -> std::collections::BTreeSet<String> {
        names(&self.directives["modules_disabled"])
    }

    /// What a directive says about module cleanup (cleanup.rs): the purges, the datasets pending work wants, the
    /// deletions the coordinator acknowledged. A module turned off or on, or purged, is looked at again at once.
    fn observe_cleanup(&mut self, d: &Value) {
        let (off, purge) = (names(&d["modules_disabled"]), names(&d["module_purge"]));
        if off != self.modules_off() {
            self.rerun_doctors = true;                          // a module turned off is doctored no more; one on again is
            self.tidy.now = true;
        }
        if purge != self.tidy.purge || !self.tidy.heard {
            self.tidy.now = true;
        }
        self.tidy.heard = true;
        self.tidy.purge = purge;
        self.tidy.wanted = names(&d["prefetch"]);
        let acked: Vec<String> = names(&d["module_cleanup_ack"]).into_iter().collect();
        crate::cleanup::ack(&self.layout, &acked);
        if let Some(days) = d["policy"]["module_retention_days"].as_f64() {
            if crate::cleanup::load(&self.layout).retention_days != Some(days) {
                crate::cleanup::update(&self.layout, |st| st.retention_days = Some(days));
                self.tidy.now = true;
            }
        }
    }

    /// Whether anything of the module still runs here: a job, a service or a workload (its deletion waits).
    fn module_busy(&self, module: &str) -> bool {
        let mine = |k: &String| k.split('/').next() == Some(module);
        self.table.lock().unwrap().values().any(|j| j.module == module)
            || self.services.as_ref().is_some_and(|s| s.lock().unwrap().running().iter().any(mine))
            || self.workloads.as_ref().is_some_and(|w| w.lock().unwrap().running().iter().any(mine))
    }

    /// Module cleanup's sweep (cleanup.rs), every SWEEP_EVERY or at once when asked: bring the pending deletions up to
    /// date, delete what is due (its cleanup stage first), remove images waiting for their runtime, collect the dataset
    /// cache, and measure what each module keeps for the next heartbeat.
    async fn tidy(&mut self) {
        let retired = crate::cleanup::load(&self.layout).retired_at.is_some();
        if !self.tidy.heard && !retired {
            return;
        }
        if !self.tidy.now && self.tidy.swept.is_some_and(|t| t.elapsed() < crate::cleanup::SWEEP_EVERY) {
            return;
        }
        self.tidy.now = false;
        self.tidy.swept = Some(std::time::Instant::now());
        let release: std::collections::BTreeSet<String> = self.release.as_ref().map(|r| r.modules.iter()
            .filter_map(|m| m["name"].as_str().map(str::to_string)).collect()).unwrap_or_default();
        let (off, purge, rel_id) = (self.modules_off(), self.tidy.purge.clone(), self.release.as_ref().map(|r| r.id.clone()));
        let (l, rel2) = (Layout::new(self.layout.home.clone()), release.clone());
        let planned = tokio::task::spawn_blocking(move || {
            let now = doctor::now();
            let present = crate::cleanup::present(&l);
            crate::cleanup::update(&l, |st| {
                let inputs = crate::cleanup::Inputs { release: &rel2, release_id: rel_id.as_deref(), disabled: &off, purge: &purge,
                                                      present: &present };
                let cancelled = crate::cleanup::plan(st, &inputs, now);
                for (m, p) in st.pending.iter_mut().filter(|(_, p)| p.release.is_none()) {
                    p.release = release::holding(&l, m).map(|r| r.id);
                }
                // a purge of a module that left nothing here is done at once: the coordinator stops asking
                let retired = st.retired_at.is_some();
                let nothing: Vec<String> = purge.iter().filter(|m| !st.pending.contains_key(*m)
                    && (retired || !rel2.contains(*m) || off.contains(*m))
                    && !st.done.iter().any(|d| d["module"] == json!(m) && d["reason"] == "purge")).cloned().collect();
                for m in nothing {
                    crate::cleanup::note_done(st, crate::cleanup::done_record(&m, "purge", now, 0, 0, None, None));
                }
                (cancelled, crate::cleanup::due(st, now))
            })
        }).await;
        let Ok((cancelled, due)) = planned else { return };
        for m in cancelled {
            info!(module = %m, "the module is back on this node: what it left here stays");
        }
        for (m, why) in due {
            if self.module_busy(&m) {
                self.tidy.now = true;                               // stopping: look again at the next round
                continue;
            }
            self.delete_module(&m, why).await;
        }
        self.collect(&release).await;
    }

    /// Delete what `module` left on this node: its cleanup stage first (best effort), then its data directory, its use of
    /// the dataset cache and the images only it used (or, its runtime not running, at a later sweep).
    async fn delete_module(&mut self, module: &str, why: &'static str) {
        let l = Layout::new(self.layout.home.clone());
        let pending = crate::cleanup::load(&l).pending.get(module).cloned().unwrap_or_default();
        let rel = self.release.clone().filter(|r| r.module(module).is_some())
            .or_else(|| pending.release.as_deref().and_then(|id| release::by_id(&l, id)))
            .or_else(|| release::holding(&l, module));
        let entry = rel.as_ref().and_then(|r| r.module(module)).cloned();
        let stage = entry.as_ref().and_then(crate::cleanup::stage_of);
        let outcome = match (&rel, &entry, &stage, self.runtime()) {
            (Some(rel), Some(entry), Some(stage), Ok(rt)) => {
                let mut settings = self.directives["policy"]["module_settings"][module].clone();
                if !settings.is_object() {
                    settings = json!({});
                }
                Some(crate::cleanup::run_stage(&crate::cleanup::StageRun { layout: &l, runtime: &rt, release: rel, entry, stage,
                                                                          reason: why, settings: &settings }).await)
            }
            (_, _, Some(stage), Err(e)) => Some(json!({"stage": stage["name"], "ok": false, "detail": format!("no module runtime: {e:#}")})),
            _ => None,
        };
        let (l2, m) = (Layout::new(l.home.clone()), module.to_string());
        let rts = self.containers.clone();
        let Ok((freed, err, removed)) = tokio::task::spawn_blocking(move || {
            let (freed, err) = crate::cleanup::delete_files(&l2, &m);
            crate::cache::drop_module(&l2, &m);
            let images = crate::cleanup::update(&l2, |st| crate::cleanup::take_images(st, &m));
            let (n, left) = crate::cleanup::remove_images(rts.as_ref(), images);
            crate::cleanup::update(&l2, |st| st.unremoved.extend(left));
            (freed, err, n)
        }).await else { return };
        if let Some(e) = &err {
            warn!(module, error = %e, "part of the module's data directory could not be deleted");
        }
        info!(module, why, freed_bytes = freed, images = removed, "deleted what the module left on this node");
        let rec = crate::cleanup::done_record(module, why, doctor::now(), freed, removed, outcome, err);
        crate::cleanup::update(&l, |st| {
            st.pending.remove(module);
            crate::cleanup::note_done(st, rec);
        });
    }

    /// After the deletions: images still to remove, the dataset cache collected (under the `disk_gb` cap), and what each
    /// module keeps here measured for the heartbeat.
    async fn collect(&mut self, release: &std::collections::BTreeSet<String>) {
        let l = Layout::new(self.layout.home.clone());
        let rts = self.containers.clone();
        let wanted = self.tidy.wanted.clone();
        let cap = self.directives["limits"]["disk_gb"].as_f64().filter(|g| *g > 0.0).map(|g| (g * GIB) as u64);
        let release = release.clone();
        let Ok(report) = tokio::task::spawn_blocking(move || {
            let left = crate::cleanup::update(&l, |st| std::mem::take(&mut st.unremoved));
            if !left.is_empty() {
                let (_, left) = crate::cleanup::remove_images(rts.as_ref(), left);
                crate::cleanup::update(&l, |st| st.unremoved.extend(left));
            }
            let st = crate::cleanup::load(&l);
            let alive: std::collections::BTreeSet<String> = (if st.retired_at.is_some() { Default::default() } else { release.clone() })
                .into_iter().chain(st.pending.keys().cloned()).collect();
            let days = st.retention_days.unwrap_or(crate::cleanup::RETENTION_DAYS);
            let now = doctor::now();
            let got = crate::cache::collect(&l, &crate::cache::Keep { alive: &alive, wanted: &wanted, idle_s: days.max(1.0) * 86400.0,
                                                                      cap }, now);
            if got.freed > 0 {
                info!(freed_bytes = got.freed, evicted = got.evicted, cache_bytes = got.bytes, "dataset cache collected");
            }
            if got.over_cap {
                warn!(cache_bytes = got.bytes, cap_bytes = cap, "the dataset cache is over its disk_gb cap: what is left is in use");
            }
            let present = crate::cleanup::present(&l);
            let data = present.iter().map(|m| (m.clone(), crate::cleanup::dir_bytes(&l.module_data().join(m)))).collect();
            crate::cleanup::report(&crate::cleanup::load(&l), &present, &release, &data, &got, now)
        }).await else { return };
        self.tidy.report = report;
    }

    /// The coordinator answered that this node was retired: nothing of the fleet runs here any more. Its services,
    /// workloads and listeners stop, what its modules left goes after the grace (cleanup.rs), and the agent waits, doing
    /// only that, until it is stopped. `oarbank-node leave` and a new join make it a node again.
    async fn retired(&mut self, stop: &mut tokio::sync::watch::Receiver<bool>) -> Result<i32> {
        warn!("the coordinator says this node was retired: its services and workloads stop, and what its modules left here \
               is deleted after a day");
        crate::cleanup::update(&self.layout, |st| {
            st.retired_at.get_or_insert(doctor::now());
        });
        self.status.fail(crate::status::ERROR, "E_RETIRED", "The owner retired this node. To join a fleet again: \
                         oarbank-node leave, then oarbank-node join.", json!({}));
        self.stop_jobs().await;
        if let Some(svc) = self.services.clone() {
            let _ = tokio::task::spawn_blocking(move || svc.lock().unwrap().stop_all()).await;
        }
        for k in crate::workloads::stop_all_recorded(&self.layout) {
            info!(workload = %k, "ended: the node was retired");
        }
        let _ = self.listeners.shutdown().await;
        loop {
            self.tidy.now = true;
            self.tidy().await;
            if sleep_or_stop(stop, Duration::from_secs(3600)).await {
                return Ok(0);
            }
        }
    }

    /// The heartbeat's `workloads` and `workload_reports` (docs/protocol.md, "Workloads").
    fn workload_report(&self) -> Value {
        match &self.workloads {
            Some(w) => {
                let w = w.lock().unwrap();
                json!({"workloads": w.report(), "workload_reports": w.reports_out()})
            }
            None => json!({}),
        }
    }

    /// Make the workload manager (once there is a runtime) and adopt what an earlier agent left running: before the
    /// first hello, which reports them so the coordinator renews their leases.
    fn ensure_workloads(&mut self) {
        if self.workloads.is_some() {
            return;
        }
        let Ok(rt) = self.runtime() else { return };
        let hub = self.session_hub;
        let registry = self.prot.get_or_insert_with(|| crate::prot::Protection::new(&self.layout, hub)).registry.clone();
        let mut m = crate::workloads::WorkloadManager::new(Layout::new(self.layout.home.clone()), rt, Some(registry));
        m.adopt(self.release.as_ref());
        let m = Arc::new(std::sync::Mutex::new(m));
        self.listeners.set_workloads(m.clone());       // a workload may serve inbound listeners
        self.workloads = Some(m);
        self.sync_workloads();
    }

    /// Hand the workloads a new release, policy, caps and disabled modules.
    fn sync_workloads(&mut self) {
        let (Some(rel), Some(w)) = (self.release.clone(), self.workloads.clone()) else { return };
        let policy = self.with_grants(&self.directives["policy"]);
        let off = self.directives["modules_disabled"].clone();
        let mut w = w.lock().unwrap();
        w.set_gpu_apis(crate::gpuapi::host(&self.gpu_apis));
        w.set_limits(&self.directives["limits"]);
        w.set_allowed(policy["workloads"].as_bool().unwrap_or(true));
        if self.workloads_seen.0 != rel.id || self.workloads_seen.1 != policy || self.workloads_seen.2 != off {
            let disabled: Vec<String> = off.as_array().into_iter().flatten().filter_map(|m| m.as_str().map(str::to_string)).collect();
            w.configure(&rel, &policy, self.node_id.as_deref(), &disabled);
            self.workloads_seen = (rel.id.clone(), policy, off);
        }
    }

    /// Fetch the secrets of workloads about to start (`POST /v1/agent/workloads/secrets`): each for its seat and fence,
    /// never kept beyond the run.
    async fn fetch_workload_secrets(&mut self) {
        let (Some(w), Some(api)) = (self.workloads.clone(), self.api.clone()) else { return };
        let wanted = w.lock().unwrap().needs_secrets();
        for (key, seat, fence) in wanted {
            let r = api.post("/v1/agent/workloads/secrets", &json!({"key": key, "seat_id": seat, "fence": fence})).await;
            let got = match r {
                Ok(v) => v["secrets"].as_object().cloned().ok_or_else(|| "the reply had no secrets".to_string()),
                Err(e) => Err(format!("{}: {e}", e.code())),
            };
            if let Err(e) = &got {
                warn!(workload = %key, error = %e, "workload secrets not delivered");
            }
            w.lock().unwrap().provide_secrets(&key, seat, fence, got);
        }
    }

    /// Create the service manager with the first release; reconfigure it on a new release or policy, and hand it
    /// new limits.
    fn sync_services(&mut self) {
        let Some(rel) = self.release.clone() else { return };
        if self.services.is_none() {
            let Ok(rt) = self.runtime() else { return };
            let hub = self.session_hub;
            let registry = self.prot.get_or_insert_with(|| crate::prot::Protection::new(&self.layout, hub)).registry.clone();
            self.services = Some(Arc::new(std::sync::Mutex::new(crate::services::ServiceManager::new(
                Layout::new(self.layout.home.clone()), rt, Some(registry), self.cfg.manage_services))));
        }
        let svc = self.services.clone().expect("set above");
        let mut s = svc.lock().unwrap();
        s.set_gpu_apis(crate::gpuapi::host(&self.gpu_apis));
        s.set_modules_off(&self.modules_off());
        let limits = &self.directives["limits"];
        // a module the coordinator disabled (its kill switch) has every service disabled here: stopped, never offered
        let mut policy = self.with_grants(&self.directives["policy"]);
        let off: Vec<&str> = self.directives["modules_disabled"].as_array().into_iter().flatten().filter_map(|m| m.as_str()).collect();
        if !off.is_empty() {
            let mut disabled: Vec<Value> = policy["disabled_services"].as_array().cloned().unwrap_or_default();
            for e in rel.modules.iter().filter(|e| e["name"].as_str().is_some_and(|n| off.contains(&n))) {
                for sv in e["services"].as_array().into_iter().flatten() {
                    disabled.push(json!(format!("{}/{}", e["name"].as_str().unwrap_or(""), sv["name"].as_str().unwrap_or(""))));
                }
            }
            policy["disabled_services"] = Value::Array(disabled);
        }
        if self.services_seen.0 != rel.id || self.services_seen.1 != policy {
            s.configure(&rel, &policy, self.node_id.as_deref());
            self.services_seen.0 = rel.id.clone();
            self.services_seen.1 = policy;
        }
        if self.services_seen.2 != *limits {
            s.set_limits(limits);
            self.services_seen.2 = limits.clone();
        }
        drop(s);
        self.sync_workloads();
    }

    fn runtime(&mut self) -> Result<Runtime> {
        if self.runtime.is_none() {
            self.runtime = Some(Runtime::discover(None, None)?);
        }
        Ok(self.runtime.clone().expect("set above"))
    }

    async fn install_release(&mut self, d: &Value) {
        let id = d["release_id"].as_str().unwrap_or("").to_string();
        if self.release.as_ref().is_some_and(|r| r.id == id) {
            return;
        }
        // a service the previous release dropped is stopped with that release's files, which this install may prune
        self.settle_services().await;
        let result = async {
            let rt = self.runtime()?;
            release::install(self.api()?, &self.layout, &rt, d, &self.signing).await
        }.await;
        match result {
            Ok(rel) => {
                info!(release = %rel.id, modules = rel.modules.len(), "release installed");
                self.signing.accept_release(d);
                self.cfg.release_seq = self.signing.release_seq;
                let _ = self.cfg.save(&self.layout.config());
                self.release = Some(rel);
                self.last_release_error = None;
                self.need_hello = true;
                self.tidy.now = true;                           // a module it no longer has waits for its deletion
                #[cfg(windows)]
                crate::sandbox_windows::reconcile_folder_grants(&self.layout, self.release.as_ref(), &self.folders);
                self.detect_tools().await;                      // the release carries the fleet's tool definitions
                self.sync_services();
                let policy = self.with_grants(&self.directives["policy"]);
                self.run_doctors(&policy).await;
            }
            Err(e) => {
                warn!(release = %id, error = %e, "release install refused");
                self.last_release_error = Some(format!("{e:#}"));
                self.doctor = Some(json!({"at": doctor::now(), "release_id": id, "modules": {},
                                          "release_install": {"ok": false, "error": format!("{e:#}")}}));
            }
        }
    }

    /// Probe the node's GPU APIs again (in a child: gpuapi::probe) and hand the host's to the services.
    async fn probe_gpu_apis(&mut self) {
        let home = self.layout.home.clone();
        match tokio::task::spawn_blocking(move || crate::gpuapi::probe(std::path::Path::new(&crate::sandbox::me()), &home)).await {
            Ok(r) => {
                if r != self.gpu_apis {
                    info!(host = %r["host"], containers = %r["containers"], "GPU APIs");
                }
                self.gpu_apis = r;
                if let Some(s) = &self.services {
                    s.lock().unwrap().set_gpu_apis(crate::gpuapi::host(&self.gpu_apis));
                }
            }
            Err(e) => warn!(error = %e, "GPU probe task failed"),
        }
    }

    async fn run_doctors(&mut self, policy: &Value) {
        self.probe_gpu_apis().await;
        let (Some(mut rel), Ok(rt)) = (self.release.clone(), self.runtime()) else { return };
        let off = self.modules_off();                           // a module turned off here runs nothing here
        rel.modules.retain(|m| !m["name"].as_str().is_some_and(|n| off.contains(n)));
        let (l, p) = (Layout::new(self.layout.home.clone()), policy.clone());
        match tokio::task::spawn_blocking(move || doctor::run_all(&l, &rt, &rel, &p)).await {
            Ok(mut rep) => {
                self.fold_requires(&mut rep);
                self.fold_gpu_apis(&mut rep);
                info!(report = %rep["modules"], "doctors ran");
                self.offered = doctor::offered(&rep);
                self.doctor = Some(rep);
            }
            Err(e) => warn!(error = %e, "doctor task failed"),
        }
    }

    /// A module whose `requires` (capabilities its stages all need) nothing on this node provides is not healthy:
    /// its own doctor's capabilities and those of the node's services and probes count.
    /// The node's capabilities (what its offered services and healthy probes provide) go into the report, where the
    /// coordinator checks stages' `requires.capabilities`; a module whose `requires` nothing provides is unhealthy.
    fn fold_requires(&self, rep: &mut Value) {
        let node: Vec<String> = self.services.as_ref().map(|s| s.lock().unwrap().capabilities()).unwrap_or_default();
        rep["capabilities"] = json!(node);
        let (Some(rel), Some(mods)) = (self.release.as_ref(), rep["modules"].as_object_mut()) else { return };
        for m in &rel.modules {
            let Some(r) = m["name"].as_str().and_then(|n| mods.get_mut(n)) else { continue };
            let own: Vec<String> = r["capabilities"].as_array().cloned().unwrap_or_default().iter()
                .filter_map(|c| c.as_str().map(str::to_string)).collect();
            let missing: Vec<&str> = m["requires"].as_array().map(Vec::as_slice).unwrap_or(&[]).iter().filter_map(Value::as_str)
                .filter(|c| !own.iter().chain(node.iter()).any(|x| x == c)).collect();
            if missing.is_empty() {
                continue;
            }
            let check = json!({"name": "requires", "ok": false, "detail": format!("no service or probe provides {}", missing.join(", "))});
            r["health"] = json!("unhealthy");
            match r["checks"].as_array_mut() {
                Some(c) => c.push(check),
                None => r["checks"] = json!([check]),
            }
        }
    }

    /// The node's GPU APIs go into the report, where the coordinator checks stages' GPU needs; a module whose runner
    /// (the release entry's, already for this platform) needs a GPU API the host lacks cannot run here: `undetected`.
    fn fold_gpu_apis(&self, rep: &mut Value) {
        rep["gpu_apis"] = if self.gpu_apis.is_null() { json!({"host": [], "containers": [], "evidence": {}}) } else { self.gpu_apis.clone() };
        let host = crate::gpuapi::host(&self.gpu_apis);
        let (Some(rel), Some(mods)) = (self.release.as_ref(), rep["modules"].as_object_mut()) else { return };
        for m in &rel.modules {
            let Some(r) = m["name"].as_str().and_then(|n| mods.get_mut(n)) else { continue };
            let g = &m["runner"]["gpu"];
            let apis: Vec<String> = g["apis_any"].as_array().into_iter().flatten().filter_map(|a| a.as_str().map(str::to_string)).collect();
            if g["use"].as_str().is_none_or(|u| u == "none") || g["in_container"].as_bool() == Some(true) || crate::gpuapi::fits(&apis, &host) {
                continue;
            }
            let have = if host.is_empty() { "no GPU API".to_string() } else { host.join(", ") };
            let check = json!({"name": "gpu_apis", "ok": false,
                               "detail": format!("needs one of {} on the host; this node provides {have}", apis.join(", "))});
            r["health"] = json!("undetected");
            match r["checks"].as_array_mut() {
                Some(c) => c.push(check),
                None => r["checks"] = json!([check]),
            }
        }
    }

    fn trust_report(&self) -> Value {
        use sha2::Digest;
        let fp = self.cfg.coordinator_trust.cik.as_deref()
            .and_then(|k| base64::Engine::decode(&base64::engine::general_purpose::STANDARD, k).ok())
            .map(|raw| hex::encode(sha2::Sha256::digest(raw)));
        json!({"cik_pinned": fp, "coordinator_move_state": self.move_state})
    }

    /// The node's statement in a directive (folders.rs): verified against the pinned release key, its folders checked one
    /// by one and applied; on Windows the folder entries no applied statement or current release grants any more are
    /// removed. Tool paths it adds are detected again (tools.rs checks and verifies them).
    fn observe_statement(&mut self, d: &Value) {
        match crate::folders::apply(&self.folders, d, self.node_id.as_deref().unwrap_or(""),
                                    self.cfg.coordinator_trust.fleet_id.as_deref(), self.signing.pinned_key.as_deref(),
                                    &data_root(&self.layout.home)) {
            Ok(Some(f)) => {
                info!(seq = f.seq, folders = %f.report(), tools = f.tools.len(), "statement applied");
                if let Err(e) = f.save(&self.layout.state().join("folders.json")) {
                    warn!(error = %e, "cannot keep the statement");
                }
                if f.tools != self.folders.tools {
                    self.detect_due = true;
                }
                self.folders = f;
                self.sync_host_session_request();
                #[cfg(windows)]
                crate::sandbox_windows::reconcile_folder_grants(&self.layout, self.release.as_ref(), &self.folders);
            }
            Ok(None) => {}
            Err(e) => warn!(error = %e, "statement refused (the last applied one stays)"),
        }
    }

    /// Detect the host tools now (tools.rs): the built-in ones, the release's definitions, the hints file and the
    /// statement's added paths. A change re-runs the doctors (their tools files change) and reconfigures the services.
    pub async fn detect_tools(&mut self) {
        let defs = crate::tools::defs(self.release.as_ref().map(|r| &r.tools).unwrap_or(&Value::Null));
        let (home, added) = (self.layout.home.clone(), self.folders.tools.clone());
        let found = tokio::task::spawn_blocking(move || {
            let run = crate::tools::sandboxed_runner(&home);
            crate::tools::detect(&defs, &crate::tools::hints(&home), &added, &data_root(&home), &run)
        }).await;
        self.detect_due = false;
        self.detected = Some(std::time::Instant::now());
        match found {
            Ok(rep) => {
                if !crate::tools::same(&rep, &self.tools) {
                    info!(tools = %rep["tools"], "host tools detected");
                    if !self.tools.is_null() && self.release.is_some() {
                        self.rerun_doctors = true;
                    }
                }
                self.tools = rep;
            }
            Err(e) => warn!(error = %e, "tool detection task failed"),
        }
    }

    /// Whether detection is due: asked for, never run, or the slow timer ran out.
    fn detection_due(&self) -> bool {
        self.detect_due || self.detected.is_none_or(|t| t.elapsed() >= crate::tools::REDETECT_EVERY)
    }

    /// The policy the agent hands doctors, services and runners: the coordinator's, with this node's resolution of each
    /// module's tool requests (`tool_grants`, tools.rs `grants`), which grant_files reads.
    fn with_grants(&self, policy: &Value) -> Value {
        let mut p = if policy.is_object() { policy.clone() } else { json!({}) };
        let defs = crate::tools::defs(self.release.as_ref().map(|r| &r.tools).unwrap_or(&Value::Null));
        p["tool_grants"] = crate::tools::grants(&self.tools, self.release.as_ref().map(|r| r.modules.as_slice()).unwrap_or(&[]),
                                                &self.tool_pins, &defs);
        p
    }

    /// Owner key sets and move statements in a directive (or a 410's body): verify, then pin or record.
    pub fn observe_moves(&mut self, d: &Value) {
        let now = doctor::now();
        self.coord_clock.observe(d, now);              // every directive and 410 body carries the coordinator's `now`
        if d["owner_anchors"].is_object() {
            match crate::moves::check_owner_anchors(&d["owner_anchors"], &self.cfg.coordinator_trust) {
                Ok(set) => {
                    let t = &mut self.cfg.coordinator_trust;
                    (t.owner_version, t.owner_keys, t.owner_rescue) = (set.version, set.keys, set.rescue);
                    let _ = self.cfg.save(&self.layout.config());
                    info!(version = set.version, rescue_locations = self.cfg.coordinator_trust.owner_rescue.len(), "owner key set pinned");
                }
                // the set this node already pinned (or an older one), sent again with every directive: nothing to do
                Err(_) if self.cfg.coordinator_trust.owner_version > 0 && d["owner_anchors"]["statement"].as_str()
                    .and_then(|st| serde_json::from_str::<Value>(st).ok()).and_then(|doc| doc["version"].as_i64())
                    .is_some_and(|v| v <= self.cfg.coordinator_trust.owner_version) => {}
                Err(e) => warn!(error = %e, "owner key set refused"),
            }
        }
        let trust = &self.cfg.coordinator_trust;
        if let Some(pending) = trust.pending_move.as_ref().and_then(|p| crate::moves::Statement::parse(p).ok()) {
            if d["coordinator_move_cancel"].is_object()
                && crate::moves::check_cancel(&d["coordinator_move_cancel"], trust, &pending).is_ok() {
                info!(move_id = %pending.move_id, "coordinator move cancelled");
                self.cfg.coordinator_trust.pending_move = None;
                self.move_state = json!({"move_id": pending.move_id, "state": "cancelled", "at": now});
                let _ = self.cfg.save(&self.layout.config());
                return;
            }
        }
        if !d["coordinator_move"].is_object() || self.cfg.coordinator_trust.pending_move.is_some() {
            return;
        }
        match crate::moves::Statement::parse(&d["coordinator_move"])
            .and_then(|s| s.verify(&self.cfg.coordinator_trust, self.coord_clock.now(now), true).map(|_| s)) {
            Ok(s) => self.record_move(&s, now),
            Err(e) => {
                if self.move_state["error"].as_str() != Some(&format!("{e:#}")) {
                    warn!(error = %e, "coordinator move refused");
                }
                self.move_state = json!({"state": "refused", "error": format!("{e:#}"), "at": now});
            }
        }
    }

    /// Pin a verified move statement as the pending move.
    fn record_move(&mut self, s: &crate::moves::Statement, now: f64) {
        info!(move_id = %s.move_id, to = %s.to_url, not_before = s.not_before, rescue = s.rescue, "coordinator move recorded");
        self.cfg.coordinator_trust.pending_move = Some(s.json());
        self.move_state = json!({"move_id": s.move_id, "state": "pending", "epoch": s.epoch, "at": now});
        let _ = self.cfg.save(&self.layout.config());
    }

    /// Signing mode: read the owner key set's rescue locations when they are due (rescue.rs) and record the first move
    /// there that verifies. `unreachable`: the coordinator did not answer this round.
    pub async fn rescue_check(&mut self, unreachable: bool) {
        let now = doctor::now();
        let t = &self.cfg.coordinator_trust;
        if t.pending_move.is_some() || t.owner_keys.is_empty() || t.owner_rescue.is_empty() || !self.rescue.due(now, unreachable) {
            return;
        }
        let client = match crate::rescue::client() {
            Ok(c) => c,
            Err(e) => return warn!(error = %e, "rescue locations: no HTTP client"),
        };
        if let Some((location, s)) = crate::rescue::find(&client, &self.cfg.coordinator_trust, self.coord_clock.now(now)).await {
            warn!(location = %location, move_id = %s.move_id, to = %s.to_url, "rescue move found at a rescue location");
            self.record_move(&s, now);
        }
    }

    /// Follow a recorded move once its time lock passed: tailnet identity, the target's proof, a hello; then commit.
    /// A target that is not ready is retried; nothing here ever goes back to the old coordinator.
    pub async fn follow_move(&mut self) -> Result<bool> {
        let Some(s) = self.cfg.coordinator_trust.pending_move.as_ref().and_then(|p| crate::moves::Statement::parse(p).ok()) else {
            return Ok(false);
        };
        if self.coord_clock.now(doctor::now()) < s.not_before {
            return Ok(false);
        }
        self.move_state = json!({"move_id": s.move_id, "state": "following", "at": doctor::now()});
        let host = reqwest::Url::parse(&s.to_url)?.host_str().unwrap_or("").to_string();
        if let Some(want) = &s.to_stable_id {
            if crate::moves::tailnet_address(&host) && crate::moves::tailnet_stable_id(&host).as_deref() != Some(want.as_str()) {
                bail!("move: the target address is not the tailnet node the statement names");
            }
        }
        let nonce = identity::new_nonce();
        let ans: Value = tls::bootstrap_client()?.get(format!("{}/v1/identity?nonce={nonce}", s.to_url.trim_end_matches('/')))
            .send().await?.error_for_status()?.json().await?;
        let mut expect = self.cfg.coordinator_trust.clone();
        expect.cik = Some(s.to_cik.clone());
        expect.max_epoch = s.epoch;
        let proof = identity::check(&ans, &nonce, &expect)?;
        if proof.role != "active" || proof.epoch != s.epoch {
            bail!("move: the target is {} at epoch {}, not active at {} yet", proof.role, proof.epoch, s.epoch);
        }
        let mut trust = self.cfg.coordinator_trust.clone();
        identity::apply(&mut trust, &proof);
        let ca = std::fs::read_to_string(self.layout.ca_cert())?;
        let cert = std::fs::read_to_string(self.layout.node_cert())?;
        let key = std::fs::read_to_string(self.layout.node_key())?;
        let ca_pem = ans["ca_pem"].as_str().map(str::to_string).unwrap_or(ca);
        let api = Api::new(&s.to_url, tls::pinned_client(&ca_pem, &identity::pins(&trust), Some((&cert, &key)))?, s.epoch);
        let mut body = json!({"agent_version": VERSION, "boot_id": self.boot_id, "facts": facts::collect(&self.layout.home),
                              "live_attempts": [], "ready_datasets": staging::ready(&self.layout),
                              "release_id": self.release.as_ref().map(|r| r.id.clone())});
        merge(&mut body, self.update.report());
        api.post("/v1/agent/hello", &body).await?;
        let mut coordinator = self.cfg.coordinator.clone();
        crate::moves::commit(&mut self.cfg.coordinator_trust, &mut coordinator, &s);
        self.cfg.coordinator_trust.ca_spki_sha256 = trust.ca_spki_sha256;
        self.cfg.coordinator_trust.ca_next_spki_sha256 = trust.ca_next_spki_sha256;
        self.cfg.coordinator = coordinator;
        std::fs::write(self.layout.ca_cert(), ca_pem)?;
        self.cfg.save(&self.layout.config())?;
        self.move_state = json!({"move_id": s.move_id, "state": "committed", "epoch": s.epoch, "at": doctor::now()});
        info!(to = %s.to_url, epoch = s.epoch, "followed the coordinator move");
        self.api = Some(self.mtls()?);
        Ok(true)
    }

    /// Whether the release has a module approved for containers.
    fn release_wants_containers(&self) -> bool {
        self.release.as_ref().is_some_and(|r| r.modules.iter()
            .any(|m| ["containers", "container_sets"].iter().any(|k| m["sandbox"][k].as_array().is_some_and(|c| !c.is_empty()))))
    }

    /// The container runtimes, once a release has a module approved for containers and a runtime exists here (on
    /// Windows and macOS it always does: it reports what is missing itself). With containers = always the runtime is
    /// made (and comes up) here; on demand only when container work needs it (`govern_containers`, `claim`); with
    /// containers = off never (one still held stops once its container jobs end). Nothing is made while the mode is not
    /// known yet (a first start, or one after an upgrade from before 2.11, before the coordinator's first answer).
    fn container_runtime(&mut self) -> Option<crate::container_runtime::Containers> {
        if !self.release_wants_containers() {
            return None;
        }
        if self.containers.is_none() && self.gate.known && self.gate.mode != crate::containers_gate::Mode::Off && !self.gate.parked() {
            self.make_containers();
        }
        self.containers.clone()
    }

    /// Make the runtimes at the owner's VM size and bring them up (macOS: in the background; Windows: the session host
    /// starts at once).
    fn make_containers(&mut self) {
        let caps = crate::container_runtime::Caps::of(&self.directives["limits"]);
        if let Some(f) = self.make_runtime.clone() {
            self.containers = f(caps);
        } else {
            self.make_platform_containers(caps);
        }
        if self.containers.is_some() {
            self.containers_caps = Some(caps);
            self.gate.started(std::time::Instant::now());
        }
    }

    fn make_platform_containers(&mut self, caps: crate::container_runtime::Caps) {
        #[cfg(target_os = "macos")]
        {
            // the agent's own runtime publishes its report (the facts' `containers`) and comes up now, in the
            // background (docs/design/macos-containers.md, "Bring-up")
            self.containers = crate::container_runtime::for_node_mac(&self.layout, true, caps);
            if let Some(rts) = &self.containers {
                rts.all().iter().for_each(|rt| rt.recheck());
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            self.containers = crate::container_runtime::for_node_with(&self.layout, caps);
        }
    }

    /// Stop the runtimes now (each VM within VM_STOP_BUDGET, all at once) and drop them.
    async fn stop_containers(&mut self) {
        if let Some(rts) = self.containers.take() {
            let stops: Vec<_> = rts.all().into_iter()
                .map(|rt| tokio::task::spawn_blocking(move || rt.stop(crate::container_runtime::VM_STOP_BUDGET))).collect();
            for s in stops {
                let _ = s.await;
            }
        }
        self.containers_caps = None;
        self.gate.stopped();
    }

    /// Container attempts live here (their grants reserve or need the `containers` pool).
    fn container_attempts(&self) -> usize {
        self.table.lock().unwrap().values().filter(|j| j.needs.iter().any(|n| n == "containers")).count()
    }

    /// The VM size the owner's settings ask for and the size the runtime was made at, or runs at, when they differ.
    fn size_mismatch(&self) -> Option<((f64, u32), (f64, u32))> {
        use crate::container_runtime::{same_size, vm_size, Caps};
        let rts = self.containers.as_ref()?;
        let made = self.containers_caps?;
        let (ram, logical) = crate::container_runtime::host_size();
        let want = vm_size(ram, logical, Caps::of(&self.directives["limits"]));
        let configured = rts.cpu.size().unwrap_or_else(|| vm_size(ram, logical, made));
        if !same_size(want, configured) {
            return Some((want, configured));
        }
        rts.cpu.actual_size().filter(|have| !same_size(want, *have)).map(|have| (want, have))
    }

    /// Start, stop or resize the runtime as the owner's containers settings say (containers_gate.rs): on demand it
    /// starts for live or waiting container work and stops after the idle time; with containers off a held runtime stops;
    /// a VM at another size than vm_mem_gb and vm_cpus restarts at the new size once no container job is live.
    async fn govern_containers(&mut self) {
        use crate::containers_gate::Do;
        if !self.release_wants_containers() && self.containers.is_none() {
            return;
        }
        let (live, up, size) = (self.container_attempts(), self.containers.is_some(), self.size_mismatch());
        match self.gate.decide(std::time::Instant::now(), up, live, size) {
            Do::Nothing => {}
            Do::Start(why) => {
                info!(why = %why, mode = self.gate.mode.as_str(), "starting the container runtime");
                self.make_containers();
            }
            Do::Stop(why) => {
                info!(why = %why, "stopping the container runtime");
                self.stop_containers().await;
            }
            Do::Restart(why) => {
                info!(why = %why, "restarting the container runtime at the owner's VM size");
                self.stop_containers().await;
                self.make_containers();
            }
        }
    }

    /// What a stopped runtime misses to start (file checks on macOS, the WSL SDK on Windows), at most every
    /// RUNTIME_REPROBE.
    fn runtime_prerequisites(&mut self, now: std::time::Instant) -> Vec<Value> {
        if let Some((t, m)) = &self.prerequisites {
            if now.saturating_duration_since(*t) < crate::container_runtime::RUNTIME_REPROBE {
                return m.clone();
            }
        }
        #[cfg(target_os = "macos")]
        let m: Vec<Value> = crate::container_runtime::mac_report_now(&self.layout.home).missing.iter().map(crate::colima::Missing::json).collect();
        #[cfg(windows)]
        let m: Vec<Value> = crate::wslc::check().iter().map(crate::wslc::Missing::json).collect();
        #[cfg(target_os = "linux")]
        let m: Vec<Value> = if crate::container_runtime::runtime_name().is_some() { vec![] } else {
            vec![json!({"what": "engine", "detail": "no container engine installed", "fix": "install rootless Podman (or Docker Engine)"})]
        };
        self.prerequisites = Some((now, m.clone()));
        m
    }

    /// The heartbeat's `containers` and the facts' override while the agent runs no runtime by the owner's choice. True
    /// when the facts' report changed.
    fn container_state(&mut self, rts: Option<&crate::container_runtime::Containers>) -> bool {
        use crate::containers_gate::{held_state, idle_report, set_override, Mode};
        let now = std::time::Instant::now();
        let wants = self.release_wants_containers();
        let caps = crate::container_runtime::Caps::of(&self.directives["limits"]);
        let (ram, logical) = crate::container_runtime::host_size();
        let (mem, cpus) = crate::container_runtime::vm_size(ram, logical, caps);
        let vm = crate::colima::vm_json(mem, cpus, None);
        let mut startable = serde_json::Map::new();
        let (state, idle): (String, Option<Value>) = match rts {
            Some(rts) => {
                let rep = rts.cpu.report();
                let state = rep.as_ref().and_then(|r| r["state"].as_str()).unwrap_or("ready").to_string();
                let gpu = rts.gpu.as_ref().is_some_and(|g| g.gpu_device().is_some());
                self.gate.observe(now, &state, gpu);
                (held_state(&state).to_string(), None)
            }
            None if self.gate.mode == Mode::Off => {
                let r = idle_report(&runtime_name(), Mode::Off, vec![], &vm);
                ("disabled".into(), Some(r))
            }
            None if !wants => ("absent".into(), None),
            None => {
                let missing = self.runtime_prerequisites(now);
                let r = idle_report(&runtime_name(), self.gate.mode, missing.clone(), &vm);
                let ok = missing.is_empty();
                if self.gate.startable(now, ok) {
                    let t = crate::container_runtime::tokens(mem);
                    if t > 0 {
                        startable.insert("containers".into(), json!(t));
                        if self.gate.gpu_seen {
                            startable.insert("gpu".into(), json!(1));
                        }
                    }
                }
                let state = if !ok { "missing" } else if !self.gate.startable(now, ok) { "failed" } else { "stopped" };
                (state.into(), Some(r))
            }
        };
        let vm = rts.and_then(|r| r.cpu.report()).map(|r| r["vm"].clone()).filter(|v| v.is_object()).unwrap_or(vm);
        self.containers_report = self.gate.report(&state, &startable, &vm);
        set_override(&self.layout.home, idle.as_ref())
    }

    /// The owner asked for a fresh look (a doctor run, Re-detect): each runtime the agent has checks again now, whatever
    /// its backoff (`ContainerRuntime::retry`; one not made yet checks when it is made).
    fn retry_runtimes(&self) {
        for rt in self.containers.iter().flat_map(|c| c.all()) {
            rt.retry();
        }
    }

    /// Every RUNTIME_REPROBE, the runtimes re-probe what they miss (`ContainerRuntime::reprobe`: file checks; a missing
    /// prerequisite installed since brings the runtime up). True when they were asked.
    fn reprobe_runtimes(&mut self, now: std::time::Instant) -> bool {
        if self.runtimes_probed.is_some_and(|t| now.saturating_duration_since(t) < crate::container_runtime::RUNTIME_REPROBE) {
            return false;
        }
        self.runtimes_probed = Some(now);
        for rt in self.containers.iter().flat_map(|c| c.all()) {
            rt.reprobe();
        }
        true
    }

    /// The container set verifier, made once (its index seqs live in the agent's home).
    fn image_verifier(&mut self) -> anyhow::Result<Arc<crate::imageset::Verifier>> {
        if self.images.is_none() {
            self.images = Some(Arc::new(crate::imageset::Verifier::new(self.layout.home.join("image-sets.json"))?));
        }
        Ok(self.images.clone().expect("made above"))
    }

    /// At start no attempt is live, so a container still carrying the attempt label was left by an earlier run of the
    /// agent (one that crashed or was killed while a job ran a container): remove it before any new work starts. Once,
    /// when this run first has a runtime (at start, or once the coordinator said the node runs one), before a claim.
    async fn reap_containers(&mut self) {
        if self.reaped {
            return;
        }
        let Some(rts) = self.container_runtime() else { return };
        self.reaped = true;
        let _ = tokio::task::spawn_blocking(move || {
            let removed: Vec<String> = rts.all().iter().flat_map(|rt| rt.reap()).collect();
            if !removed.is_empty() {
                info!(containers = ?removed, "removed containers left by an earlier run");
            }
        }).await;
    }

    /// One protection tick: sample, decide, actuate, recompute capacity.
    pub fn protect(&mut self) {
        self.listeners.tick();
        self.reprobe_runtimes(std::time::Instant::now());
        if self.facts.is_null() {
            self.facts = facts::collect(&self.layout.home);
        }
        let l = Layout::new(self.layout.home.clone());
        // the runtime's `containers` pool (only while it can run containers), and the `gpu` pool where containers can get
        // the node's GPUs (CDI on Linux and Windows, the krunkit VM on macOS)
        let rts = self.container_runtime();
        // containers = off: no container pool, even from a runtime still finishing its container jobs
        let mut pools = if self.gate.mode == crate::containers_gate::Mode::Off { Default::default() } else { container_pools(rts.as_ref()) };
        // the runtime's mode and state for the heartbeat; the facts' own report while none runs by the owner's choice
        if self.container_state(rts.as_ref()) && !self.facts.is_null() {
            self.facts = facts::collect(&self.layout.home);
            self.need_hello = true;
            self.rerun_doctors = true;
        }
        // a runtime that keeps its own report (Windows) changed state: the facts go out again, and the doctors (with the
        // GPU APIs in containers) run again
        if let Some(report) = rts.as_ref().and_then(|r| r.cpu.report()) {
            if self.facts["containers"] != report && !self.facts.is_null() {
                self.facts = facts::collect(&self.layout.home);
                self.need_hello = true;
                self.rerun_doctors = true;
            }
        }
        self.host_sessions(&mut pools);
        let (mut reserved, mut running) = (0.0, vec![]);
        if let Some(svc) = self.services.clone() {
            let (need, live) = self.service_demand();
            let soft = self.prot.as_ref().and_then(|p| p.telemetry["guard"].as_str()).is_some_and(|g| g != "clear");
            let mut s = svc.lock().unwrap();
            s.tick(&need, &live, soft);
            for (k, v) in s.pools() {
                *pools.entry(k).or_default() += v;
            }
            reserved = s.reserved_mem_gb();
            running = s.running();
            let caps = s.capabilities();
            if caps != self.services_caps {
                self.services_caps = caps;
                self.rerun_doctors = true;
            }
        }
        let (mut wl_views, mut wl_pids, mut wl_reserved) = (vec![], vec![], (0.0, 0.0));
        if let Some(w) = self.workloads.clone() {
            let mut w = w.lock().unwrap();
            w.tick();
            wl_views = w.views();
            wl_pids = w.fleet_pids();
            wl_reserved = w.reserved();
        }
        let hub = self.session_hub;
        let p = self.prot.get_or_insert_with(|| crate::prot::Protection::new(&l, hub));
        p.workloads = wl_views;
        p.workload_pids = wl_pids;
        p.workload_reserved = wl_reserved;
        p.service_pools = pools;
        p.service_reserved_mem_gb = reserved;
        p.services = self.services.as_ref().map(|s| s.lock().unwrap().fleet_view()).unwrap_or_default();
        // the site's hold pauses this node's network-heavy jobs (docs/design/sites.md)
        let up = crate::uplink::global();
        up.retain_heavy(&self.table.lock().unwrap().keys().copied().collect());
        p.site_hold = up.jobs_held().map(|why| (why, up.heavy()));
        p.tick(&self.directives, &self.table, &self.facts);
        // for `oarbank-node doctor` and the menu bar app (written only when it changes)
        if let Some(mut serving) = p.session_helpers() {
            if let Some(o) = serving.as_object_mut() {
                o.remove("failures");
            }
            self.status.put("session_helpers", serving);
        }
        up.set_local(p.uplink_phases(), p.last.as_ref().and_then(|r| r.constraint.staging_mbps),
                     self.directives["limits"]["staging_mbps"].as_f64());
        // the services protection stops are held down until it lets them go (their users were released by the tick)
        let stops: std::collections::BTreeMap<String, String> = p.last.as_ref()
            .map(|r| r.service_stops.iter().map(|s| (s.key.clone(), s.reason.clone())).collect()).unwrap_or_default();
        let mut held = std::collections::BTreeMap::new();
        let demand = self.service_demand();
        let p = self.prot.as_mut().expect("made above");
        if let Some(svc) = self.services.clone() {
            let mut s = svc.lock().unwrap();
            if s.held() != stops {
                s.set_held(&stops);
                let soft = p.telemetry["guard"].as_str().is_some_and(|g| g != "clear");
                s.tick(&demand.0, &demand.1, soft);                          // stopped now, not on the next tick
            }
            held = s.held();
        }
        if let (Some(w), Some(r)) = (self.workloads.clone(), p.last.as_ref()) {
            let plans = r.workloads.clone();
            w.lock().unwrap().apply(&plans);
        }
        p.telemetry["services_running"] = json!(running);
        p.telemetry["services_reserved_gb"] = json!((reserved * 10.0).round() / 10.0);
        p.telemetry["services_held"] = json!(held);
    }

    /// What the services' tick needs: the jobs needing each pool, and the live attempts.
    fn service_demand(&self) -> (std::collections::BTreeMap<String, i64>, Vec<i64>) {
        let t = self.table.lock().unwrap();
        let mut need = std::collections::BTreeMap::<String, i64>::new();
        for n in t.values().flat_map(|j| j.needs.iter()) {
            *need.entry(n.clone()).or_default() += 1;
        }
        (need, t.keys().copied().collect())
    }

    /// Services stop when the node is not active and has no work left (a drain), and may start again once it is.
    async fn drain_services(&mut self) {
        let Some(svc) = self.services.clone() else { return };
        let idle = self.directives["desired_state"].as_str().is_some_and(|s| s != "active") && self.table.lock().unwrap().is_empty();
        if idle && !self.services_halted {
            self.services_halted = true;
            info!("not active and idle: stopping module services");
            let _ = tokio::task::spawn_blocking(move || svc.lock().unwrap().stop_all()).await;
        } else if !idle && self.services_halted && self.directives["desired_state"].as_str() == Some("active") {
            self.services_halted = false;
            svc.lock().unwrap().resume();
        }
    }

    /// What this node can still take: CPU slots and memory after its running jobs, from host protection's capacity
    /// when it has run, else a plain estimate.
    pub fn free(&self) -> (f64, f64) {
        if let Some(c) = self.prot.as_ref().and_then(|p| p.capacity.as_ref()) {
            return if c.admit { (c.free_cpu.floor(), c.mem_gb_free) } else { (0.0, 0.0) };
        }
        let f = facts::collect(&self.layout.home);
        let cores = f["cpu"]["logical"].as_f64().unwrap_or(1.0);
        let mem = f["memory_gb"].as_f64().unwrap_or(8.0);
        let reserve_mem = self.directives["policy"]["os_reserve_gb"].as_f64().unwrap_or(oarbank_protection::settings_table::OS_RESERVE_GB);
        let t = self.table.lock().unwrap();
        let used_cpu: f64 = t.values().map(|j| j.cpu).sum();
        let used_mem: f64 = t.values().map(|j| j.mem_gb).sum();
        let mut cpu = (cores - 1.0 - used_cpu).max(0.0);
        if let Some(cap) = self.directives["limits"]["cpu_cores"].as_f64() {
            cpu = cpu.min((cap - used_cpu).max(0.0));
        }
        if let Some(cap) = self.directives["limits"]["jobs"].as_f64() {
            if t.len() as f64 >= cap {
                cpu = 0.0;
            }
        }
        let mut free_mem = (mem - reserve_mem - used_mem).max(0.0);
        if let Some(cap) = self.directives["limits"]["mem_gb"].as_f64() {
            free_mem = free_mem.min((cap - used_mem).max(0.0));
        }
        (cpu.floor(), free_mem)
    }

    /// Claim work when the node is ready and has room, and start each grant.
    pub async fn claim(&mut self) -> Result<usize, ApiError> {
        let d = &self.directives;
        if self.draining || d["desired_state"].as_str() != Some("active") || d["lifecycle"].as_str() != Some("ready")
            || self.release.is_none() || self.offered.is_empty() || self.need_hello {
            return Ok(0);
        }
        let (cpu, mem) = self.free();
        if cpu < 1.0 {
            if let Some(c) = self.prot.as_ref().and_then(|p| p.capacity.as_ref()) {
                if self.seq.is_multiple_of(6) {
                    info!(binding = %c.binding_limit, why = ?c.not_admitting_because, slots = c.slots, "not admitting work");
                }
            }
            return Ok(0);
        }
        let rel = self.release.clone().expect("checked");
        let cap = self.prot.as_ref().and_then(|p| p.capacity.as_ref());
        // the work an active rule pauses: the coordinator grants none of it (it would be paused at once, released after
        // the longest pause and granted here again)
        let body = json!({"free_cpu": cpu, "free_mem_gb": mem, "modules": self.offered, "release_id": rel.id,
                          "ready_datasets": staging::ready(&self.layout), "pool_jobs_only": cap.is_some_and(|c| c.pool_jobs_only),
                          "gpu_jobs": cap.and_then(|c| c.gpu_jobs), "paused": cap.map(|c| c.paused.clone()).unwrap_or_default(),
                          "paused_by": cap.and_then(|c| c.paused_by.clone()),
                          // D71: run-to-completion jobs are granted only while fleet work runs at full speed here
                          "full_speed": cap.is_some_and(|c| c.full_speed),
                          "full_speed_why": match cap {
                              Some(c) => json!(c.full_speed_why),
                              None => json!("protection has not run yet"),
                          }});
        let r = self.api().map_err(io_err)?.post("/v1/agent/claim", &body).await?;
        let received = std::time::Instant::now();
        let grants = r["grants"].as_array().cloned().unwrap_or_default();
        if grants.is_empty() {
            return Ok(0);
        }
        let rt = self.runtime().map_err(io_err)?;
        // an on-demand runtime that is stopped starts for a grant that needs containers (its broker waits for it)
        let container_grant = grants.iter().any(|g| jobs::needs_of(&g["spec"]["resources"]).iter().any(|n| n == "containers"));
        if container_grant && self.containers.is_none() && self.release_wants_containers()
            && self.gate.mode != crate::containers_gate::Mode::Off {
            info!("starting the container runtime for a granted container job");
            self.make_containers();
        }
        let ctx = Arc::new(jobs::Ctx { api: self.api.clone().expect("connected"), layout: Layout::new(self.layout.home.clone()),
                                       runtime: rt, release: rel.clone(), policy: self.with_grants(&self.directives["policy"]),
                                       table: self.table.clone(), registry: self.prot.as_ref().map(|p| p.registry.clone()),
                                       containers: self.container_runtime(),
                                       images: self.image_verifier().map_err(io_err)?,
                                       services: self.services.clone(), folders: self.folders.clone(),
                                       system_install: self.session_hub });
        for g in &grants {
            let aid = g["attempt_id"].as_i64().unwrap_or(0);
            let res = &g["spec"]["resources"];
            let module = g["module"].as_str().unwrap_or("");
            let runner = rel.module(module).map(|e| e["runner"].clone()).unwrap_or(Value::Null);
            let needs = jobs::needs_of(res);
            // a GPU job: its runner uses a GPU, or it uses a service that does
            let gpu_pools = self.services.as_ref().map(|s| s.lock().unwrap().gpu_pools(module)).unwrap_or_default();
            let gpu = runner["gpu"]["use"].as_str().is_some_and(|u| u != "none") || needs.iter().any(|n| gpu_pools.contains(n));
            self.table.lock().unwrap().insert(aid, JobState {
                attempt_id: aid, module: module.to_string(), phase: "staging".into(), cpu: res["cpu"].as_f64().unwrap_or(1.0),
                mem_gb: res["mem_gb"].as_f64().unwrap_or(1.0), gpu, pgid: None, stop: None, pause: false,
                usage: Default::default(), log_bytes: 0, started_at: doctor::now(),
                caps: runner["capabilities"].as_array().cloned().unwrap_or_default().iter().filter_map(|c| c.as_str().map(str::to_string)).collect(),
                bandwidth: runner["bandwidth_class"].as_str().map(str::to_string), threads: None, gpu_duty: None,
                needs, wake: Default::default(), stop_by: None,
                host_session: None, rtc: jobs::is_rtc(g, &rel.module(module).cloned().unwrap_or(Value::Null)) });
            if res["network"].as_str() == Some("heavy") {
                crate::uplink::global().mark_heavy(aid);              // paused with its site (docs/design/sites.md)
            }
            info!(attempt = aid, kind = g["kind"].as_str().unwrap_or(""), module = g["module"].as_str().unwrap_or(""), "granted");
            tokio::spawn(jobs::run(ctx.clone(), g.clone(), crate::clock::local_deadline(g, received)));
        }
        Ok(grants.len())
    }

    /// A new key and certificate; the old pair keeps working until the new one is first used.
    pub async fn renew_cert(&mut self) -> Result<()> {
        let key = keys::new_key()?;
        let r = self.api()?.post("/v1/agent/cert", &json!({"csr": keys::csr_pem(&key, &facts::hostname())?})).await?;
        let cert = r["cert_pem"].as_str().context("renewal: no certificate")?;
        let ca = r["ca_pem"].as_str().map(str::to_string).unwrap_or(std::fs::read_to_string(self.layout.ca_cert())?);
        keys::store_cert(&self.layout, cert, &ca, Some(&key))?;
        self.api = Some(self.mtls()?);
        info!("client certificate renewed");
        Ok(())
    }

    /// The session loop: connect (enrolling first if needed), hello, then heartbeats; errors back off. Returns the
    /// process exit code: 0 stopped, 75 a staged update or a rollback for the launcher.
    /// The agent's life: its rounds with the coordinator until a stop, a swap or a fatal error, and then the stops of
    /// services a release dropped, which the process's exit would cut short.
    pub async fn run(&mut self, stop: tokio::sync::watch::Receiver<bool>) -> Result<i32> {
        let r = self.rounds(stop).await;
        // however the rounds end (a stop, a fatal error, a rollback), no runner outlives the agent
        self.stop_jobs().await;
        // workloads outlive it (the next agent adopts them), but nothing it paused stays paused
        if let Some(w) = &self.workloads {
            w.lock().unwrap().thaw_all();
        }
        if let Some(p) = self.prot.as_mut() {
            p.release_delegated();
        }
        // the agent stops (the graceful stop of SIGTERM, SIGHUP, SIGINT or the launcher's stop event) or the node was
        // retired: close the listeners and delete their router mappings
        // the VMs stop meanwhile (their jobs' containers ended with the jobs)
        let (n, ()) = tokio::join!(self.listeners.shutdown(), shutdown_runtimes(self.containers.clone()));
        if n > 0 {
            info!(mappings = n, "router mappings released");
        }
        self.settle_services().await;
        r
    }

    /// The agent is ending: ask every runner to stop (a checkpointing one to checkpoint first) as a release does, kill
    /// what has not stopped by STOP_GRACE, and release its attempt (`agent_stop`: requeued, no charge). A job a cancel or
    /// revoke already ends keeps its own ending. Bounded, so the agent ends within its service manager's stop timeout.
    pub async fn stop_jobs(&mut self) {
        let deadline = std::time::Instant::now() + STOP_GRACE;
        let n = {
            let mut t = self.table.lock().unwrap();
            for j in t.values_mut() {
                j.stop_by = Some(deadline);
                j.stop.get_or_insert_with(|| Stop::Release(AGENT_STOP.into()));
                j.wake.notify_one();
            }
            t.len()
        };
        if n == 0 {
            return;
        }
        info!(attempts = n, "stopping the running jobs: each runner is asked to stop (or checkpoint first) and its attempt released");
        // a job protection froze could not act on the request: it runs again to stop
        if let Some(p) = self.prot.as_mut() {
            p.thaw_all(&self.table);
        }
        let until = deadline + STOP_REPORT;
        while std::time::Instant::now() < until && !self.table.lock().unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        // whatever is still here (its report hung, or it never got that far): its runner is killed and its attempt
        // released here, briefly; the coordinator ends any it does not hear about at the next hello (agent_restart)
        let left: Vec<(i64, Option<i32>, Option<Stop>)> = self.table.lock().unwrap().values()
            .map(|j| (j.attempt_id, j.pgid, j.stop.clone())).collect();
        for (aid, pgid, stop) in left {
            if let Some(pg) = pgid {
                crate::procs::signal_group(pg, crate::procs::Sig::Kill);
            }
            let reason = match stop {
                Some(Stop::Release(r)) => r,
                Some(Stop::Cancel) => "user_cancel".into(),
                _ => continue,
            };
            warn!(attempt = aid, %reason, "still running when the agent stopped: killed");
            if let Ok(api) = self.api() {
                let _ = tokio::time::timeout(Duration::from_secs(2),
                                             api.post(&format!("/v1/attempts/{aid}/release"), &json!({"reason": reason}))).await;
            }
        }
    }

    /// Wait for the stops of services a release no longer has (services.rs `Stops`).
    async fn settle_services(&self) {
        let Some(svc) = &self.services else { return };
        let stops = svc.lock().unwrap().stops();
        let _ = tokio::task::spawn_blocking(move || stops.wait()).await;
    }

    async fn rounds(&mut self, stop: tokio::sync::watch::Receiver<bool>) -> Result<i32> {
        // runners an earlier agent left running (it was killed, or crashed): ended before this one takes work, so none
        // runs twice and none holds the machine for an attempt the coordinator ends at hello (runners.rs)
        #[cfg(unix)]
        for line in crate::runners::reap(&self.layout, crate::runners::Whose::Ended) {
            warn!("{line}");
        }
        staging::sweep_partials(&self.layout);
        jobs::clear_workdirs(&self.layout);
        self.reap_containers().await;
        self.probe_gpu_apis().await;                // before any service is offered: a GPU service waits for it
        self.ensure_workloads();                    // adopts what an earlier agent left, before hello reports it
        self.detect_tools().await;                  // hello reports them
        let mut backoff = Duration::from_secs(2);
        let mut stopped = stop.clone();
        loop {
            if *stop.borrow() {
                return Ok(0);
            }
            if !keys::have_cert(&self.layout) {
                // waiting for the owner's approval holds no work: a stop ends it at once
                let enrolled = tokio::select! {
                    r = self.enroll(Duration::from_secs(10), None) => r,
                    Ok(_) = stopped.wait_for(|s| *s) => return Ok(0),
                };
                if let Err(e) = enrolled {
                    if e.downcast_ref::<EnrollmentEnded>().is_some() {
                        return Err(e);                  // refused or declined: main goes back to waiting for a code
                    }
                    warn!(error = %e, "enrollment failed");
                    if sleep_or_stop(&mut stopped, backoff).await {
                        return Ok(0);
                    }
                    backoff = (backoff * 2).min(Duration::from_secs(300));
                    continue;
                }
            }
            let mut ticks = stop.clone();
            let round = async {
                self.connect().await.map_err(|e| ApiError::Http { status: 0, code: "identity".into(), detail: e.to_string(),
                                                                  retry_after: None, body: Box::default() })?;
                self.hello().await?;
                if self.status.state() != crate::status::CONNECTED {
                    self.status.set(crate::status::CONNECTED, json!({"node_id": self.node_id, "coordinator": self.cfg.coordinator,
                                                                     "enrollment_id": null, "user_code": null}));
                }
                if let Some(api) = self.api.clone() {
                    outbox::flush(&api, &self.layout).await;
                }
                loop {
                    // protection ticks every 2 s between heartbeats
                    let until = std::time::Instant::now() + Duration::from_secs_f64(self.cfg.heartbeat_s);
                    while std::time::Instant::now() < until {
                        self.protect();
                        // an uplink phase changed here: report it now, so the rest of the site holds (docs/design/sites.md)
                        if crate::uplink::global().take_report_now() {
                            break;
                        }
                        // a stop request ends the wait at once, an uplink phase change too
                        let d = Duration::from_secs(2).min(until.saturating_duration_since(std::time::Instant::now()));
                        let woke = tokio::select! {
                            s = sleep_or_stop(&mut ticks, d) => s,
                            _ = crate::uplink::global().heartbeat_wake.notified() => false,
                        };
                        if woke {
                            break;
                        }
                    }
                    if *stop.borrow() {
                        return Ok::<i32, ApiError>(0);
                    }
                    if std::mem::take(&mut self.need_hello) {
                        self.hello().await?;
                    } else {
                        self.heartbeat().await?;
                        self.update.confirm(&self.layout);          // a hello and a heartbeat succeeded on this build
                        self.node_update.confirm();
                    }
                    self.rescue_check(false).await;
                    match self.follow_move().await {
                        Ok(true) => {
                            self.hello().await?;
                            continue;
                        }
                        Ok(false) => {}
                        Err(e) => {
                            warn!(error = %e, "coordinator move not followed yet");
                            self.move_state["error"] = json!(format!("{e:#}"));
                        }
                    }
                    if self.update.should_give_up() {
                        warn!("this version was not confirmed within 600 s: back to the previous one");
                        return Ok::<i32, ApiError>(crate::selfupdate::SWAP_EXIT);
                    }
                    if self.draining && self.update.staged.is_some() && self.table.lock().unwrap().is_empty() {
                        self.update.hand_over(&self.layout).map_err(io_err)?;
                        let _ = self.heartbeat().await;                // report "restarting"
                        info!("drained: restarting on the new version");
                        return Ok(crate::selfupdate::SWAP_EXIT);
                    }
                    if let Some(code) = self.node_update.tick(self.table.lock().unwrap().is_empty()) {
                        info!("restarting on the agent the update runner made current");
                        return Ok(code);
                    }
                    self.draining = self.update.staged.is_some() || self.node_update.draining();
                    self.status.put("update", self.node_update.status());
                    self.drain_services().await;
                    self.govern_containers().await;
                    self.reap_containers().await;           // the first runtime of this run (the mode is known now)
                    if self.detection_due() {
                        self.detect_tools().await;
                        self.sync_services();
                    }
                    if std::mem::take(&mut self.rerun_doctors) && self.release.is_some() {
                        // the container runtime checks again too (Windows: what it missed may be installed by now)
                        if let Some(rts) = self.container_runtime() {
                            rts.all().iter().for_each(|rt| rt.recheck());
                        }
                        let policy = self.with_grants(&self.directives["policy"]);
                        self.run_doctors(&policy).await;
                    }
                    // after the doctors: a module turned on again has its data directory back before it is measured
                    self.tidy().await;
                    self.fetch_workload_secrets().await;
                    self.claim().await?;
                }
            };
            match round.await {
                Ok(code) => return Ok(code),
                Err(e) => {
                    match e.code() {
                        "node_retired" => return self.retired(&mut stopped).await,
                        "coordinator_moved" => {
                            if let ApiError::Http { body, .. } = &e {
                                self.observe_moves(body);
                            }
                        }
                        "unauthorized" | "client_certificate_required" => {
                            warn!("the coordinator no longer knows this node's certificate: enrolling again");
                            let _ = std::fs::remove_file(self.layout.node_cert());
                        }
                        _ => {
                            warn!(error = %e, "session lost");
                            self.status.fail(crate::status::OFFLINE, "E_TCP", &format!("The session with the coordinator was lost: {e}"), json!({}));
                            self.rescue_check(true).await;
                        }
                    }
                    // the coordinator is gone (moved, or unreachable with a rescue move found): follow a pending move
                    if self.cfg.coordinator_trust.pending_move.is_some() {
                        match self.follow_move().await {
                            Ok(true) => {
                                backoff = Duration::from_secs(2);
                                continue;
                            }
                            Ok(false) => warn!("a coordinator move is pending; its time lock has not passed"),
                            Err(err) => {
                                warn!(error = %err, "coordinator move not followed yet");
                                self.move_state["error"] = json!(format!("{err:#}"));
                            }
                        }
                    }
                    let wait = e.retry_after().unwrap_or(backoff);
                    if sleep_or_stop(&mut stopped, wait).await {
                        return Ok(0);
                    }
                    backoff = (backoff * 2).min(Duration::from_secs(120));
                }
            }
        }
    }
}

/// The agent is stopping: its runtimes stop their VMs (macOS), each within VM_STOP_BUDGET and all at once, so the next
/// agent finds no instance a killed VM left (2.10.3 left the VM to its service's end, which could kill the VM's host agent
/// and leave a stale instance that every later start failed on).
async fn shutdown_runtimes(rts: Option<crate::container_runtime::Containers>) {
    let stops: Vec<_> = rts.iter().flat_map(|c| c.all())
        .map(|rt| tokio::task::spawn_blocking(move || rt.shutdown(crate::container_runtime::VM_STOP_BUDGET))).collect();
    for s in stops {
        let _ = s.await;
    }
}

/// Bytes in a GB (the settings' unit, as for memory).
const GIB: f64 = 1073741824.0;

/// The strings of a JSON array, as a set.
fn names(v: &Value) -> std::collections::BTreeSet<String> {
    v.as_array().into_iter().flatten().filter_map(|x| x.as_str().map(str::to_string)).collect()
}

/// Sleep for `d`, or less if a stop is requested meanwhile; true when the agent is to stop.
async fn sleep_or_stop(stop: &mut tokio::sync::watch::Receiver<bool>, d: Duration) -> bool {
    // (a stop channel whose sender is gone never stops it: that branch is then disabled)
    let stopped = tokio::select! {
        Ok(_) = stop.wait_for(|s| *s) => true,
        _ = tokio::time::sleep(d) => false,
    };
    stopped || *stop.borrow()
}

/// Oarbank's data: the agent's home, and the Oarbank directory it sits in by default (beside a coordinator's). No folder
/// or tool path may lie in or around it.
pub fn data_root(home: &std::path::Path) -> std::path::PathBuf {
    match home.parent() {
        Some(p) if p.file_name().is_some_and(|n| n == "Oarbank") => p.to_path_buf(),
        _ => home.to_path_buf(),
    }
}

/// The container runtime's name in the facts (the runtime's own report names it while it runs).
fn runtime_name() -> String {
    #[cfg(target_os = "macos")]
    let name = "colima".to_string();
    #[cfg(windows)]
    let name = "wslc".to_string();
    #[cfg(target_os = "linux")]
    let name = crate::container_runtime::runtime_name().unwrap_or_else(|| "engine".into());
    name
}

impl Agent {
    /// Host sessions (docs/design/host-sessions.md): the helper's status every 10 s, the `host_session:<pool>` pools
    /// (none while the `host_sessions` setting is off), the macOS guests' pool, the facts the coordinator places by (a
    /// change sends them again)
    /// and the status document's line for `oarbank-node doctor`.
    fn host_sessions(&mut self, pools: &mut std::collections::BTreeMap<String, i64>) {
        let stale = self.host_session.as_ref().is_none_or(|(at, _)| at.elapsed() >= std::time::Duration::from_secs(10));
        if stale && crate::hostsession::platform_support(self.session_hub).is_ok() {
            self.host_session = Some((std::time::Instant::now(), crate::hostsession::helper_status()));
            self.host_session_result = crate::hostsession::read_result(&crate::hostsession::result_path());
            let node = crate::guests::Node::default();
            self.macos_guests = (node.images(), node.program_ready());
            if self.host_session_gate != Some(self.host_session_gate_now()) {
                self.sync_host_session_request();
            }
        }
        let st = self.host_session.as_ref().map(|(_, s)| s.clone()).unwrap_or_else(|| Err("absent".into()));
        let enabled = self.directives["policy"]["host_sessions"].as_bool() != Some(false);
        for (k, v) in crate::hostsession::pools(enabled, &st) {
            pools.insert(k, v);
        }
        // two guests at most, for every module together; a stage reserves its token beside its host session's, whose
        // pool carries the kill switch and the helper's state
        pools.extend(crate::guests::pool(&self.macos_guests.0, self.macos_guests.1));
        let assigned: Vec<String> = self.folders.host_sessions.keys().cloned().collect();
        let (signing, local_only) = self.host_session_gate_now();
        let signed = signing && self.folders.signature.is_some();
        let refusal = crate::hostsession::withheld(self.folders.declares_pools(), signed, local_only);
        let declared = crate::hostsession::declared(self.host_session_result.as_ref(), refusal);
        let f = crate::hostsession::facts(self.session_hub, &st, &assigned, declared, &self.macos_guests.0);
        if !self.facts.is_null() && self.facts["host_session"] != f {
            let first = self.facts.get("host_session").is_none();
            self.facts["host_session"] = f.clone();
            if !first || f["supported"] == true {
                self.need_hello = true;
            }
        }
        let mut line = f;
        if let Ok(s) = &st {
            line["pools"] = s["pools"].clone();            // with the free and leased counts, for the doctor
        }
        line["enabled"] = json!(enabled);
        line["guest_program"] = json!(self.macos_guests.1);
        self.status.put("host_session", line);
    }

    /// (signing mode, this node keeps its pools local): what the request to the root job depends on besides the
    /// statement. Local: the effective `host_session_pools` setting is `local` (the owner's, at fleet, group or node
    /// scope, or this machine's managed policy tightening it), as the coordinator reads it to call the pools forbidden;
    /// or the managed policy sets it before any directive came.
    fn host_session_gate_now(&self) -> (bool, bool) {
        let setting = self.directives["policy"]["host_session_pools"].as_str() == Some("local");
        (self.signing.pinned_key.is_some(), setting || crate::hostsession::local_only(&self.managed))
    }

    /// Hand the applied statement to the root job that applies declared pools (hostsession.rs `sync_request`; D72):
    /// after every accepted statement and when signing mode or the managed policy changes. Only where host sessions
    /// run; a failed write is tried again at the next tick.
    fn sync_host_session_request(&mut self) {
        if crate::hostsession::platform_support(self.session_hub).is_err() {
            return;
        }
        let gate = self.host_session_gate_now();
        let f = &self.folders;
        match crate::hostsession::sync_request(&crate::hostsession::request_path(&self.layout.home), f.statement.as_deref(),
                                               f.signature.as_deref(), f.declares_pools(), gate.0, gate.1) {
            Ok(wrote) => {
                if wrote {
                    info!(seq = f.seq, "host-session pools: the statement is handed to the root job");
                }
                self.host_session_gate = Some(gate);
            }
            Err(e) => {
                warn!(error = %e, "host-session pools: cannot write the request for the root job");
                self.host_session_gate = None;
            }
        }
    }
}

/// The agent's own pools from its container runtimes: `containers` while the runtime can run containers (one that is not
/// ready offers none: its node is not offered container work), and `gpu` (one token) where containers get the node's
/// GPUs.
fn container_pools(rts: Option<&crate::container_runtime::Containers>) -> std::collections::BTreeMap<String, i64> {
    let mut pools = std::collections::BTreeMap::new();
    if let Some(rts) = rts {
        let tokens = rts.cpu.pool_tokens() as i64;
        if tokens > 0 {
            pools.insert("containers".to_string(), tokens);
            if rts.gpu.as_ref().is_some_and(|g| g.gpu_device().is_some()) {
                pools.insert("gpu".to_string(), 1);
            }
        }
    }
    pools
}

fn io_err(e: anyhow::Error) -> ApiError {
    ApiError::Http { status: 0, code: "local".into(), detail: e.to_string(), retry_after: None, body: Box::default() }
}

fn merge(into: &mut Value, extra: Value) {
    if let (Some(a), Value::Object(b)) = (into.as_object_mut(), extra) {
        for (k, v) in b {
            a.insert(k, v);
        }
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::rescue::tests::{key, rescue_file, serve};
    use base64::{engine::general_purpose::STANDARD as B64, Engine};
    use ed25519_dalek::Signer;

    struct PoolRuntime {
        tokens: u32,
        gpu: Option<String>,
    }

    impl crate::container_runtime::ContainerRuntime for PoolRuntime {
        fn status(&self) -> Result<crate::container_runtime::RuntimeStatus, String> {
            Err("unused".into())
        }
        fn ensure_started(&self) -> Result<(), String> {
            Ok(())
        }
        fn pull(&self, _: &str, _: &str) -> Result<(), String> {
            Ok(())
        }
        fn run(&self, _: &crate::container_runtime::RunSpec, _: &std::sync::atomic::AtomicBool)
               -> Result<crate::container_runtime::RunResult, String> {
            Err("unused".into())
        }
        fn images(&self) -> Vec<String> {
            vec![]
        }
        fn reap(&self) -> Vec<String> {
            vec![]
        }
        fn remove_attempt(&self, _: i64) -> Vec<String> {
            vec![]
        }
        fn pool_tokens(&self) -> u32 {
            self.tokens
        }
        fn gpu_device(&self) -> Option<String> {
            self.gpu.clone()
        }
    }

    /// The pools a runtime gives the node, as the agent holds it (Windows: one runtime for both kinds of job; the live
    /// GPU test checks its real runtime with it).
    #[cfg_attr(not(windows), allow(dead_code))]
    pub fn pools_of(rt: Arc<dyn crate::container_runtime::ContainerRuntime>) -> std::collections::BTreeMap<String, i64> {
        container_pools(Some(&crate::container_runtime::Containers { cpu: rt.clone(), gpu: Some(rt) }))
    }

    /// A runtime that cannot run containers yet (Windows: its session is missing a prerequisite or still starting)
    /// offers no pool at all, so the node is not offered container work; a ready one offers `containers`, and `gpu`
    /// beside it where containers get the GPU.
    #[test]
    fn container_pools_only_from_a_runtime_that_can_run_them() {
        let both = |tokens, gpu: Option<&str>| {
            let rt: Arc<dyn crate::container_runtime::ContainerRuntime> = Arc::new(PoolRuntime { tokens, gpu: gpu.map(str::to_string) });
            container_pools(Some(&crate::container_runtime::Containers { cpu: rt.clone(), gpu: Some(rt) })).into_iter().collect::<Vec<_>>()
        };
        assert!(container_pools(None).is_empty());
        assert!(both(0, Some("microsoft.com/wslc=gpu")).is_empty());
        assert_eq!(both(4, None), [("containers".to_string(), 4)]);
        assert_eq!(both(4, Some("microsoft.com/wslc=gpu")), [("containers".to_string(), 4), ("gpu".to_string(), 1)]);
        let cpu: Arc<dyn crate::container_runtime::ContainerRuntime> = Arc::new(PoolRuntime { tokens: 4, gpu: None });
        assert_eq!(container_pools(Some(&crate::container_runtime::Containers { cpu, gpu: None })).len(), 1);
    }

    /// A runtime that counts how the agent asks it to look again.
    #[derive(Default)]
    struct LookRuntime {
        rechecks: std::sync::atomic::AtomicUsize,
        retries: std::sync::atomic::AtomicUsize,
        reprobes: std::sync::atomic::AtomicUsize,
    }

    impl crate::container_runtime::ContainerRuntime for LookRuntime {
        fn status(&self) -> Result<crate::container_runtime::RuntimeStatus, String> {
            Err("unused".into())
        }
        fn ensure_started(&self) -> Result<(), String> {
            Err("missing".into())
        }
        fn pull(&self, _: &str, _: &str) -> Result<(), String> {
            Ok(())
        }
        fn run(&self, _: &crate::container_runtime::RunSpec, _: &std::sync::atomic::AtomicBool)
               -> Result<crate::container_runtime::RunResult, String> {
            Err("unused".into())
        }
        fn images(&self) -> Vec<String> {
            vec![]
        }
        fn reap(&self) -> Vec<String> {
            vec![]
        }
        fn remove_attempt(&self, _: i64) -> Vec<String> {
            vec![]
        }
        fn recheck(&self) {
            self.rechecks.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        fn retry(&self) {
            self.retries.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        fn reprobe(&self) {
            self.reprobes.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }

    /// A prerequisite the runtime missed and the owner installed since is noticed without a restart: the owner's doctor
    /// run (`run_doctor`, even while a report waits to be sent) and Re-detect (`detect_tools`) make the runtime look
    /// again at once, whatever its backoff, and the agent re-probes it every RUNTIME_REPROBE by itself. 2.10.3 ran the
    /// doctors on the runtime's old report and kept `missing` until it restarted.
    #[tokio::test]
    async fn the_owners_doctor_run_redetect_and_a_timer_make_the_runtime_look_again() {
        use std::sync::atomic::Ordering::SeqCst;
        let tmp = crate::scratch("agent-look");
        let mut agent = Agent::open(Layout::new(tmp.path().join("agent")), Some("https://127.0.0.1:9")).unwrap();
        let rt = Arc::new(LookRuntime::default());
        agent.containers = Some(crate::container_runtime::Containers { cpu: rt.clone(), gpu: None });
        agent.doctor = Some(json!({"modules": {}}));                // a report not sent yet: the doctors do not run again
        agent.after_directives(&json!({"run_doctor": true})).await;
        assert_eq!(rt.retries.load(SeqCst), 1, "a doctor run makes the runtime look again");
        agent.after_directives(&json!({"detect_tools": true})).await;
        assert_eq!(rt.retries.load(SeqCst), 2, "so does Re-detect");
        agent.after_directives(&json!({})).await;
        assert_eq!(rt.retries.load(SeqCst), 2);
        let t0 = std::time::Instant::now();
        assert!(agent.reprobe_runtimes(t0));
        assert!(!agent.reprobe_runtimes(t0 + Duration::from_secs(30)));
        assert!(agent.reprobe_runtimes(t0 + crate::container_runtime::RUNTIME_REPROBE));
        assert_eq!((rt.reprobes.load(SeqCst), rt.rechecks.load(SeqCst)), (2, 0));
        // no runtime made yet: nothing to ask
        agent.containers = None;
        agent.retry_runtimes();
        assert!(agent.reprobe_runtimes(t0 + crate::container_runtime::RUNTIME_REPROBE * 2));
    }

    /// A container runtime the gate drives: its VM size from the caps it was made with, the size it runs at, and how
    /// often it was stopped (no VM).
    struct SizedRuntime {
        size: (f64, u32),
        actual: std::sync::Mutex<Option<(f64, u32)>>,
        stops: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl crate::container_runtime::ContainerRuntime for SizedRuntime {
        fn status(&self) -> Result<crate::container_runtime::RuntimeStatus, String> {
            Err("unused".into())
        }
        fn ensure_started(&self) -> Result<(), String> {
            Ok(())
        }
        fn pull(&self, _: &str, _: &str) -> Result<(), String> {
            Ok(())
        }
        fn run(&self, _: &crate::container_runtime::RunSpec, _: &std::sync::atomic::AtomicBool)
               -> Result<crate::container_runtime::RunResult, String> {
            Err("unused".into())
        }
        fn images(&self) -> Vec<String> {
            vec![]
        }
        fn reap(&self) -> Vec<String> {
            vec![]
        }
        fn remove_attempt(&self, _: i64) -> Vec<String> {
            vec![]
        }
        fn pool_tokens(&self) -> u32 {
            crate::container_runtime::tokens(self.size.0)
        }
        fn stop(&self, _: Duration) {
            self.stops.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        fn size(&self) -> Option<(f64, u32)> {
            Some(self.size)
        }
        fn actual_size(&self) -> Option<(f64, u32)> {
            *self.actual.lock().unwrap()
        }
    }

    /// An agent whose release has a module approved for containers, whose runtimes are SizedRuntimes (the caps each
    /// was made with recorded, and their stops counted).
    #[allow(clippy::type_complexity)]
    fn container_agent(tag: &str) -> (tempfile::TempDir, Agent, Arc<std::sync::Mutex<Vec<crate::container_runtime::Caps>>>,
                                      Arc<std::sync::atomic::AtomicUsize>, Arc<std::sync::Mutex<Option<(f64, u32)>>>) {
        let tmp = crate::scratch(tag);
        let mut agent = Agent::open(Layout::new(tmp.path().join("agent")), Some("https://127.0.0.1:9")).unwrap();
        agent.release = Some(crate::release::Release { id: "r1".into(), dir: tmp.path().join("rel"), tools: Value::Null,
            modules: vec![json!({"name": "scorer", "sandbox": {"containers": [{"image": "docker.io/x/y@sha256:00", "platform": "linux/arm64"}]}})] });
        agent.prerequisites = Some((std::time::Instant::now() + Duration::from_secs(3600), vec![]));   // all there
        let made = Arc::new(std::sync::Mutex::new(vec![]));
        let stops = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let actual: Arc<std::sync::Mutex<Option<(f64, u32)>>> = Arc::new(std::sync::Mutex::new(None));
        let (m, s, a) = (made.clone(), stops.clone(), actual.clone());
        agent.make_runtime = Some(Arc::new(move |caps| {
            m.lock().unwrap().push(caps);
            let (ram, logical) = crate::container_runtime::host_size();
            let rt: Arc<dyn crate::container_runtime::ContainerRuntime> = Arc::new(SizedRuntime {
                size: crate::container_runtime::vm_size(ram, logical, caps), actual: std::sync::Mutex::new(*a.lock().unwrap()), stops: s.clone() });
            Some(crate::container_runtime::Containers { cpu: rt, gpu: None })
        }));
        (tmp, agent, made, stops, actual)
    }

    /// The coordinator's directive with these policy and limits keys over the table's defaults.
    fn settings_directive(policy: Value, limits: Value, rev: i64) -> Value {
        use oarbank_protection::settings::{defaults, Section};
        let (mut p, mut l) = (defaults(Section::Policy), defaults(Section::Limits));
        for (k, v) in policy.as_object().unwrap() {
            p[k] = v.clone();
        }
        for (k, v) in limits.as_object().unwrap() {
            l[k] = v.clone();
        }
        json!({"policy": p, "limits": l, "settings_rev": rev})
    }

    /// containers = off: no runtime is made, a held one stops (its container jobs ended), the node offers no container
    /// pool and its facts say `disabled` (not missing or failed).
    #[tokio::test]
    async fn with_containers_off_no_runtime_runs_and_the_node_reports_it_disabled() {
        use std::sync::atomic::Ordering::SeqCst;
        let (_tmp, mut agent, made, stops, _) = container_agent("agent-ct-off");
        agent.after_directives(&settings_directive(json!({"containers": "always"}), json!({}), 1)).await;
        assert!(agent.container_runtime().is_some(), "always: made when the release needs containers");
        assert_eq!(made.lock().unwrap().len(), 1);
        agent.after_directives(&settings_directive(json!({"containers": "off"}), json!({}), 2)).await;
        assert_eq!(agent.gate.mode, crate::containers_gate::Mode::Off);
        agent.govern_containers().await;
        assert_eq!((stops.load(SeqCst), agent.containers.is_none()), (1, true), "the held runtime stopped");
        assert!(agent.container_runtime().is_none());
        assert_eq!(made.lock().unwrap().len(), 1, "and none is made again");
        assert!(agent.container_state(None), "the facts' report changed");
        assert_eq!(agent.containers_report["state"], "disabled");
        assert_eq!(agent.containers_report["mode"], "off");
        assert_eq!(agent.containers_report["startable"], json!({}));
        let facts = facts::collect(&agent.layout.home);
        assert_eq!((facts["containers"]["state"].as_str(), facts["containers"]["mode"].as_str()), (Some("disabled"), Some("off")));
        assert!(!agent.container_state(None), "unchanged");
        // the mode is kept for the next run: it starts no VM before the coordinator answers
        let mut again = Agent::open(Layout::new(agent.layout.home.clone()), Some("https://127.0.0.1:9")).unwrap();
        assert_eq!(again.gate.mode, crate::containers_gate::Mode::Off);
        again.make_runtime = agent.make_runtime.clone();
        again.release = agent.release.clone();
        assert!(again.container_runtime().is_none());
        // back on: the override goes, and the runtime is made again
        agent.after_directives(&settings_directive(json!({"containers": "always"}), json!({}), 3)).await;
        assert!(agent.container_runtime().is_some());
        assert!(agent.container_state(agent.containers.clone().as_ref()));
        assert_eq!(agent.containers_report["state"], "running");
        assert_ne!(facts::collect(&agent.layout.home)["containers"]["state"], "disabled");
    }

    /// Before the coordinator's first answer the agent knows its node's `containers` setting only from the mode its last
    /// run kept: with none (a new node, or one upgraded from before 2.11) it makes no runtime, nor at startup (2.11.0
    /// started the VM of a node set to `off` there, as `always`, and then could not stop it). The first answer decides:
    /// `off` makes none; `always` makes it at once, before any claim, and the next start makes it at startup.
    #[tokio::test]
    async fn no_runtime_starts_before_the_nodes_containers_setting_is_known() {
        let (_tmp, mut agent, made, _, _) = container_agent("agent-ct-unknown");
        assert!(!agent.gate.known, "no earlier run kept a mode");
        agent.reap_containers().await;                      // what the agent does at startup
        assert!(agent.container_runtime().is_none() && !agent.reaped);
        agent.govern_containers().await;
        agent.container_runtime();                          // each protection tick asks for it
        assert!(made.lock().unwrap().is_empty(), "nothing made before the coordinator answers");
        agent.after_directives(&settings_directive(json!({"containers": "off"}), json!({}), 1)).await;
        assert!(agent.gate.known);
        agent.container_runtime();                          // each protection tick asks for it
        agent.govern_containers().await;
        agent.reap_containers().await;
        assert!(made.lock().unwrap().is_empty(), "off: never made");
        // an `always` node: the runtime is made on the first answer (the next protection tick, then the reap before a claim)
        let (_tmp2, mut always, made2, _, _) = container_agent("agent-ct-unknown-always");
        always.reap_containers().await;
        assert!(made2.lock().unwrap().is_empty());
        always.after_directives(&settings_directive(json!({"containers": "always"}), json!({}), 1)).await;
        always.container_runtime();
        always.reap_containers().await;
        assert_eq!((made2.lock().unwrap().len(), always.reaped), (1, true));
        // its next run knows the mode: made at startup, without waiting for the coordinator
        let mut again = Agent::open(Layout::new(always.layout.home.clone()), Some("https://127.0.0.1:9")).unwrap();
        assert!(again.gate.known);
        (again.make_runtime, again.release) = (always.make_runtime.clone(), always.release.clone());
        again.reap_containers().await;
        assert_eq!((made2.lock().unwrap().len(), again.reaped), (2, true));
        // and an `off` node's next run makes none at startup
        let mut off = Agent::open(Layout::new(agent.layout.home.clone()), Some("https://127.0.0.1:9")).unwrap();
        (off.make_runtime, off.release) = (agent.make_runtime.clone(), agent.release.clone());
        off.reap_containers().await;
        assert!(off.container_runtime().is_none() && made.lock().unwrap().is_empty());
    }

    /// containers = on_demand: no runtime until the coordinator says container work waits (or a grant needs it); while
    /// stopped the node offers its pool as startable; it stops after the idle time without work, and starts again.
    #[tokio::test]
    #[cfg(any(target_os = "macos", windows))]
    async fn on_demand_the_runtime_starts_for_waiting_work_and_stops_when_idle() {
        use std::sync::atomic::Ordering::SeqCst;
        let (_tmp, mut agent, made, stops, _) = container_agent("agent-ct-od");
        agent.after_directives(&settings_directive(json!({"containers": "on_demand", "containers_idle_stop_s": 60}),
                                                   json!({"vm_mem_gb": 6.5}), 1)).await;
        assert!(agent.container_runtime().is_none(), "stopped until work needs it");
        agent.govern_containers().await;
        assert!(made.lock().unwrap().is_empty());
        agent.container_state(None);
        let rep = agent.containers_report.clone();
        assert_eq!((rep["state"].as_str(), rep["mode"].as_str(), rep["idle_stop_s"].as_u64()), (Some("stopped"), Some("on_demand"), Some(60)));
        let (ram, logical) = crate::container_runtime::host_size();
        let mem = crate::container_runtime::vm_size(ram, logical, crate::container_runtime::Caps { mem_gb: Some(6.5), cpus: None }).0;
        let tokens = crate::container_runtime::tokens(mem);
        assert_eq!(rep["startable"].get("containers").and_then(Value::as_u64), (tokens > 0).then_some(tokens as u64));
        assert_eq!(rep["vm"]["mem_gb"].as_f64(), Some(mem), "the size it would start at");
        assert_eq!(facts::collect(&agent.layout.home)["containers"]["state"], "stopped");
        // the coordinator's hint: container work this node could run waits
        let mut d = settings_directive(json!({"containers": "on_demand", "containers_idle_stop_s": 60}), json!({"vm_mem_gb": 6.5}), 1);
        d["containers_wanted"] = json!(true);
        agent.after_directives(&d).await;
        agent.govern_containers().await;
        assert_eq!(made.lock().unwrap().as_slice(), [crate::container_runtime::Caps { mem_gb: Some(6.5), cpus: None }],
                   "made at the owner's size");
        assert!(agent.container_state(agent.containers.clone().as_ref()), "the override is gone");
        assert_eq!(agent.containers_report["state"], "running");
        assert_eq!(agent.containers_report["startable"], json!({}));
        // the work went: after the idle time it stops, not before
        d["containers_wanted"] = json!(false);
        agent.after_directives(&d).await;
        agent.govern_containers().await;
        assert_eq!(stops.load(SeqCst), 0);
        agent.gate.backdate(Duration::from_secs(61));
        agent.govern_containers().await;
        assert_eq!((stops.load(SeqCst), agent.containers.is_none()), (1, true));
        agent.container_state(None);
        assert_eq!(agent.containers_report["state"], "stopped");
        // a failed start is not offered for a while
        agent.make_containers();
        agent.gate.observe(std::time::Instant::now(), "failed", false);
        agent.stop_containers().await;
        agent.container_state(None);
        assert_eq!((agent.containers_report["state"].as_str(), agent.containers_report["startable"].clone()), (Some("failed"), json!({})));
    }

    /// The owner's vm_mem_gb and vm_cpus size the runtime's VM (2.10.4 ignored them: a 24 GB Mac always got 8 GB); a
    /// change restarts an idle runtime at the new size, and so does a VM found running at another size, once per size.
    /// 2 GB gives no `containers` tokens: no container work there.
    #[tokio::test]
    async fn the_owners_vm_size_reaches_the_runtime_and_a_change_restarts_it_when_idle() {
        use crate::container_runtime::Caps;
        use std::sync::atomic::Ordering::SeqCst;
        let (_tmp, mut agent, made, stops, actual) = container_agent("agent-ct-size");
        agent.after_directives(&settings_directive(json!({"containers": "always"}), json!({"vm_mem_gb": 6.5, "vm_cpus": 2}), 1)).await;
        let rts = agent.container_runtime().unwrap();
        assert_eq!(made.lock().unwrap().as_slice(), [Caps { mem_gb: Some(6.5), cpus: Some(2) }]);
        agent.govern_containers().await;
        assert_eq!(stops.load(SeqCst), 0, "the size it was made at");
        agent.after_directives(&settings_directive(json!({}), json!({"vm_mem_gb": 2, "vm_cpus": 2}), 2)).await;
        agent.govern_containers().await;
        assert_eq!(stops.load(SeqCst), 1, "restarted at the new size");
        assert_eq!(made.lock().unwrap().last(), Some(&Caps { mem_gb: Some(2.0), cpus: Some(2) }));
        let rts2 = agent.containers.clone().unwrap();
        assert!(!Arc::ptr_eq(&rts.cpu, &rts2.cpu));
        assert!(container_pools(Some(&rts2)).is_empty(), "2 GB: no containers tokens");
        agent.govern_containers().await;
        assert_eq!(stops.load(SeqCst), 1, "settled");
        // a VM that runs at another size (started before the change, or by an earlier agent): restarted once
        *actual.lock().unwrap() = Some((8.0, 2));
        agent.stop_containers().await;
        agent.make_containers();
        agent.govern_containers().await;
        assert_eq!(stops.load(SeqCst), 3, "the stop above, and the restart");
        agent.govern_containers().await;
        assert_eq!(stops.load(SeqCst), 3, "not again for the same size");
    }

    /// The owner key set a directive carries pins its rescue locations; a rescue move published there is recorded as
    /// The coordinator's settings: a section is checked key by key against the generated table; a refused key keeps
    /// its last value and is reported with the revision (docs/design/settings.md), nothing falls back silently.
    #[test]
    fn settings_from_the_coordinator_are_checked_and_reported() {
        use oarbank_protection::settings::{defaults, Section};
        let tmp = crate::scratch("agent-settings");
        let home = tmp.path().join("agent");
        let mut agent = Agent::open(Layout::new(home), Some("https://127.0.0.1:9")).unwrap();
        agent.set_managed(Default::default(), None);                          // whatever this machine's own policy sets
        assert_eq!(agent.directives["policy"]["job_mem_gb"], json!(1.5));      // before the first heartbeat: the table's defaults
        let mut policy = defaults(Section::Policy);
        policy["job_mem_gb"] = json!(2.5);
        let d = agent.apply_settings(&json!({"policy": policy, "limits": defaults(Section::Limits), "settings_rev": 7}));
        assert_eq!(d["policy"]["job_mem_gb"], json!(2.5));
        assert_eq!(agent.settings_report, json!({"applied_rev": 7, "rejected": []}));
        agent.directives = d;
        let mut bad = defaults(Section::Policy);
        bad["job_mem_gb"] = json!("abc");
        let d = agent.apply_settings(&json!({"policy": bad, "limits": defaults(Section::Limits), "settings_rev": 8}));
        assert_eq!(d["policy"]["job_mem_gb"], json!(2.5));                      // the last applied value, not a default
        assert_eq!(agent.settings_report["applied_rev"], json!(8));
        assert_eq!(agent.settings_report["rejected"][0]["key"], json!("job_mem_gb"));
    }

    /// A machine's managed settings only tighten what the coordinator sends, from before the first heartbeat on, and
    /// are reported with who manages it; a key managed policy may not set is refused and reported, not applied.
    #[test]
    fn managed_settings_only_tighten_the_coordinators() {
        use oarbank_protection::settings::{defaults, Section};
        let tmp = crate::scratch("agent-managed");
        let mut agent = Agent::open(Layout::new(tmp.path().join("agent")), Some("https://127.0.0.1:9")).unwrap();
        let managed = json!({"run_on_battery": false, "jobs": 4, "job_mem_gb": 3, "os_reserve_gb": "6", "enforce": "hard"});
        agent.set_managed(managed.as_object().unwrap().clone(), Some("Example".into()));
        // before the first heartbeat: the table's defaults, tightened
        assert_eq!((&agent.directives["policy"]["os_reserve_gb"], &agent.directives["limits"]["enforce"]), (&json!(6), &json!("hard")));
        assert_eq!((&agent.directives["limits"]["jobs"], &agent.directives["policy"]["job_mem_gb"]), (&json!(4), &json!(1.5)));
        let mut policy = defaults(Section::Policy);
        policy["run_on_battery"] = json!(true);
        policy["os_reserve_gb"] = json!(10);
        let mut limits = defaults(Section::Limits);
        limits["jobs"] = json!(2);
        let d = agent.apply_settings(&json!({"policy": policy, "limits": limits, "settings_rev": 3}));
        assert_eq!(d["policy"]["run_on_battery"], json!(false));                // managed off holds
        assert_eq!(d["limits"]["jobs"], json!(2));                              // managed 4 does not loosen 2
        assert_eq!(d["policy"]["os_reserve_gb"], json!(10));
        assert_eq!(d["limits"]["enforce"], json!("hard"));
        assert_eq!(d["policy"]["job_mem_gb"], json!(1.5));                      // refused: not managed
        assert_eq!(agent.settings_report, json!({"applied_rev": 3, "rejected": [],
            "managed": [{"key": "run_on_battery", "value": false, "binding": true},
                        {"key": "os_reserve_gb", "value": 6, "binding": false},
                        {"key": "jobs", "value": 4, "binding": false},
                        {"key": "enforce", "value": "hard", "binding": true}],
            "managed_refused": [{"key": "job_mem_gb", "reason": "not a setting managed policy may set"}],
            "managed_by": "Example"}));
        agent.directives = d;
        // the managed policy goes away: the coordinator's values apply at once, and the report is as without one
        agent.set_managed(Default::default(), None);
        assert_eq!((&agent.directives["policy"]["run_on_battery"], &agent.directives["limits"]["enforce"]), (&json!(true), &json!("soft")));
        agent.apply_settings(&json!({"policy": defaults(Section::Policy), "limits": defaults(Section::Limits), "settings_rev": 4}));
        assert_eq!(agent.settings_report, json!({"applied_rev": 4, "rejected": []}));
    }

    /// The doctor report always names the node's capabilities, even before a release: the coordinator grants stages
    /// whose `requires.capabilities` only on nodes that report them.
    #[test]
    fn the_doctor_report_names_the_nodes_capabilities() {
        let tmp = crate::scratch("agent-caps");
        let home = tmp.path().to_path_buf();
        let agent = Agent::open(Layout::new(home.clone()), Some("https://127.0.0.1:9")).unwrap();
        let mut rep = json!({"modules": {}});
        agent.fold_requires(&mut rep);
        assert_eq!(rep["capabilities"], json!([]));
    }

    /// The doctor report carries the GPU probe; a module whose runner needs an API this host lacks is `undetected`
    /// (never certified here; the coordinator keeps its jobs off by GPU_API_MISSING), one that needs it in containers or
    /// names none is left to its own doctor.
    #[test]
    fn the_doctor_report_names_the_gpu_apis_and_a_module_needing_another_is_undetected() {
        let tmp = crate::scratch("agent-gpuapis");
        let home = tmp.path().to_path_buf();
        let mut agent = Agent::open(Layout::new(home.clone()), Some("https://127.0.0.1:9")).unwrap();
        let mut rep = json!({"modules": {}});
        agent.fold_gpu_apis(&mut rep);
        assert_eq!(rep["gpu_apis"], json!({"host": [], "containers": [], "evidence": {}}), "not probed yet: nothing provided");
        agent.gpu_apis = json!({"host": ["metal", "opencl"], "containers": ["vulkan"], "evidence": {"metal": "Apple M4 Max"}});
        let entry = |name: &str, gpu: Value| json!({"name": name, "runner": {"gpu": gpu}});
        agent.release = Some(crate::release::Release { id: "r1".into(), dir: home.clone(), modules: vec![
            entry("cuda", json!({"use": "shared", "apis_any": ["cuda"]})),
            entry("metal", json!({"use": "exclusive", "apis_any": ["metal", "cuda"]})),
            entry("boxed", json!({"use": "exclusive", "apis_any": ["cuda"], "in_container": true})),
            entry("cpu", json!({"use": "none", "apis_any": []}))], tools: Value::Null });
        let ok = json!({"health": "healthy", "checks": []});
        let mut rep = json!({"modules": {"cuda": ok, "metal": ok, "boxed": ok, "cpu": ok}});
        agent.fold_gpu_apis(&mut rep);
        assert_eq!(rep["gpu_apis"]["host"], json!(["metal", "opencl"]));
        assert_eq!(rep["modules"]["cuda"]["health"], "undetected");
        assert_eq!(rep["modules"]["cuda"]["checks"][0],
                   json!({"name": "gpu_apis", "ok": false, "detail": "needs one of cuda on the host; this node provides metal, opencl"}));
        for m in ["metal", "boxed", "cpu"] {
            assert_eq!(rep["modules"][m], ok, "{m}");
        }
    }

    /// the pending move (and survives a restart in agent.json).
    #[tokio::test]
    async fn a_rescue_move_at_a_pinned_rescue_location_becomes_the_pending_move() {
        let tmp = crate::scratch("agent-rescue");
        let home = tmp.path().to_path_buf();
        let (a, b, owner) = (key(1), key(2), key(3));
        let base = serve(vec![("/fleet_a.json", 200, "", rescue_file(&a.1, &b, &owner.0, 2, "https://b:7443").to_string())]).await;
        let mut agent = Agent::open(Layout::new(home.clone()), Some("https://127.0.0.1:9")).unwrap();
        let t = &mut agent.cfg.coordinator_trust;
        (t.cik, t.fleet_id, t.max_epoch) = (Some(a.1.clone()), Some("fleet_a".into()), 1);
        agent.rescue_check(true).await;
        assert!(agent.cfg.coordinator_trust.pending_move.is_none(), "no owner keys pinned: no rescue");

        let set = serde_json::to_string(&json!({"type": "oarbank.owner-anchors/v1", "fleet_id": "fleet_a", "version": 1,
            "threshold": 1, "keys": [owner.1], "rescue": [format!("{base}/fleet_a.json")], "signed_at": 1})).unwrap();
        let sig = B64.encode(owner.0.sign(set.as_bytes()).to_bytes());
        agent.observe_moves(&json!({"owner_anchors": {"statement": set, "signatures": [{"key": owner.1, "sig": sig}]}}));
        assert_eq!(agent.cfg.coordinator_trust.owner_rescue, [format!("{base}/fleet_a.json")]);
        agent.rescue_check(true).await;
        let pending = crate::moves::Statement::parse(agent.cfg.coordinator_trust.pending_move.as_ref().expect("recorded")).unwrap();
        assert_eq!((pending.epoch, pending.to_cik.as_str(), pending.rescue), (2, b.1.as_str(), true));
        assert_eq!(agent.move_state["state"], "pending");
        let saved = Config::load(&agent.layout.config()).unwrap().unwrap();
        assert!(saved.coordinator_trust.pending_move.is_some() && saved.coordinator_trust.owner_rescue.len() == 1);
    }

    /// D72: an accepted statement declaring pools is handed to the root job only in signing mode, exactly as received;
    /// without signing the facts say why (macOS only: elsewhere host sessions are not built).
    #[cfg(target_os = "macos")]
    #[test]
    fn an_accepted_statement_with_pools_is_handed_to_root_only_when_signed() {
        use base64::Engine;
        use ed25519_dalek::Signer;
        let b64 = base64::engine::general_purpose::STANDARD;
        let tmp = crate::scratch("agent-hs-pools");
        let home = tmp.path().to_path_buf();
        let mut agent = Agent::open(Layout::new(home.clone()), Some("https://127.0.0.1:9")).unwrap();
        agent.session_hub = true;
        agent.node_id = Some("n1".into());
        agent.facts = json!({});
        let owner = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
        let stmt = |seq: i64| json!({"type": crate::folders::STATEMENT_TYPE, "node_id": "n1", "seq": seq, "folders": {},
                                     "host_session_pools": {"ci": {"slots": 1, "modules": null, "home_max_gb": null}}}).to_string();
        let req = crate::hostsession::request_path(&home);
        // no signing mode: applied (as today), not handed to root, reported
        agent.observe_statement(&json!({"statement": stmt(1), "signature": null}));
        assert_eq!(agent.folders.seq, 1);
        assert!(!req.exists());
        agent.host_sessions(&mut Default::default());
        assert!(agent.facts["host_session"]["declared"]["error"].as_str().unwrap().starts_with("HOST_SESSION_POOLS_UNSIGNED: "));
        // signing mode: the next signed statement is written as received
        agent.signing.pinned_key = Some(b64.encode(owner.verifying_key().to_bytes()));
        let s2 = stmt(2);
        let sig = b64.encode(owner.sign(s2.as_bytes()).to_bytes());
        agent.observe_statement(&json!({"statement": s2, "signature": sig}));
        assert_eq!(agent.folders.seq, 2);
        let v: Value = serde_json::from_slice(&std::fs::read(&req).unwrap()).unwrap();
        assert_eq!(v, json!({"format": 1, "statement": s2, "signature": sig}));
        agent.host_sessions(&mut Default::default());
        assert!(!agent.facts["host_session"]["declared"]["error"].as_str().unwrap_or("").starts_with("HOST_SESSION_POOLS_"));
        // the managed policy keeps pools local: reported, the request is left alone
        agent.managed.insert("host_session_pools".into(), json!("local"));
        agent.host_sessions(&mut Default::default());
        assert!(agent.facts["host_session"]["declared"]["error"].as_str().unwrap().starts_with("HOST_SESSION_POOLS_FORBIDDEN: "));
        // the owner's setting keeps this node's pools local (no managed policy): withheld the same way
        agent.managed.clear();
        agent.host_sessions(&mut Default::default());
        assert!(!agent.facts["host_session"]["declared"]["error"].as_str().unwrap_or("").starts_with("HOST_SESSION_POOLS_"));
        agent.directives["policy"]["host_session_pools"] = json!("local");
        agent.host_sessions(&mut Default::default());
        assert!(agent.facts["host_session"]["declared"]["error"].as_str().unwrap().starts_with("HOST_SESSION_POOLS_FORBIDDEN: "));
        let s3 = stmt(3);
        let sig3 = b64.encode(owner.sign(s3.as_bytes()).to_bytes());
        agent.observe_statement(&json!({"statement": s3, "signature": sig3}));
        assert_eq!(agent.folders.seq, 3);
        let v: Value = serde_json::from_slice(&std::fs::read(&req).unwrap()).unwrap();
        assert_eq!(v["signature"], json!(sig), "a statement accepted while pools are local is not handed to root");
        // a restart keeps the raw statement, so the request can be synced again
        assert_eq!(crate::folders::Folders::load(&home.join("state/folders.json")).signature.as_deref(), Some(sig3.as_str()));
    }
}
