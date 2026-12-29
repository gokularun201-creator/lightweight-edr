use async_trait::async_trait;
use edr_core::event::{Event, Sensor, SensorStats};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use tokio::sync::{mpsc, watch};

/// Windows ETW-based telemetry sensor (`ferrisetw`) capturing process, network, file, and registry events.
pub struct WindowsEtwSensor {
    session_name: String,
    captured: Arc<AtomicU64>,
    dropped: Arc<AtomicU64>,
    active: Arc<AtomicBool>,
}

impl Default for WindowsEtwSensor {
    fn default() -> Self {
        Self::new("LightweightEdrEtwSession")
    }
}

impl WindowsEtwSensor {
    pub fn new(session_name: impl Into<String>) -> Self {
        Self {
            session_name: session_name.into(),
            captured: Arc::new(AtomicU64::new(0)),
            dropped: Arc::new(AtomicU64::new(0)),
            active: Arc::new(AtomicBool::new(false)),
        }
    }
}

#[async_trait]
impl Sensor for WindowsEtwSensor {
    async fn run(&self, tx: mpsc::Sender<Event>, mut shutdown: watch::Receiver<bool>) -> anyhow::Result<()> {
        #[cfg(target_os = "windows")]
        {
            platform::run_etw(
                &self.session_name,
                tx,
                &mut shutdown,
                Arc::clone(&self.captured),
                Arc::clone(&self.dropped),
                Arc::clone(&self.active),
            )
            .await
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = tx;
            let _ = shutdown.changed().await;
            Ok(())
        }
    }

    fn stats(&self) -> SensorStats {
        SensorStats {
            events_captured: self.captured.load(Ordering::Relaxed),
            events_dropped: self.dropped.load(Ordering::Relaxed),
            sensor_name: format!("windows-etw({})", self.session_name),
            active: self.active.load(Ordering::Relaxed),
        }
    }

    fn reset_stats(&self) {
        self.captured.store(0, Ordering::Relaxed);
        self.dropped.store(0, Ordering::Relaxed);
    }
}

#[cfg(target_os = "windows")]
mod platform {
    use edr_core::event::{
        Event, EventKind, FileOperation, Platform, ProcessKey, RegistryOperation,
    };
    use ferrisetw::parser::Parser;
    use ferrisetw::provider::Provider;
    use ferrisetw::schema_locator::SchemaLocator;
    use ferrisetw::trace::UserTrace;
    use ferrisetw::EventRecord;
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::Arc;
    use std::time::{SystemTime, UNIX_EPOCH};
    use tokio::sync::{mpsc, watch};
    use tracing::{info, warn};

    const KERNEL_PROCESS_GUID: &str = "22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716";
    const KERNEL_NETWORK_GUID: &str = "7DD42A49-5329-4832-8DFD-43D979153A88";
    const KERNEL_FILE_GUID: &str = "EDD08927-9CC4-4E65-B970-C2560FB5C289";
    const KERNEL_REGISTRY_GUID: &str = "70EB4F03-C1DE-4F73-A051-33D13D5413BD";

    fn now_ms() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    }

    fn basename(path: &str) -> String {
        Path::new(path)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(path)
            .to_string()
    }

    fn emit(
        tx: &mpsc::Sender<Event>,
        captured: &AtomicU64,
        dropped: &AtomicU64,
        event: Event,
    ) {
        if tx.try_send(event).is_ok() {
            captured.fetch_add(1, Ordering::Relaxed);
        } else {
            dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub async fn run_etw(
        session_name: &str,
        tx: mpsc::Sender<Event>,
        shutdown: &mut watch::Receiver<bool>,
        captured: Arc<AtomicU64>,
        dropped: Arc<AtomicU64>,
        active: Arc<AtomicBool>,
    ) -> anyhow::Result<()> {
        let tx_proc = tx.clone();
        let cap_proc = Arc::clone(&captured);
        let drp_proc = Arc::clone(&dropped);

        let process_provider = Provider::by_guid(KERNEL_PROCESS_GUID)
            .add_callback(move |record: &EventRecord, schema_locator: &SchemaLocator| {
                if let Ok(schema) = schema_locator.event_schema(record) {
                    let parser = Parser::create(record, &schema);
                    let pid = record.process_id();
                    match record.event_id() {
                        // ProcessStart
                        1 => {
                            let child_pid: u32 = parser.try_parse("ProcessID").unwrap_or(pid);
                            let ppid: u32 = parser.try_parse("ParentProcessID").unwrap_or(0);
                            let image: String = parser.try_parse("ImageName").unwrap_or_default();
                            let cmdline: String = parser
                                .try_parse("CommandLine")
                                .unwrap_or_else(|_| image.clone());
                            let name = basename(&image);
                            let ev = Event::new(
                                Platform::Windows,
                                ProcessKey::new(child_pid, now_ms()),
                                name,
                                EventKind::ProcessStart {
                                    ppid,
                                    parent_start_time_ms: 0,
                                    image,
                                    cmdline,
                                    user: String::new(),
                                    sha256: None,
                                },
                            );
                            emit(&tx_proc, &cap_proc, &drp_proc, ev);
                        }
                        // ProcessStop
                        2 => {
                            let exit_code: i32 = parser.try_parse("ExitCode").unwrap_or(0);
                            let image: String = parser.try_parse("ImageName").unwrap_or_default();
                            let ev = Event::new(
                                Platform::Windows,
                                ProcessKey::new(pid, 0),
                                basename(&image),
                                EventKind::ProcessExit { exit_code },
                            );
                            emit(&tx_proc, &cap_proc, &drp_proc, ev);
                        }
                        _ => {}
                    }
                }
            })
            .build();

        let tx_net = tx.clone();
        let cap_net = Arc::clone(&captured);
        let drp_net = Arc::clone(&dropped);

        let network_provider = Provider::by_guid(KERNEL_NETWORK_GUID)
            .add_callback(move |record: &EventRecord, schema_locator: &SchemaLocator| {
                if let Ok(schema) = schema_locator.event_schema(record) {
                    let parser = Parser::create(record, &schema);
                    let pid: u32 = parser
                        .try_parse("PID")
                        .unwrap_or_else(|_| record.process_id());
                    let dst_port: u16 = parser.try_parse("dport").unwrap_or(0);
                    let src_port: u16 = parser.try_parse("sport").unwrap_or(0);
                    if dst_port > 0 {
                        let ev = Event::new(
                            Platform::Windows,
                            ProcessKey::new(pid, 0),
                            format!("pid-{pid}"),
                            EventKind::NetConnect {
                                protocol: "TCP".to_string(),
                                src_ip: "0.0.0.0".to_string(),
                                src_port,
                                dst_ip: "0.0.0.0".to_string(),
                                dst_port,
                            },
                        );
                        emit(&tx_net, &cap_net, &drp_net, ev);
                    }
                }
            })
            .build();

        let tx_file = tx.clone();
        let cap_file = Arc::clone(&captured);
        let drp_file = Arc::clone(&dropped);

        let file_provider = Provider::by_guid(KERNEL_FILE_GUID)
            .add_callback(move |record: &EventRecord, schema_locator: &SchemaLocator| {
                if let Ok(schema) = schema_locator.event_schema(record) {
                    let parser = Parser::create(record, &schema);
                    let pid = record.process_id();
                    if let Ok(path) = parser.try_parse::<String>("FileName") {
                        let op = match record.event_id() {
                            12 => FileOperation::Create,
                            15 => FileOperation::Write,
                            26 => FileOperation::Delete,
                            27 => FileOperation::Rename,
                            _ => return,
                        };
                        let ev = Event::new(
                            Platform::Windows,
                            ProcessKey::new(pid, 0),
                            format!("pid-{pid}"),
                            EventKind::FileOp {
                                op,
                                path,
                                new_path: None,
                            },
                        );
                        emit(&tx_file, &cap_file, &drp_file, ev);
                    }
                }
            })
            .build();

        let tx_fallback = tx.clone();
        let tx_reg = tx;
        let cap_reg = Arc::clone(&captured);
        let drp_reg = Arc::clone(&dropped);

        let registry_provider = Provider::by_guid(KERNEL_REGISTRY_GUID)
            .add_callback(move |record: &EventRecord, schema_locator: &SchemaLocator| {
                if let Ok(schema) = schema_locator.event_schema(record) {
                    let parser = Parser::create(record, &schema);
                    let pid = record.process_id();
                    if let Ok(key_path) = parser.try_parse::<String>("KeyName") {
                        let op = match record.event_id() {
                            1 => RegistryOperation::CreateKey,
                            5 => RegistryOperation::SetValue,
                            6 => RegistryOperation::DeleteValue,
                            _ => return,
                        };
                        let value_name = parser.try_parse::<String>("ValueName").ok();
                        let ev = Event::new(
                            Platform::Windows,
                            ProcessKey::new(pid, 0),
                            format!("pid-{pid}"),
                            EventKind::RegistryOp {
                                op,
                                key_path,
                                value_name,
                                value_data: None,
                            },
                        );
                        emit(&tx_reg, &cap_reg, &drp_reg, ev);
                    }
                }
            })
            .build();

        let trace_res = UserTrace::new()
            .named(session_name.to_string())
            .enable(process_provider)
            .enable(network_provider)
            .enable(file_provider)
            .enable(registry_provider)
            .start_and_process();

        match trace_res {
            Ok(trace) => {
                info!("Windows ETW session '{session_name}' started");
                active.store(true, Ordering::Relaxed);
                let _ = shutdown.changed().await;
                active.store(false, Ordering::Relaxed);
                let _ = trace.stop();
            }
            Err(e) => {
                warn!("ETW session requires Administrator privileges ({e:?}); starting user-mode process telemetry fallback");
                active.store(true, Ordering::Relaxed);
                run_usermode_fallback(tx_fallback, shutdown, captured, dropped).await;
                active.store(false, Ordering::Relaxed);
            }
        }
        Ok(())
    }

    async fn run_usermode_fallback(
        tx: mpsc::Sender<Event>,
        shutdown: &mut watch::Receiver<bool>,
        captured: Arc<AtomicU64>,
        dropped: Arc<AtomicU64>,
    ) {
        use std::collections::HashMap;
        use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System};

        let mut sys = System::new();
        let refresh_kind = ProcessRefreshKind::everything();
        sys.refresh_processes_specifics(ProcessesToUpdate::All, true, refresh_kind);
        let mut known: HashMap<u32, (u64, String)> = sys
            .processes()
            .iter()
            .map(|(pid, p)| {
                (
                    pid.as_u32(),
                    (p.start_time(), p.name().to_string_lossy().to_string()),
                )
            })
            .collect();

        let mut interval = tokio::time::interval(std::time::Duration::from_millis(100));
        loop {
            tokio::select! {
                _ = shutdown.changed() => break,
                _ = interval.tick() => {
                    sys.refresh_processes_specifics(ProcessesToUpdate::All, true, refresh_kind);
                    let mut current = HashMap::new();
                    for (pid, proc_) in sys.processes() {
                        let pid_u = pid.as_u32();
                        let start_s = proc_.start_time();
                        let name = proc_.name().to_string_lossy().to_string();
                        let is_new = match known.get(&pid_u) {
                            Some((prev_start, _)) => *prev_start != start_s,
                            None => true,
                        };
                        if is_new {
                            let ppid = proc_.parent().map(|p| p.as_u32()).unwrap_or(0);
                            let image = proc_.exe().map(|p| p.to_string_lossy().to_string()).unwrap_or_else(|| name.clone());
                            let cmdline = proc_.cmd().iter().map(|s| s.to_string_lossy()).collect::<Vec<_>>().join(" ");
                            let cmdline = if cmdline.is_empty() { image.clone() } else { cmdline };
                            let ev = Event::new(
                                Platform::Windows,
                                ProcessKey::new(pid_u, start_s.saturating_mul(1000)),
                                name.clone(),
                                EventKind::ProcessStart {
                                    ppid,
                                    parent_start_time_ms: 0,
                                    image,
                                    cmdline,
                                    user: String::new(),
                                    sha256: None,
                                },
                            );
                            emit(&tx, &captured, &dropped, ev);
                        }
                        current.insert(pid_u, (start_s, name));
                    }
                    for (old_pid, (old_start, old_name)) in &known {
                        if !current.contains_key(old_pid) {
                            let ev = Event::new(
                                Platform::Windows,
                                ProcessKey::new(*old_pid, old_start.saturating_mul(1000)),
                                old_name.clone(),
                                EventKind::ProcessExit { exit_code: 0 },
                            );
                            emit(&tx, &captured, &dropped, ev);
                        }
                    }
                    known = current;
                }
            }
        }
    }
}
