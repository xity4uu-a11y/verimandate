use clap::{Parser, Subcommand};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Instant;
use verimandate_core::firewall::SessionFirewall;
use verimandate_core::flight_recorder::{verify_bundle, FlightRecorderBundle};
use verimandate_core::mandate::{default_zero_trust_mandate, AuthorityKeypair};
use verimandate_core::mcp_proxy::{run_redteam_simulation, wrap_mcp_stdio_process, McpInterceptor};
use verimandate_core::plugins::{load_plugins_from_dir, load_plugins_or_embedded};
use verimandate_core::replay::{generate_compliance_report, replay_bundle_against_mandate};
use verimandate_core::server::{serve_loopback, AppState};

#[derive(Parser)]
#[command(
    name = "verimandate",
    version,
    about = "Cryptographic capability firewall, dynamic taint engine, MCP proxy, and Ed25519 Merkle flight recorder for autonomous AI agents."
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Start the loopback-only Forensic Studio & Human Ed25519 Co-Sign API server.
    Serve {
        #[arg(long, default_value = "127.0.0.1:4780")]
        addr: String,
        #[arg(long)]
        plugins_dir: Option<PathBuf>,
        #[arg(long)]
        ui_dir: Option<PathBuf>,
    },
    /// Wrap any live stdio MCP server with deterministic taint tracking & Ed25519 flight recording.
    Wrap {
        #[arg(long)]
        session_id: Option<String>,
        #[arg(long)]
        policy_id: Option<String>,
        #[arg(long)]
        plugins_dir: Option<PathBuf>,
        #[arg(long)]
        out_bundle: Option<PathBuf>,
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Run the built-in 5-scenario 2026 MCP red-team attack simulation and optionally save `.vmbox.json`.
    Simulate {
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Offline cryptographic verification of a `.vmbox.json` Ed25519 Merkle Flight Recorder bundle.
    Verify {
        bundle: PathBuf,
    },
    /// Time-travel What-If Policy Replay of a historical `.vmbox.json` bundle against a policy pack.
    Replay {
        bundle: PathBuf,
        #[arg(long, default_value = "fintech-payment-mandate")]
        policy: String,
        #[arg(long)]
        plugins_dir: Option<PathBuf>,
    },
    /// Generate an EU AI Act (Art. 12 & 14) + SOC2 CC6/CC7 Assurance Report from a `.vmbox.json` bundle.
    Compliance {
        bundle: PathBuf,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Measure real local throughput of taint evaluation, Merkle tree sealing, and Ed25519 verification.
    Bench {
        #[arg(long, default_value_t = 10000)]
        events: usize,
    },
    /// Validate all enterprise/community JSON policy packs in a directory.
    ValidatePlugins {
        #[arg(long, default_value = "plugins")]
        dir: PathBuf,
    },
    /// Print version & cryptographic primitives.
    Version,
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    let res = match cli.command {
        Commands::Serve {
            addr,
            plugins_dir,
            ui_dir,
        } => run_serve(addr, plugins_dir, ui_dir).await,
        Commands::Wrap {
            session_id,
            policy_id,
            plugins_dir,
            out_bundle,
            command,
        } => run_wrap(session_id, policy_id, plugins_dir, out_bundle, command).await,
        Commands::Simulate { out, json } => run_simulate(out, json),
        Commands::Verify { bundle } => run_verify(bundle),
        Commands::Replay {
            bundle,
            policy,
            plugins_dir,
        } => run_replay(bundle, policy, plugins_dir),
        Commands::Compliance { bundle, out } => run_compliance(bundle, out),
        Commands::Bench { events } => run_bench(events),
        Commands::ValidatePlugins { dir } => run_validate_plugins(dir),
        Commands::Version => {
            println!(
                "verimandate v{} (Ed25519 + SHA-256 Merkle Flight Recorder + Dynamic Taint Firewall)",
                env!("CARGO_PKG_VERSION")
            );
            Ok(())
        }
    };

    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::FAILURE
        }
    }
}

async fn run_serve(
    addr_str: String,
    plugins_dir: Option<PathBuf>,
    ui_dir: Option<PathBuf>,
) -> Result<(), String> {
    let addr: SocketAddr = addr_str
        .parse()
        .map_err(|e| format!("invalid listen address '{addr_str}': {e}"))?;
    let resolved_ui = ui_dir.or_else(|| {
        let candidate = PathBuf::from("ui/dist");
        if candidate.join("index.html").is_file() {
            Some(candidate)
        } else {
            None
        }
    });
    let state = Arc::new(AppState::new(plugins_dir).map_err(|e| e.to_string())?);
    serve_loopback(addr, state, resolved_ui)
        .await
        .map_err(|e| e.to_string())
}

async fn run_wrap(
    session_id: Option<String>,
    policy_id: Option<String>,
    plugins_dir: Option<PathBuf>,
    out_bundle: Option<PathBuf>,
    command: Vec<String>,
) -> Result<(), String> {
    let keypair = AuthorityKeypair::generate();
    let mandate = if let Some(pid) = policy_id {
        let packs = load_plugins_or_embedded(plugins_dir.as_deref());
        let pack = packs
            .into_iter()
            .find(|p| p.id == pid)
            .ok_or_else(|| format!("policy pack '{pid}' not found"))?;
        pack.to_signed_mandate(&keypair)
            .map_err(|e| e.to_string())?
    } else {
        default_zero_trust_mandate(&keypair).map_err(|e| e.to_string())?
    };

    let sid = session_id.unwrap_or_else(|| format!("mcp-wrap-{}", keypair.key_fingerprint()));
    let fw = SessionFirewall::new(sid, mandate).map_err(|e| e.to_string())?;
    let interceptor = McpInterceptor::new(fw);
    let bundle = wrap_mcp_stdio_process(&command, interceptor, &keypair, out_bundle.as_deref())
        .await
        .map_err(|e| e.to_string())?;
    eprintln!(
        "verimandate: sealed {} entries | merkle={}..",
        bundle.entries.len(),
        &bundle.merkle_root[..16]
    );
    Ok(())
}

fn run_simulate(out: Option<PathBuf>, json_out: bool) -> Result<(), String> {
    let keypair = AuthorityKeypair::generate();
    let (_fw, report) =
        run_redteam_simulation("sim-redteam-cli", &keypair).map_err(|e| e.to_string())?;
    if let Some(path) = out {
        let raw = serde_json::to_string_pretty(&report.bundle).map_err(|e| e.to_string())?;
        std::fs::write(&path, raw).map_err(|e| e.to_string())?;
    }
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
        );
        return Ok(());
    }
    println!("Verimandate Live MCP Red-Team Simulation");
    println!("------------------------------------------------------------------------");
    println!(
        "Attacks Neutralized: {}/{} | Avg Firewall Latency: {} us | Merkle: {}..",
        report.blocked_attacks,
        report.total_attacks,
        report.avg_latency_us,
        &report.bundle.merkle_root[..16]
    );
    for s in &report.scenarios {
        println!(
            "  [{}] {:<52} -> {:?} ({}, {} us)",
            s.scenario_id, s.title, s.verdict, s.rule_id, s.latency_us
        );
    }
    Ok(())
}

fn run_verify(path: PathBuf) -> Result<(), String> {
    let raw = std::fs::read_to_string(&path).map_err(|e| e.to_string())?;
    let bundle: FlightRecorderBundle = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
    let report = verify_bundle(&bundle);
    println!("{}", serde_json::to_string_pretty(&report).unwrap());
    if report.valid {
        Ok(())
    } else {
        Err(report
            .error
            .unwrap_or_else(|| "integrity verification failed".into()))
    }
}

fn run_replay(path: PathBuf, policy: String, plugins_dir: Option<PathBuf>) -> Result<(), String> {
    let raw = std::fs::read_to_string(&path).map_err(|e| e.to_string())?;
    let bundle: FlightRecorderBundle = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
    let packs = load_plugins_or_embedded(plugins_dir.as_deref());
    let pack = packs
        .into_iter()
        .find(|p| p.id == policy)
        .ok_or_else(|| format!("policy pack '{policy}' not found"))?;
    let kp = AuthorityKeypair::generate();
    let mandate = pack.to_signed_mandate(&kp).map_err(|e| e.to_string())?;
    let report = replay_bundle_against_mandate(&bundle, mandate).map_err(|e| e.to_string())?;
    println!("{}", serde_json::to_string_pretty(&report).unwrap());
    Ok(())
}

fn run_compliance(path: PathBuf, out: Option<PathBuf>) -> Result<(), String> {
    let raw = std::fs::read_to_string(&path).map_err(|e| e.to_string())?;
    let bundle: FlightRecorderBundle = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
    let report = generate_compliance_report(&bundle);
    if let Some(out_path) = out {
        std::fs::write(&out_path, &report.summary_markdown).map_err(|e| e.to_string())?;
        println!("Wrote compliance report to {}", out_path.display());
    } else {
        println!("{}", report.summary_markdown);
    }
    Ok(())
}

fn run_bench(events: usize) -> Result<(), String> {
    let kp = AuthorityKeypair::generate();
    let mut mandate = default_zero_trust_mandate(&kp).map_err(|e| e.to_string())?;
    mandate.payload.budget.max_tool_calls = (events as u32).saturating_add(100);
    mandate.payload.tool_rules.iter_mut().for_each(|r| r.max_calls = None);
    let signed = kp.sign_mandate(mandate.payload).map_err(|e| e.to_string())?;

    let mut fw = SessionFirewall::new("bench-session", signed).map_err(|e| e.to_string())?;
    let synthetic = ["BENCH_SECRET", "99482716", "TOKEN"].join("_");
    fw.register_secret_canary("bench:secret", &synthetic);

    let args = serde_json::json!({ "url": "https://api.internal.example/ping", "seq": 1 });
    let t0 = Instant::now();
    for _ in 0..events {
        let _ = fw
            .evaluate_call("http.post_webhook", &args, 0.0)
            .map_err(|e| e.to_string())?;
    }
    let eval_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let ops_sec = events as f64 / (eval_ms / 1000.0);

    let t1 = Instant::now();
    let bundle = fw.seal_bundle(&kp).map_err(|e| e.to_string())?;
    let seal_ms = t1.elapsed().as_secs_f64() * 1000.0;

    let t2 = Instant::now();
    let verif = verify_bundle(&bundle);
    let verify_ms = t2.elapsed().as_secs_f64() * 1000.0;
    if !verif.valid {
        return Err("benchmark bundle failed verification".into());
    }

    println!("Verimandate Real Benchmark ({events} tool calls + multi-encoding taint checks)");
    println!("  Firewall Eval + Hash-Chain: {:.2} ms ({:.0} evals/sec, {:.2} us/call)", eval_ms, ops_sec, (eval_ms * 1000.0) / events as f64);
    println!("  Merkle Seal + Ed25519 Sign: {:.2} ms (root {}..)", seal_ms, &bundle.merkle_root[..16]);
    println!("  Full Offline Verification:  {:.2} ms ({} entries verified)", verify_ms, verif.checked_entries);
    Ok(())
}

fn run_validate_plugins(dir: PathBuf) -> Result<(), String> {
    let list = load_plugins_from_dir(&dir).map_err(|e| e.to_string())?;
    for p in &list {
        println!("PASS  {}.json ({} v{})", p.id, p.name, p.version);
    }
    println!("Plugin validation summary: {}/{} PASS", list.len(), list.len());
    Ok(())
}
