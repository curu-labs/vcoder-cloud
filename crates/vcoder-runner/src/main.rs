use clap::Parser;
use std::path::PathBuf;
use std::thread;
use std::time::Duration;
use vcoder_protocol::RunnerMode;
use vcoder_runner::{RunnerConfig, RunnerEngine};

#[derive(Debug, Parser)]
#[command(name = "vcoder-runner", about = "VCoder homogeneous local/VM execution daemon")]
struct Cli {
    /// Control plane WebSocket URL (e.g. ws://127.0.0.1:8787/ws/runner)
    #[arg(long)]
    connect: String,

    /// Unique runner identifier
    #[arg(long, default_value = "runner-local-default")]
    runner_id: String,

    /// Confined workspace root directory
    #[arg(long, default_value = ".")]
    workspace: PathBuf,

    /// Runner deployment mode (`desktop` or `vm`)
    #[arg(long, default_value = "desktop")]
    mode: String,

    /// Optional authentication bearer token
    #[arg(long)]
    token: Option<String>,

    /// Exit immediately when the first WebSocket session closes (useful for ephemeral VMs/tests)
    #[arg(long, default_value_t = false)]
    once: bool,
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let engine = RunnerEngine::new(&cli.workspace)?;
    let mode = if cli.mode.eq_ignore_ascii_case("vm") {
        RunnerMode::CloudVm
    } else {
        RunnerMode::DesktopLocal
    };
    let cfg = RunnerConfig {
        runner_id: cli.runner_id,
        mode,
        workspace_root: cli.workspace,
        auth_token: cli.token,
    };

    let mut backoff_ms = 250u64;
    loop {
        match engine.serve_websocket_session(&cli.connect, &cfg) {
            Ok(()) => {
                if cli.once {
                    return Ok(());
                }
                backoff_ms = 250;
            }
            Err(err) => {
                if cli.once {
                    return Err(err);
                }
                eprintln!("[vcoder-runner] connection interrupted: {err}; retrying in {backoff_ms}ms");
            }
        }
        thread::sleep(Duration::from_millis(backoff_ms));
        backoff_ms = (backoff_ms * 2).min(5_000);
    }
}
