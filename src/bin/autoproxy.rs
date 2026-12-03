use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, bail};
use autoproxy::{
    admin,
    config::{ConfigFile, StaticConfig},
    dns::run_dns_server,
    migrate,
    proxy::{run_http_proxy, run_socks5_proxy},
    runtime::AppState,
    store::Store,
    telemetry::Telemetry,
};
use clap::{Parser, Subcommand};
use futures::TryFutureExt;
use log::info;
use shadow_rs::shadow;

shadow!(build);

#[derive(Parser)]
struct Args {
    #[arg(long, action = clap::ArgAction::SetTrue, help = "Print version information")]
    version: bool,
    #[arg(
        long,
        global = true,
        value_name = "FILE",
        help = "Path to the TOML config file"
    )]
    config: Option<PathBuf>,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Import the v1 TOML and text files into SQLite.
    Migrate {
        /// Replace an existing database.
        #[arg(long)]
        force: bool,
    },
    /// Validate the static TOML and the SQLite database without starting.
    Check,
    /// Write a compact, consistent SQLite backup.
    Backup {
        /// Destination database file. Defaults to a timestamped file in CWD.
        #[arg(long, value_name = "FILE")]
        output: Option<PathBuf>,
    },
}

fn init_log(config: &StaticConfig) {
    #[cfg(target_os = "macos")]
    if let Some(ref macos_logging) = config.macos_logging
        && macos_logging.enable
    {
        oslog::OsLogger::new(&macos_logging.subsystem)
            .level_filter(log::LevelFilter::Info)
            .category_level_filter("", log::LevelFilter::Info)
            .init()
            .unwrap();
        return;
    }

    env_logger::builder()
        .format_timestamp(None)
        .filter_level(log::LevelFilter::Info)
        .parse_default_env()
        .init();
}

fn version() -> String {
    let dirty = if build::GIT_CLEAN { "" } else { "*" };
    let build_time = build::BUILD_TIME.get(..19).unwrap_or(build::BUILD_TIME);
    format!(
        "{} {} ({}{} {})",
        build::PROJECT_NAME,
        build::PKG_VERSION,
        build::SHORT_COMMIT,
        dirty,
        build_time
    )
}

#[tokio::main]
async fn main() {
    let args = Args::parse();
    if args.version {
        println!("{}", version());
        return;
    }

    let Some(config_path) = args.config else {
        eprintln!("--config is required");
        std::process::exit(2);
    };

    match args.command {
        Some(Command::Migrate { force }) => {
            match migrate::run(&config_path, force) {
                Ok(summary) => {
                    println!(
                        "migrated {} rules, {} domain sets ({} entries), {} hosts, {} MMDB sets",
                        summary.rules,
                        summary.domain_sets,
                        summary.domain_entries,
                        summary.hosts,
                        summary.mmdb_sets
                    );
                    println!("database: {}", summary.db_path.display());
                    println!("toml backup: {}", summary.backup_path.display());
                }
                Err(error) => {
                    eprintln!("migration failed: {error:#}");
                    std::process::exit(1);
                }
            }
            return;
        }
        Some(Command::Check) => {
            match migrate::check(&config_path) {
                Ok(summary) => {
                    println!(
                        "config ok: revision {}, {} rules, {} domain sets, {} hosts, {} MMDB sets",
                        summary.revision,
                        summary.rules,
                        summary.domain_sets,
                        summary.hosts,
                        summary.mmdb_sets
                    );
                }
                Err(error) => {
                    eprintln!("check failed: {error:#}");
                    std::process::exit(1);
                }
            }
            return;
        }
        Some(Command::Backup { output }) => {
            match backup_config(&config_path, output) {
                Ok(summary) => {
                    println!("backup database: {}", summary.output.display());
                    println!("static config: {}", summary.config.display());
                    println!("MMDB directory: {}", summary.mmdb.display());
                    println!(
                        "copy the static config and MMDB directory together with the database"
                    );
                }
                Err(error) => {
                    eprintln!("backup failed: {error:#}");
                    std::process::exit(1);
                }
            }
            return;
        }
        None => {}
    }

    if let Err(error) = run(config_path).await {
        eprintln!("autoproxy: {error:#}");
        std::process::exit(1);
    }
}

struct BackupSummary {
    output: PathBuf,
    config: PathBuf,
    mmdb: PathBuf,
}

fn backup_config(config_path: &Path, output: Option<PathBuf>) -> anyhow::Result<BackupSummary> {
    let config_file = ConfigFile::load(config_path)?;
    let data_dir = config_file.data_dir();
    let db_path = data_dir.join("autoproxy.db");
    if !db_path.is_file() {
        bail!(
            "database {} not found; start the service or run `autoproxy migrate` first",
            db_path.display()
        );
    }
    let output = output.unwrap_or_else(|| {
        let millis = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis();
        PathBuf::from(format!("autoproxy-backup-{millis}.db"))
    });
    let store =
        Store::open(&db_path).with_context(|| format!("open database {}", db_path.display()))?;
    store
        .backup_to(&output)
        .with_context(|| format!("backup to {}", output.display()))?;
    Ok(BackupSummary {
        output,
        config: config_path.to_path_buf(),
        mmdb: data_dir.join("mmdb"),
    })
}

async fn run(config_path: PathBuf) -> anyhow::Result<()> {
    let config_file = ConfigFile::load(&config_path)?;

    if !config_file.legacy_keys.is_empty() {
        bail!(
            "{} still contains legacy dynamic keys: {}; run `autoproxy migrate` first",
            config_file.path.display(),
            config_file.legacy_keys.join(", ")
        );
    }

    init_log(&config_file.config);

    let data_dir = config_file.data_dir();
    let db_path = data_dir.join("autoproxy.db");
    let store =
        Store::open(&db_path).with_context(|| format!("open database {}", db_path.display()))?;

    let otel = config_file.config.otel.clone();
    let listen_http = config_file.config.listen.http.clone();
    let listen_socks5 = config_file.config.listen.socks5.clone();

    let state = Arc::new(AppState::new(config_file.config, store, data_dir)?);

    let _telemetry = Telemetry::init(&otel, &version())?;

    for group in state.proxies.iter() {
        info!(
            "proxy group {}: http {}, socks5 {}",
            group.name, group.http, group.socks5
        );
    }
    info!(
        "default proxy group: {}",
        state.proxies.default_group().name
    );
    info!("dynamic config revision: {}", state.revision());

    let http = run_http_proxy(&listen_http, state.clone()).map_err(anyhow::Error::from);
    let socks5 = run_socks5_proxy(&listen_socks5, state.clone()).map_err(anyhow::Error::from);
    let dns = run_dns_server(state.clone());
    let admin = admin::run(state, version(), config_path);

    futures::try_join!(http, socks5, dns, admin)?;
    Ok(())
}
