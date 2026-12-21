use tracing::Level;
use tracing_subscriber::filter::LevelFilter;

/// Logger configuration mirroring the Go application's options.
#[derive(Debug, Clone)]
pub struct LoggerConfig {
    pub level: String,
    /// `json`, `text`, `pretty` or `charm`.
    pub format: String,
    /// `stdout` or `stderr`.
    pub output: String,
    pub no_color: bool,
}

impl Default for LoggerConfig {
    fn default() -> Self {
        Self {
            level: "info".into(),
            format: "charm".into(),
            output: "stdout".into(),
            no_color: false,
        }
    }
}

#[must_use]
pub fn parse_level(level: &str) -> Level {
    match level.trim().to_ascii_lowercase().as_str() {
        "debug" => Level::DEBUG,
        "warn" | "warning" => Level::WARN,
        "error" => Level::ERROR,
        _ => Level::INFO,
    }
}

/// Installs the process-wide structured logger once.
pub fn init_logging(cfg: &LoggerConfig) {
    let filter = LevelFilter::from_level(parse_level(&cfg.level));
    let use_json = cfg.format == "json";
    let to_stderr = cfg.output == "stderr";
    if use_json {
        let builder = tracing_subscriber::fmt()
            .with_max_level(filter)
            .with_ansi(!cfg.no_color)
            .with_target(false)
            .json();
        if to_stderr {
            let _ = builder.with_writer(std::io::stderr).try_init();
        } else {
            let _ = builder.with_writer(std::io::stdout).try_init();
        }
    } else {
        let builder = tracing_subscriber::fmt()
            .with_max_level(filter)
            .with_ansi(!cfg.no_color)
            .with_target(false)
            .compact();
        if to_stderr {
            let _ = builder.with_writer(std::io::stderr).try_init();
        } else {
            let _ = builder.with_writer(std::io::stdout).try_init();
        }
    }
}
