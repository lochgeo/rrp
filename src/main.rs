mod app;
mod auth;
mod config;
mod golog;
mod jwks;
mod locks;
mod metrics;
mod netclient;
mod proxy;
mod timeutil;
mod verified_cache;

use app::App;
use config::{load, parse_log_level, Config};
use golog::{LogVal, Logger};
use http::{Method, Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use netclient::{box_body, BoxBody};
use serde_json::json;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

const VERSION: &str = match option_env!("RRP_VERSION") {
    Some(v) => v,
    None => "dev",
};
const COMMIT: &str = match option_env!("RRP_COMMIT") {
    Some(v) => v,
    None => "unknown",
};
const BUILD_DATE: &str = match option_env!("RRP_BUILD_DATE") {
    Some(v) => v,
    None => "unknown",
};

const USAGE: &str =
    "Usage: rrp --config <path> [--check-config | --check-config-deep]\n       rrp --version\n";

#[derive(Default)]
struct Cli {
    config: String,
    check_config: bool,
    check_config_deep: bool,
    version: bool,
    help: bool,
}

enum CliOutcome {
    Run(Cli),
    Exit(i32),
}

fn parse_cli() -> CliOutcome {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut cli = Cli::default();
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if !arg.starts_with('-') || arg == "-" {
            break;
        }
        // Split --flag=value form.
        let (name, inline_val): (&str, Option<String>) = match arg.find('=') {
            Some(eq) if arg.starts_with('-') => (&arg[..eq], Some(arg[eq + 1..].to_string())),
            _ => (arg.as_str(), None),
        };
        let flag = name.trim_start_matches('-');
        match flag {
            "config" => {
                if let Some(v) = inline_val {
                    cli.config = v;
                } else if i + 1 < args.len() {
                    i += 1;
                    cli.config = args[i].clone();
                } else {
                    eprintln!("flag needs an argument: -config\n{USAGE}");
                    return CliOutcome::Exit(2);
                }
            }
            "check-config" | "check-config-deep" | "version" | "help" | "h" => {
                let value = match &inline_val {
                    None => true,
                    Some(v) => match config::parse_go_bool(v) {
                        Ok(b) => b,
                        Err(e) => {
                            eprintln!("{e}\n{USAGE}");
                            return CliOutcome::Exit(2);
                        }
                    },
                };
                match flag {
                    "check-config" => cli.check_config = value,
                    "check-config-deep" => cli.check_config_deep = value,
                    "version" => cli.version = value,
                    _ => cli.help = value,
                }
            }
            _ => {
                eprintln!("flag provided but not defined: -{flag}\n{USAGE}");
                return CliOutcome::Exit(2);
            }
        }
        i += 1;
    }
    CliOutcome::Run(cli)
}

fn main() {
    let cli = match parse_cli() {
        CliOutcome::Exit(code) => std::process::exit(code),
        CliOutcome::Run(c) => c,
    };
    if cli.help {
        eprint!("{USAGE}");
        return;
    }
    if cli.version {
        println!("rrp {VERSION} (commit {COMMIT}, built {BUILD_DATE})");
        return;
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("build tokio runtime");
    let result = runtime.block_on(run(cli));
    if let Err(e) = result {
        eprintln!("rrp: {e}");
        std::process::exit(1);
    }
}

async fn run(cli: Cli) -> Result<(), String> {
    if cli.config.is_empty() {
        return Err("--config is required".to_string());
    }
    if cli.check_config && cli.check_config_deep {
        return Err("use either --check-config or --check-config-deep, not both".to_string());
    }
    let cfg = load(&cli.config)?;
    if cli.check_config {
        println!("configuration OK: {}", cli.config);
        return Ok(());
    }
    if cli.check_config_deep {
        return deep_check_cli(&cli.config, &cfg).await;
    }

    let level = parse_log_level(&cfg.logging.level).map_err(|e| format!("logging.level: {e}"))?;
    let logger = Arc::new(Logger::new(level));
    let metrics = metrics::Metrics::new(VERSION);
    let app = App::new_with_config(
        cfg.clone(),
        &cli.config,
        VERSION,
        COMMIT,
        BUILD_DATE,
        logger.clone(),
        metrics.clone(),
    )
    .await?;

    // Bind listeners in proxy, metrics, admin order (matching gorp error paths).
    let proxy_listener = parse_listen(&cfg.server.listen)
        .await
        .map_err(|e| format!("listen {}: {e}", cfg.server.listen))?;
    let metrics_listener = match parse_listen(&cfg.metrics.listen).await {
        Ok(l) => l,
        Err(e) => return Err(format!("listen {}: {e}", cfg.metrics.listen)),
    };
    let admin_listener = if !cfg.admin.listen.is_empty() {
        match parse_listen(&cfg.admin.listen).await {
            Ok(l) => Some(l),
            Err(e) => return Err(format!("listen admin {}: {e}", cfg.admin.listen)),
        }
    } else if cfg.admin.pprof_enabled {
        return Err("admin.pprof_enabled requires admin.listen".to_string());
    } else {
        None
    };

    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let (err_tx, mut err_rx) = tokio::sync::mpsc::channel::<String>(3);

    let proxy_addr = proxy_listener.local_addr().unwrap();
    logger.info(
        "rrp listening",
        &[
            ("server", LogVal::from("proxy")),
            ("addr", LogVal::from(proxy_addr.to_string())),
            ("version", LogVal::from(VERSION)),
        ],
    );
    let metrics_addr = metrics_listener.local_addr().unwrap();
    logger.info(
        "rrp listening",
        &[
            ("server", LogVal::from("metrics")),
            ("addr", LogVal::from(metrics_addr.to_string())),
            ("version", LogVal::from(VERSION)),
        ],
    );
    if let Some(l) = &admin_listener {
        logger.info(
            "rrp listening",
            &[
                ("server", LogVal::from("admin")),
                ("addr", LogVal::from(l.local_addr().unwrap().to_string())),
                ("version", LogVal::from(VERSION)),
            ],
        );
    }

    let mut server_tasks: Vec<tokio::task::JoinHandle<()>> = Vec::new();
    server_tasks.push(tokio::spawn(serve_listener(
        ListenerKind::Proxy,
        proxy_listener,
        app.clone(),
        shutdown_rx.clone(),
        err_tx.clone(),
    )));
    server_tasks.push(tokio::spawn(serve_listener(
        ListenerKind::Metrics,
        metrics_listener,
        app.clone(),
        shutdown_rx.clone(),
        err_tx.clone(),
    )));
    if let Some(l) = admin_listener {
        server_tasks.push(tokio::spawn(serve_listener(
            ListenerKind::Admin,
            l,
            app.clone(),
            shutdown_rx.clone(),
            err_tx.clone(),
        )));
    }

    // Background config watcher and SIGHUP reload.
    let (bg_tx, bg_rx) = tokio::sync::watch::channel(false);
    tokio::spawn(app.clone().watch_config(bg_rx));
    #[cfg(unix)]
    {
        let mut hup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
            .expect("install SIGHUP handler");
        let app_hup = app.clone();
        let mut bg_hup = bg_tx.subscribe();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = bg_hup.changed() => return,
                    _ = hup.recv() => {
                        app_hup.reload_and_log("sighup").await;
                    }
                }
            }
        });
    }

    let mut shutdown_err: Option<String> = None;
    tokio::select! {
        _ = shutdown_signal() => {
            logger.info("shutdown signal received; draining", &[]);
        }
        maybe_err = err_rx.recv() => {
            if let Some(e) = maybe_err {
                logger.error("server failed", &[("error", LogVal::from(e.clone()))]);
                shutdown_err = Some(e);
            }
        }
    }

    app.begin_drain();
    // Drain timing is reloadable: read it from the active state now.
    let (drain_delay, drain_delay_label) = {
        let st = app.state();
        (
            st.config.server.drain_delay.to_duration(),
            st.config.server.drain_delay.go_string(),
        )
    };
    if !drain_delay.is_zero() && shutdown_err.is_none() {
        logger.info(
            "waiting for readiness drain",
            &[("drain_delay", LogVal::from(drain_delay_label))],
        );
        tokio::select! {
            _ = tokio::time::sleep(drain_delay) => {}
            maybe_err = err_rx.recv() => {
                if let Some(e) = maybe_err {
                    shutdown_err = Some(e);
                }
            }
        }
    }
    let _ = bg_tx.send(true);

    let shutdown_timeout = {
        let st = app.state();
        if st.config.server.shutdown_timeout.nanos() <= 0 {
            Duration::from_secs(10)
        } else {
            st.config.server.shutdown_timeout.to_duration()
        }
    };
    let _ = shutdown_tx.send(true);
    let _ = tokio::time::timeout(shutdown_timeout, async {
        for t in server_tasks {
            let _ = t.await;
        }
    })
    .await;
    logger.info("rrp stopped", &[]);
    match shutdown_err {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

#[cfg(unix)]
async fn shutdown_signal() {
    use tokio::signal::unix::{signal, SignalKind};
    let mut term = signal(SignalKind::terminate()).expect("SIGTERM handler");
    let mut int = signal(SignalKind::interrupt()).expect("SIGINT handler");
    tokio::select! {
        _ = term.recv() => {}
        _ = int.recv() => {}
    }
}

#[cfg(not(unix))]
async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
}

async fn parse_listen(listen: &str) -> Result<tokio::net::TcpListener, String> {
    let (host, port) = config::split_host_port(listen)?;
    let lookup_addr = if host.is_empty() {
        format!("[::]:{port}")
    } else if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let mut addrs = tokio::net::lookup_host(&lookup_addr)
        .await
        .map_err(|e| e.to_string())?;
    let addr = addrs
        .next()
        .ok_or_else(|| "no addresses resolved".to_string())?;
    tokio::net::TcpListener::bind(addr)
        .await
        .map_err(|e| e.to_string())
}

async fn deep_check_cli(config_path: &str, cfg: &Config) -> Result<(), String> {
    let metrics = metrics::Metrics::new(VERSION);
    let logger = Arc::new(Logger::discard());
    let (result, err) = app::deep_check(cfg, metrics, logger).await;
    for ic in &result.issuers {
        if ic.ok {
            let mut line = format!(
                "issuer {}: OK ({} usable key(s) of {}",
                ic.issuer, ic.usable_key_count, ic.key_count
            );
            if !ic.usable_kids.is_empty() {
                line.push_str(&format!(": {}", ic.usable_kids.join(", ")));
            }
            line.push(')');
            println!("{line}");
        } else {
            println!("issuer {}: FAILED: {}", ic.issuer, ic.error);
        }
    }
    if let Some(e) = err {
        return Err(e);
    }
    println!("deep configuration OK: {config_path}");
    Ok(())
}

#[derive(Clone, Copy, PartialEq)]
enum ListenerKind {
    Proxy,
    Metrics,
    Admin,
}

impl ListenerKind {
    fn name(&self) -> &'static str {
        match self {
            ListenerKind::Proxy => "proxy",
            ListenerKind::Metrics => "metrics",
            ListenerKind::Admin => "admin",
        }
    }
}

fn json_response(status: StatusCode, value: serde_json::Value) -> Response<BoxBody> {
    let mut bytes = serde_json::to_vec(&value).unwrap();
    bytes.push(b'\n');
    Response::builder()
        .status(status)
        .header(http::header::CONTENT_TYPE, "application/json")
        .body(box_body(Full::new(bytes.into())))
        .unwrap()
}

fn text_response(status: StatusCode, body: &str) -> Response<BoxBody> {
    Response::builder()
        .status(status)
        .header(http::header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(box_body(Full::new(body.to_string().into())))
        .unwrap()
}

fn health_response(app: &App, live: bool, method: &Method) -> Response<BoxBody> {
    if *method != Method::GET && *method != Method::HEAD {
        let mut resp = json_response(
            StatusCode::METHOD_NOT_ALLOWED,
            json!({"error": "method_not_allowed"}),
        );
        resp.headers_mut().insert(
            http::header::ALLOW,
            http::header::HeaderValue::from_static("GET, HEAD"),
        );
        return resp;
    }
    if live {
        json_response(StatusCode::OK, json!({"status": "ok"}))
    } else {
        let (code, reason) = app.ready();
        if code == 200 {
            json_response(StatusCode::OK, json!({"status": "ready"}))
        } else {
            json_response(
                StatusCode::from_u16(code).unwrap_or(StatusCode::SERVICE_UNAVAILABLE),
                json!({"status": "not_ready", "reason": reason}),
            )
        }
    }
}

fn method_not_allowed() -> Response<BoxBody> {
    let mut resp = json_response(
        StatusCode::METHOD_NOT_ALLOWED,
        json!({"error": "method_not_allowed"}),
    );
    resp.headers_mut().insert(
        http::header::ALLOW,
        http::header::HeaderValue::from_static("GET, HEAD"),
    );
    resp
}

async fn serve_listener(
    kind: ListenerKind,
    listener: tokio::net::TcpListener,
    app: Arc<App>,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
    err_tx: tokio::sync::mpsc::Sender<String>,
) {
    let mut connections = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            biased;
            _ = shutdown_rx.changed() => {
                break;
            }
            // Reap completed connection tasks continuously: without this,
            // JoinSet retains every finished task's result for the life of
            // the listener, and panicked tasks would be silently dropped.
            joined = connections.join_next(), if !connections.is_empty() => {
                if let Some(Err(e)) = joined {
                    app.warn_connection_error(
                        kind.name(),
                        &format!("connection task failed: {e}"),
                    );
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((socket, peer)) => {
                        // Go's net package enables TCP_NODELAY by default;
                        // without it small proxied writes can stall on
                        // Nagle/delayed-ACK.
                        let _ = socket.set_nodelay(true);
                        // Listener-level settings are re-read per connection
                        // so hot reloads apply to new connections.
                        let state = app.state();
                        let http2_enabled = state.config.server.http2_enabled;
                        let max_buf = max_buf_size(&state.config);
                        let header_timeout = header_read_timeout(&state.config);
                        drop(state);
                        let app_c = app.clone();
                        connections.spawn(async move {
                            let app_svc = app_c.clone();
                            let service = service_fn(move |req: Request<Incoming>| {
                                let app_s = app_svc.clone();
                                async move {
                                    Ok::<Response<BoxBody>, std::convert::Infallible>(
                                        handle_request(kind, req, peer, app_s).await,
                                    )
                                }
                            });
                            let io = TokioIo::new(socket);
                            let err: Option<String> = if kind == ListenerKind::Proxy
                                && http2_enabled
                            {
                                let mut builder = hyper_util::server::conn::auto::Builder::new(
                                    TokioExecutor::new(),
                                );
                                builder
                                    .http1()
                                    .keep_alive(true)
                                    .timer(TokioTimer::default())
                                    .max_buf_size(max_buf)
                                    .header_read_timeout(header_timeout)
                                    .max_headers(1000);
                                builder
                                    .http2()
                                    .timer(TokioTimer::default())
                                    .max_concurrent_streams(100);
                                builder
                                    .serve_connection_with_upgrades(io, service)
                                    .await
                                    .err()
                                    .map(|e| e.to_string())
                            } else {
                                // h2c prior knowledge is gated by
                                // server.http2_enabled on the proxy listener
                                // (the metrics/admin listeners stay
                                // HTTP/1.1), but hyper-util's upgradeable
                                // auto connection always sniffs the h2
                                // preface, so use hyper's http1 builder
                                // directly here.
                                let mut builder = hyper::server::conn::http1::Builder::new();
                                builder
                                    .keep_alive(true)
                                    .timer(TokioTimer::default())
                                    .max_buf_size(max_buf)
                                    .header_read_timeout(header_timeout)
                                    .max_headers(1000);
                                builder
                                    .serve_connection(io, service)
                                    .with_upgrades()
                                    .await
                                    .err()
                                    .map(|e| e.to_string())
                            };
                            if let Some(e) = err {
                                app_c.warn_connection_error(kind.name(), &e);
                            }
                        });
                    }
                    Err(e) => {
                        let _ = err_tx.send(format!("{} server: {e}", kind.name())).await;
                        break;
                    }
                }
            }
        }
    }
    // Stop accepting new connections before draining; holding the listener
    // open would let the kernel queue connections that are never served.
    drop(listener);
    let shutdown_timeout = {
        let st = app.state();
        if st.config.server.shutdown_timeout.nanos() <= 0 {
            Duration::from_secs(10)
        } else {
            st.config.server.shutdown_timeout.to_duration()
        }
    };
    // Gracefully drain existing connections under the shutdown timeout.
    let drain = async { while connections.join_next().await.is_some() {} };
    if tokio::time::timeout(shutdown_timeout, drain).await.is_err() {
        connections.abort_all();
        while connections.join_next().await.is_some() {}
    }
}

fn max_buf_size(cfg: &Config) -> usize {
    if cfg.server.max_header_bytes > 0 {
        cfg.server.max_header_bytes as usize
    } else {
        1 << 20
    }
}

fn header_read_timeout(cfg: &Config) -> Option<Duration> {
    if cfg.server.read_header_timeout.nanos() > 0 {
        Some(cfg.server.read_header_timeout.to_duration())
    } else {
        None
    }
}

async fn handle_request(
    kind: ListenerKind,
    req: Request<Incoming>,
    peer: SocketAddr,
    app: Arc<App>,
) -> Response<BoxBody> {
    let path = req.uri().path().to_string();
    let method = req.method().clone();
    match kind {
        ListenerKind::Proxy => {
            if path == "/health/live" {
                return health_response(&app, true, &method);
            }
            if path == "/health/ready" {
                return health_response(&app, false, &method);
            }
            let state = app.state();
            let outcome = state
                .proxy
                .handle(
                    req,
                    Some(peer),
                    state.config.server.read_timeout,
                    state.config.server.write_timeout,
                )
                .await;
            if let Some((client_on, upstream_on)) = outcome.upgrade {
                tokio::spawn(async move {
                    if let (Ok(a), Ok(b)) = (client_on.await, upstream_on.await) {
                        let mut a = TokioIo::new(a);
                        let mut b = TokioIo::new(b);
                        let _ = tokio::io::copy_bidirectional(&mut a, &mut b).await;
                    }
                });
            }
            outcome.response
        }
        ListenerKind::Metrics => {
            if path == "/health/live" {
                return health_response(&app, true, &method);
            }
            if path == "/health/ready" {
                return health_response(&app, false, &method);
            }
            if path == "/metrics" {
                app.observe_jwks_metrics();
                let body = app.render_metrics();
                return Response::builder()
                    .status(StatusCode::OK)
                    .header(
                        http::header::CONTENT_TYPE,
                        "text/plain; version=0.0.4; charset=utf-8",
                    )
                    .body(box_body(Full::new(body.into())))
                    .unwrap();
            }
            text_response(StatusCode::NOT_FOUND, "404 page not found\n")
        }
        ListenerKind::Admin => {
            if path == "/health/live" {
                return health_response(&app, true, &method);
            }
            if path == "/health/ready" {
                return health_response(&app, false, &method);
            }
            if path == "/admin/status" {
                if method != Method::GET && method != Method::HEAD {
                    return method_not_allowed();
                }
                return json_response(StatusCode::OK, app.admin_status());
            }
            if path == "/admin/jwks" {
                if method != Method::GET && method != Method::HEAD {
                    return method_not_allowed();
                }
                return json_response(StatusCode::OK, app.admin_jwks());
            }
            if path.starts_with("/debug/pprof") {
                let state = app.state();
                if state.config.admin.pprof_enabled {
                    let is_loopback = match peer.ip() {
                        std::net::IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                            Some(v4) => v4.is_loopback(),
                            None => v6.is_loopback(),
                        },
                        other => other.is_loopback(),
                    };
                    if !is_loopback {
                        return json_response(
                            StatusCode::FORBIDDEN,
                            json!({"error": "forbidden", "reason": "loopback_only"}),
                        );
                    }
                    // rrp does not implement Go-style pprof profiles; the
                    // endpoints exist only when enabled (see README).
                    return json_response(StatusCode::NOT_FOUND, json!({"error": "not_found"}));
                }
                return text_response(StatusCode::NOT_FOUND, "404 page not found\n");
            }
            text_response(StatusCode::NOT_FOUND, "404 page not found\n")
        }
    }
}
