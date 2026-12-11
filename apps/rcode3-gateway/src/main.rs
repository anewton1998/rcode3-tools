#[tokio::main]
async fn main() {
    dotenvy::dotenv().ok();

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let host = std::env::var("HOST").unwrap_or_else(|_| "127.0.0.1".to_string());
    let port: u16 = match std::env::var("PORT") {
        Ok(value) => value.parse().expect("PORT must be a valid port number"),
        Err(_) => 8080,
    };

    // Awaited before binding so the rdap-explorer IANA warm-up completes
    // before the gateway starts answering requests.
    let rdap = rdap_explorer::router("/rdap-explorer").await;

    // The PSL Extractor resolves against Postgres; the rest of the gateway does
    // not need it. The router is always mounted so the app-switcher link
    // resolves — without a usable DATABASE_URL it renders a "not configured"
    // page instead of a 404.
    let db_url = std::env::var("DATABASE_URL").unwrap_or_default();
    let psl_db = if db_url.trim().is_empty() {
        tracing::warn!("DATABASE_URL unset: psl-explorer will report 'not configured'");
        None
    } else {
        let config = db::DbConfig {
            url: db_url,
            ..db::DbConfig::default()
        };
        match db::Db::connect(&config).await {
            Ok(database) => {
                tracing::info!("psl-explorer connected to Postgres");
                Some(database)
            }
            Err(e) => {
                tracing::warn!(%e, "DATABASE_URL set but unreachable: psl-explorer will report 'not configured'");
                None
            }
        }
    };

    let app = rcode3_tools::router("/")
        .merge(rdap)
        .merge(dns_explorer::router("/dns-explorer"))
        .merge(psl_explorer::router("/psl-explorer", psl_db));

    let listener = tokio::net::TcpListener::bind((host.as_str(), port))
        .await
        .unwrap();
    tracing::info!(
        %host,
        port,
        "listening (home at /, rdap-explorer at /rdap-explorer, dns-explorer at /dns-explorer, psl-explorer at /psl-explorer when configured)"
    );
    axum::serve(listener, app).await.unwrap();
}
