use std::net::SocketAddr;

/// Mount base shared by the RDAP Explorer and the PSL Extractor's inline
/// RDAP links, so the two can never drift apart.
const RDAP_EXPLORER_BASE: &str = "/rdap-explorer";

/// Mount base shared by the my-ip app and the "your address" help links the
/// IP-facing apps render, so they can never drift apart.
const MY_IP_BASE: &str = "/my-ip";

/// Mount base shared by the Geofeeds app and the inline `GEO` links the
/// IP-facing apps render, so they can never drift apart.
const GEOFEEDS_BASE: &str = "/geofeeds";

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

    // The gateway mounts the DB-backed apps (psl-explorer, asn-ip-mapper,
    // geofeeds) and the rdap-explorer's eTLD+1 suggestion, so it refuses
    // to start without a reachable database rather than serving a
    // half-configured site.
    let db_url = match db::database_url_from_env() {
        Ok(url) => url,
        Err(e) => {
            eprintln!("rcode3-gateway: {e}");
            std::process::exit(1);
        }
    };
    let config = db::DbConfig {
        url: db_url,
        ..db::DbConfig::default()
    };
    let shared_db = match db::Db::connect(&config).await {
        Ok(database) => {
            tracing::info!(
                "connected to Postgres (psl-explorer + asn-ip-mapper + geofeeds + rdap eTLD+1 suggestions)"
            );
            Some(database)
        }
        Err(e) => {
            eprintln!("rcode3-gateway: {e}");
            std::process::exit(1);
        }
    };

    // Awaited before binding so the rdap-explorer IANA warm-up completes
    // before the gateway starts answering requests.
    let rdap = rdap_explorer::router(RDAP_EXPLORER_BASE, shared_db.clone(), MY_IP_BASE).await;

    // Directory holding the daily geofeed-export CSVs (shared volume in
    // the deploy). Unset → the geofeeds /files route answers 404.
    let export_dir = std::env::var("GEOFEED_EXPORT_DIR")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .map(std::path::PathBuf::from);

    let app = rcode3_tools::router("/")
        .merge(rdap)
        .merge(dns_explorer::router("/dns-explorer"))
        .merge(psl_explorer::router(
            "/psl-explorer",
            shared_db.clone(),
            RDAP_EXPLORER_BASE,
        ))
        .merge(asn_ip_mapper::router(
            "/asn-ip-mapper",
            shared_db.clone(),
            RDAP_EXPLORER_BASE,
            MY_IP_BASE,
            GEOFEEDS_BASE,
        ))
        .merge(geofeeds::router(
            GEOFEEDS_BASE,
            shared_db,
            RDAP_EXPLORER_BASE,
            MY_IP_BASE,
            export_dir,
        ))
        .merge(my_ip::router(MY_IP_BASE));

    let listener = tokio::net::TcpListener::bind((host.as_str(), port))
        .await
        .unwrap();
    tracing::info!(
        %host,
        port,
        "listening (home at /, rdap-explorer at /rdap-explorer, dns-explorer at /dns-explorer, psl-explorer at /psl-explorer, asn-ip-mapper at /asn-ip-mapper, geofeeds at /geofeeds and my-ip at /my-ip)"
    );

    // Connect info backs my-ip's socket fallback for requests that arrive
    // without an `X-Forwarded-For` header.
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await
    .unwrap();
}
