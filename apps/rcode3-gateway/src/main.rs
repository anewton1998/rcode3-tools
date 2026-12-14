/// Mount base shared by the RDAP Explorer and the PSL Extractor's inline
/// RDAP links, so the two can never drift apart.
const RDAP_EXPLORER_BASE: &str = "/rdap-explorer";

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

    // The PSL Extractor, the ASN-IP Mapper, and the rdap-explorer's eTLD+1
    // suggestion all resolve against Postgres; the rest of the gateway does
    // not need it. The routers are always mounted so the app-switcher links
    // resolve — without a usable DATABASE_URL the psl-explorer and the
    // asn-ip-mapper report "not configured" and the rdap-explorer simply
    // offers no suggestions.
    let db_url = std::env::var("DATABASE_URL").unwrap_or_default();
    let shared_db = if db_url.trim().is_empty() {
        tracing::warn!(
            "DATABASE_URL unset: psl-explorer and asn-ip-mapper report 'not configured', rdap eTLD+1 suggestions disabled"
        );
        None
    } else {
        let config = db::DbConfig {
            url: db_url,
            ..db::DbConfig::default()
        };
        match db::Db::connect(&config).await {
            Ok(database) => {
                tracing::info!(
                    "connected to Postgres (psl-explorer + asn-ip-mapper + rdap eTLD+1 suggestions)"
                );
                Some(database)
            }
            Err(e) => {
                tracing::warn!(%e, "DATABASE_URL set but unreachable: psl-explorer and asn-ip-mapper report 'not configured', rdap eTLD+1 suggestions disabled");
                None
            }
        }
    };

    // Awaited before binding so the rdap-explorer IANA warm-up completes
    // before the gateway starts answering requests.
    let rdap = rdap_explorer::router(RDAP_EXPLORER_BASE, shared_db.clone()).await;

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
        ))
        .merge(geofeeds::router(
            "/geofeeds",
            shared_db,
            RDAP_EXPLORER_BASE,
            export_dir,
        ));

    let listener = tokio::net::TcpListener::bind((host.as_str(), port))
        .await
        .unwrap();
    tracing::info!(
        %host,
        port,
        "listening (home at /, rdap-explorer at /rdap-explorer, dns-explorer at /dns-explorer, psl-explorer at /psl-explorer, asn-ip-mapper at /asn-ip-mapper and geofeeds at /geofeeds when configured)"
    );
    axum::serve(listener, app).await.unwrap();
}
