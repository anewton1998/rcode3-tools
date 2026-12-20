use db::{Db, DbConfig};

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
        Err(_) => 3000,
    };
    let base = std::env::var("BASE_PATH").unwrap_or_else(|_| "/".to_string());
    // Where the RDAP Explorer is mounted, for the inline "( RDAP )" links.
    let rdap_base =
        std::env::var("RDAP_EXPLORER_BASE").unwrap_or_else(|_| "/rdap-explorer".to_string());
    // Where the my-ip app is mounted, for the "your address" help link.
    let my_ip_base = std::env::var("MY_IP_BASE").unwrap_or_else(|_| "/my-ip".to_string());

    // The app's whole job is the geofeed-table query, so it fails without a
    // connection string rather than silently answering nothing.
    let url = match db::database_url_from_env() {
        Ok(url) => url,
        Err(e) => {
            eprintln!(
                "geofeeds: {e} — the Geofeeds app resolves against \
                 geofeed_entries / geofeed_errors / rdap_errors / rdap_results"
            );
            std::process::exit(1);
        }
    };
    let config = DbConfig {
        url,
        ..DbConfig::default()
    };
    let db = match Db::connect(&config).await {
        Ok(db) => db,
        Err(e) => {
            eprintln!("geofeeds: failed to connect to the database: {e}");
            std::process::exit(1);
        }
    };

    // Directory holding the daily geofeed-export CSVs (shared volume in the
    // deploy). Unset → the /files route answers 404.
    let export_dir = std::env::var("GEOFEED_EXPORT_DIR")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .map(std::path::PathBuf::from);

    let app = geofeeds::router(&base, Some(db), &rdap_base, &my_ip_base, export_dir);

    let listener = tokio::net::TcpListener::bind((host.as_str(), port))
        .await
        .unwrap();
    tracing::info!(%host, port, %base, "listening");
    axum::serve(listener, app).await.unwrap();
}
