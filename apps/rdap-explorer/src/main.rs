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

    // The eTLD+1 suggestion resolves against Postgres; the rest of the
    // explorer does not need it. A missing or unreachable DATABASE_URL simply
    // disables suggestions rather than failing startup.
    let db_url = std::env::var("DATABASE_URL").unwrap_or_default();
    let db = if db_url.trim().is_empty() {
        tracing::info!("DATABASE_URL unset: eTLD+1 suggestions disabled");
        None
    } else {
        let config = db::DbConfig {
            url: db_url,
            ..db::DbConfig::default()
        };
        match db::Db::connect(&config).await {
            Ok(database) => Some(database),
            Err(e) => {
                tracing::warn!(%e, "DATABASE_URL set but unreachable: eTLD+1 suggestions disabled");
                None
            }
        }
    };

    // Where the my-ip app is mounted, for the "your address" help link.
    let my_ip_base = std::env::var("MY_IP_BASE").unwrap_or_else(|_| "/my-ip".to_string());

    let app = rdap_explorer::router(&base, db, &my_ip_base).await;

    let listener = tokio::net::TcpListener::bind((host.as_str(), port))
        .await
        .unwrap();
    tracing::info!(%host, port, %base, "listening");
    axum::serve(listener, app).await.unwrap();
}
