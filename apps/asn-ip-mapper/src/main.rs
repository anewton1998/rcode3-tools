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
    // Where the Geofeeds app is mounted, for the inline "GEO" links.
    let geofeeds_base = std::env::var("GEOFEEDS_BASE").unwrap_or_else(|_| "/geofeeds".to_string());

    // The mapper's whole job is the delegation-table query, so it fails without
    // a connection string rather than silently answering nothing.
    let url = match db::database_url_from_env() {
        Ok(url) => url,
        Err(e) => {
            eprintln!(
                "asn-ip-mapper: {e} — the ASN-IP Mapper resolves against \
                 nro_ip_networks / nro_asn_allocations"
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
            eprintln!("asn-ip-mapper: failed to connect to the database: {e}");
            std::process::exit(1);
        }
    };

    let app = asn_ip_mapper::router(&base, Some(db), &rdap_base, &my_ip_base, &geofeeds_base);

    let listener = tokio::net::TcpListener::bind((host.as_str(), port))
        .await
        .unwrap();
    tracing::info!(%host, port, %base, "listening");
    axum::serve(listener, app).await.unwrap();
}
