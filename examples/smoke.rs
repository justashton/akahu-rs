//! Lists accounts and the last 30 days of transactions.
//!
//! ```sh
//! AKAHU_APP_TOKEN=app_token_... AKAHU_USER_TOKEN=user_token_... cargo run --example smoke
//! ```

use akahu::chrono::{Duration, Utc};
use akahu::futures_util::TryStreamExt;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let app_token = std::env::var("AKAHU_APP_TOKEN").map_err(|_| "set AKAHU_APP_TOKEN")?;
    let user_token = std::env::var("AKAHU_USER_TOKEN").map_err(|_| "set AKAHU_USER_TOKEN")?;

    let akahu = akahu::Client::builder(app_token)
        .user_token(user_token)
        .build()?;

    println!("== accounts");
    for a in akahu.accounts().list().await? {
        let bal = a.balance.as_ref();
        println!(
            "{:<28} {:<12} {:<10} {:>12} {}",
            a.id,
            a.kind.as_str(),
            a.connection.name,
            bal.map(|b| b.current.to_string()).unwrap_or_default(),
            bal.and_then(|b| b.currency.clone()).unwrap_or_default(),
        );
    }

    let end = Utc::now();
    let start = end - Duration::days(30);
    println!(
        "\n== transactions {} .. {}",
        start.date_naive(),
        end.date_naive()
    );
    let mut stream = std::pin::pin!(akahu.transactions().list(start, end));
    let mut count = 0usize;
    let mut net_cents = 0i64;
    while let Some(t) = stream.try_next().await? {
        count += 1;
        net_cents += t.amount_cents().unwrap_or(0);
        println!(
            "{} {:>10} {:<14} {:<40} {}",
            t.date.date_naive(),
            t.amount,
            t.kind.as_str(),
            t.description.chars().take(40).collect::<String>(),
            t.category.as_ref().map(|c| c.name.as_str()).unwrap_or("-"),
        );
    }
    println!(
        "\n{count} transactions, net {:.2}",
        net_cents as f64 / 100.0
    );

    let pending = akahu.transactions().pending().await?;
    println!("{} pending", pending.len());
    Ok(())
}
