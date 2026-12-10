//! Typed Akahu response models.
//!
//! Enums carry an `Other(String)` / `Unknown` fallback so a new value from Akahu
//! never breaks deserialisation. Unmodelled fields are ignored.

use std::collections::HashMap;

use chrono::{DateTime, Utc};
use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};

/// Convert a dollar amount to integer cents, rounding half away from zero.
/// Returns `None` if it does not fit in an `i64`.
pub fn to_cents(amount: Decimal) -> Option<i64> {
    use rust_decimal::prelude::ToPrimitive;
    (amount.round_dp_with_strategy(2, rust_decimal::RoundingStrategy::MidpointAwayFromZero)
        * Decimal::ONE_HUNDRED)
        .to_i64()
}

/// Exact decimal (de)serialisation for JSON numbers.
///
/// Akahu sends amounts as JSON numbers (`-12.34`). Without serde_json's
/// `arbitrary_precision` they arrive as `f64`; we go via the shortest
/// round-trip string so `-12.34` becomes exactly `-12.34`, not
/// `-12.339999...`. Strings are accepted too.
pub(crate) mod decimal {
    use std::fmt;
    use std::str::FromStr;

    use rust_decimal::Decimal;
    use serde::de::{self, Visitor};
    use serde::{Deserializer, Serializer};

    struct DecimalVisitor;

    impl<'de> Visitor<'de> for DecimalVisitor {
        type Value = Decimal;

        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            f.write_str("a number or numeric string")
        }
        fn visit_i64<E: de::Error>(self, v: i64) -> Result<Decimal, E> {
            Ok(Decimal::from(v))
        }
        fn visit_u64<E: de::Error>(self, v: u64) -> Result<Decimal, E> {
            Ok(Decimal::from(v))
        }
        fn visit_f64<E: de::Error>(self, v: f64) -> Result<Decimal, E> {
            if !v.is_finite() {
                return Err(E::custom("non-finite amount"));
            }
            // `{}` on f64 prints the shortest string that round-trips.
            let s = v.to_string();
            Decimal::from_str(&s)
                .or_else(|_| Decimal::from_scientific(&s))
                .map(|d| d.normalize())
                .map_err(E::custom)
        }
        fn visit_str<E: de::Error>(self, v: &str) -> Result<Decimal, E> {
            Decimal::from_str(v.trim())
                .or_else(|_| Decimal::from_scientific(v.trim()))
                .map_err(E::custom)
        }
        // With serde_json's `arbitrary_precision` feature on anywhere in the build,
        // `deserialize_any` hands numbers over as a single-entry map holding the exact digits.
        fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<Decimal, A::Error> {
            match map.next_entry::<String, String>()? {
                Some((key, digits)) if key == ARBITRARY_PRECISION_TOKEN => self.visit_str(&digits),
                _ => Err(de::Error::invalid_type(de::Unexpected::Map, &self)),
            }
        }
    }

    const ARBITRARY_PRECISION_TOKEN: &str = "$serde_json::private::Number";

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Decimal, D::Error> {
        d.deserialize_any(DecimalVisitor)
    }

    pub fn serialize<S: Serializer>(v: &Decimal, s: S) -> Result<S::Ok, S::Error> {
        use rust_decimal::prelude::ToPrimitive;
        match v.to_f64() {
            Some(f) => s.serialize_f64(f),
            None => s.serialize_str(&v.to_string()),
        }
    }

    pub mod option {
        use super::*;

        pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Decimal>, D::Error> {
            struct OptVisitor;
            impl<'de> Visitor<'de> for OptVisitor {
                type Value = Option<Decimal>;
                fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                    f.write_str("null, a number or a numeric string")
                }
                fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
                    Ok(None)
                }
                fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                    Ok(None)
                }
                fn visit_some<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
                    super::deserialize(d).map(Some)
                }
            }
            d.deserialize_option(OptVisitor)
        }

        pub fn serialize<S: Serializer>(v: &Option<Decimal>, s: S) -> Result<S::Ok, S::Error> {
            match v {
                Some(d) => super::serialize(d, s),
                None => s.serialize_none(),
            }
        }
    }
}

macro_rules! string_enum {
    (
        $(#[$meta:meta])*
        pub enum $name:ident { $( $(#[$vmeta:meta])* $variant:ident => $wire:literal ),+ $(,)? }
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, Eq, Hash)]
        #[non_exhaustive]
        pub enum $name {
            $( $(#[$vmeta])* $variant, )+
            /// A value this SDK version does not know about.
            Other(String),
        }

        impl $name {
            pub fn as_str(&self) -> &str {
                match self {
                    $( $name::$variant => $wire, )+
                    $name::Other(s) => s,
                }
            }
        }

        impl std::fmt::Display for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(self.as_str())
            }
        }

        impl From<&str> for $name {
            fn from(s: &str) -> Self {
                match s {
                    $( $wire => $name::$variant, )+
                    other => $name::Other(other.to_owned()),
                }
            }
        }

        impl Serialize for $name {
            fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                s.serialize_str(self.as_str())
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                let s = std::borrow::Cow::<'de, str>::deserialize(d)?;
                Ok($name::from(s.as_ref()))
            }
        }
    };
}
pub(crate) use string_enum;

string_enum! {
    /// Account type.
    pub enum AccountType {
        Checking => "CHECKING",
        Savings => "SAVINGS",
        CreditCard => "CREDITCARD",
        Loan => "LOAN",
        KiwiSaver => "KIWISAVER",
        Investment => "INVESTMENT",
        TermDeposit => "TERMDEPOSIT",
        Foreign => "FOREIGN",
        Tax => "TAX",
        Rewards => "REWARDS",
        Wallet => "WALLET",
    }
}

string_enum! {
    /// Whether Akahu can still access the account.
    pub enum AccountStatus {
        Active => "ACTIVE",
        Inactive => "INACTIVE",
    }
}

string_enum! {
    /// How Akahu reaches an institution.
    pub enum ConnectionType {
        /// Akahu's own integration (screen scraping).
        Classic => "classic",
        /// The institution's official open-banking API.
        Official => "official",
    }
}

string_enum! {
    /// Transaction type.
    pub enum TransactionType {
        Credit => "CREDIT",
        Debit => "DEBIT",
        Payment => "PAYMENT",
        Transfer => "TRANSFER",
        StandingOrder => "STANDING ORDER",
        Eftpos => "EFTPOS",
        Interest => "INTEREST",
        Fee => "FEE",
        Tax => "TAX",
        CreditCard => "CREDIT CARD",
        DirectDebit => "DIRECT DEBIT",
        DirectCredit => "DIRECT CREDIT",
        Atm => "ATM",
        Loan => "LOAN",
    }
}

/// A connected bank account (or KiwiSaver, credit card, loan...).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Account {
    #[serde(rename = "_id")]
    pub id: String,
    #[serde(rename = "_authorisation", default)]
    pub authorisation: Option<String>,
    #[serde(rename = "_credentials", default)]
    pub credentials: Option<String>,
    pub name: String,
    #[serde(rename = "type")]
    pub kind: AccountType,
    pub status: AccountStatus,
    #[serde(default)]
    pub formatted_account: Option<String>,
    #[serde(default)]
    pub balance: Option<Balance>,
    pub connection: Connection,
    #[serde(default)]
    pub refreshed: Option<Refreshed>,
    #[serde(default)]
    pub attributes: Vec<String>,
    /// Account-type or institution-specific extras. `None` when Akahu sent none,
    /// or sent a shape this SDK can't read, so `meta` never fails the account.
    #[serde(
        default,
        deserialize_with = "lenient",
        skip_serializing_if = "Option::is_none"
    )]
    pub meta: Option<AccountMeta>,
}

/// Loosely specified per-account extras. Akahu says to treat every field as optional.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AccountMeta {
    /// The holder name as the provider shows it (the name on a bank statement).
    #[serde(default)]
    pub holder: Option<String>,
    /// A joint account where only the authorising party is named (official connections only).
    #[serde(default)]
    pub has_unlisted_holders: Option<bool>,
    /// How to pay into an account that isn't a bank account, such as a KiwiSaver.
    #[serde(default, deserialize_with = "lenient")]
    pub payment_details: Option<PaymentDetails>,
    #[serde(default, deserialize_with = "lenient")]
    pub loan_details: Option<LoanDetails>,
    /// Investment breakdown, passed straight through from the integration.
    #[serde(default)]
    pub breakdown: Option<serde_json::Value>,
    /// Investment portfolio, passed straight through from the integration.
    #[serde(default)]
    pub portfolio: Option<serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PaymentDetails {
    #[serde(default)]
    pub account_holder: Option<String>,
    #[serde(default)]
    pub account_number: Option<String>,
    #[serde(default)]
    pub particulars: Option<String>,
    #[serde(default)]
    pub code: Option<String>,
    #[serde(default)]
    pub reference: Option<String>,
    /// In dollars.
    #[serde(
        default,
        with = "decimal::option",
        skip_serializing_if = "Option::is_none"
    )]
    pub minimum_amount: Option<Decimal>,
}

/// A loan's terms, when the lender shares them.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LoanDetails {
    /// For example `HOME`; `UNKNOWN` when Akahu can't tell.
    #[serde(default)]
    pub purpose: Option<String>,
    /// For example `TABLE`; `UNKNOWN` when Akahu can't tell.
    #[serde(rename = "type", default)]
    pub kind: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    pub interest: Option<LoanInterest>,
    #[serde(default)]
    pub is_interest_only: Option<bool>,
    #[serde(default, deserialize_with = "lenient")]
    pub interest_only_expires_at: Option<DateTime<Utc>>,
    /// The loan's full term. Akahu doesn't document its shape, so it is passed through.
    #[serde(default)]
    pub term: Option<serde_json::Value>,
    #[serde(default, deserialize_with = "lenient")]
    pub matures_at: Option<DateTime<Utc>>,
    /// The amount originally borrowed.
    #[serde(
        default,
        with = "decimal::option",
        skip_serializing_if = "Option::is_none"
    )]
    pub initial_principal: Option<Decimal>,
    #[serde(default, deserialize_with = "lenient")]
    pub repayment: Option<LoanRepayment>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LoanInterest {
    /// As Akahu sends it; for example `6.49` for 6.49%.
    #[serde(
        default,
        with = "decimal::option",
        skip_serializing_if = "Option::is_none"
    )]
    pub rate: Option<Decimal>,
    /// For example `FIXED`.
    #[serde(rename = "type", default)]
    pub kind: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    pub expires_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LoanRepayment {
    /// For example `MONTHLY`.
    #[serde(default)]
    pub frequency: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    pub next_date: Option<DateTime<Utc>>,
    #[serde(
        default,
        with = "decimal::option",
        skip_serializing_if = "Option::is_none"
    )]
    pub next_amount: Option<Decimal>,
}

/// Reads an optional field, treating a value of the wrong shape as absent.
fn lenient<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::de::DeserializeOwned,
{
    let value = Option::<serde_json::Value>::deserialize(deserializer)?;
    Ok(value.and_then(|value| serde_json::from_value(value).ok()))
}

/// Account balance. All amounts are in `currency` (usually NZD).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Balance {
    #[serde(default)]
    pub currency: Option<String>,
    #[serde(with = "decimal")]
    pub current: Decimal,
    #[serde(
        default,
        with = "decimal::option",
        skip_serializing_if = "Option::is_none"
    )]
    pub available: Option<Decimal>,
    #[serde(
        default,
        with = "decimal::option",
        skip_serializing_if = "Option::is_none"
    )]
    pub limit: Option<Decimal>,
    #[serde(default)]
    pub overdrawn: Option<bool>,
}

/// The institution an account belongs to.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Connection {
    #[serde(rename = "_id", default)]
    pub id: Option<String>,
    pub name: String,
    #[serde(default)]
    pub logo: Option<String>,
    /// `None` on older payloads that don't say.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connection_type: Option<ConnectionType>,
}

/// When each kind of data was last refreshed from the bank.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Refreshed {
    #[serde(default)]
    pub balance: Option<DateTime<Utc>>,
    #[serde(default)]
    pub meta: Option<DateTime<Utc>>,
    #[serde(default)]
    pub transactions: Option<DateTime<Utc>>,
    #[serde(default)]
    pub party: Option<DateTime<Utc>>,
}

/// A settled transaction.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Transaction {
    #[serde(rename = "_id")]
    pub id: String,
    #[serde(rename = "_account")]
    pub account: String,
    #[serde(rename = "_user", default)]
    pub user: Option<String>,
    #[serde(rename = "_connection", default)]
    pub connection: Option<String>,
    #[serde(default)]
    pub created_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub updated_at: Option<DateTime<Utc>>,
    pub date: DateTime<Utc>,
    pub description: String,
    /// Negative for money out, positive for money in.
    #[serde(with = "decimal")]
    pub amount: Decimal,
    /// Account balance after this transaction, when the bank provides it.
    #[serde(
        default,
        with = "decimal::option",
        skip_serializing_if = "Option::is_none"
    )]
    pub balance: Option<Decimal>,
    #[serde(rename = "type")]
    pub kind: TransactionType,
    #[serde(default)]
    pub merchant: Option<Merchant>,
    #[serde(default)]
    pub category: Option<Category>,
    /// Payment details and other extras. `None` when Akahu sent none, or sent
    /// a shape this SDK can't read, so `meta` never fails the transaction.
    #[serde(
        default,
        deserialize_with = "lenient",
        skip_serializing_if = "Option::is_none"
    )]
    pub meta: Option<TransactionMeta>,
}

impl Transaction {
    /// `amount` as integer cents.
    pub fn amount_cents(&self) -> Option<i64> {
        to_cents(self.amount)
    }
}

/// A pending (not yet settled) transaction. Pending transactions have no stable id.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PendingTransaction {
    #[serde(rename = "_account")]
    pub account: String,
    #[serde(rename = "_user", default)]
    pub user: Option<String>,
    #[serde(rename = "_connection", default)]
    pub connection: Option<String>,
    #[serde(default)]
    pub updated_at: Option<DateTime<Utc>>,
    pub date: DateTime<Utc>,
    pub description: String,
    #[serde(with = "decimal")]
    pub amount: Decimal,
    #[serde(rename = "type")]
    pub kind: TransactionType,
}

impl PendingTransaction {
    pub fn amount_cents(&self) -> Option<i64> {
        to_cents(self.amount)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Merchant {
    #[serde(rename = "_id", default)]
    pub id: Option<String>,
    pub name: String,
    #[serde(default)]
    pub website: Option<String>,
}

/// Akahu's NZFCC category.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Category {
    #[serde(rename = "_id")]
    pub id: String,
    pub name: String,
    /// Keyed by grouping scheme, e.g. `"personal_finance"`.
    #[serde(default)]
    pub groups: HashMap<String, CategoryGroup>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CategoryGroup {
    #[serde(rename = "_id")]
    pub id: String,
    pub name: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct TransactionMeta {
    #[serde(default)]
    pub particulars: Option<String>,
    #[serde(default)]
    pub code: Option<String>,
    #[serde(default)]
    pub reference: Option<String>,
    #[serde(default)]
    pub other_account: Option<String>,
    #[serde(default)]
    pub card_suffix: Option<String>,
    #[serde(default)]
    pub logo: Option<String>,
    /// The original foreign-currency amount, for transactions made in another currency.
    #[serde(
        default,
        deserialize_with = "lenient",
        skip_serializing_if = "Option::is_none"
    )]
    pub conversion: Option<Conversion>,
}

/// A foreign-currency transaction's original amount and the rate the bank used.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Conversion {
    #[serde(with = "decimal")]
    pub amount: Decimal,
    pub currency: String,
    #[serde(with = "decimal")]
    pub rate: Decimal,
}

/// The user who granted access (`GET /me`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct User {
    #[serde(rename = "_id")]
    pub id: String,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub preferred_name: Option<String>,
    #[serde(default)]
    pub first_name: Option<String>,
    #[serde(default)]
    pub last_name: Option<String>,
    #[serde(default)]
    pub mobile: Option<String>,
    #[serde(default)]
    pub access_granted_at: Option<DateTime<Utc>>,
}

/// A page of results from a cursor-paginated endpoint.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct Page<T> {
    pub items: Vec<T>,
    /// Pass back as `cursor` to fetch the next page. `None` on the last page.
    pub next_cursor: Option<String>,
}

// ---- wire envelopes ----

#[derive(Deserialize)]
pub(crate) struct ItemEnvelope<T> {
    pub item: T,
}

#[derive(Deserialize)]
pub(crate) struct ItemsEnvelope<T> {
    #[serde(default = "Vec::new")]
    pub items: Vec<T>,
}

#[derive(Deserialize)]
pub(crate) struct PageEnvelope<T> {
    #[serde(default = "Vec::new")]
    pub items: Vec<T>,
    #[serde(default)]
    pub cursor: Option<CursorEnvelope>,
}

#[derive(Deserialize)]
pub(crate) struct CursorEnvelope {
    #[serde(default)]
    pub next: Option<String>,
}

impl<T> From<PageEnvelope<T>> for Page<T> {
    fn from(p: PageEnvelope<T>) -> Self {
        Page {
            items: p.items,
            next_cursor: p.cursor.and_then(|c| c.next).filter(|s| !s.is_empty()),
        }
    }
}
