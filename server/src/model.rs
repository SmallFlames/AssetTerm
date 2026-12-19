use chrono::{DateTime, NaiveDateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AssetInput {
    pub name: String,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub auth_type: String,
    pub tags: Vec<String>,
    #[serde(default)]
    pub credentials: Option<crate::credentials::Credentials>,
    #[serde(default)]
    pub clear_credentials: bool,
    #[serde(default)]
    pub revision: Option<u64>,
}
impl AssetInput {
    pub fn valid(&self) -> bool {
        !self.name.trim().is_empty()
            && self.name.len() <= 128
            && valid_host(&self.host)
            && self.port > 0
            && !self.username.is_empty()
            && self.username.len() <= 64
            && self
                .username
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "_-.$@".contains(c))
            && matches!(self.auth_type.as_str(), "password" | "private_key")
            && self.tags.len() <= 20
            && self.tags.iter().all(|s| s.chars().count() <= 64)
            && !(self.clear_credentials && self.credentials.is_some())
            && self
                .credentials
                .as_ref()
                .is_none_or(|c| c.valid(&self.auth_type))
    }
}
pub fn valid_host(s: &str) -> bool {
    if s.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    !s.is_empty()
        && s.len() <= 253
        && s.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        })
}
#[derive(Clone, Serialize, FromRow)]
pub struct Asset {
    pub id: String,
    #[serde(skip)]
    pub owner_id: String,
    pub name: String,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub auth_type: String,
    pub has_credentials: bool,
    pub revision: u64,
    pub tags: sqlx::types::Json<Vec<String>>,
    #[serde(serialize_with = "utc_date")]
    pub created_at: NaiveDateTime,
    #[serde(serialize_with = "utc_date")]
    pub updated_at: NaiveDateTime,
}
fn utc_date<S: serde::Serializer>(v: &NaiveDateTime, s: S) -> Result<S::Ok, S::Error> {
    DateTime::<Utc>::from_naive_utc_and_offset(*v, Utc).serialize(s)
}
#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct ConnectRequest {
    pub asset_id: String,
    #[serde(default)]
    pub trust_token: String,
    #[serde(default)]
    pub auth_type: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub private_key: String,
    #[serde(default)]
    pub passphrase: String,
    #[serde(default = "cols")]
    pub cols: u32,
    #[serde(default = "rows")]
    pub rows: u32,
    #[serde(default = "term")]
    pub term: String,
}
fn cols() -> u32 {
    80
}
fn rows() -> u32 {
    24
}
fn term() -> String {
    "xterm-256color".into()
}
pub fn valid_size(cols: u32, rows: u32) -> bool {
    (1..=500).contains(&cols) && (1..=200).contains(&rows)
}
impl ConnectRequest {
    pub fn uses_saved_credentials(&self) -> bool {
        self.password.is_empty() && self.private_key.is_empty() && self.passphrase.is_empty()
    }
    pub fn valid(&self) -> bool {
        valid_size(self.cols, self.rows)
            && self.term == "xterm-256color"
            && (self.uses_saved_credentials()
                && matches!(self.auth_type.as_str(), "" | "password" | "private_key")
                || match self.auth_type.as_str() {
                    "password" => {
                        !self.password.is_empty()
                            && self.password.len() <= 4096
                            && self.private_key.is_empty()
                            && self.passphrase.is_empty()
                    }
                    "private_key" => {
                        !self.private_key.is_empty()
                            && self.private_key.len() <= 65536
                            && self.passphrase.len() <= 4096
                            && self.password.is_empty()
                    }
                    _ => false,
                })
    }
}
#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum ClientMessage {
    Input { data: String },
    Resize { cols: u32, rows: u32 },
    Ping {},
}
