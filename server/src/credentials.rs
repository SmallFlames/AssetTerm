//! Authenticated encryption; keys only enter through the service environment.
use crate::{ApiError, model::Asset};
use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use axum::http::StatusCode;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

#[derive(Clone, Deserialize, Serialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct Credentials {
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub private_key: String,
    #[serde(default)]
    pub passphrase: String,
}
impl Credentials {
    pub fn valid(&self, auth: &str) -> bool {
        match auth {
            "password" => {
                !self.password.is_empty()
                    && self.password.len() <= 4096
                    && self.private_key.is_empty()
                    && self.passphrase.is_empty()
            }
            "private_key" => {
                !self.private_key.is_empty()
                    && self.private_key.len() <= 65536
                    && self.password.is_empty()
                    && self.passphrase.len() <= 4096
            }
            _ => false,
        }
    }
}
pub struct Keyring {
    active: String,
    keys: HashMap<String, Zeroizing<[u8; 32]>>,
}
#[derive(Serialize, Deserialize)]
pub struct Envelope {
    pub key_id: String,
    pub nonce: [u8; 12],
    pub ciphertext: Vec<u8>,
}
fn unavailable() -> ApiError {
    ApiError {
        status: StatusCode::SERVICE_UNAVAILABLE,
        code: "CREDENTIAL_KEY_UNAVAILABLE",
    }
}
fn corrupt() -> ApiError {
    ApiError {
        status: StatusCode::SERVICE_UNAVAILABLE,
        code: "CREDENTIAL_DECRYPT_FAILED",
    }
}
impl Keyring {
    pub(crate) fn seal_totp(&self, user: &str, secret: &[u8]) -> Result<Envelope, ApiError> {
        let key = self.keys.get(&self.active).ok_or_else(unavailable)?;
        let mut nonce = [0; 12];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let aad = format!("assetterm:totp:v1:{user}:{}", self.active);
        let ciphertext = Aes256Gcm::new_from_slice(key.as_ref()).map_err(|_| unavailable())?
            .encrypt(Nonce::from_slice(&nonce), Payload { msg: secret, aad: aad.as_bytes() })
            .map_err(|_| unavailable())?;
        Ok(Envelope { key_id: self.active.clone(), nonce, ciphertext })
    }
    pub(crate) fn open_totp(&self, user: &str, value: &Envelope) -> Result<Zeroizing<Vec<u8>>, ApiError> {
        let key = self.keys.get(&value.key_id).ok_or_else(unavailable)?;
        let aad = format!("assetterm:totp:v1:{user}:{}", value.key_id);
        Aes256Gcm::new_from_slice(key.as_ref()).map_err(|_| unavailable())?
            .decrypt(Nonce::from_slice(&value.nonce), Payload { msg: &value.ciphertext, aad: aad.as_bytes() })
            .map(Zeroizing::new).map_err(|_| corrupt())
    }
    pub fn from_env() -> anyhow::Result<Option<Self>> {
        let active = std::env::var("ASSETTERM_CREDENTIAL_ACTIVE_KEY").ok();
        let encoded = std::env::var("ASSETTERM_CREDENTIAL_KEYS")
            .ok()
            .map(Zeroizing::new);
        match (active, encoded) {
            (None, None) => Ok(None),
            (Some(active), Some(encoded)) => Self::parse(active, &encoded)
                .map(Some)
                .map_err(|_| anyhow::anyhow!("Invalid credential key configuration")),
            _ => anyhow::bail!("Both credential key environment settings are required"),
        }
    }
    pub fn parse(active: String, encoded: &str) -> Result<Self, ApiError> {
        let raw: HashMap<String, String> =
            serde_json::from_str(encoded).map_err(|_| unavailable())?;
        let mut keys = HashMap::new();
        for (id, value) in raw {
            let value = Zeroizing::new(value);
            if id.is_empty()
                || id.len() > 64
                || !id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                || value.len() != 64
            {
                return Err(unavailable());
            }
            let mut key = Zeroizing::new([0u8; 32]);
            for (i, chunk) in value.as_bytes().as_chunks::<2>().0.iter().enumerate() {
                let hex = std::str::from_utf8(chunk).map_err(|_| unavailable())?;
                key[i] = u8::from_str_radix(hex, 16).map_err(|_| unavailable())?;
            }
            keys.insert(id, key);
        }
        if !keys.contains_key(&active) {
            return Err(unavailable());
        }
        Ok(Self { active, keys })
    }
    fn aad(asset: &Asset, key_id: &str) -> Vec<u8> {
        // JSON tuple makes the binding unambiguous, and prevents cross-owner/asset swaps.
        serde_json::to_vec(&(
            1,
            &asset.id,
            &asset.owner_id,
            &asset.auth_type,
            &asset.host,
            asset.port,
            &asset.username,
            key_id,
        ))
        .expect("AAD")
    }
    pub fn seal(&self, asset: &Asset, credential: &Credentials) -> Result<Envelope, ApiError> {
        let key = self.keys.get(&self.active).ok_or_else(unavailable)?;
        let cipher = Aes256Gcm::new_from_slice(key.as_ref()).map_err(|_| unavailable())?;
        let plain = Zeroizing::new(serde_json::to_vec(credential).map_err(|_| unavailable())?);
        let mut nonce = [0u8; 12];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &plain,
                    aad: &Self::aad(asset, &self.active),
                },
            )
            .map_err(|_| unavailable())?;
        Ok(Envelope {
            key_id: self.active.clone(),
            nonce,
            ciphertext,
        })
    }
    pub fn open(
        &self,
        asset: &Asset,
        id: &str,
        nonce: &[u8],
        ciphertext: &[u8],
    ) -> Result<Credentials, ApiError> {
        let key = self.keys.get(id).ok_or_else(unavailable)?;
        if nonce.len() != 12 {
            return Err(corrupt());
        }
        let cipher = Aes256Gcm::new_from_slice(key.as_ref()).map_err(|_| unavailable())?;
        let plain = Zeroizing::new(
            cipher
                .decrypt(
                    Nonce::from_slice(nonce),
                    Payload {
                        msg: ciphertext,
                        aad: &Self::aad(asset, id),
                    },
                )
                .map_err(|_| corrupt())?,
        );
        let result: Credentials = serde_json::from_slice(&plain).map_err(|_| corrupt())?;
        if !result.valid(&asset.auth_type) {
            return Err(corrupt());
        }
        Ok(result)
    }
}
pub async fn audit(
    tx: &mut sqlx::MySqlConnection,
    actor: &str,
    asset: &str,
    event: &'static str,
) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT INTO at_security_audit(actor_id,asset_id,event) VALUES (?,?,?)")
        .bind(actor)
        .bind(asset)
        .bind(event)
        .execute(tx)
        .await?;
    Ok(())
}
pub async fn save(
    tx: &mut sqlx::MySqlConnection,
    ring: Option<&Keyring>,
    asset: &Asset,
    value: &Credentials,
) -> Result<(), ApiError> {
    let envelope = ring.ok_or_else(unavailable)?.seal(asset, value)?;
    sqlx::query("INSERT INTO at_asset_credentials(asset_id,key_id,nonce,ciphertext) VALUES (?,?,?,?) ON DUPLICATE KEY UPDATE key_id=VALUES(key_id),nonce=VALUES(nonce),ciphertext=VALUES(ciphertext)")
        .bind(&asset.id).bind(envelope.key_id).bind(envelope.nonce.as_slice()).bind(envelope.ciphertext).execute(&mut *tx).await?;
    audit(tx, &asset.owner_id, &asset.id, "credentials_saved").await?;
    Ok(())
}
pub async fn load(
    tx: &mut sqlx::MySqlConnection,
    ring: Option<&Keyring>,
    asset: &Asset,
) -> Result<Credentials, ApiError> {
    let (id, nonce, ciphertext): (String, Vec<u8>, Vec<u8>) =
        sqlx::query_as("SELECT CAST(key_id AS CHAR CHARACTER SET utf8mb4),nonce,ciphertext FROM at_asset_credentials WHERE asset_id=?")
            .bind(&asset.id)
            .fetch_optional(tx)
            .await?
            .ok_or_else(|| ApiError::bad("CREDENTIALS_REQUIRED"))?;
    ring.ok_or_else(unavailable)?
        .open(asset, &id, &nonce, &ciphertext)
}

/// Operator-only command. A single transaction locks assets in deterministic order.
/// Retain old keys for backup restoration; no plaintext or key material is printed.
pub async fn rotate(pool: &sqlx::MySqlPool, ring: &Keyring) -> Result<u64, ApiError> {
    rotate_scope(pool, ring, None).await
}
pub(crate) async fn rotate_scope(
    pool: &sqlx::MySqlPool,
    ring: &Keyring,
    owner: Option<&str>,
) -> Result<u64, ApiError> {
    let mut tx = pool.begin().await?;
    let assets: Vec<Asset> = sqlx::query_as("SELECT * FROM at_assets WHERE has_credentials=TRUE AND (? IS NULL OR owner_id=?) ORDER BY id FOR UPDATE").bind(owner).bind(owner).fetch_all(&mut *tx).await?;
    for asset in &assets {
        let value = load(&mut tx, Some(ring), asset).await?;
        save(&mut tx, Some(ring), asset, &value).await?;
        audit(&mut tx, &asset.owner_id, &asset.id, "credentials_rotated").await?;
    }
    let accounts: Vec<(String,sqlx::types::Json<Envelope>)> = sqlx::query_as(
        "SELECT id,totp_secret FROM at_users WHERE totp_secret IS NOT NULL AND (? IS NULL OR id=?) ORDER BY id FOR UPDATE"
    ).bind(owner).bind(owner).fetch_all(&mut *tx).await?;
    for (id, envelope) in &accounts {
        let secret=ring.open_totp(id,&envelope.0)?;
        let updated=ring.seal_totp(id,&secret)?;
        sqlx::query("UPDATE at_users SET totp_secret=? WHERE id=?")
            .bind(sqlx::types::Json(updated)).bind(id).execute(&mut *tx).await?;
    }
    tx.commit().await?;
    Ok((assets.len()+accounts.len()) as u64)
}
