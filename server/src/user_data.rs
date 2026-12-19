use crate::{auth, ApiError, AppState};
use axum::{extract::{Path, State}, http::{HeaderMap, Method, StatusCode}, Json};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::types::Json as DbJson;

#[derive(Serialize, sqlx::FromRow)]
pub struct Workspace {
    revision: u64,
    favorites: DbJson<Vec<String>>,
    recent: DbJson<Vec<String>>,
}
impl Default for Workspace {
    fn default() -> Self { Self { revision: 0, favorites: DbJson(vec![]), recent: DbJson(vec![]) } }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Patch { username: String, revision: u64, favorites: Option<Vec<String>>, recent: Option<Vec<String>> }

pub async fn workspace(State(s): State<AppState>, h: HeaderMap) -> Result<Json<Workspace>, ApiError> {
    let (_, u) = auth::authenticate(&s, &h, &Method::GET).await?;
    let mut data = sqlx::query_as::<_, Workspace>("SELECT revision,favorites,recent FROM at_user_workspace WHERE user_id=?")
        .bind(&u.user_id).fetch_optional(&s.pool).await?.unwrap_or_default();
    let owned: std::collections::HashSet<String> = sqlx::query_scalar::<_,String>("SELECT id FROM at_assets WHERE owner_id=?")
        .bind(&u.user_id).fetch_all(&s.pool).await?.into_iter().collect();
    data.favorites.0.retain(|id| owned.contains(id));
    data.recent.0.retain(|id| owned.contains(id));
    Ok(Json(data))
}
pub async fn save_workspace(State(s): State<AppState>, h: HeaderMap, Json(patch): Json<Patch>) -> Result<Json<Workspace>, ApiError> {
    let (_, u) = auth::authenticate(&s, &h, &Method::PATCH).await?;
    if patch.username != u.username { return Err(ApiError::forbidden("ACCOUNT_CHANGED")); }
    if patch.favorites.is_none() && patch.recent.is_none() { return Err(ApiError::bad("INVALID_WORKSPACE")); }
    let mut tx = s.pool.begin().await?;
    // Serialise creation and updates for this account, including the first write.
    sqlx::query("SELECT id FROM at_users WHERE id=? FOR UPDATE").bind(&u.user_id).fetch_one(&mut *tx).await?;
    let mut current = sqlx::query_as::<_, Workspace>("SELECT revision,favorites,recent FROM at_user_workspace WHERE user_id=? FOR UPDATE")
        .bind(&u.user_id).fetch_optional(&mut *tx).await?.unwrap_or_default();
    let before = serde_json::to_value(&current).unwrap_or(Value::Null);
    if current.revision != patch.revision { return Err(ApiError{status:StatusCode::CONFLICT,code:"WORKSPACE_CONFLICT"}); }
    for (input, limit) in [(&patch.favorites, 1000usize), (&patch.recent, 50)] {
        if let Some(ids) = input {
            let unique: std::collections::HashSet<_> = ids.iter().collect();
            if ids.len() > limit || unique.len() != ids.len() || ids.iter().any(|id| uuid::Uuid::parse_str(id).is_err()) { return Err(ApiError::bad("INVALID_WORKSPACE")); }
            if !ids.is_empty() {
                let mut query = sqlx::QueryBuilder::<sqlx::MySql>::new("SELECT COUNT(*) FROM at_assets WHERE owner_id=");
                query.push_bind(&u.user_id).push(" AND id IN (");
                let mut values = query.separated(",");
                for id in ids { values.push_bind(id); }
                values.push_unseparated(")");
                let (count,): (i64,) = query.build_query_as().fetch_one(&mut *tx).await?;
                if count as usize != ids.len() { return Err(ApiError::bad("INVALID_WORKSPACE")); }
            }
        }
    }
    if let Some(ids) = patch.favorites { current.favorites = DbJson(ids); }
    if let Some(ids) = patch.recent { current.recent = DbJson(ids); }
    current.revision += 1;
    let updated = sqlx::query("INSERT INTO at_user_workspace (user_id,revision,favorites,recent) VALUES (?,?,?,?) ON DUPLICATE KEY UPDATE revision=VALUES(revision),favorites=VALUES(favorites),recent=VALUES(recent)")
        .bind(&u.user_id).bind(current.revision).bind(&current.favorites).bind(&current.recent).execute(&mut *tx).await?;
    tx.commit().await?;
    let after = serde_json::to_value(&current).unwrap_or(Value::Null);
    crate::business_log::committed("at_user_workspace","Insert or update",Some(updated.rows_affected()),json!({"changes":crate::business_log::differences(&before,&after),"note":"Affected rows reported by database"}));
    Ok(Json(current))
}

pub fn valid_activity_id(id: &str) -> bool {
    let uuid = |value: &str| uuid::Uuid::parse_str(value).is_ok_and(|parsed| parsed.to_string() == value);
    if uuid(id) { return true; }
    let Some((prefix, suffix)) = id.split_once(':') else { return false; };
    if prefix == "command" {
        return uuid(suffix) || (!suffix.is_empty() && suffix.len() <= 16 && suffix.bytes().all(|b| b.is_ascii_digit()));
    }
    uuid(prefix) && suffix.parse::<i64>().is_ok() && suffix.len() <= 20
}
fn activity_valid(id: &str, v: &Value) -> bool {
    let Some(m) = v.as_object() else { return false };
    const KEYS: &[&str] = &["id","session","host","user","asset","time","end","kind","name","status","direction","size","progress","speed","message"];
    if !valid_activity_id(id)
        || m.keys().any(|k| !KEYS.contains(&k.as_str())) || v["id"].as_str() != Some(id)
        || !matches!(v["kind"].as_str(), Some("session"|"file"|"command"))
        || v["time"].as_i64().is_none() || m.get("end").is_some_and(|end| end.as_i64().is_none()) { return false; }
    for key in ["session","host","user","asset","name","status"] {
        if !v[key].as_str().is_some_and(|s| s.len() <= 1024) { return false; }
    }
    for key in ["direction","message"] {
        if let Some(value) = m.get(key) {
            if !value.as_str().is_some_and(|s| s.len() <= 2048) { return false; }
        }
    }
    for key in ["size","progress","speed"] {
        if let Some(value) = m.get(key) { if !value.is_number() { return false; } }
    }
    true
}
pub async fn activity(State(s): State<AppState>, h: HeaderMap) -> Result<Json<Vec<Value>>, ApiError> {
    let (_, u) = auth::authenticate(&s, &h, &Method::GET).await?;
    let rows: Vec<DbJson<Value>> = sqlx::query_scalar("SELECT record FROM at_user_activity WHERE user_id=? ORDER BY occurred_at DESC LIMIT 500")
        .bind(&u.user_id).fetch_all(&s.pool).await?;
    let active: std::collections::HashSet<String> = s.terminals.lock().await.iter()
        .filter(|(_, session)| session.user_id == u.user_id && !session.cancel.is_cancelled())
        .map(|(id,_)| id.clone()).collect();
    Ok(Json(rows.into_iter().map(|r| {
        let mut value = r.0;
        if value.get("end").is_none() && !active.contains(value["session"].as_str().unwrap_or("")) {
            value["status"] = json!(if value["kind"] == "session" { "Disconnected" } else { "Interrupted" });
            value["end"] = json!(chrono::Utc::now().timestamp_millis());
        }
        value
    }).collect()))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActivityWrite { username: String, record: Value }
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActivityDelete { username: String }
pub async fn put_activity(State(s): State<AppState>, h: HeaderMap, Path(id): Path<String>, Json(input): Json<ActivityWrite>) -> Result<Json<Value>, ApiError> {
    let (_, u) = auth::authenticate(&s, &h, &Method::PUT).await?;
    if input.username != u.username { return Err(ApiError::forbidden("ACCOUNT_CHANGED")); }
    let record = input.record;
    if !activity_valid(&id, &record) { return Err(ApiError::bad("INVALID_ACTIVITY")); }
    let mut tx = s.pool.begin().await?;
    sqlx::query("SELECT id FROM at_users WHERE id=? FOR UPDATE").bind(&u.user_id).fetch_one(&mut *tx).await?;
    let saved = sqlx::query("INSERT INTO at_user_activity (user_id,id,occurred_at,record) VALUES (?,?,?,?) ON DUPLICATE KEY UPDATE occurred_at=VALUES(occurred_at),record=VALUES(record)")
        .bind(&u.user_id).bind(&id).bind(record["time"].as_i64().unwrap()).bind(DbJson(record)).execute(&mut *tx).await?;
    let pruned = sqlx::query("DELETE FROM at_user_activity WHERE user_id=? AND id NOT IN (SELECT id FROM (SELECT id FROM at_user_activity WHERE user_id=? ORDER BY occurred_at DESC, id DESC LIMIT 500) AS retained)")
        .bind(&u.user_id).bind(&u.user_id).execute(&mut *tx).await?;
    tx.commit().await?;
    crate::business_log::committed("at_user_activity","Upsert activity record",Some(saved.rows_affected()),json!({"id":id,"note":"Affected rows reported by database"}));
    if pruned.rows_affected() > 0 {
        crate::business_log::committed("at_user_activity","Prune activity history beyond retention limit",Some(pruned.rows_affected()),json!({"retention":500}));
    }
    Ok(Json(json!({"ok":true})))
}
pub async fn delete_activity(State(s): State<AppState>, h: HeaderMap, Path(id): Path<String>, Json(input): Json<ActivityDelete>) -> Result<Json<Value>, ApiError> {
    let (_, u) = auth::authenticate(&s, &h, &Method::DELETE).await?;
    if input.username != u.username { return Err(ApiError::forbidden("ACCOUNT_CHANGED")); }
    let result = sqlx::query("DELETE FROM at_user_activity WHERE user_id=? AND id=?").bind(u.user_id).bind(&id).execute(&s.pool).await?;
    crate::business_log::committed("at_user_activity","Delete activity record",Some(result.rows_affected()),json!({"id":id}));
    if result.rows_affected() == 0 { crate::business_log::outcome("Target not found; no records deleted"); }
    Ok(Json(json!({"ok":true})))
}
