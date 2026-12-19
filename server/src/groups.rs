use crate::{auth, logging, ApiError, AppState};
use axum::{extract::{Path, State}, http::{HeaderMap, Method, StatusCode}, response::{IntoResponse, Response}, Json};
use serde::{Deserialize, Serialize};
use sqlx::{MySql, Transaction};

#[derive(Serialize, sqlx::FromRow)]
pub struct Group { id: String, name: String }

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Input { name: String }

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Import { names: Vec<String> }

fn valid(name: &str) -> bool {
    !name.is_empty() && name == name.trim() && name.chars().count() <= 32 &&
        !name.chars().any(|c| c.is_control() || c == ',' || c == '，')
}

pub async fn list(State(s): State<AppState>, headers: HeaderMap) -> Result<Json<Vec<Group>>, ApiError> {
    let (_, user) = auth::authenticate(&s, &headers, &Method::GET).await?;
    let groups:Vec<Group> = sqlx::query_as("SELECT id,name FROM at_asset_groups WHERE owner_id=? AND deleted=FALSE ORDER BY created_at,id")
        .bind(user.user_id).fetch_all(&s.pool).await?;
    crate::business_log::result(serde_json::json!({"returned_count":groups.len()}));
    Ok(Json(groups))
}

pub async fn create(State(s): State<AppState>, headers: HeaderMap, Json(input): Json<Input>) -> Result<Response, ApiError> {
    let (_, user) = auth::authenticate(&s, &headers, &Method::POST).await?;
    if !valid(&input.name) { return Err(ApiError::bad("INVALID_GROUP")); }
    let mut tx = s.pool.begin().await?;
    let existing: Option<(String,String,bool)> = sqlx::query_as("SELECT id,name,deleted FROM at_asset_groups WHERE owner_id=? AND name=? FOR UPDATE")
        .bind(&user.user_id).bind(&input.name).fetch_optional(&mut *tx).await?;
    let mut restored = false;
    let (id,name) = if let Some((id,name,deleted)) = existing {
        if !deleted { return Err(ApiError {status:StatusCode::CONFLICT,code:"GROUP_EXISTS"}); }
        sqlx::query("UPDATE at_asset_groups SET deleted=FALSE WHERE id=?").bind(&id).execute(&mut *tx).await?;
        restored = true;
        (id,name)
    } else {
        let id = uuid::Uuid::new_v4().to_string();
        let result = sqlx::query("INSERT INTO at_asset_groups (id,owner_id,name) VALUES (?,?,?)")
            .bind(&id).bind(&user.user_id).bind(&input.name).execute(&mut *tx).await;
        if let Err(error) = result {
            if error.as_database_error().is_some_and(|e| e.is_unique_violation()) {
                return Err(ApiError {status: StatusCode::CONFLICT,code:"GROUP_EXISTS"});
            }
            return Err(error.into());
        }
        (id,input.name)
    };
    tx.commit().await?;
    crate::business_log::committed("at_asset_groups",if restored {"Restore deleted group"} else {"Insert"},Some(1),serde_json::json!({"id":id,"name":name,"deleted":false}));
    let mut response = (StatusCode::CREATED, Json(Group{id:id.clone(),name:name.clone()})).into_response();
    response.extensions_mut().insert(logging::RequestResource("asset_group", id, Some(name)));
    Ok(response)
}

pub async fn import(State(s): State<AppState>, headers: HeaderMap, Json(input): Json<Import>) -> Result<Json<Vec<Group>>, ApiError> {
    let (_, user) = auth::authenticate(&s, &headers, &Method::POST).await?;
    if input.names.len() > 1000 || !input.names.iter().all(|s| valid(s)) { return Err(ApiError::bad("INVALID_GROUP")); }
    let mut tx = s.pool.begin().await?;
    let count = input.names.len();
    let mut affected = 0;
    for name in input.names {
        let result = sqlx::query("INSERT INTO at_asset_groups (id,owner_id,name) VALUES (?,?,?) ON DUPLICATE KEY UPDATE name=name")
            .bind(uuid::Uuid::new_v4().to_string()).bind(&user.user_id).bind(name).execute(&mut *tx).await?;
        affected += result.rows_affected();
    }
    tx.commit().await?;
    crate::business_log::committed("at_asset_groups","Import or preserve existing groups",Some(affected),serde_json::json!({"requested_count":count,"note":"Affected rows reported by database; deleted groups are not restored"}));
    list(State(s), headers).await
}

pub async fn delete(State(s): State<AppState>, headers: HeaderMap, Path(id): Path<String>) -> Result<Response, ApiError> {
    let (_, user) = auth::authenticate(&s, &headers, &Method::DELETE).await?;
    let mut tx = s.pool.begin().await?;
    let name: String = sqlx::query_scalar("SELECT name FROM at_asset_groups WHERE id=? AND owner_id=? AND deleted=FALSE FOR UPDATE")
        .bind(&id).bind(&user.user_id).fetch_optional(&mut *tx).await?.ok_or_else(ApiError::missing)?;
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM at_assets a JOIN JSON_TABLE(a.tags, '$[*]' COLUMNS(name VARCHAR(64) PATH '$')) jt WHERE a.owner_id=? AND jt.name=?")
        .bind(&user.user_id).bind(&name).fetch_one(&mut *tx).await?;
    crate::business_log::result(serde_json::json!({"group_id":id,"name":name,"asset_count":count}));
    if count > 0 { return Err(ApiError{status:StatusCode::CONFLICT,code:"GROUP_NOT_EMPTY"}); }
    sqlx::query("UPDATE at_asset_groups SET deleted=TRUE WHERE id=? AND owner_id=?")
        .bind(&id).bind(&user.user_id).execute(&mut *tx).await?;
    tx.commit().await?;
    crate::business_log::committed("at_asset_groups","Soft delete",Some(1),serde_json::json!({"id":id,"name":name,"changes":{"deleted":{"before":false,"after":true}}}));
    let mut response = Json(serde_json::json!({"ok":true})).into_response();
    response.extensions_mut().insert(logging::RequestResource("asset_group", id, valid(&name).then_some(name)));
    Ok(response)
}

pub async fn validate(tx: &mut Transaction<'_, MySql>, owner: &str, tags: &[String]) -> Result<(), ApiError> {
    let mut names: Vec<&str> = tags.iter().map(String::as_str).collect();
    names.sort_unstable();
    names.dedup();
    for name in names {
        let exists: Option<String> = sqlx::query_scalar("SELECT id FROM at_asset_groups WHERE owner_id=? AND deleted=FALSE AND BINARY name=BINARY ? FOR UPDATE")
            .bind(owner).bind(name).fetch_optional(&mut **tx).await?;
        if exists.is_none() { return Err(ApiError::bad("GROUP_NOT_FOUND")); }
    }
    Ok(())
}
