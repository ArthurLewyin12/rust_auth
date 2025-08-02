use crate::models::token::AccesToken;
use chrono::DateTime;
use chrono::{Duration, Utc};
use jsonwebtoken::{DecodingKey, EncodingKey, Header, TokenData, Validation, decode, encode};
use sqlx::SqlitePool;

pub fn generate_jwt(user_id: &str, secret: &str) -> Result<String, jsonwebtoken::errors::Error> {
    let user_uuid = uuid::Uuid::parse_str(user_id).expect("Id utilisateur invalide ");
    let now = Utc::now();
    let expiration = now
        .checked_add_signed(Duration::seconds(3600))
        .expect("timestamp invalide..!");

    let accestoken = AccesToken {
        sub: user_uuid,
        exp: expiration.timestamp(),
        iat: now.timestamp(),
    };
    encode(
        &Header::default(),
        &accestoken,
        &EncodingKey::from_secret(secret.as_ref()),
    )
}

pub fn decode_token(
    token: &str,
    secret: &str,
) -> Result<TokenData<AccesToken>, jsonwebtoken::errors::Error> {
    decode::<AccesToken>(
        token,
        &DecodingKey::from_secret(secret.as_ref()),
        &Validation::default(),
    )
}

pub fn is_valid(acces_token: &AccesToken) -> bool {
    let now = Utc::now().timestamp();
    acces_token.iat <= now && acces_token.exp > now
}

pub async fn generate_and_store_refresh_token(
    user_id: uuid::Uuid,
    pool: &SqlitePool,
) -> Result<String, sqlx::Error> {
    let token = uuid::Uuid::new_v4().to_string();
    let expires_at = (Utc::now() + Duration::days(7)).to_rfc3339();
    let id = uuid::Uuid::new_v4().to_string();
    let new_user_id = user_id.to_string();

    sqlx::query!(
        "INSERT INTO refresh_tokens (id, user_id, token, expires_at, revoked)
         VALUES (?, ?, ?, ?, ?)",
        id,
        new_user_id,
        token,
        expires_at,
        false
    )
    .execute(pool)
    .await?;

    Ok(token)
}

pub async fn verify_refresh_token(
    token: &str,
    pool: &SqlitePool,
) -> Result<Option<uuid::Uuid>, sqlx::Error> {
    let row = sqlx::query!(
        "SELECT user_id, expires_at, revoked FROM refresh_tokens WHERE token = ?",
        token
    )
    .fetch_optional(pool)
    .await?;

    if let Some(row) = row {
        let now = Utc::now();
        let expires_at = row
            .expires_at
            .parse::<DateTime<Utc>>()
            .map_err(|e| sqlx::Error::Decode(Box::new(e)))?;

        if !row.revoked && expires_at > now {
            return Ok(Some(uuid::Uuid::parse_str(&row.user_id).unwrap()));
        }
    }

    Ok(None)
}

pub async fn revoke_refresh_token(token: &str, pool: &SqlitePool) -> Result<(), sqlx::Error> {
    sqlx::query!(
        "UPDATE refresh_tokens SET revoked = 1 WHERE token = ?",
        token
    )
    .execute(pool)
    .await?;
    Ok(())
}
