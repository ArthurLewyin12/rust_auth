use crate::models::user::{CreateUserDTO, UpdateUserDTO, User};
use crate::utils::pass::hash_password;
use async_trait::async_trait;
use chrono::Utc;
use sqlx::SqlitePool;
use uuid::Uuid;

pub struct UserService {
    pub pool: SqlitePool,
}

impl UserService {
    pub fn new(pool: SqlitePool) -> Self {
        Self { pool }
    }
}

#[async_trait]
pub trait UserCrud {
    async fn create_user(
        &self,
        dto: CreateUserDTO,
    ) -> Result<User, Box<dyn std::error::Error + Send + Sync>>;

    async fn get_all_users(&self) -> Result<Vec<User>, Box<dyn std::error::Error + Send + Sync>>;

    async fn get_user(
        &self,
        user_id: &Uuid,
    ) -> Result<Option<User>, Box<dyn std::error::Error + Send + Sync>>;

    async fn update_user(
        &self,
        user_id: &Uuid,
        dto: UpdateUserDTO,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>>;

    async fn delete_user(
        &self,
        user_id: &Uuid,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>>;

    async fn get_user_by_email(
        &self,
        email: &str,
    ) -> Result<Option<User>, Box<dyn std::error::Error + Send + Sync>>;
}

impl UserService {
    fn uuid_to_sql(uuid: &Uuid) -> String {
        uuid.to_string()
    }
}

#[async_trait]
impl UserCrud for UserService {
    async fn create_user(
        &self,
        dto: CreateUserDTO,
    ) -> Result<User, Box<dyn std::error::Error + Send + Sync>> {
        let id = Uuid::new_v4().to_string();
        let now = Utc::now();
        let password_hash = hash_password(&dto.password)?;

        let user = sqlx::query_as::<_, User>(
            r#"
              INSERT INTO users (id, email, password_hash, created_at, updated_at)
              VALUES (?, ?, ?, ?, ?)
              RETURNING id, email, password_hash, created_at, updated_at, deleted_at
              "#,
        )
        .bind(id)
        .bind(&dto.email)
        .bind(password_hash)
        .bind(now)
        .bind(now)
        .fetch_one(&self.pool)
        .await?;

        Ok(user)
    }
    async fn get_all_users(&self) -> Result<Vec<User>, Box<dyn std::error::Error + Send + Sync>> {
        let users = sqlx::query_as::<_, User>(
            r#"
                SELECT id, email, password_hash, created_at, updated_at, deleted_at
                FROM users
                WHERE deleted_at IS NULL
                "#,
        )
        .fetch_all(&self.pool)
        .await?;

        Ok(users)
    }

    async fn get_user_by_email(
        &self,
        email: &str,
    ) -> Result<Option<User>, Box<dyn std::error::Error + Send + Sync>> {
        let user = sqlx::query_as::<_, User>(
            r#"
            SELECT id, email, password_hash, created_at, updated_at, deleted_at
            FROM users
            WHERE email = ? AND deleted_at IS NULL
            "#,
        )
        .bind(email)
        .fetch_optional(&self.pool)
        .await?;

        Ok(user)
    }

    async fn get_user(
        &self,
        user_id: &Uuid,
    ) -> Result<Option<User>, Box<dyn std::error::Error + Send + Sync>> {
        let user = sqlx::query_as::<_, User>(
            r#"
               SELECT id, email, password_hash, created_at, updated_at, deleted_at
               FROM users
               WHERE id = ? AND deleted_at IS NULL
               "#,
        )
        .bind(user_id.to_string())
        .fetch_optional(&self.pool)
        .await?;

        Ok(user)
    }

    async fn update_user(
        &self,
        user_id: &Uuid,
        dto: UpdateUserDTO,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let now = Utc::now();
        let uuid_value = Self::uuid_to_sql(user_id);
        let existing = sqlx::query!(
            "SELECT email, password_hash FROM users WHERE id = ? AND deleted_at IS NULL",
            uuid_value
        )
        .fetch_one(&self.pool)
        .await?;

        let new_email = dto.email.unwrap_or(existing.email);
        let new_password_hash = match dto.password {
            Some(p) => hash_password(&p)?,
            None => existing.password_hash,
        };

        sqlx::query!(
            r#"
            UPDATE users
            SET email = ?, password_hash = ?, updated_at = ?
            WHERE id = ?
            "#,
            new_email,
            new_password_hash,
            now,
            uuid_value
        )
        .execute(&self.pool)
        .await?;

        Ok(())
    }

    async fn delete_user(
        &self,
        user_id: &Uuid,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let now = Utc::now();
        let uuid_value = Self::uuid_to_sql(user_id);
        sqlx::query!(
            r#"
            UPDATE users
            SET deleted_at = ?
            WHERE id = ?
            "#,
            now,
            uuid_value
        )
        .execute(&self.pool)
        .await?;

        Ok(())
    }
}
