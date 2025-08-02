use std::fs;

use sqlx::{Error, SqlitePool};

pub async fn run_migrations(pool: &SqlitePool) -> Result<(), Error> {
    let sql = fs::read_to_string("./db/model.sql")
        .expect("échec lors de la lecture du fichier model.sql");

    for statement in sql.split(";") {
        let trimmed = statement.trim();
        if !trimmed.is_empty() {
            sqlx::query(trimmed).execute(pool).await?;
        }
    }

    Ok(())
}
