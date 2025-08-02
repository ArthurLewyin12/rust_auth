pub fn hash_password(password: &str) -> Result<String, bcrypt::BcryptError> {
    bcrypt::hash(password, bcrypt::DEFAULT_COST)
}

pub fn compare_password(
    password: &str,
    hashed_password: &str,
) -> Result<bool, bcrypt::BcryptError> {
    bcrypt::verify(password, hashed_password)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_password_hashing_and_verification() {
        let password = "mon_mot_de_passe_secret";

        // Hash le mot de passe
        let hashed = hash_password(password).expect("Échec du hashage");

        // Vérifie que le mot de passe correspond
        assert!(compare_password(password, &hashed).expect("Échec de la vérification"));

        // Vérifie qu'un mauvais mot de passe ne correspond pas
        assert!(
            !compare_password("mauvais_mot_de_passe", &hashed).expect("Échec de la vérification")
        );
    }
}
