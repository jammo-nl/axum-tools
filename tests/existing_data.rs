//! What is already in a database has to keep working after an upgrade of the crypto crates. These values were written by
//! argon2 0.5, chacha20poly1305 0.10 and webauthn-rs 0.5.
use axum_tools::{
    auth::{webauthn::PasskeyManager, *},
    stores::memory::MemoryAuthStore,
};
use webauthn_rs::prelude::{Passkey, Url};

const PASSWORD: &str = "correct horse battery";
const HASH: &str = "$argon2id$v=19$m=19456,t=2,p=1$qtzkXRYm0oc+Bit9TFaMHA$uK0ntWvqR1UTzn2exL6o5NTSH3I+NiZyohZb8ny4A4M";
const HASH_WITH_PEPPER: &str = "$argon2id$v=19$m=19456,t=2,p=1$0E1fgg00UGfvGozSFhrKJw$ui+r+G9vpR58WbcrtJ+Dn/s7tqyiNcIPdHAr4xSCQQM";
const BLOB: &str = "0100000007b23844f65a689a401878af3398bc4f2a08176eb7ae4d13146e0290ec34e801e8968fbfd76cbcfd48a95ef386c27f16ceae5f70e69c61d7fc9de4230e";
const PASSKEY: &str = r#"{"cred":{"cred_id":"AQIDBAUGBwgJCgsMDQ4PEA","cred":{"type_":"ES256","key":{"EC_EC2":{"curve":"SECP256R1","x":"axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY","y":"T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU"}}},"counter":3,"transports":["internal"],"user_verified":true,"backup_eligible":true,"backup_state":true,"registration_policy":"required","extensions":{"cred_protect":"Ignored","hmac_create_secret":"NotRequested","appid":"NotRequested","cred_props":{"Unsigned":{"rk":true}}},"attestation":{"data":"None","metadata":"None"},"attestation_format":"none"}}"#;

fn password(p: &str) -> Zeroizing<String> {
    Zeroizing::new(p.into())
}

/// An account whose hash is already in the store.
async fn with_hash(hash: &str, pepper: Option<&[u8]>) -> Auth {
    let id = uuid::Uuid::new_v4();
    let store = MemoryAuthStore::default();
    let user = User { id, username: "anna".into(), password_hash: Some(hash.into()), disabled: false, created_at: time::OffsetDateTime::now_utc() };
    store.create_user(&user).await.unwrap();
    let cfg = PasswordConfig { pepper: pepper.map(|p| Zeroizing::new(p.to_vec())), ..Default::default() };
    let passkeys = PasskeyManager::new("example.com", &Url::parse("https://example.com").unwrap(), "Example").unwrap();
    let builder = Auth::builder(store).password_config(cfg).passkeys(passkeys).keyring(Keyring::new(7, [42; 32]));
    #[cfg(any(feature = "password-reset", feature = "magic-link"))]
    let builder = builder.link_sender(NoMail);
    builder.build().unwrap()
}

#[cfg(any(feature = "password-reset", feature = "magic-link"))]
struct NoMail;
#[cfg(any(feature = "password-reset", feature = "magic-link"))]
#[async_trait::async_trait]
impl LinkSender for NoMail {
    async fn send(&self, _: LinkMessage) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        Ok(())
    }
}

#[tokio::test]
async fn passwords_still_match() {
    for (hash, pepper) in [(HASH, None), (HASH_WITH_PEPPER, Some(b"pepper".as_slice()))] {
        let auth = with_hash(hash, pepper).await;
        assert!(matches!(auth.login_password("anna", password("wrong password!!")).await, Err(AuthError::InvalidCredentials)));
        assert!(matches!(auth.login_password("anna", password(PASSWORD)).await, Ok(LoginOutcome::Authenticated(_))));
        // Same settings, so there is no reason to hash again.
        let user = auth.store().user_by_username("anna").await.unwrap().unwrap();
        assert_eq!(user.password_hash.as_deref(), Some(hash));
    }
}

#[test]
fn encrypted_secrets_can_still_be_read() {
    let bytes: Vec<u8> = (0..BLOB.len()).step_by(2).map(|i| u8::from_str_radix(&BLOB[i..i + 2], 16).unwrap()).collect();
    let blob = EncryptedBlob::from_bytes(&bytes).unwrap();
    let keys = Keyring::new(7, [42; 32]);
    assert_eq!(keys.decrypt(&blob, b"totp").unwrap().as_slice(), b"12345678901234567890");
    assert!(keys.decrypt(&blob, b"something else").is_err());
}

#[tokio::test]
async fn passkeys_can_still_be_read() {
    // Nothing lost, and written the same way: an instance that still runs the old version can read it too.
    let passkey: Passkey = serde_json::from_str(PASSKEY).unwrap();
    let json = |s: &str| serde_json::from_str::<serde_json::Value>(s).unwrap();
    assert_eq!(json(&serde_json::to_string(&passkey).unwrap()), json(PASSKEY));

    let auth = with_hash(HASH, None).await;
    let user = auth.store().user_by_username("anna").await.unwrap().unwrap();
    let Ok(LoginOutcome::Authenticated(session)) = auth.login_password("anna", password(PASSWORD)).await else { panic!("login") };
    let record = PasskeyRecord {
        id: uuid::Uuid::new_v4(),
        user_id: user.id,
        credential_id: passkey.cred_id().to_vec(),
        name: "phone".into(),
        data: PASSKEY.into(),
        created_at: user.created_at,
        last_used_at: None,
    };
    auth.store().passkey_insert(&record).await.unwrap();
    let fresh = auth.require_recent(&session).await.unwrap();
    auth.passkey_register_start(&fresh).await.unwrap();
}
