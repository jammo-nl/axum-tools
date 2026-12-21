use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use rand::{rngs::OsRng, RngCore};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::crypto::sha256_hex;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthLevel {
    /// The password is right, the second factor is still missing. Gives no access to `CurrentUser`.
    PendingMfa,
    Full,
}

impl AuthLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PendingMfa => "pending_mfa",
            Self::Full => "full",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "pending_mfa" => Some(Self::PendingMfa),
            "full" => Some(Self::Full),
            _ => None,
        }
    }
}

/// Opaque token of 256 bits. Only the SHA-256 hash ends up in the store,
/// so a leaked database yields no usable tokens.
macro_rules! opaque_token {
    ($(#[$m:meta])* $name:ident) => {
        $(#[$m])*
        #[derive(Clone, Zeroize, ZeroizeOnDrop)]
        pub struct $name(String);

        #[allow(dead_code)]
        impl $name {
            pub(crate) fn generate() -> Self {
                let mut b = [0u8; 32];
                OsRng.fill_bytes(&mut b);
                let t = URL_SAFE_NO_PAD.encode(b);
                b.zeroize();
                Self(t)
            }

            pub fn from_raw(raw: impl Into<String>) -> Self {
                Self(raw.into())
            }

            pub fn as_str(&self) -> &str {
                &self.0
            }

            pub(crate) fn hash(&self) -> String {
                sha256_hex(self.0.as_bytes())
            }
        }

        impl std::fmt::Debug for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(concat!(stringify!($name), "(..)"))
            }
        }
    };
}

opaque_token!(
    /// Session token (short-lived, sliding expiry).
    SessionToken
);

#[cfg(feature = "refresh")]
opaque_token!(
    /// Refresh token ("remember me"); single-use, rotated on every use.
    RefreshToken
);

#[cfg(feature = "links")]
opaque_token!(
    /// Token in an e-mail link (reset or magic link); single-use, short-lived, bound to one purpose.
    LinkToken
);

/// Random secret (256 bits, base64url), for example for the browser binding of a magic link.
#[cfg(feature = "links")]
#[allow(dead_code)]
pub(crate) fn random_secret() -> String {
    let mut b = [0u8; 32];
    OsRng.fill_bytes(&mut b);
    let t = URL_SAFE_NO_PAD.encode(b);
    b.zeroize();
    t
}
