use core::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::CryptoError;

/// Domain-separation context strings for BLAKE3 `derive_key`.
const CTX_RECOVERY_KEK: &str = "limevault.v1.recovery-kek";
const CTX_LOCAL_DB_KEY: &str = "limevault.v1.local-db-key";
const CTX_CHUNK_ID_KEY: &str = "limevault.v1.chunk-id-key";
const CTX_META_LOG_KEY: &str = "limevault.v1.meta-log-key";
const CTX_PACK_INDEX_KEY: &str = "limevault.v1.pack-index-key";

/// Fill `dest` with cryptographically secure random bytes from the OS CSPRNG.
pub fn fill_random_bytes(dest: &mut [u8]) {
    getrandom::fill(dest).expect("OS CSPRNG failed");
}

/// Generate 32 cryptographically secure random bytes from the OS CSPRNG.
pub fn random_bytes_32() -> [u8; 32] {
    let mut out = [0u8; 32];
    fill_random_bytes(&mut out);
    out
}

/// Generate 24 cryptographically secure random bytes (XChaCha20-Poly1305 nonce).
pub fn random_nonce_24() -> [u8; 24] {
    let mut out = [0u8; 24];
    fill_random_bytes(&mut out);
    out
}

/// Generate 16 cryptographically secure random bytes (vault ID / file nonce prefix).
pub fn random_bytes_16() -> [u8; 16] {
    let mut out = [0u8; 16];
    fill_random_bytes(&mut out);
    out
}

macro_rules! define_secret_key {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(Clone, Zeroize, ZeroizeOnDrop)]
        pub struct $name([u8; 32]);

        impl $name {
            pub fn from_bytes(bytes: [u8; 32]) -> Self {
                Self(bytes)
            }

            pub fn generate() -> Self {
                Self(random_bytes_32())
            }

            pub fn as_bytes(&self) -> &[u8; 32] {
                &self.0
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), "([REDACTED])"))
            }
        }
    };
}

define_secret_key!(
    /// Vault Master Key (VMK): root secret wrapped in `vault.header`.
    VaultMasterKey
);

define_secret_key!(
    /// Key Encryption Key (KEK) derived from password or recovery key.
    KeyEncryptionKey
);

define_secret_key!(
    /// Subkey protecting the local `redb` encrypted page backend.
    LocalDbKey
);

define_secret_key!(
    /// Subkey used with keyed BLAKE3 to derive opaque content-addressed chunk IDs.
    ChunkIdKey
);

define_secret_key!(
    /// Subkey protecting cross-device encrypted CRDT metadata logs.
    MetaLogKey
);

define_secret_key!(
    /// Subkey protecting encrypted Packfile index footers.
    PackIndexKey
);

define_secret_key!(
    /// Independent per-file Data Encryption Key (DEK).
    FileDek
);

define_secret_key!(
    /// High-entropy Recovery Key shown to the user upon vault creation.
    RecoveryKey
);

impl RecoveryKey {
    /// Format as RFC4648 Base32 (no padding) grouped into 4-character blocks separated by `-`.
    pub fn to_display_string(&self) -> String {
        let encoded = base32::RFC4648_NOPAD.encode(&self.0);
        encoded
            .as_bytes()
            .chunks(4)
            .map(|c| core::str::from_utf8(c).expect("base32 is ASCII"))
            .collect::<Vec<_>>()
            .join("-")
    }

    /// Parse a user-entered recovery key (case-insensitive, ignores `-` and whitespace).
    pub fn from_display_string(input: &str) -> Result<Self, CryptoError> {
        let cleaned: String = input
            .chars()
            .filter(|c| !c.is_ascii_whitespace() && *c != '-')
            .map(|c| c.to_ascii_uppercase())
            .collect();

        let decoded = base32::RFC4648_NOPAD
            .decode(&cleaned)
            .map_err(|_| CryptoError::InvalidRecoveryKey)?;

        let bytes: [u8; 32] = decoded
            .try_into()
            .map_err(|_| CryptoError::InvalidRecoveryKey)?;
        Ok(Self(bytes))
    }

    pub(crate) fn derive_kek(&self) -> KeyEncryptionKey {
        KeyEncryptionKey(blake3::derive_key(CTX_RECOVERY_KEK, &self.0))
    }
}

/// Active unlocked key set for a vault session. All keys are zeroized on drop.
#[derive(Clone, Debug)]
pub struct VaultKeys {
    vmk: VaultMasterKey,
    local_db_key: LocalDbKey,
    chunk_id_key: ChunkIdKey,
    meta_log_key: MetaLogKey,
    pack_index_key: PackIndexKey,
}

impl VaultKeys {
    /// Derive all domain-separated subkeys from a `VaultMasterKey`.
    pub fn derive_from_vmk(vmk: VaultMasterKey) -> Self {
        let local_db_key = LocalDbKey(blake3::derive_key(CTX_LOCAL_DB_KEY, vmk.as_bytes()));
        let chunk_id_key = ChunkIdKey(blake3::derive_key(CTX_CHUNK_ID_KEY, vmk.as_bytes()));
        let meta_log_key = MetaLogKey(blake3::derive_key(CTX_META_LOG_KEY, vmk.as_bytes()));
        let pack_index_key = PackIndexKey(blake3::derive_key(CTX_PACK_INDEX_KEY, vmk.as_bytes()));
        Self {
            vmk,
            local_db_key,
            chunk_id_key,
            meta_log_key,
            pack_index_key,
        }
    }

    pub fn vmk(&self) -> &VaultMasterKey {
        &self.vmk
    }

    pub fn local_db_key(&self) -> &LocalDbKey {
        &self.local_db_key
    }

    pub fn chunk_id_key(&self) -> &ChunkIdKey {
        &self.chunk_id_key
    }

    pub fn meta_log_key(&self) -> &MetaLogKey {
        &self.meta_log_key
    }

    pub fn pack_index_key(&self) -> &PackIndexKey {
        &self.pack_index_key
    }

    /// Compute an opaque, vault-scoped content-addressed ID for an encrypted chunk.
    pub fn compute_chunk_id(&self, ciphertext: &[u8]) -> [u8; 32] {
        *blake3::keyed_hash(self.chunk_id_key.as_bytes(), ciphertext).as_bytes()
    }
}
