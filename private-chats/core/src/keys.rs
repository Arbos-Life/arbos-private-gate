//! The way back into an account's chats with nothing but its wallet. The library makes a random recovery key, which opens the
//! account's encrypted key backup. It is stored with the account, encrypted under a key that only the wallet can derive.

use base64::{engine::general_purpose::STANDARD, Engine as _};
use futures::StreamExt;
use matrix_sdk::encryption::recovery::RecoveryState;
use matrix_sdk::ruma::{events::GlobalAccountDataEventType, serde::Raw};
use matrix_sdk_store_encryption::{EncryptedValue, StoreCipher};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::Sha256;
use std::time::Duration;
use zeroize::Zeroizing;

use crate::{failed, plain, refused, Chats, Failure, Result};

const EVENT: &str = "life.arbos.recovery_wrap";
/// Where a computer keeps [`Wraps`] until the server has them. It holds nothing that opens without the wallet.
const PENDING: &[u8] = b"arbos.pending-recovery-wrap";
const MAX_WRAPPED: usize = 4096;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Wraps {
    v: u8,
    entries: Vec<Wrap>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Wrap {
    credential_id: String,
    /// [`Wrapped`] in base64.
    wrapped: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Wrapped {
    v: u8,
    cipher: Vec<u8>,
    key: EncryptedValue,
}

impl Wraps {
    fn parse(raw: &str) -> Result<Self> {
        let wraps: Self = serde_json::from_str(raw).map_err(|_| refused("WrongSecret"))?;
        let sound = |one: &Wrap| plain(&one.credential_id, 256) && plain(&one.wrapped, MAX_WRAPPED.div_ceil(3) * 4);
        (raw.len() <= 32 * 1024 && wraps.v == 1 && wraps.entries.len() <= 4 && wraps.entries.iter().all(sound))
            .then_some(wraps)
            .ok_or_else(|| refused("WrongSecret"))
    }
}

/// Security: `wallet_key` is 32 random bytes in hex, never anything a person chose. Bound to `user`, it opens no other account's.
fn cipher_key(wallet_key: &str, user: &str) -> Result<Zeroizing<[u8; 32]>> {
    let (mut secret, mut key) = (Zeroizing::new([0; 32]), Zeroizing::new([0; 32]));
    hex::decode_to_slice(wallet_key, secret.as_mut_slice()).map_err(|_| refused("WrongSecret"))?;
    if *secret == [0; 32] {
        return Err(refused("WrongSecret"));
    }
    let info = [b"arbos/recovery-wrap/v1\0", user.as_bytes()].concat();
    hkdf::Hkdf::<Sha256>::new(None, secret.as_slice()).expand(&info, key.as_mut_slice()).expect("32 bytes is a valid length");
    Ok(key)
}
fn wrap(recovery_key: &str, wallet_key: &str, user: &str) -> Result<String> {
    let bad = |error: matrix_sdk_store_encryption::Error| failed("keys")(&error);
    let cipher = StoreCipher::new().map_err(bad)?;
    let wrapped = Wrapped {
        v: 1,
        cipher: cipher.export_with_key(cipher_key(wallet_key, user)?.as_slice()).map_err(bad)?,
        key: cipher.encrypt_value_data(recovery_key.as_bytes().to_vec()).map_err(bad)?,
    };
    Ok(STANDARD.encode(serde_json::to_vec(&wrapped).map_err(|error| failed("keys")(&error))?))
}
fn unwrap(wrapped: &str, wallet_key: &str, user: &str) -> Result<Zeroizing<String>> {
    let open = || {
        let wrapped: Wrapped = serde_json::from_slice(&STANDARD.decode(wrapped).ok().filter(|raw| raw.len() <= MAX_WRAPPED)?)
            .ok()
            .filter(|one: &Wrapped| one.v == 1)?;
        let cipher = StoreCipher::import_with_key(cipher_key(wallet_key, user).ok()?.as_slice(), &wrapped.cipher).ok()?;
        String::from_utf8(cipher.decrypt_value_data(wrapped.key).ok()?).ok().filter(|key| !key.is_empty()).map(Zeroizing::new)
    };
    open().ok_or_else(|| refused("WrongSecret"))
}

impl Chats {
    /// `on`: this computer has the keys. `off`: the account never had any. `locked`: it has, and this computer needs them.
    pub async fn backup(&self) -> Result<&'static str> {
        let mut states = self.client.encryption().recovery().state_stream();
        let known = async {
            loop {
                match states.next().await {
                    Some(RecoveryState::Unknown) => continue,
                    Some(RecoveryState::Enabled) => return "on",
                    Some(RecoveryState::Disabled) => return "off",
                    Some(RecoveryState::Incomplete) | None => return "locked",
                }
            }
        };
        tokio::time::timeout(Duration::from_secs(30), known)
            .await
            .map_err(|_| Failure("keys", None, "the server has not said where the keys stand".into()))
    }

    /// Makes the account's way back, on its first computer. Security: never over one that is there, which would close the
    /// account's chats for good.
    pub async fn create_identity(&self, wallet_key: &str, credential_id: String) -> Result<Value> {
        cipher_key(wallet_key, self.me.as_str())?;
        if !plain(&credential_id, 256) {
            return Err(refused("WrongSecret"));
        }
        if self.store_way_back().await? {
            return Ok(Value::Null);
        }
        let encryption = self.client.encryption();
        encryption.wait_for_e2ee_initialization_tasks().await;
        if !encryption.cross_signing_status().await.is_some_and(|status| status.is_complete()) {
            return Err(refused("NoIdentity"));
        }
        let state = self.backup().await?;
        let key = Zeroizing::new(if state == "on" && self.recovery_wraps().await? == json!([]) {
            // This computer has the keys, and was cut off before it had kept the way back. Nothing can open the old one.
            encryption.recovery().reset_key().await?
        } else {
            let mine = self.client.device_id();
            let others = encryption
                .get_user_devices(&self.me)
                .await?
                .devices()
                .any(|one| Some(one.device_id()) != mine && one.is_cross_signed_by_owner());
            if others || state != "off" || encryption.secret_storage().is_enabled().await? {
                return Err(refused("IdentityExists"));
            }
            encryption.recovery().enable().await?
        });
        let wraps = Wraps { v: 1, entries: vec![Wrap { credential_id, wrapped: wrap(&key, wallet_key, self.me.as_str())? }] };
        // Kept here first: an account whose way back was never stored could not be opened anywhere else.
        self.client.state_store().set_custom_value(PENDING, serde_json::to_vec(&wraps).map_err(|error| failed("keys")(&error))?).await?;
        self.store_way_back().await?;
        Ok(Value::Null)
    }

    /// Stores what an earlier try could not. Resolves with whether there was anything.
    pub async fn store_way_back(&self) -> Result<bool> {
        let store = self.client.state_store();
        let Some(kept) = store.get_custom_value(PENDING).await? else { return Ok(false) };
        let wraps = Wraps::parse(std::str::from_utf8(&kept).map_err(|_| refused("WrongSecret"))?)?;
        let raw = Raw::new(&wraps).map_err(|error| failed("keys")(&error))?.cast_unchecked();
        self.client.account().set_account_data_raw(GlobalAccountDataEventType::from(EVENT), raw).await?;
        let _ = store.remove_custom_value(PENDING).await;
        Ok(true)
    }

    pub async fn recovery_wraps(&self) -> Result<Value> {
        self.store_way_back().await?;
        let stored = self.client.account().fetch_account_data(GlobalAccountDataEventType::from(EVENT)).await?;
        Ok(json!(stored.map(|raw| Wraps::parse(raw.json().get())).transpose()?.map_or(Vec::new(), |wraps| wraps.entries)))
    }

    pub async fn recover(&self, wrapped: &str, wallet_key: &str) -> Result<Value> {
        let key = unwrap(wrapped, wallet_key, self.me.as_str())?;
        self.client.encryption().recovery().recover(&key).await?;
        Ok(Value::Null)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_way_back_opens_for_its_wallet_and_account_alone() {
        let (mine, other) = ("11".repeat(32), "22".repeat(32));
        let wrapped = wrap("the key", &mine, "@ann:x").unwrap();
        assert_eq!(unwrap(&wrapped, &mine, "@ann:x").unwrap().as_str(), "the key");
        assert!(unwrap(&wrapped, &other, "@ann:x").is_err());
        assert!(unwrap(&wrapped, &mine, "@bob:x").is_err());
        assert!(unwrap(&wrapped[4..], &mine, "@ann:x").is_err());
        assert!(wrap("the key", &"00".repeat(32), "@ann:x").is_err());
    }

    #[test]
    fn what_the_server_answers_is_checked() {
        assert!(Wraps::parse(r#"{"v":1,"entries":[{"credential_id":"a","wrapped":"AA=="}]}"#).is_ok());
        for raw in
            [r#"{"v":2,"entries":[]}"#, r#"{"v":1,"entries":[],"more":1}"#, r#"{"v":1,"entries":[{"credential_id":"","wrapped":"AA=="}]}"#]
        {
            assert!(Wraps::parse(raw).is_err());
        }
    }
}
