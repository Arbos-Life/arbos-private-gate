//! Safety codes: how two people see for themselves that no one stands between them.
//!
//! Which identity belongs to whom is the server's word. The code is made on each side from both identities, so two people who
//! compare it somewhere else see the same digits only if each has the other's real one. "It matches" signs that identity. From
//! then on the library sends that person nothing under another, until the person here decides.

use futures::{stream, StreamExt, TryStreamExt};
use matrix_sdk::encryption::identities::UserIdentity;
use matrix_sdk::ruma::{OwnedUserId, UserId};
use matrix_sdk::{Room, RoomMemberships};
use serde_json::{json, Value};
use sha2::{Digest, Sha512};

use crate::{failed, refused, Chats, Result};

/// 60 digits, the same in either order. Every field goes in behind its length, so no two pairs share an input.
fn code_of(a: (&UserId, &[u8; 32]), b: (&UserId, &[u8; 32])) -> String {
    let mut sides = [a, b].map(|(id, key)| (id.as_bytes(), key.as_slice()));
    sides.sort_unstable();
    let [(id_a, key_a), (id_b, key_b)] = sides;
    let mut hash = Sha512::new();
    for field in [b"arbos safety code v1", id_a, key_a, id_b, key_b] {
        hash.update((field.len() as u64).to_be_bytes());
        hash.update(field);
    }
    let five = |bytes: &[u8]| format!("{:05}", bytes.iter().fold(0u64, |n, byte| n << 8 | u64::from(*byte)) % 100_000);
    hash.finalize().chunks(5).take(12).map(five).collect::<Vec<_>>().join(" ")
}

/// A person and their code. `changed`: they were checked, and have another identity now.
fn person(mine: &UserIdentity, theirs: &UserIdentity) -> Result<Value> {
    let key = |one: &UserIdentity| one.master_key().get_first_key().ok_or_else(|| refused("NoIdentity"));
    let code = code_of((mine.user_id(), key(mine)?.as_bytes()), (theirs.user_id(), key(theirs)?.as_bytes()));
    let state = if theirs.is_verified() {
        "checked"
    } else if theirs.has_verification_violation() {
        "changed"
    } else {
        "unchecked"
    };
    Ok(json!({ "user_id": theirs.user_id(), "code": code, "state": state }))
}

impl Chats {
    /// The others in a chat. `fresh` asks the server for every identity, as codes that people compare need. Without it this is
    /// what the computer goes by when it sends; `everyone` is false while it may not know them all.
    pub async fn safety_codes(&self, room: &Room, fresh: bool) -> Result<Value> {
        if fresh {
            room.sync_members().await?;
        }
        let (everyone, mine) = (room.are_members_synced(), &self.own_identity(fresh).await?);
        let people: Vec<Value> = stream::iter(self.others(room).await?)
            .map(|user| async move {
                match self.identity(&user, fresh).await? {
                    Some(theirs) => person(mine, &theirs),
                    None => Ok(json!({ "user_id": user, "code": null, "state": "unchecked" })),
                }
            })
            .buffered(8)
            .try_collect()
            .await?;
        Ok(json!({ "everyone": everyone, "people": people }))
    }

    /// The code matches: signs that identity, the very one the code was made from.
    pub async fn safety_check(&self, room: &Room, user: &str, code: &str) -> Result<Value> {
        let theirs = self.compared(room, user, code).await?;
        theirs.verify().await.map_err(|error| failed("keys")(&error))?;
        let now = self.now(theirs.user_id()).await?;
        if now["code"] != code {
            return Err(refused("IdentityChanged"));
        }
        if now["state"] != "checked" {
            return Err(failed("keys")(&"the server did not keep the check"));
        }
        Ok(now)
    }

    /// Goes on, unchecked, with a person whose identity changed.
    pub async fn safety_withdraw(&self, room: &Room, user: &str, code: &str) -> Result<Value> {
        let theirs = self.compared(room, user, code).await?;
        if theirs.has_verification_violation() {
            theirs.withdraw_verification().await.map_err(|error| failed("keys")(&error))?;
        }
        self.now(theirs.user_id()).await
    }

    /// The identity that `user`, who is in the chat, has now, if `code` was made from it.
    async fn compared(&self, room: &Room, user: &str, code: &str) -> Result<UserIdentity> {
        room.sync_members().await?;
        let user = self.others(room).await?.into_iter().find(|one| one == user).ok_or_else(|| refused("NoIdentity"))?;
        let mine = self.own_identity(true).await?;
        let theirs = self.identity(&user, true).await?.ok_or_else(|| refused("NoIdentity"))?;
        if person(&mine, &theirs)?["code"] != code {
            return Err(refused("IdentityChanged"));
        }
        Ok(theirs)
    }
    async fn now(&self, user: &UserId) -> Result<Value> {
        person(&self.own_identity(false).await?, &self.identity(user, true).await?.ok_or_else(|| refused("NoIdentity"))?)
    }

    /// Everyone a key can go to but this account.
    async fn others(&self, room: &Room) -> Result<Vec<OwnedUserId>> {
        let members = room.members_no_sync(RoomMemberships::ACTIVE).await?;
        Ok(members.iter().map(|one| one.user_id().to_owned()).filter(|id| *id != self.me).collect())
    }
    /// Security: only one whose keys this computer holds. A code over an identity the server made up would prove nothing.
    async fn own_identity(&self, fresh: bool) -> Result<UserIdentity> {
        self.identity(&self.me, fresh).await?.filter(UserIdentity::is_verified).ok_or_else(|| refused("NotLinked"))
    }
    async fn identity(&self, user: &UserId, fresh: bool) -> Result<Option<UserIdentity>> {
        let encryption = self.client.encryption();
        if fresh {
            return Ok(encryption.request_user_identity(user).await?);
        }
        encryption.get_user_identity(user).await.map_err(|error| failed("keys")(&error))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_code_is_the_same_on_both_sides_and_for_no_other_pair() {
        let (ann, bob) = (UserId::parse("@ann:x").unwrap(), UserId::parse("@bob:x").unwrap());
        let code = code_of((&ann, &[1; 32]), (&bob, &[2; 32]));
        assert_eq!(code, code_of((&bob, &[2; 32]), (&ann, &[1; 32])));
        assert_ne!(code, code_of((&ann, &[2; 32]), (&bob, &[1; 32])));
        // Every Arbos app must show this for these two.
        let (ann, bob) = (UserId::parse("@ann:arbos.life").unwrap(), UserId::parse("@bob:arbos.life").unwrap());
        assert_eq!(code_of((&ann, &[1; 32]), (&bob, &[2; 32])), "71811 13238 23506 18546 91068 35039 92514 90054 82023 25275 87386 86648");
    }
}
