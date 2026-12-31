//! The keys of a private account's encrypted chats. The app starts this program and speaks to it in JSON lines. The first
//! line is `{"id", "op": "start", ...}`, every later one a request `{"id", "op", ...}`, answered `{"id", "ok": true, "value"}`
//! or `{"id", "ok": false, "error"}`. Between answers come events: `rooms`, `timeline` and `connection`.
//!
//! Encryption, keys and the network are matrix-sdk's. This program says which chats and messages the app may show, and:
//! - the session and the store's key arrive on stdin only, and no answer holds a key;
//! - only an encrypted chat is listed, read or written, and in one only what arrived encrypted is a message;
//! - only devices that their owner's identity signed are sent keys or believed;
//! - a message whose key came out of the account's backup is marked `restored`: the server could have put that key there.

// matrix-sdk's futures are deep.
#![recursion_limit = "256"]

mod keys;
mod safety;

use std::collections::{BTreeSet, HashMap};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use futures::StreamExt;
use matrix_sdk::authentication::{matrix::MatrixSession, SessionTokens};
use matrix_sdk::deserialized_responses::{
    DeviceLinkProblem, RawAnySyncOrStrippedState, TimelineEvent, VerificationLevel, VerificationState,
};
use matrix_sdk::encryption::{BackupDownloadStrategy, EncryptionSettings};
use matrix_sdk::event_cache::DecryptionRetryRequest;
use matrix_sdk::ruma::api::client::sync::sync_events::v5::request;
use matrix_sdk::ruma::events::StateEventType;
use matrix_sdk::ruma::{OwnedRoomId, OwnedUserId, RoomId, TransactionId, UserId};
use matrix_sdk::{Client, Room, SessionMeta, SlidingSyncList, SlidingSyncMode};
use matrix_sdk_crypto::{CollectStrategy, DecryptionSettings, TrustRequirement};
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::io::AsyncWriteExt;
use tokio::sync::{broadcast::error::RecvError, mpsc};
use tokio::time::{sleep, Instant};
use tokio_util::codec::{FramedRead, LinesCodec};
use zeroize::Zeroizing;

const MAX_LINE: usize = 64 * 1024;
/// Room for more than 150 of the longest messages. A chat shows no more than fits.
const MAX_ANSWER: usize = 8 * 1024 * 1024;
const MAX_TEXT: usize = 32 * 1024;
/// How many messages a chat opens with, and how many pages are asked for to find them: a page can hold none. While there is no
/// message at all it goes on for longer, so nobody can make a chat look empty.
const PAGE: u16 = 50;
const PAGES: usize = 8;
const PAGES_TO_FIRST: usize = 200;
/// How soon a locked message is tried again. Every try after that waits twice as long as the one before, up to an hour.
const RETRY: Duration = Duration::from_secs(5);

/// Why a request failed: `kind`, and `refusal` for what the app has words for.
#[derive(Debug)]
pub struct Failure(pub &'static str, pub Option<&'static str>, pub String);
pub type Result<T> = std::result::Result<T, Failure>;

pub fn refused(why: &'static str) -> Failure {
    Failure("refused", Some(why), why.into())
}
pub fn failed(kind: &'static str) -> impl Fn(&dyn std::fmt::Display) -> Failure {
    move |error| Failure(kind, None, error.to_string().chars().take(300).collect())
}
macro_rules! failures { ($($error:ty => $kind:literal),*) => { $(impl From<$error> for Failure {
    fn from(error: $error) -> Self { failed($kind)(&error) }
})* } }
failures!(matrix_sdk::Error => "homeserver", matrix_sdk::HttpError => "homeserver", matrix_sdk::event_cache::EventCacheError => "homeserver",
    matrix_sdk::StoreError => "keys", matrix_sdk::encryption::recovery::RecoveryError => "keys", matrix_sdk::encryption::secret_storage::SecretStorageError => "keys");

/// The first line. `store_key` encrypts the store; the app keeps it in the keychain.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Start {
    homeserver: String,
    user_id: String,
    access_token: Zeroizing<String>,
    device_id: String,
    store_dir: PathBuf,
    store_key: Zeroizing<String>,
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum Op {
    Backup {},
    Snapshot {},
    OpenRoom {
        room_id: String,
    },
    LoadOlder {
        room_id: String,
    },
    SendText {
        room_id: String,
        text: String,
        local_id: String,
    },
    SafetyCodes {
        room_id: String,
        fresh: bool,
    },
    SafetyCheck {
        room_id: String,
        user_id: String,
        code: String,
    },
    SafetyWithdraw {
        room_id: String,
        user_id: String,
        code: String,
    },
    CreateIdentity {
        wrap_key: Zeroizing<String>,
        credential_id: String,
    },
    RecoveryWraps {},
    /// `credential_id` names the one the app chose.
    #[allow(dead_code)]
    RecoverWithWrap {
        credential_id: String,
        wrapped: String,
        wrap_key: Zeroizing<String>,
    },
}

fn plain(value: &str, max: usize) -> bool {
    (1..=max).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_graphic())
}

/// A chat that is on screen: how many messages of it, and the ones that are still being sent.
#[derive(Default)]
struct Open {
    shown: usize,
    sending: Vec<Value>,
    locked: usize,
    /// When the locked ones are tried again, and how long the try after that waits.
    retry: Option<(Instant, Duration)>,
}

pub struct Chats {
    pub client: Client,
    pub me: OwnedUserId,
    out: mpsc::UnboundedSender<Value>,
    open: Mutex<HashMap<OwnedRoomId, Open>>,
    /// Held while a chat's messages are read and told, so an older list never follows a newer one.
    telling: tokio::sync::Mutex<()>,
}

impl Chats {
    async fn start(start: Start, out: mpsc::UnboundedSender<Value>) -> Result<Arc<Self>> {
        let bad = |what: &'static str| Failure("bad_request", None, what.into());
        let me = UserId::parse(&start.user_id).map_err(|_| bad("user_id"))?;
        let named = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'-';
        if !start.homeserver.starts_with("https://") && !start.homeserver.starts_with("http://127.0.0.1:") {
            return Err(bad("homeserver"));
        }
        if !plain(&start.access_token, 4096) || !plain(&start.device_id, 128) || !start.device_id.bytes().all(named) {
            return Err(bad("session"));
        }
        if !start.store_dir.is_absolute() || hex::decode(start.store_key.as_str()).map_or(true, |key| key.len() != 32) {
            return Err(bad("store"));
        }
        let store = start.store_dir.join(&start.device_id);
        std::fs::create_dir_all(&store).map_err(|error| failed("store")(&error))?;
        #[cfg(unix)]
        std::fs::set_permissions(&store, std::os::unix::fs::PermissionsExt::from_mode(0o700)).map_err(|error| failed("store")(&error))?;
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(60))
            .user_agent("Arbos")
            .build()
            .map_err(|error| failed("homeserver")(&error))?;
        let client = Client::builder()
            .homeserver_url(&start.homeserver)
            .http_client(http)
            .sqlite_store(&store, Some(&start.store_key))
            .with_encryption_settings(EncryptionSettings {
                auto_enable_cross_signing: true,
                backup_download_strategy: BackupDownloadStrategy::OneShot,
                auto_enable_backups: true,
            })
            // Security: the server can add a device to anyone's account. One that its owner's identity has not signed is
            // sent no key.
            .with_room_key_recipient_strategy(CollectStrategy::IdentityBasedStrategy)
            // What such a device sends stays locked by `trust`. The library's own rule for that forgets that a key came out of
            // the backup when it hears of the sender's device again, and then keeps the account's own history locked for good.
            .with_decryption_settings(DecryptionSettings { sender_device_trust_requirement: TrustRequirement::Untrusted })
            .build()
            .await
            .map_err(|error| failed("session")(&error))?;
        client
            .restore_session(MatrixSession {
                meta: SessionMeta { user_id: me.clone(), device_id: start.device_id.as_str().into() },
                tokens: SessionTokens { access_token: start.access_token.to_string(), refresh_token: None },
            })
            .await
            .map_err(|error| failed("session")(&error))?;
        client.event_cache().subscribe()?;
        let this = Arc::new(Self { client, me, out, open: Mutex::default(), telling: tokio::sync::Mutex::default() });
        tokio::spawn(this.clone().watch());
        tokio::spawn(this.clone().sync());
        tokio::spawn(this.clone().unlock_later());
        Ok(this)
    }

    fn tell(&self, event: Value) {
        let _ = self.out.send(event);
    }

    /// Asks the server for what is new, for as long as the program runs.
    async fn sync(self: Arc<Self>) {
        let mut wait = Duration::from_secs(1);
        loop {
            if let Err(error) = self.sync_until_refused(&mut wait).await {
                self.tell(json!({ "event": "connection", "connected": false, "error": error.2 }));
            }
            sleep(wait).await;
            wait = (wait * 2).min(Duration::from_secs(30));
        }
    }
    async fn sync_until_refused(&self, wait: &mut Duration) -> Result<()> {
        let (mut e2ee, mut to_device, mut account) =
            (request::E2EE::default(), request::ToDevice::default(), request::AccountData::default());
        (e2ee.enabled, to_device.enabled, account.enabled) = (Some(true), Some(true), Some(true));
        let state = |kind: &str, key: &str| (StateEventType::from(kind), key.to_owned());
        let list = SlidingSyncList::builder("all")
            .sync_mode(SlidingSyncMode::new_selective().add_range(0..=1999))
            .timeline_limit(1)
            .required_state(vec![
                state("m.room.create", ""),
                state("m.room.encryption", ""),
                state("life.arbos.chat", ""),
                // Who joined and who left, as it happens: the next key goes to the members this device knows of.
                state("m.room.member", self.me.as_str()),
                state("m.room.member", "$LAZY"),
            ]);
        let poll = Duration::from_secs(30);
        let sync = self
            .client
            .sliding_sync("arbos")?
            .poll_timeout(poll)
            .network_timeout(poll + Duration::from_secs(10))
            .with_e2ee_extension(e2ee)
            .with_to_device_extension(to_device)
            .with_account_data_extension(account)
            .add_list(list)
            .build()
            .await?;
        let stream = sync.sync();
        futures::pin_mut!(stream);
        while let Some(next) = stream.next().await {
            next?;
            *wait = Duration::from_secs(1);
            self.tell(json!({ "event": "connection", "connected": true, "error": null }));
            let _ = self.store_way_back().await;
            self.tell_rooms().await;
        }
        Ok(())
    }

    /// Hears of every change to a chat's messages, one that a late key opened included.
    async fn watch(self: Arc<Self>) {
        let mut updates = self.client.event_cache().subscribe_to_room_generic_updates();
        loop {
            let changed = match updates.recv().await {
                Ok(update) => vec![update.room_id],
                Err(RecvError::Lagged(_)) => self.open.lock().unwrap().keys().cloned().collect(),
                Err(RecvError::Closed) => return,
            };
            for id in changed {
                let Some(room) = self.client.get_room(&id) else { continue };
                if self.open.lock().unwrap().contains_key(&id) {
                    self.tell_rows(&room).await;
                } else if room.encryption_state().is_encrypted() {
                    // What came last may be no message. Then the list needs the one before it, and what is found is an update too.
                    tokio::spawn(async move {
                        if let Ok((cache, _)) = room.event_cache().await {
                            if cache.events().await.is_ok_and(|events| !events.iter().any(|event| message(event).is_some())) {
                                let _ = cache.pagination().run_backwards_once(PAGE).await;
                            }
                        }
                    });
                }
            }
            self.tell_rooms().await;
        }
    }

    /// Security: which room a chat is, is the server's word. A room that is not encrypted, or not known to be, is no chat here.
    async fn room(&self, id: &str) -> Result<Room> {
        let none = || Failure("no_room", None, "no such chat".into());
        let room = self.client.get_room(&RoomId::parse(id).map_err(|_| none())?).ok_or_else(none)?;
        let until = Instant::now() + Duration::from_secs(5);
        while !room.latest_encryption_state().await?.is_encrypted() {
            if Instant::now() >= until {
                return Err(none());
            }
            sleep(Duration::from_millis(100)).await;
        }
        Ok(room)
    }

    async fn tell_rooms(&self) {
        self.tell(json!({ "event": "rooms", "snapshot": self.snapshot().await }));
    }
    /// The encrypted chats: which room each one is, and when its newest message came from whom.
    async fn snapshot(&self) -> Value {
        let mut people = Vec::new();
        for room in self.client.joined_rooms() {
            let (Some(chat), Some(made)) = (state_of(&room, "life.arbos.chat").await, state_of(&room, "m.room.create").await) else {
                continue;
            };
            // Security: a member can change the first of these. Nobody can change what the room was made as.
            let id = chat["chat_id"].as_str().filter(|id| plain(id, 64) && made["life.arbos.chat_id"] == **id);
            let listed =
                matches!(chat["kind"].as_str(), Some("dm" | "group")) && chat["project_id"].is_null() && chat["closed_at"].is_null();
            let (Some(id), true, Ok(true)) = (id, listed, room.latest_encryption_state().await.map(|state| state.is_encrypted())) else {
                continue;
            };
            let events = match room.event_cache().await {
                Ok((cache, _)) => cache.events().await.unwrap_or_default(),
                Err(_) => continue,
            };
            let last = events.iter().rev().find_map(message);
            people.push(json!({ "room_id": room.room_id(), "chat_id": id, "encrypted": true,
                "last_ts": last.as_ref().map_or(0, |row| row.at), "last_sender": last.map(|row| member(&row.from)) }));
        }
        json!({ "people": people })
    }

    async fn tell_rows(&self, room: &Room) {
        let shown = self.open.lock().unwrap().get(room.room_id()).map_or(0, |open| open.shown);
        if self.fill(room, shown.max(PAGE.into()), true).await.is_ok() {
            let _ = self.rows(room).await;
        }
    }
    /// Sees to it that this computer has the chat's newest messages with none missing between them, `want` or more where there
    /// are as many. Resolves with whether they reach its beginning. After a gap the library keeps only what is newer, so this
    /// pages back until there are enough again. `offline`: what this computer has will do when the server cannot be asked.
    async fn fill(&self, room: &Room, want: usize, offline: bool) -> Result<bool> {
        if !room.are_members_synced() {
            let _ = tokio::time::timeout(Duration::from_secs(5), room.sync_members()).await;
        }
        let (cache, _) = room.event_cache().await?;
        let mut start = false;
        for page in 0.. {
            let have = cache.events().await?.iter().filter_map(message).count();
            if start || have >= want || (have > 0 && page >= PAGES) {
                break;
            }
            if page >= PAGES_TO_FIRST {
                return Err(failed("homeserver")(&"no message in all of these pages"));
            }
            match cache.pagination().run_backwards_once(PAGE).await {
                Ok(older) => start = older.reached_start,
                Err(_) if offline && have > 0 => break,
                Err(error) => return Err(error.into()),
            }
        }
        Ok(start)
    }
    /// Tells the app the messages this computer has. Resolves with them, and with whether they are more than one answer holds.
    async fn rows(&self, room: &Room) -> Result<(Vec<Value>, bool)> {
        let (cache, _) = room.event_cache().await?;
        let _one_at_a_time = self.telling.lock().await;
        let read: Vec<Message> = cache.events().await?.iter().filter_map(message).collect();
        let (mut names, mut rows) = (HashMap::new(), Vec::new());
        for one in &read {
            if !names.contains_key(&one.from) {
                names.insert(one.from.clone(), name(room, &one.from).await);
            }
            let mut shown = row(&one.id, &member(&one.from), &names[&one.from], &one.text, one.at, one.locked, false);
            shown["restored"] = json!(one.restored);
            rows.push(shown);
        }
        {
            let mut open = self.open.lock().unwrap();
            let open = open.entry(room.room_id().to_owned()).or_default();
            open.shown = rows.len();
            let locked = read.iter().filter(|one| one.locked).count();
            if locked == 0 {
                open.retry = None;
            } else if locked > open.locked {
                open.retry = Some((Instant::now() + RETRY, RETRY * 2));
            }
            open.locked = locked;
            open.sending.retain(|mine| !read.iter().any(|one| one.from == self.me && one.sent_as.as_deref() == mine["id"].as_str()));
            rows.extend(open.sending.iter().cloned());
        }
        let all = rows.len();
        let rows = newest(rows);
        self.tell(json!({ "event": "timeline", "room_id": room.room_id(), "rows": rows }));
        let cut = rows.len() < all;
        Ok((rows, cut))
    }
    /// Tries the chat's locked messages again. The library does so by itself only when their key arrives from its sender: not
    /// when another computer of the account put it in the backup after this one had read that, when it had arrived before the
    /// program ended, or when the person decided about whoever sent them.
    async fn unlock(&self, room: &Room) -> Result<()> {
        let (mut utd_session_ids, mut refresh_info_session_ids) = (BTreeSet::new(), BTreeSet::new());
        for event in room.event_cache().await?.0.events().await? {
            if let (Some(Message { locked: true, .. }), Some(session)) = (message(&event), event.kind.session_id()) {
                let sessions = if event.encryption_info().is_some() { &mut refresh_info_session_ids } else { &mut utd_session_ids };
                sessions.insert(session.to_owned());
            }
        }
        if !utd_session_ids.is_empty() {
            let _ = self.client.encryption().backups().download_room_keys_for_room(room.room_id()).await;
        }
        let room_id = room.room_id().to_owned();
        self.client.event_cache().request_decryption(DecryptionRetryRequest { room_id, utd_session_ids, refresh_info_session_ids });
        Ok(())
    }
    async fn unlock_later(self: Arc<Self>) {
        loop {
            sleep(RETRY).await;
            let now = Instant::now();
            let due: Vec<OwnedRoomId> = self
                .open
                .lock()
                .unwrap()
                .iter_mut()
                .filter_map(|(id, open)| {
                    let (_, wait) = open.retry.filter(|(at, _)| *at <= now)?;
                    open.retry = Some((now + wait, (wait * 2).min(Duration::from_secs(3600))));
                    Some(id.clone())
                })
                .collect();
            for room in due.iter().filter_map(|id| self.client.get_room(id)) {
                let _ = self.unlock(&room).await;
            }
        }
    }

    /// Shown at once, and taken back when it did not go. `local_id` is the same for another try, so none arrives twice.
    async fn send(&self, room: &Room, text: &str, local_id: &str) -> Result<Value> {
        let at = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |since| since.as_millis() as i64);
        self.open.lock().unwrap().entry(room.room_id().to_owned()).or_default().sending.push(row(
            local_id,
            &member(&self.me),
            "",
            text,
            at,
            false,
            true,
        ));
        self.tell_rows(room).await;
        let content = json!({ "msgtype": "m.text", "body": text, "life.arbos.id": local_id });
        let sent = room.send_raw("m.room.message", content).with_transaction_id(<&TransactionId>::from(local_id)).await;
        if sent.is_err() {
            if let Some(open) = self.open.lock().unwrap().get_mut(room.room_id()) {
                open.sending.retain(|mine| mine["id"] != local_id);
            }
            self.tell_rows(room).await;
        }
        Ok(json!(sent?.response.event_id))
    }

    async fn answer(&self, op: Op) -> Result<Value> {
        Ok(match op {
            Op::Backup {} => json!(self.backup().await?),
            Op::Snapshot {} => self.snapshot().await,
            Op::OpenRoom { room_id } => {
                let room = self.room(&room_id).await?;
                self.fill(&room, PAGE.into(), true).await?;
                let (rows, _) = self.rows(&room).await?;
                self.unlock(&room).await?;
                json!(rows)
            }
            Op::LoadOlder { room_id } => {
                let room = self.room(&room_id).await?;
                let shown = || self.open.lock().unwrap().get(room.room_id()).map_or(0, |open| open.shown);
                let before = shown();
                let start = self.fill(&room, before + 1, false).await?;
                let (rows, cut) = self.rows(&room).await?;
                if cut || (start && shown() <= before) {
                    Value::Null
                } else {
                    json!(rows)
                }
            }
            Op::SendText { room_id, text, local_id } => {
                if text.trim().is_empty()
                    || text.len() > MAX_TEXT
                    || !plain(&local_id, 64)
                    || !local_id.bytes().all(|b| b.is_ascii_alphanumeric())
                {
                    return Err(Failure("bad_request", None, "not a message".into()));
                }
                self.send(&self.room(&room_id).await?, &text, &local_id).await?
            }
            Op::SafetyCodes { room_id, fresh } => {
                let room = self.room(&room_id).await?;
                let codes = self.safety_codes(&room, fresh).await?;
                if fresh {
                    self.unlock(&room).await?;
                }
                codes
            }
            Op::SafetyCheck { room_id, user_id, code } => {
                let room = self.room(&room_id).await?;
                let now = self.safety_check(&room, &user_id, &code).await?;
                self.unlock(&room).await?;
                now
            }
            Op::SafetyWithdraw { room_id, user_id, code } => {
                let room = self.room(&room_id).await?;
                let now = self.safety_withdraw(&room, &user_id, &code).await?;
                self.unlock(&room).await?;
                now
            }
            Op::CreateIdentity { wrap_key, credential_id } => self.create_identity(&wrap_key, credential_id).await?,
            Op::RecoveryWraps {} => self.recovery_wraps().await?,
            Op::RecoverWithWrap { credential_id: _, wrapped, wrap_key } => self.recover(&wrapped, &wrap_key).await?,
        })
    }
}

async fn state_of(room: &Room, kind: &str) -> Option<Value> {
    let raw = match room.get_state_event(kind.into(), "").await.ok()?? {
        RawAnySyncOrStrippedState::Sync(raw) => raw.json().get().to_owned(),
        RawAnySyncOrStrippedState::Stripped(raw) => raw.json().get().to_owned(),
    };
    Some(serde_json::from_str::<Value>(&raw).ok()?["content"].take())
}

/// `@name:server` as the app writes a person.
fn member(user: &UserId) -> String {
    format!("user:{}", user.localpart())
}
/// Security: people name themselves. A name that looks like another member's is shown with the account it belongs to.
async fn name(room: &Room, user: &UserId) -> String {
    match room.get_member_no_sync(user).await {
        Ok(Some(member)) if member.name_ambiguous() => format!("{} ({})", member.name(), user.localpart()),
        Ok(Some(member)) => member.name().to_owned(),
        _ => user.localpart().to_owned(),
    }
}

fn row(id: &str, sender: &str, name: &str, text: &str, at: i64, locked: bool, pending: bool) -> Value {
    json!({ "id": id, "sender": sender, "sender_name": name, "text": text, "created_at": at, "locked": locked, "pending": pending })
}

/// The newest rows that fit in one answer. Nobody can keep a chat from opening by sending long messages.
fn newest(mut rows: Vec<Value>) -> Vec<Value> {
    let mut left = MAX_ANSWER - 1024;
    let over = rows.iter().rposition(|row| match left.checked_sub(row.to_string().len() + 1) {
        Some(rest) => {
            left = rest;
            false
        }
        None => true,
    });
    rows.drain(..over.map_or(0, |at| at + 1));
    rows
}

const LOCKED: &str = "🔒 Waiting for this message's key";

/// An event that the app shows as a message.
#[derive(Debug, PartialEq)]
struct Message {
    id: String,
    from: OwnedUserId,
    text: String,
    at: i64,
    locked: bool,
    /// What the sender's app called it while it was being sent.
    sent_as: Option<String>,
    /// Its key came out of the backup, and nothing proves whose it was.
    restored: bool,
}
fn message(event: &TimelineEvent) -> Option<Message> {
    let trust = event.encryption_info().map(|info| trust(&info.verification_state));
    let mut one = read(&serde_json::from_str(event.raw().json().get()).ok()?, trust.is_some())?;
    one.restored = trust == Some(Trust::Restored);
    if trust == Some(Trust::Nobody) {
        (one.locked, one.text) = (true, LOCKED.into());
    }
    Some(one)
}
#[derive(Debug, PartialEq)]
enum Trust {
    /// It came from a device that the sender's own identity signed.
    Sender,
    /// Its key came out of the backup, or it cannot be told whose it was.
    Restored,
    Nobody,
}
/// Security: whose message it is, by what the library found out about its key. Everything that is not named here stays locked.
fn trust(state: &VerificationState) -> Trust {
    match state {
        VerificationState::Verified | VerificationState::Unverified(VerificationLevel::UnverifiedIdentity) => Trust::Sender,
        VerificationState::Unverified(VerificationLevel::None(DeviceLinkProblem::InsecureSource)) => Trust::Restored,
        VerificationState::Unverified(_) => Trust::Nobody,
    }
}
/// Security: in these rooms a message that did not arrive encrypted is whatever the server chose to write, so it is none. So is
/// one that claims to be from someone else than who sent it.
fn read(event: &Value, decrypted: bool) -> Option<Message> {
    let (content, kind) = (&event["content"], event["type"].as_str()?);
    let from = UserId::parse(event["sender"].as_str()?).ok()?;
    let locked = kind == "m.room.encrypted";
    // Other Arbos apps send reactions too, and say so on the outside: one that is locked is no locked message.
    let aside = content["m.relates_to"]["rel_type"].as_str().is_some_and(|kind| kind.starts_with("life.arbos."));
    let claimed = content["life.arbos.sender"].as_str().is_some_and(|name| name != member(&from));
    if event["unsigned"]["redacted_because"].is_object() || aside || claimed || !(locked || (kind == "m.room.message" && decrypted)) {
        return None;
    }
    let before = event["unsigned"]["membership"].as_str().is_some_and(|then| then != "join");
    let text = match locked {
        true if before => "🔒 Sent before you joined",
        true => LOCKED,
        false => content["body"].as_str().unwrap_or_default(),
    };
    Some(Message {
        id: event["event_id"].as_str()?.into(),
        from,
        text: text.into(),
        at: event["origin_server_ts"].as_i64().unwrap_or(0),
        locked,
        sent_as: content["life.arbos.id"].as_str().map(str::to_owned),
        restored: false,
    })
}

/// A request's `id` and the rest of it. Security: why a line is refused never repeats what was in it.
fn parse<T: serde::de::DeserializeOwned>(line: &str) -> std::result::Result<(u64, T), Option<u64>> {
    let mut value: Value = serde_json::from_str(line).map_err(|_| None)?;
    let id = value.as_object_mut().and_then(|all| all.remove("id")).and_then(|id| id.as_u64()).ok_or(None)?;
    Ok((id, serde_json::from_value(value).map_err(|_| Some(id))?))
}
fn reply(id: Option<u64>, answer: Result<Value>) -> Value {
    match answer {
        Ok(value) => json!({ "id": id, "ok": true, "value": value }),
        Err(Failure(kind, refusal, message)) => {
            json!({ "id": id, "ok": false, "error": { "kind": kind, "refusal": refusal, "message": message } })
        }
    }
}
fn not_a_request() -> Failure {
    Failure("bad_request", None, "not a request".into())
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum First {
    Start(Start),
}

#[tokio::main]
async fn main() {
    let (out, mut answers) = mpsc::unbounded_channel::<Value>();
    let writer = tokio::spawn(async move {
        let mut stdout = tokio::io::stdout();
        while let Some(answer) = answers.recv().await {
            let mut line = answer.to_string();
            if line.len() > MAX_ANSWER {
                line = reply(answer["id"].as_u64(), Err(Failure("bad_request", None, "the answer is too long".into()))).to_string();
            }
            line.push('\n');
            if stdout.write_all(line.as_bytes()).await.is_err() || stdout.flush().await.is_err() {
                std::process::exit(0);
            }
        }
    });
    let mut lines = FramedRead::new(tokio::io::stdin(), LinesCodec::new_with_max_length(MAX_LINE)).map(|line| line.map(Zeroizing::new));
    let first = lines.next().await.and_then(|line| line.ok()).map_or(Err(None), |line| parse::<First>(&line));
    let (id, started) = match first {
        Ok((id, First::Start(start))) => (Some(id), Chats::start(start, out.clone()).await),
        Err(id) => (id, Err(not_a_request())),
    };
    let chats = match started {
        Ok(chats) => chats,
        Err(why) => {
            let _ = out.send(reply(id, Err(why)));
            drop(out);
            let _ = writer.await;
            std::process::exit(1);
        }
    };
    let _ = out.send(reply(id, Ok(json!({ "user_id": chats.me }))));
    while let Some(line) = lines.next().await {
        let (chats, out) = (chats.clone(), out.clone());
        match line.map_or(Err(None), |line| parse::<Op>(&line)) {
            Ok((id, op)) => drop(tokio::spawn(async move { out.send(reply(Some(id), chats.answer(op).await)) })),
            Err(id) => drop(out.send(reply(id, Err(not_a_request())))),
        }
    }
    // The app closed stdin: it quit, or the person signed out.
    std::process::exit(0);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_what_arrived_encrypted_from_its_own_sender_is_a_message() {
        let event = |kind: &str, content: Value| json!({ "type": kind, "event_id": "$1", "sender": "@ann:x", "origin_server_ts": 5, "content": content });
        let said = event("m.room.message", json!({ "body": "hi", "life.arbos.id": "A1" }));
        assert_eq!(read(&said, true).map(|one| (one.text, one.sent_as)), Some(("hi".into(), Some("A1".into()))));
        assert_eq!(read(&said, false), None);
        assert_eq!(read(&event("m.room.message", json!({ "body": "hi", "life.arbos.sender": "user:bob" })), true), None);
        assert!(read(&event("m.room.message", json!({ "body": "hi", "life.arbos.sender": "user:ann" })), true).is_some());
        assert!(read(&event("m.room.encrypted", json!({})), false).unwrap().locked);
        assert_eq!(read(&event("m.room.encrypted", json!({ "m.relates_to": { "rel_type": "life.arbos.reaction" } })), false), None);
        assert_eq!(read(&event("life.arbos.reaction", json!({ "key": "x" })), true), None);
    }

    #[test]
    fn a_message_is_its_senders_only_from_a_device_they_signed() {
        let of = |level| trust(&VerificationState::Unverified(level));
        assert_eq!(trust(&VerificationState::Verified), Trust::Sender);
        assert_eq!(of(VerificationLevel::UnverifiedIdentity), Trust::Sender);
        assert_eq!(of(VerificationLevel::None(DeviceLinkProblem::InsecureSource)), Trust::Restored);
        for level in [
            VerificationLevel::None(DeviceLinkProblem::MissingDevice),
            VerificationLevel::UnsignedDevice,
            VerificationLevel::VerificationViolation,
            VerificationLevel::MismatchedSender,
        ] {
            assert_eq!(of(level), Trust::Nobody);
        }
    }

    #[test]
    fn long_messages_never_keep_a_chat_from_opening() {
        let long = |id: usize| row(&id.to_string(), "user:ann", "Ann", &"\u{1}".repeat(MAX_TEXT), 1, false, false);
        let rows = newest((0..200).map(long).collect());
        assert!(rows.len() > 30 && json!(rows).to_string().len() <= MAX_ANSWER);
        assert_eq!(rows.last().unwrap()["id"], "199");
    }

    #[test]
    fn a_line_that_is_not_exactly_a_request_is_refused_without_repeating_it() {
        assert!(parse::<Op>(r#"{"id":1,"op":"open_room","room_id":"!a"}"#).is_ok());
        for line in [
            r#"{"id":2,"op":"open_room","room_id":"!a","more":1}"#,
            r#"{"id":2,"op":"export_keys"}"#,
            r#"{"id":2,"op":"create_identity","wrap_key":7,"credential_id":"a"}"#,
        ] {
            assert_eq!(parse::<Op>(line).err(), Some(Some(2)));
        }
        assert_eq!(parse::<Op>("secret").err(), Some(None));
    }
}
