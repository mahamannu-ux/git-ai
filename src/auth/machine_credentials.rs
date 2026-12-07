//! TrackAI machine credentials stored only in the native user credential store.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use zeroize::Zeroize;

#[cfg(all(feature = "keyring", any(target_os = "macos", windows)))]
const SERVICE_NAME: &str = "com.trackai.git-ai.machine";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MachineCredentialStoreCode {
    Available,
    Missing,
    Locked,
    Unsupported,
    Corrupt,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MachineCredentialError {
    pub code: MachineCredentialStoreCode,
}

pub struct MachineCredential {
    value: String,
    key_id: String,
}

impl MachineCredential {
    pub fn parse(mut value: String) -> Result<Self, MachineCredentialError> {
        let key_id = {
            let mut parts = value.split('.');
            match (parts.next(), parts.next(), parts.next(), parts.next()) {
                (Some("trk_v1"), Some(key_id), Some(secret), None)
                    if component(key_id, 16) && component(secret, 43) =>
                {
                    Some(key_id.to_string())
                }
                _ => None,
            }
        };
        match key_id {
            Some(key_id) => Ok(Self { value, key_id }),
            None => {
                value.zeroize();
                Err(corrupt())
            }
        }
    }

    pub fn key_id(&self) -> &str {
        &self.key_id
    }
    pub fn expose(&self) -> &str {
        &self.value
    }
}

impl Drop for MachineCredential {
    fn drop(&mut self) {
        self.value.zeroize();
    }
}

pub trait MachineCredentialStore: Send + Sync {
    fn store(&self, credential: MachineCredential) -> Result<(), MachineCredentialError>;
    fn load(&self, key_id: &str) -> Result<MachineCredential, MachineCredentialError>;
    fn delete(&self, key_id: &str) -> Result<(), MachineCredentialError>;
    fn status(&self) -> MachineCredentialStoreCode;
}

#[derive(Default)]
pub struct NativeMachineCredentialStore;

impl MachineCredentialStore for NativeMachineCredentialStore {
    fn store(&self, credential: MachineCredential) -> Result<(), MachineCredentialError> {
        validate_key_id(credential.key_id())?;
        native_store(credential.key_id(), credential.expose())
    }

    fn load(&self, key_id: &str) -> Result<MachineCredential, MachineCredentialError> {
        validate_key_id(key_id)?;
        let raw = load_with_backoff(&NATIVE_LOAD_BACKOFF, Instant::now, || native_load(key_id))?;
        let credential = MachineCredential::parse(raw)?;
        if credential.key_id() != key_id {
            return Err(corrupt());
        }
        Ok(credential)
    }

    fn delete(&self, key_id: &str) -> Result<(), MachineCredentialError> {
        validate_key_id(key_id)?;
        native_delete(key_id)
    }

    fn status(&self) -> MachineCredentialStoreCode {
        if cfg!(any(target_os = "macos", windows)) && cfg!(feature = "keyring") {
            MachineCredentialStoreCode::Available
        } else {
            MachineCredentialStoreCode::Unsupported
        }
    }
}

#[cfg(test)]
#[derive(Default)]
pub struct MemoryMachineCredentialStore {
    values: Mutex<std::collections::HashMap<String, String>>,
}

#[cfg(test)]
impl MachineCredentialStore for MemoryMachineCredentialStore {
    fn store(&self, credential: MachineCredential) -> Result<(), MachineCredentialError> {
        self.values.lock().map_err(|_| locked())?.insert(
            credential.key_id().to_string(),
            credential.expose().to_string(),
        );
        Ok(())
    }
    fn load(&self, key_id: &str) -> Result<MachineCredential, MachineCredentialError> {
        let value = self
            .values
            .lock()
            .map_err(|_| locked())?
            .get(key_id)
            .cloned()
            .ok_or(MachineCredentialError {
                code: MachineCredentialStoreCode::Missing,
            })?;
        MachineCredential::parse(value)
    }
    fn delete(&self, key_id: &str) -> Result<(), MachineCredentialError> {
        if let Some(mut value) = self.values.lock().map_err(|_| locked())?.remove(key_id) {
            value.zeroize();
        }
        Ok(())
    }
    fn status(&self) -> MachineCredentialStoreCode {
        MachineCredentialStoreCode::Available
    }
}

#[cfg(test)]
impl Drop for MemoryMachineCredentialStore {
    fn drop(&mut self) {
        if let Ok(values) = self.values.get_mut() {
            for value in values.values_mut() {
                value.zeroize();
            }
        }
    }
}

/// First pause after a denied or unavailable credential-store read.
const LOAD_BACKOFF_FIRST: Duration = Duration::from_secs(30);
/// Longest pause; the daemon tries again at most this often.
const LOAD_BACKOFF_MAX: Duration = Duration::from_secs(15 * 60);

/// Pauses native credential reads after the store refuses one.
///
/// On macOS each read of a denied Keychain item can show a prompt, and the
/// daemon's security tick reads every few seconds (2026-11-27). After a
/// `Locked` read (denied, cancelled, locked, or interaction not allowed) no
/// read reaches the store until the pause ends; the pause doubles up to
/// [`LOAD_BACKOFF_MAX`] while reads keep failing and resets on success. The
/// state is per process, so `git-ai bg restart` (or any new CLI process) tries
/// again at once. Callers see `Locked`, so delivery stays closed.
///
/// The pause is shared by every key and the lock is held during the read on
/// purpose: two daemon workers must never raise two prompts at once. A worker
/// that needs the store while a prompt is open waits for that answer.
#[derive(Debug, Default)]
struct LoadBackoff {
    until: Option<Instant>,
    delay: Option<Duration>,
}

static NATIVE_LOAD_BACKOFF: Mutex<LoadBackoff> = Mutex::new(LoadBackoff {
    until: None,
    delay: None,
});

/// `clock` is read before and after `read`: the pause starts when the store
/// answers, so a person who takes a minute to deny a prompt still gets the
/// full pause.
fn load_with_backoff(
    backoff: &Mutex<LoadBackoff>,
    clock: impl Fn() -> Instant,
    read: impl FnOnce() -> Result<String, MachineCredentialError>,
) -> Result<String, MachineCredentialError> {
    let mut state = backoff.lock().map_err(|_| locked())?;
    if state.until.is_some_and(|until| clock() < until) {
        return Err(locked());
    }
    let result = read();
    match &result {
        Err(error) if error.code == MachineCredentialStoreCode::Locked => {
            let delay = state.delay.map_or(LOAD_BACKOFF_FIRST, |delay| {
                (delay * 2).min(LOAD_BACKOFF_MAX)
            });
            state.delay = Some(delay);
            state.until = Some(clock() + delay);
            // No log line: every tracing level can reach the uploaded daemon
            // log (`GIT_AI_DEBUG=1`), and this is local health. The local
            // report is the forwarder state (`git-ai fleet security status`).
        }
        // Missing and corrupt answers come back without a prompt; only a
        // successful read clears an earlier pause.
        Ok(_) => *state = LoadBackoff::default(),
        Err(_) => {}
    }
    result
}

/// True while native credential reads are paused after a denial. Lets callers
/// tell a transient refusal (keep the work) from a missing credential.
pub fn native_credential_reads_paused() -> bool {
    reads_paused(&NATIVE_LOAD_BACKOFF, Instant::now())
}

fn reads_paused(backoff: &Mutex<LoadBackoff>, now: Instant) -> bool {
    backoff
        .lock()
        .map(|state| state.until.is_some_and(|until| now < until))
        .unwrap_or(true)
}

pub fn default_machine_credential_store() -> Arc<dyn MachineCredentialStore> {
    Arc::new(NativeMachineCredentialStore)
}

fn validate_key_id(value: &str) -> Result<(), MachineCredentialError> {
    component(value, 16).then_some(()).ok_or_else(corrupt)
}

fn component(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

fn corrupt() -> MachineCredentialError {
    MachineCredentialError {
        code: MachineCredentialStoreCode::Corrupt,
    }
}
fn locked() -> MachineCredentialError {
    MachineCredentialError {
        code: MachineCredentialStoreCode::Locked,
    }
}

#[cfg(all(feature = "keyring", any(target_os = "macos", windows)))]
fn entry(key_id: &str) -> Result<keyring::Entry, MachineCredentialError> {
    keyring::Entry::new(SERVICE_NAME, key_id).map_err(|_| locked())
}

#[cfg(all(feature = "keyring", any(target_os = "macos", windows)))]
fn native_store(key_id: &str, value: &str) -> Result<(), MachineCredentialError> {
    entry(key_id)?.set_password(value).map_err(|_| locked())
}
#[cfg(not(all(feature = "keyring", any(target_os = "macos", windows))))]
fn native_store(_: &str, _: &str) -> Result<(), MachineCredentialError> {
    Err(MachineCredentialError {
        code: MachineCredentialStoreCode::Unsupported,
    })
}

#[cfg(all(feature = "keyring", any(target_os = "macos", windows)))]
fn native_load(key_id: &str) -> Result<String, MachineCredentialError> {
    match entry(key_id)?.get_password() {
        Ok(value) => Ok(value),
        Err(keyring::Error::NoEntry) => Err(MachineCredentialError {
            code: MachineCredentialStoreCode::Missing,
        }),
        Err(_) => Err(locked()),
    }
}
#[cfg(not(all(feature = "keyring", any(target_os = "macos", windows))))]
fn native_load(_: &str) -> Result<String, MachineCredentialError> {
    Err(MachineCredentialError {
        code: MachineCredentialStoreCode::Unsupported,
    })
}

#[cfg(all(feature = "keyring", any(target_os = "macos", windows)))]
fn native_delete(key_id: &str) -> Result<(), MachineCredentialError> {
    match entry(key_id)?.delete_credential() {
        Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
        Err(_) => Err(locked()),
    }
}
#[cfg(not(all(feature = "keyring", any(target_os = "macos", windows))))]
fn native_delete(_: &str) -> Result<(), MachineCredentialError> {
    Err(MachineCredentialError {
        code: MachineCredentialStoreCode::Unsupported,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn credential() -> String {
        "trk_v1.ABCDEFGHIJKLMNOP.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string()
    }

    #[test]
    fn validates_embedded_key_id_without_debugging_secret() {
        let parsed = MachineCredential::parse(credential()).unwrap();
        assert_eq!(parsed.key_id(), "ABCDEFGHIJKLMNOP");
        assert!(!std::any::type_name::<MachineCredential>().is_empty());
        assert!(MachineCredential::parse("trk_v1.short.secret".to_string()).is_err());
    }

    #[test]
    fn memory_store_is_exact_and_missing_is_safe() {
        let store = MemoryMachineCredentialStore::default();
        store
            .store(MachineCredential::parse(credential()).unwrap())
            .unwrap();
        assert_eq!(
            store.load("ABCDEFGHIJKLMNOP").unwrap().key_id(),
            "ABCDEFGHIJKLMNOP"
        );
        store.delete("ABCDEFGHIJKLMNOP").unwrap();
        assert_eq!(
            store.load("ABCDEFGHIJKLMNOP").err().unwrap().code,
            MachineCredentialStoreCode::Missing
        );
    }

    #[test]
    fn denied_reads_back_off_doubling_to_fifteen_minutes_and_reset_on_success() {
        let backoff = Mutex::new(LoadBackoff::default());
        let start = Instant::now();
        let reads = std::cell::Cell::new(0);
        let denied = || {
            reads.set(reads.get() + 1);
            Err(locked())
        };

        // The first denial pauses for 30 s; reads inside it never reach the
        // store, so the user sees no new prompt.
        assert!(load_with_backoff(&backoff, move || start, denied).is_err());
        assert_eq!(reads.get(), 1);
        for seconds in [2, 4, 29] {
            let error = load_with_backoff(
                &backoff,
                move || start + Duration::from_secs(seconds),
                denied,
            )
            .unwrap_err();
            assert_eq!(error.code, MachineCredentialStoreCode::Locked);
        }
        assert_eq!(reads.get(), 1);
        assert!(reads_paused(&backoff, start + Duration::from_secs(29)));
        assert!(!reads_paused(&backoff, start + Duration::from_secs(30)));

        // Each further denial doubles the pause, capped at 15 minutes.
        let mut now = start;
        let mut expected = Vec::new();
        for _ in 0..7 {
            let delay = backoff.lock().unwrap().delay.unwrap();
            expected.push(delay.as_secs());
            now += delay;
            assert!(load_with_backoff(&backoff, move || now, denied).is_err());
        }
        assert_eq!(expected, vec![30, 60, 120, 240, 480, 900, 900]);
        assert_eq!(reads.get(), 8);

        // A successful read after the pause clears it.
        now += LOAD_BACKOFF_MAX;
        assert_eq!(
            load_with_backoff(&backoff, move || now, || Ok("value".into())).unwrap(),
            "value"
        );
        assert!(backoff.lock().unwrap().until.is_none());
        assert!(load_with_backoff(&backoff, move || now, || Ok("again".into())).is_ok());
    }

    /// A person may leave a Keychain prompt open for a minute before denying
    /// it: the pause counts from the answer, not from the start of the read.
    #[test]
    fn a_slow_denial_still_gets_the_full_pause() {
        let backoff = Mutex::new(LoadBackoff::default());
        let start = Instant::now();
        let clock = std::cell::Cell::new(start);
        let reads = std::cell::Cell::new(0);
        let slow_denial = || {
            reads.set(reads.get() + 1);
            clock.set(clock.get() + Duration::from_secs(60));
            Err(locked())
        };
        assert!(load_with_backoff(&backoff, || clock.get(), slow_denial).is_err());
        let answered = start + Duration::from_secs(60);
        assert!(reads_paused(&backoff, answered + Duration::from_secs(29)));
        assert!(!reads_paused(&backoff, answered + Duration::from_secs(30)));
        clock.set(answered + Duration::from_secs(29));
        assert!(load_with_backoff(&backoff, || clock.get(), slow_denial).is_err());
        assert_eq!(reads.get(), 1, "no second prompt inside the pause");
    }

    #[test]
    fn missing_and_corrupt_reads_do_not_pause_the_store() {
        let backoff = Mutex::new(LoadBackoff::default());
        let now = Instant::now();
        for code in [
            MachineCredentialStoreCode::Missing,
            MachineCredentialStoreCode::Corrupt,
            MachineCredentialStoreCode::Unsupported,
        ] {
            assert!(
                load_with_backoff(
                    &backoff,
                    move || now,
                    || Err(MachineCredentialError { code })
                )
                .is_err()
            );
            assert!(backoff.lock().unwrap().until.is_none(), "{code:?}");
        }
    }
}
