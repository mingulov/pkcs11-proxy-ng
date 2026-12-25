//! What a worker and the front process tell each other about a call, besides
//! the call itself: audit records and the limits that all clients share.
//!
//! Both travel in headers, so an answer and its records cannot be separated.

use std::sync::{Arc, Mutex, PoisonError};

use http::{HeaderMap, HeaderValue};
use pkcs11_proxy_ng_audit::AuditRecord;

use super::{
    AUDIT_HEADER, FINISHED_HEADER, LOCKED_SLOTS_HEADER, LOGIN_HEADER, OTHER_SESSIONS_HEADER,
    SESSIONS_HEADER,
};

/// The state of one call in a worker.
#[derive(Debug, Default)]
pub struct Notes {
    /// Sessions that other clients with the same principal have.
    other_sessions: usize,
    /// Slots that do not accept a login for now.
    locked_slots: Vec<u64>,
    records: Mutex<Vec<AuditRecord>>,
    login: Mutex<Option<(u64, bool)>>,
}

tokio::task_local! {
    static CURRENT: Arc<Notes>;
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Notes {
    /// The notes of the call that this task handles. `None` outside of workers.
    pub fn current() -> Option<Arc<Self>> {
        CURRENT.try_with(Clone::clone).ok()
    }

    pub async fn scope<F: Future>(self: Arc<Self>, call: F) -> F::Output {
        CURRENT.scope(self, call).await
    }

    /// Keep the notes of this call, if there are any, for a part of it that runs
    /// in another task.
    pub fn scope_as_here<F: Future>(call: F) -> impl Future<Output = F::Output> {
        let notes = Self::current();
        async move {
            match notes {
                Some(notes) => notes.scope(call).await,
                None => call.await,
            }
        }
    }

    pub fn other_sessions(&self) -> usize {
        self.other_sessions
    }

    pub fn is_locked(&self, slot: u64) -> bool {
        self.locked_slots.contains(&slot)
    }

    pub fn record(&self, record: AuditRecord) {
        lock(&self.records).push(record);
    }

    pub fn login(&self, slot: u64, accepted: bool) {
        *lock(&self.login) = Some((slot, accepted));
    }

    /// Say to a worker how many sessions the other clients of a principal have.
    pub(super) fn tell_other_sessions(headers: &mut HeaderMap, sessions: usize) {
        headers.insert(OTHER_SESSIONS_HEADER, HeaderValue::from(sessions));
    }

    /// Say to a worker which slots do not accept a login for now.
    pub(super) fn tell_locked_slots(headers: &mut HeaderMap, slots: &[u64]) {
        let list = slots.iter().map(u64::to_string).collect::<Vec<_>>().join(",");
        headers.insert(LOCKED_SLOTS_HEADER, list.try_into().expect("plain ASCII"));
    }

    /// Take what the front process says about a call.
    pub(super) fn take_from(headers: &mut HeaderMap) -> Self {
        let text = |value: Option<HeaderValue>| {
            value.and_then(|v| v.to_str().ok().map(str::to_owned)).unwrap_or_default()
        };
        Self {
            other_sessions: text(headers.remove(OTHER_SESSIONS_HEADER)).parse().unwrap_or(0),
            locked_slots: text(headers.remove(LOCKED_SLOTS_HEADER))
                .split(',')
                .filter_map(|slot| slot.parse().ok())
                .collect(),
            ..Self::default()
        }
    }

    /// Add what this call has to tell the front process to its answer.
    pub(super) fn add_to(&self, headers: &mut HeaderMap, sessions: Option<(u64, usize)>) {
        for record in lock(&self.records).drain(..) {
            headers.append(AUDIT_HEADER, encode(&record));
        }
        if let Some((slot, accepted)) = *lock(&self.login) {
            let outcome = if accepted { "ok" } else { "failed" };
            let value = format!("{slot} {outcome}");
            headers.insert(LOGIN_HEADER, value.try_into().expect("plain ASCII"));
        }
        if let Some((number, sessions)) = sessions {
            let value = format!("{number} {sessions}");
            headers.insert(SESSIONS_HEADER, value.try_into().expect("plain ASCII"));
        }
    }
}

fn encode(record: &AuditRecord) -> HeaderValue {
    let json = serde_json::to_vec(record).expect("a record is plain data");
    hex::encode(json).try_into().expect("hex is ASCII")
}

/// What a worker has told about a call.
#[derive(Debug, Default)]
pub(super) struct Answered {
    pub records: Vec<AuditRecord>,
    /// Slot of a login, and whether the provider accepted the PIN.
    pub login: Option<(u64, bool)>,
    /// Its open sessions, after a number that is higher in later answers.
    pub sessions: Option<(u64, usize)>,
    /// Its client has finished.
    pub finished: bool,
}

impl Answered {
    /// `None` if a worker has written something that is not understood.
    pub fn take_from(headers: &mut HeaderMap) -> Option<Self> {
        let mut answered = Self::default();
        for value in headers.get_all(AUDIT_HEADER) {
            let json = hex::decode(value).ok()?;
            answered.records.push(serde_json::from_slice(&json).ok()?);
        }
        headers.remove(AUDIT_HEADER);
        if let Some(value) = headers.remove(LOGIN_HEADER) {
            let (slot, outcome) = value.to_str().ok()?.split_once(' ')?;
            answered.login = Some((slot.parse().ok()?, outcome == "ok"));
        }
        if let Some(value) = headers.remove(SESSIONS_HEADER) {
            let (number, sessions) = value.to_str().ok()?.split_once(' ')?;
            answered.sessions = Some((number.parse().ok()?, sessions.parse().ok()?));
        }
        answered.finished = headers.remove(FINISHED_HEADER).is_some();
        Some(answered)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_answer_carries_everything_and_leaves_no_header() {
        let record = AuditRecord {
            schema_version: 2,
            seq: 0,
            ts_unix_ms: 1,
            ts_monotonic_ns: 2,
            prev_hash: String::new(),
            request_id: "-".into(),
            identity: Some("CN=Ünï\u{7f}\n".into()),
            method: "C_Login".into(),
            class: pkcs11_proxy_ng_audit::EventClass::Auth,
            slot: Some(u64::MAX),
            session: Some(3),
            object_ref: None,
            ck_rv: 0xa0,
            latency_us: 4,
            dropped_count: None,
        };
        let notes = Notes::default();
        notes.record(record.clone());
        notes.record(record.clone());
        notes.login(7, false);
        let mut headers = HeaderMap::new();
        notes.add_to(&mut headers, Some((2, 5)));
        let answered = Answered::take_from(&mut headers).unwrap();
        assert_eq!(answered.records, [record.clone(), record]);
        assert_eq!(answered.login, Some((7, false)));
        assert_eq!(answered.sessions, Some((2, 5)));
        assert!(headers.is_empty(), "{headers:?}");
    }

    #[test]
    fn a_broken_record_is_noticed() {
        let mut headers = HeaderMap::new();
        headers.insert(AUDIT_HEADER, HeaderValue::from_static("7b"));
        assert!(Answered::take_from(&mut headers).is_none());
    }
}
