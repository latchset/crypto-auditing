// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2022-2023 The crypto-auditing developers.

//! Data model of the events emitted by the crypto-auditing agent.
//!
//! An instrumented library reports what it is doing through USDT
//! probe points, which the agent captures as raw records.  Each
//! record is converted to an [`EventGroup`], consisting of the
//! context ID the record belongs to, timestamps, and a list of
//! [`Event`]s.  Consecutive groups for the same context may be
//! merged with [`EventGroup::coalesce`].
//!
//! A [`Context`] is the reconstructed view of a single operation
//! (e.g., a TLS handshake), as produced by
//! [`ContextTracker`](crate::ContextTracker): it collects the data
//! events reported for the operation, and the nested operations
//! performed in the course of it.
//!
//! This module also re-exports the raw record definitions
//! (`audit_*_st`) shared with the BPF program, generated from
//! `audit.h` with bindgen.

use serde::{Deserialize, Serialize, ser::Serializer};
use serde_with::{hex::Hex, serde_as};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::ffi::{CStr, CString};
use std::rc::Rc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use sysinfo::System;

include!(concat!(env!("OUT_DIR"), "/bindings.rs"));

/// Identifier of a context, unique across processes.
///
/// The first 8 bytes are the context value passed to the probe
/// point by the instrumented library (typically a pointer to the
/// object representing the operation), and the last 8 bytes are the
/// PID/TGID of the thread that emitted the event, both in little
/// endian.
pub type ContextId = [u8; 16];

/// Context ID associated with `EventGroup` representing metadata
pub const METADATA_CONTEXT_ID: ContextId = [0; 16];

fn to_string_lossy<S>(source: &CString, serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    serializer.serialize_str(&source.to_string_lossy())
}

/// A reconstructed context, representing a single operation
/// performed by an instrumented library, along with its nested
/// operations.
///
/// This is serialized as the output format of `crau-query` and
/// `crau-monitor`.
#[serde_as]
#[derive(Debug, Serialize)]
pub struct Context {
    /// Context ID, serialized as a hex string under the `context` key
    #[serde_as(as = "Hex")]
    #[serde(rename = "context")]
    pub id: ContextId,
    /// Build ID of the library that created the context
    #[serde_as(as = "Hex")]
    pub origin: Vec<u8>,
    /// Path to the executable of the process that created the context
    #[serde(serialize_with = "to_string_lossy")]
    pub executable: CString,
    /// Time when the context was created
    #[serde_as(as = "serde_with::TimestampSecondsWithFrac<f64>")]
    pub start: SystemTime,
    /// End time of the event group that created the context
    #[serde_as(as = "serde_with::TimestampSecondsWithFrac<f64>")]
    pub end: SystemTime,
    /// Data events reported for the context, keyed by name; the
    /// `name` key holds the name of the context itself (e.g.,
    /// `tls::handshake`)
    pub events: BTreeMap<String, EventData>,
    /// Child contexts, in the order they were attached
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub spans: Vec<Rc<RefCell<Context>>>,
}

impl Context {
    /// Returns the name of the context (e.g., `tls::handshake`), if
    /// the `name` data event has been reported
    pub fn name(&self) -> Option<&str> {
        self.events.get("name").and_then(|data| data.string())
    }

    /// Returns `true` if `context` is a descendant of this context
    pub fn contains(&self, context: &Rc<RefCell<Context>>) -> bool {
        self.spans.iter().any(|c| {
            if Rc::ptr_eq(c, context) {
                true
            } else {
                c.borrow().contains(context)
            }
        })
    }
}

impl Default for Context {
    fn default() -> Self {
        Self {
            id: Default::default(),
            origin: Default::default(),
            executable: Default::default(),
            start: UNIX_EPOCH.into(),
            end: UNIX_EPOCH.into(),
            events: Default::default(),
            spans: Default::default(),
        }
    }
}

/// Value of a data event
#[serde_as]
#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(untagged)]
pub enum EventData {
    /// Integer value, reported through the `word_data` probe point
    Word(i64),
    /// String value, reported through the `string_data` probe point
    String(String),
    /// Binary value, reported through the `blob_data` probe point
    Blob(
        #[serde_as(as = "serde_with::Bytes")] Vec<u8>, // TODO: try ArrayVec?
    ),
}

impl EventData {
    /// Returns the value if this is a [`EventData::Word`]
    pub fn word(&self) -> Option<i64> {
        match self {
            EventData::Word(word) => Some(*word),
            _ => None,
        }
    }

    /// Returns the value if this is a [`EventData::String`]
    pub fn string(&self) -> Option<&str> {
        match self {
            EventData::String(string) => Some(string),
            _ => None,
        }
    }

    /// Returns the value if this is a [`EventData::Blob`]
    pub fn blob(&self) -> Option<&[u8]> {
        match self {
            EventData::Blob(blob) => Some(blob),
            _ => None,
        }
    }
}

/// An event reported by an instrumented library
#[serde_as]
#[derive(Serialize, Deserialize, Clone, Debug)]
pub enum Event {
    /// A new context is created, through the `new_context` probe
    /// point.  If `parent` is the same as the context ID of the
    /// enclosing group, the parent is not known to the library and
    /// is inferred from the [schema](crate::schema).
    NewContext {
        /// Context ID of the parent context
        #[serde_as(as = "serde_with::Bytes")]
        parent: ContextId,
        /// Build ID of the library; empty if the context is created
        /// with the `new_child` record, in which case it is
        /// inherited from the parent
        #[serde_as(as = "serde_with::Bytes")]
        origin: Vec<u8>,
        /// Path to the executable; empty if inherited from the parent
        #[serde(default)]
        executable: CString,
    },
    /// A key-value pair is attached to the context, through the
    /// `{word,string,blob}_data` probe points.  Keys are typically
    /// prefixed with the scope, e.g., `tls::protocol_version`.
    Data {
        /// Name of the data, e.g., `tls::protocol_version`
        key: String,
        /// Value of the data
        value: EventData,
    },
    /// The context ID is no longer used, through the
    /// `release_context` probe point; subsequent events with the same
    /// ID belong to a new context
    ReleaseContext {},
}

impl Event {
    /// Returns the value if this is a [`Event::Data`] with `needle`
    /// as the key
    pub fn data(&self, needle: &str) -> Option<&EventData> {
        match self {
            Self::Data { key, value } if key == needle => Some(value),
            _ => None,
        }
    }
}

/// A sequence of events associated with a single context.
///
/// This is the unit of records written to the log by `crau-agent`.
/// A special group with [`METADATA_CONTEXT_ID`] may appear at the
/// beginning of a log, carrying metadata such as the log format
/// version and the system boot time; see [`EventGroup::metadata`].
#[serde_as]
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct EventGroup {
    #[serde_as(as = "serde_with::Bytes")]
    context: ContextId,
    #[serde_as(as = "serde_with::DurationNanoSeconds<u64>")]
    start: Duration,
    #[serde_as(as = "serde_with::DurationNanoSeconds<u64>")]
    end: Duration,
    events: Vec<Event>,
}

fn format_context_id(context: i64, pid_tgid: u64) -> ContextId {
    let mut result: ContextId = Default::default();
    result[..8].copy_from_slice(&i64::to_le_bytes(context));
    result[8..].copy_from_slice(&u64::to_le_bytes(pid_tgid));
    result
}

/// Error returned when a build ID exceeds [`MAX_BUILD_ID_SIZE`]
#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
#[error("build ID is too long ({0} > {MAX_BUILD_ID_SIZE} bytes)")]
pub struct BuildIdTooLong(usize);

/// Build ID of a library, identifying the origin of a context
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BuildId(Vec<u8>);

impl BuildId {
    fn from_raw(raw: &audit_build_id_st) -> Result<Self, Box<dyn std::error::Error>> {
        let data = raw
            .data
            .get(..raw.size as usize)
            .ok_or("build ID size out of bounds")?;
        Ok(Self(data.to_vec()))
    }

    /// Decodes a build ID from its raw representation, as stored in
    /// the BPF map, which is the inverse of [`BuildId::to_bytes`]
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Box<dyn std::error::Error>> {
        if bytes.len() < std::mem::size_of::<audit_build_id_st>() {
            return Err("build ID record too short".into());
        }
        // SAFETY: `bytes` holds enough bytes for `audit_build_id_st`,
        // which is valid for any bit pattern
        let raw = unsafe { std::ptr::read_unaligned(bytes.as_ptr() as *const audit_build_id_st) };
        Self::from_raw(&raw)
    }

    /// Encodes the build ID into its raw representation, as stored
    /// in the BPF map
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = vec![0u8; std::mem::size_of::<audit_build_id_st>()];
        let data = std::mem::offset_of!(audit_build_id_st, data);
        bytes[data..data + self.0.len()].copy_from_slice(&self.0);
        let size = std::mem::offset_of!(audit_build_id_st, size);
        let len = self.0.len() as std::os::raw::c_ulong;
        bytes[size..size + std::mem::size_of_val(&len)].copy_from_slice(&len.to_ne_bytes());
        bytes
    }
}

impl TryFrom<&[u8]> for BuildId {
    type Error = BuildIdTooLong;

    fn try_from(data: &[u8]) -> Result<Self, Self::Error> {
        if data.len() > MAX_BUILD_ID_SIZE as usize {
            return Err(BuildIdTooLong(data.len()));
        }
        Ok(Self(data.to_vec()))
    }
}

impl AsRef<[u8]> for BuildId {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl From<BuildId> for Vec<u8> {
    fn from(build_id: BuildId) -> Self {
        build_id.0
    }
}

impl EventGroup {
    /// Returns a new `EventGroup` with metadata events
    pub fn metadata() -> Self {
        Self::metadata_with_boot_time(System::boot_time() as i64)
    }

    /// Returns a new `EventGroup` with metadata events, using
    /// `boot_time` (in seconds since the epoch) as the system boot time
    pub fn metadata_with_boot_time(boot_time: i64) -> Self {
        let events = vec![
            Event::Data {
                key: "version".to_string(),
                value: EventData::Word(1),
            },
            Event::Data {
                key: "boot_time".to_string(),
                value: EventData::Word(boot_time),
            },
        ];

        Self {
            context: METADATA_CONTEXT_ID,
            start: Default::default(),
            end: Default::default(),
            events,
        }
    }

    /// Returns true if this is a metadata group
    pub fn is_metadata(&self) -> bool {
        self.context == METADATA_CONTEXT_ID
    }

    /// Returns the context ID associated with the event group
    pub fn context(&self) -> &ContextId {
        &self.context
    }

    /// Returns the start time of the event group, as a duration since
    /// the system boot
    pub fn start(&self) -> Duration {
        self.start
    }

    /// Returns the end time of the event group, as a duration since
    /// the system boot
    pub fn end(&self) -> Duration {
        self.end
    }

    /// Returns the events contained in the event group
    pub fn events(&self) -> &Vec<Event> {
        &self.events
    }

    /// Returns true if this event group is associated with the given process ID
    pub fn matches_pid(&self, pid: libc::pid_t) -> bool {
        // The TGID, i.e., the process ID, is in the upper 32 bits of
        // the PID/TGID stored in the last 8 bytes of the context ID
        let pid_tgid = u64::from_le_bytes(self.context()[8..].try_into().unwrap());
        u32::try_from(pid).is_ok_and(|pid| (pid_tgid >> 32) as u32 == pid)
    }

    /// Merges this event group with another which shares the same
    /// context ID, moving the events out of `other`
    pub fn coalesce(&mut self, other: &mut Self) {
        self.end = other.end;
        self.events.append(&mut other.events);
    }

    /// Removes data events which do not match the given scopes.
    ///
    /// A data event is kept if its key has no scope prefix (e.g.,
    /// `name`), or is prefixed with one of `scopes` followed by
    /// `::`.  `NewContext` and `ReleaseContext` events are always kept.
    pub fn events_filtered(&mut self, scopes: &[String]) {
        self.events.retain(|event| match event {
            Event::NewContext { .. } | Event::ReleaseContext { .. } => true,
            Event::Data { key, .. } => scopes
                .iter()
                .any(|scope| !key.contains("::") || key.starts_with(&format!("{}::", scope))),
        });
    }

    /// Deserializes an event group from a raw record emitted by the
    /// BPF program.
    ///
    /// `bytes` must hold a complete record, starting with
    /// `audit_event_header_st`, as received from the ring buffer;
    /// the record is not validated beyond the UTF-8 checks of keys
    /// and string values, and the bounds checks of value sizes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Box<dyn std::error::Error>> {
        let header = bytes.as_ptr() as *mut audit_event_header_st;
        let context =
            unsafe { format_context_id((*header).context.into(), (*header).pid_tgid.into()) };
        let ktime = unsafe { Duration::from_nanos((*header).ktime.into()) };
        let event = match unsafe { (*header).type_ } {
            audit_event_type_t::AUDIT_EVENT_NEW_CONTEXT => {
                let raw_new_context = bytes.as_ptr() as *mut audit_new_context_event_st;
                let parent = unsafe {
                    format_context_id((*raw_new_context).parent.into(), (*header).pid_tgid.into())
                };
                let origin = BuildId::from_raw(unsafe { &(*raw_new_context).origin })?.into();
                let executable =
                    unsafe { CStr::from_ptr((&(*raw_new_context).executable).as_ptr()).to_owned() };
                EventGroup {
                    context,
                    start: ktime,
                    end: ktime,
                    events: vec![Event::NewContext {
                        parent,
                        origin,
                        executable,
                    }],
                }
            }
            audit_event_type_t::AUDIT_EVENT_DATA => unsafe {
                let data = bytes.as_ptr() as *mut audit_data_event_st;
                match (*data).type_ {
                    audit_data_type_t::AUDIT_DATA_WORD => {
                        let raw_word_data = bytes.as_ptr() as *mut audit_word_data_event_st;
                        let key = CStr::from_ptr((*raw_word_data).base.key.as_ptr());
                        EventGroup {
                            context,
                            start: ktime,
                            end: ktime,
                            events: vec![Event::Data {
                                key: key.to_str()?.to_string(),
                                value: EventData::Word((*raw_word_data).value.into()),
                            }],
                        }
                    }
                    audit_data_type_t::AUDIT_DATA_STRING => {
                        let raw_string_data = bytes.as_ptr() as *mut audit_blob_data_event_st;
                        let key = CStr::from_ptr((*raw_string_data).base.key.as_ptr());
                        // The size includes the terminating NUL
                        let len = (*raw_string_data).size as usize;
                        let value = (*raw_string_data)
                            .value
                            .get(..len)
                            .and_then(|value| value.split_last())
                            .ok_or("string data size out of bounds")?
                            .1;
                        let string = std::str::from_utf8(value)?.to_string();
                        EventGroup {
                            context,
                            start: ktime,
                            end: ktime,
                            events: vec![Event::Data {
                                key: key.to_str()?.to_string(),
                                value: EventData::String(string),
                            }],
                        }
                    }
                    audit_data_type_t::AUDIT_DATA_BLOB => {
                        let raw_blob_data = bytes.as_ptr() as *mut audit_blob_data_event_st;
                        let key = CStr::from_ptr((*raw_blob_data).base.key.as_ptr());
                        let len = (*raw_blob_data).size as usize;
                        let data = (*raw_blob_data)
                            .value
                            .get(..len)
                            .ok_or("blob data size out of bounds")?
                            .to_vec();
                        EventGroup {
                            context,
                            start: ktime,
                            end: ktime,
                            events: vec![Event::Data {
                                key: key.to_str()?.to_string(),
                                value: EventData::Blob(data),
                            }],
                        }
                    }
                    _ => unreachable!(),
                }
            },
            audit_event_type_t::AUDIT_EVENT_RELEASE_CONTEXT => EventGroup {
                context,
                start: ktime,
                end: ktime,
                events: vec![Event::ReleaseContext {}],
            },
            _ => unreachable!(),
        };
        Ok(event)
    }
}

/// Builder of [`EventGroup`], mainly for testing.
///
/// ```
/// use crypto_auditing::types::{Event, EventData, EventGroupBuilder};
/// use std::time::Duration;
///
/// let group = EventGroupBuilder::new([1; 16])
///     .start(Duration::from_secs(1))
///     .end(Duration::from_secs(2))
///     .event(Event::Data {
///         key: "name".to_string(),
///         value: EventData::String("tls::handshake".to_string()),
///     })
///     .build();
/// assert_eq!(group.events().len(), 1);
/// ```
pub struct EventGroupBuilder {
    group: Option<EventGroup>,
}

impl EventGroupBuilder {
    /// Creates a builder of an empty group for `context`
    pub fn new(context: ContextId) -> Self {
        Self {
            group: Some(EventGroup {
                context,
                start: Default::default(),
                end: Default::default(),
                events: Default::default(),
            }),
        }
    }

    /// Sets the start time, as a duration since the system boot
    pub fn start(mut self, start: Duration) -> Self {
        if let Some(ref mut group) = self.group {
            group.start = start
        }
        self
    }

    /// Sets the end time, as a duration since the system boot
    pub fn end(mut self, end: Duration) -> Self {
        if let Some(ref mut group) = self.group {
            group.end = end
        }
        self
    }

    /// Appends an event
    pub fn event(mut self, event: Event) -> Self {
        if let Some(ref mut group) = self.group {
            group.events.push(event)
        }
        self
    }

    /// Returns the built [`EventGroup`]
    pub fn build(mut self) -> EventGroup {
        self.group.take().unwrap()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn data(key: &str, value: EventData) -> Event {
        Event::Data {
            key: key.to_string(),
            value,
        }
    }

    fn keys(group: &EventGroup) -> Vec<&str> {
        group
            .events()
            .iter()
            .map(|event| match event {
                Event::NewContext { .. } => "<new_context>",
                Event::Data { key, .. } => key,
                Event::ReleaseContext {} => "<release_context>",
            })
            .collect()
    }

    #[test]
    fn test_metadata() {
        let group = EventGroup::metadata_with_boot_time(1_700_000_000);
        assert!(group.is_metadata());
        assert_eq!(group.context(), &METADATA_CONTEXT_ID);
        assert!(matches!(
            group.events()[0].data("version"),
            Some(EventData::Word(1))
        ));
        assert!(matches!(
            group.events()[1].data("boot_time"),
            Some(EventData::Word(1_700_000_000))
        ));

        let group = EventGroup::metadata();
        assert!(group.is_metadata());
        assert!(group.events()[1].data("boot_time").unwrap().word().unwrap() > 0);

        let group = EventGroupBuilder::new([1; 16]).build();
        assert!(!group.is_metadata());
    }

    #[test]
    fn test_coalesce() {
        let mut g1 = EventGroupBuilder::new([1; 16])
            .start(Duration::from_secs(1))
            .end(Duration::from_secs(2))
            .event(data("a", EventData::Word(1)))
            .build();
        let mut g2 = EventGroupBuilder::new([1; 16])
            .start(Duration::from_secs(3))
            .end(Duration::from_secs(4))
            .event(data("b", EventData::Word(2)))
            .build();
        g1.coalesce(&mut g2);
        assert_eq!(g1.start(), Duration::from_secs(1));
        assert_eq!(g1.end(), Duration::from_secs(4));
        assert_eq!(keys(&g1), ["a", "b"]);
        assert!(g2.events().is_empty());
    }

    #[test]
    fn test_events_filtered() {
        let mut group = EventGroupBuilder::new([1; 16])
            .event(Event::NewContext {
                parent: [1; 16],
                origin: Default::default(),
                executable: Default::default(),
            })
            .event(data("name", EventData::String("tls::handshake".into())))
            .event(data("tls::protocol_version", EventData::Word(0x0304)))
            .event(data("tlsx::foo", EventData::Word(1)))
            .event(data("pk::algorithm", EventData::String("rsa".into())))
            .event(data("ssh::kex", EventData::String("mlkem".into())))
            .event(Event::ReleaseContext {})
            .build();
        group.events_filtered(&["tls".to_string(), "ssh".to_string()]);
        // Unscoped keys are kept, and a scope must match the whole
        // prefix before "::"
        assert_eq!(
            keys(&group),
            [
                "<new_context>",
                "name",
                "tls::protocol_version",
                "ssh::kex",
                "<release_context>"
            ]
        );
    }

    #[test]
    fn test_accessors() {
        let word = EventData::Word(-1);
        let string = EventData::String("s".into());
        let blob = EventData::Blob(vec![1, 2]);
        assert_eq!(word.word(), Some(-1));
        assert_eq!(word.string(), None);
        assert_eq!(word.blob(), None);
        assert_eq!(string.word(), None);
        assert_eq!(string.string(), Some("s"));
        assert_eq!(string.blob(), None);
        assert_eq!(blob.word(), None);
        assert_eq!(blob.string(), None);
        assert_eq!(blob.blob(), Some(&[1u8, 2][..]));

        let event = data("k", EventData::Word(1));
        assert!(event.data("k").is_some());
        assert!(event.data("other").is_none());
        assert!(Event::ReleaseContext {}.data("k").is_none());
    }

    #[test]
    fn test_context_contains() {
        let grandchild = Rc::new(RefCell::new(Context::default()));
        let child = Rc::new(RefCell::new(Context {
            spans: vec![grandchild.clone()],
            ..Default::default()
        }));
        let root = Context {
            spans: vec![child.clone()],
            ..Default::default()
        };
        let other = Rc::new(RefCell::new(Context::default()));
        assert!(root.contains(&child));
        assert!(root.contains(&grandchild));
        assert!(!root.contains(&other));
        assert!(!child.borrow().contains(&child));
    }

    #[test]
    fn test_context_serialize() {
        let child = Context {
            id: [2; 16],
            events: BTreeMap::from([("name".to_string(), EventData::String("pk::sign".into()))]),
            ..Default::default()
        };
        let context = Context {
            id: [1; 16],
            origin: vec![0xde, 0xad],
            executable: c"tls-client".into(),
            start: UNIX_EPOCH + Duration::from_millis(1500),
            end: UNIX_EPOCH + Duration::from_secs(2),
            events: BTreeMap::from([
                (
                    "name".to_string(),
                    EventData::String("tls::handshake".into()),
                ),
                ("tls::protocol_version".to_string(), EventData::Word(0x0304)),
                ("tls::blob".to_string(), EventData::Blob(vec![1, 2])),
            ]),
            spans: vec![Rc::new(RefCell::new(child))],
        };
        // This is the output format of crau-query and crau-monitor
        assert_eq!(
            serde_json::to_value(&context).unwrap(),
            serde_json::json!({
                "context": "01010101010101010101010101010101",
                "origin": "dead",
                "executable": "tls-client",
                "start": 1.5,
                "end": 2.0,
                "events": {
                    "name": "tls::handshake",
                    "tls::blob": [1, 2],
                    "tls::protocol_version": 772,
                },
                "spans": [{
                    "context": "02020202020202020202020202020202",
                    "origin": "",
                    "executable": "",
                    "start": 0.0,
                    "end": 0.0,
                    "events": {"name": "pk::sign"},
                }],
            })
        );
    }

    #[test]
    fn test_event_group_cbor() {
        let group = EventGroupBuilder::new([1; 16])
            .start(Duration::from_nanos(1))
            .end(Duration::from_nanos(u64::MAX))
            .event(Event::NewContext {
                parent: [2; 16],
                origin: vec![0xde, 0xad],
                executable: c"tls-client".into(),
            })
            .event(data("w", EventData::Word(i64::MIN)))
            .event(data("s", EventData::String("s".into())))
            .event(data("b", EventData::Blob(vec![0, 255])))
            .event(Event::ReleaseContext {})
            .build();
        let bytes = serde_cbor::to_vec(&group).unwrap();
        let decoded: EventGroup = serde_cbor::from_slice(&bytes).unwrap();
        assert_eq!(format!("{decoded:?}"), format!("{group:?}"));

        // A NewContext recorded without executable is still accepted
        let group = EventGroupBuilder::new([1; 16])
            .event(Event::NewContext {
                parent: [2; 16],
                origin: Default::default(),
                executable: Default::default(),
            })
            .build();
        let mut value = serde_cbor::value::to_value(&group).unwrap();
        if let serde_cbor::Value::Map(map) = &mut value
            && let Some(serde_cbor::Value::Array(events)) =
                map.get_mut(&serde_cbor::Value::Text("events".into()))
            && let serde_cbor::Value::Map(event) = &mut events[0]
            && let Some(serde_cbor::Value::Map(fields)) =
                event.get_mut(&serde_cbor::Value::Text("NewContext".into()))
        {
            assert!(
                fields
                    .remove(&serde_cbor::Value::Text("executable".into()))
                    .is_some()
            );
        } else {
            panic!("unexpected CBOR structure {value:?}");
        }
        let decoded: EventGroup = serde_cbor::value::from_value(value).unwrap();
        assert!(matches!(
            &decoded.events()[0],
            Event::NewContext { executable, .. } if executable.is_empty()
        ));
    }

    #[test]
    fn test_build_id() {
        let build_id = BuildId::try_from(&[0xde, 0xad][..]).unwrap();
        assert_eq!(build_id.as_ref(), [0xde, 0xad]);

        let bytes = build_id.to_bytes();
        assert_eq!(bytes.len(), std::mem::size_of::<audit_build_id_st>());
        assert_eq!(BuildId::from_bytes(&bytes).unwrap(), build_id);

        let empty = BuildId::default();
        assert_eq!(BuildId::from_bytes(&empty.to_bytes()).unwrap(), empty);

        let max = [0xff; MAX_BUILD_ID_SIZE as usize];
        let build_id = BuildId::try_from(&max[..]).unwrap();
        assert_eq!(BuildId::from_bytes(&build_id.to_bytes()).unwrap(), build_id);
        assert_eq!(
            BuildId::try_from(&[0; MAX_BUILD_ID_SIZE as usize + 1][..]),
            Err(BuildIdTooLong(MAX_BUILD_ID_SIZE as usize + 1))
        );

        // The size must not exceed the data field
        let mut bytes = BuildId::default().to_bytes();
        let size = std::mem::offset_of!(audit_build_id_st, size);
        bytes[size..]
            .copy_from_slice(&(MAX_BUILD_ID_SIZE as std::os::raw::c_ulong + 1).to_ne_bytes());
        assert!(BuildId::from_bytes(&bytes).is_err());

        // Truncated input
        assert!(BuildId::from_bytes(&bytes[..size]).is_err());
    }
}
