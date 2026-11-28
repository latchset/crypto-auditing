// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The crypto-auditing developers.

//! Synthesizes the raw ring buffer records that the BPF program in
//! the agent would emit when an instrumented library hits the USDT
//! probe points.
//!
//! ```
//! use crypto_auditing::trace::{Process, Trace, Value};
//! use std::time::Duration;
//!
//! # fn main() -> crypto_auditing::trace::Result<()> {
//! let process = Process::new(1234, &[0xde, 0xad], "/usr/bin/gnutls-cli");
//! let mut trace = Trace::new(1_700_000_000, Duration::from_secs(10));
//! trace.span(&process, 1, 1, "tls::handshake", &[
//!     ("tls::protocol_version", Value::Word(0x0304)),
//! ])?;
//! trace.release_context(&process, 1);
//! let log = trace.to_log_file()?;
//! # assert!(!log.is_empty());
//! # Ok(())
//! # }
//! ```

use crate::encode::{self, EncodeError, Header};
use crate::types::EventGroup;
use std::time::Duration;

/// Error returned when synthesizing a trace
#[derive(thiserror::Error, Debug)]
pub enum TraceError {
    #[error("unable to encode record: {0}")]
    Encode(#[from] EncodeError),
    #[error("unable to serialize to CBOR: {0}")]
    Cbor(#[from] serde_cbor::Error),
    #[error("unable to parse record: {0}")]
    Parse(String),
}

/// Result type of this module
pub type Result<T> = std::result::Result<T, TraceError>;

/// An instrumented library loaded in a process
pub struct Process {
    pid_tgid: u64,
    origin: Vec<u8>,
    executable: &'static str,
}

impl Process {
    /// Creates a single-threaded process with the given PID; `origin`
    /// is the build ID of the library emitting the events, which is
    /// recorded in `new_context` events
    pub fn new(pid: u32, origin: &[u8], executable: &'static str) -> Self {
        Self {
            pid_tgid: ((pid as u64) << 32) | pid as u64,
            origin: origin.to_vec(),
            executable,
        }
    }
}

/// Value of a data event
pub enum Value {
    /// Integer value, recorded with the `word_data` probe
    Word(i64),
    /// String value, recorded with the `string_data` probe
    String(&'static str),
}

/// A sequence of raw records, each paired with the elapsed time since
/// the start of tracing, as `crau-agent --trace-file` records them
pub struct Trace {
    boot_time: u64,
    start: Duration,
    now: Duration,
    step: Duration,
    records: Vec<(Duration, Vec<u8>)>,
}

impl Trace {
    /// Creates an empty trace, which starts at `start` after the
    /// system boot at `boot_time` (in seconds since the epoch)
    pub fn new(boot_time: u64, start: Duration) -> Self {
        Self {
            boot_time,
            start,
            now: start,
            step: Duration::from_nanos(500),
            records: Vec::new(),
        }
    }

    /// Advances the clock by `duration`
    pub fn sleep(&mut self, duration: Duration) {
        self.now += duration;
    }

    /// Advances the clock by a step and returns the header for the
    /// next record
    fn header(&mut self, process: &Process, context: i64) -> Header {
        self.now += self.step;
        Header {
            pid_tgid: process.pid_tgid,
            context,
            ktime: self.now,
        }
    }

    fn push(&mut self, record: Vec<u8>) {
        self.records.push((self.now - self.start, record));
    }

    /// Records a `new_context` probe
    pub fn new_context(&mut self, process: &Process, context: i64, parent: i64) -> Result<()> {
        let header = self.header(process, context);
        let record = encode::new_context(&header, parent, &process.origin, process.executable)?;
        self.push(record);
        Ok(())
    }

    /// Records a `release_context` probe
    pub fn release_context(&mut self, process: &Process, context: i64) {
        let header = self.header(process, context);
        self.push(encode::release_context(&header));
    }

    /// Records a `word_data` probe
    pub fn word(&mut self, process: &Process, context: i64, key: &str, value: i64) -> Result<()> {
        let header = self.header(process, context);
        self.push(encode::word_data(&header, key, value)?);
        Ok(())
    }

    /// Records a `string_data` probe
    pub fn string(
        &mut self,
        process: &Process,
        context: i64,
        key: &str,
        value: &str,
    ) -> Result<()> {
        let header = self.header(process, context);
        self.push(encode::string_data(&header, key, value)?);
        Ok(())
    }

    /// Records a context named `name` with the given data, as
    /// instrumented libraries typically do with a sequence of
    /// `new_context`, `string_data` (with "name" as the key), and
    /// `{word,string}_data` probes
    pub fn span(
        &mut self,
        process: &Process,
        context: i64,
        parent: i64,
        name: &str,
        data: &[(&str, Value)],
    ) -> Result<()> {
        self.new_context(process, context, parent)?;
        self.string(process, context, "name", name)?;
        self.data(process, context, data)
    }

    /// Records data events for an existing context
    pub fn data(&mut self, process: &Process, context: i64, data: &[(&str, Value)]) -> Result<()> {
        for (key, value) in data {
            match value {
                Value::Word(value) => self.word(process, context, key, *value)?,
                Value::String(value) => self.string(process, context, key, value)?,
            }
        }
        Ok(())
    }

    /// Serializes the trace in the format of `crau-agent --trace-file`
    pub fn to_trace_file(&self) -> Result<Vec<u8>> {
        let mut output = Vec::new();
        for record in &self.records {
            output.extend(serde_cbor::ser::to_vec(record)?);
        }
        Ok(output)
    }

    /// Serializes the trace in the format of `crau-agent --log-file`,
    /// assuming that no coalescing happened
    pub fn to_log_file(&self) -> Result<Vec<u8>> {
        let metadata = EventGroup::metadata_with_boot_time(self.boot_time as i64);
        let mut output = serde_cbor::ser::to_vec(&metadata)?;
        for (_, record) in &self.records {
            let group =
                EventGroup::from_bytes(record).map_err(|e| TraceError::Parse(e.to_string()))?;
            output.extend(serde_cbor::ser::to_vec(&group)?);
        }
        Ok(output)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ContextTracker;
    use crate::schema::Schema;
    use serde_cbor::Deserializer;
    use std::time::{SystemTime, UNIX_EPOCH};

    const BOOT_TIME: u64 = 1_700_000_000;

    // This results in the following tree:
    //
    // 1 ("tls::handshake") -> 2 ("tls::verify_cert_chain") -> 3 ("pk::verify")
    //                      -> 1 ("tls::sign") -> 1 ("pk::sign")
    //
    // * 2 and 3 are explicitly linked to their parents
    // * 1 ("tls::sign") and 1 ("pk::sign") are implicitly linked to
    //   their parents through the schema
    fn trace() -> Result<Trace> {
        let process = Process::new(1234, &[0xde, 0xad], "tls-client");
        let mut trace = Trace::new(BOOT_TIME, Duration::from_secs(10));
        trace.span(
            &process,
            1,
            1,
            "tls::handshake",
            &[("tls::protocol_version", Value::Word(0x0304))],
        )?;
        trace.sleep(Duration::from_secs(1));
        trace.data(&process, 1, &[("tls::ciphersuite", Value::Word(0x1301))])?;
        trace.span(&process, 2, 1, "tls::verify_cert_chain", &[])?;
        trace.span(
            &process,
            3,
            2,
            "pk::verify",
            &[("pk::algorithm", Value::String("ECDSA"))],
        )?;
        trace.release_context(&process, 3);
        trace.release_context(&process, 2);
        trace.span(
            &process,
            1,
            1,
            "tls::sign",
            &[("tls::signature_algorithm", Value::Word(0x0804))],
        )?;
        trace.span(
            &process,
            1,
            1,
            "pk::sign",
            &[("pk::algorithm", Value::String("RSA-PSS"))],
        )?;
        trace.release_context(&process, 1);
        Ok(trace)
    }

    #[test]
    fn test_to_log_file() {
        let log = trace().unwrap().to_log_file().unwrap();
        let mut groups = Deserializer::from_slice(&log).into_iter::<EventGroup>();

        let metadata = groups.next().unwrap().unwrap();
        assert!(metadata.is_metadata());
        let boot_time = metadata
            .events()
            .iter()
            .find_map(|event| event.data("boot_time")?.word())
            .unwrap();
        assert_eq!(boot_time, BOOT_TIME as i64);

        let boot_time = UNIX_EPOCH + Duration::from_secs(BOOT_TIME);
        let mut tracker = ContextTracker::new(Some(boot_time));
        tracker.set_schema(Schema::builtin());
        for group in groups {
            let group = group.unwrap();
            // Each group holds a single event from a single process
            assert_eq!(group.events().len(), 1);
            assert!(group.matches_pid(1234));
            tracker.handle_event_group(&group);
        }
        let roots: Vec<_> = tracker.flush_all().collect();
        assert_eq!(roots.len(), 1);

        let handshake = &roots[0];
        assert_eq!(handshake.name(), Some("tls::handshake"));
        assert_eq!(handshake.origin, [0xde, 0xad]);
        assert_eq!(handshake.executable.to_str().unwrap(), "tls-client");
        assert_eq!(
            handshake.start,
            boot_time + Duration::from_secs(10) + Duration::from_nanos(500)
        );
        assert_eq!(
            handshake.events["tls::protocol_version"].word(),
            Some(0x0304)
        );
        assert_eq!(handshake.events["tls::ciphersuite"].word(), Some(0x1301));
        assert_eq!(handshake.spans.len(), 2);

        let verify_cert_chain = handshake.spans[0].borrow();
        assert_eq!(verify_cert_chain.name(), Some("tls::verify_cert_chain"));
        // The clock is advanced by sleep
        assert!(verify_cert_chain.start >= handshake.start + Duration::from_secs(1));
        let pk_verify = verify_cert_chain.spans[0].borrow();
        assert_eq!(pk_verify.name(), Some("pk::verify"));
        assert_eq!(pk_verify.events["pk::algorithm"].string(), Some("ECDSA"));

        let sign = handshake.spans[1].borrow();
        assert_eq!(sign.name(), Some("tls::sign"));
        assert_eq!(sign.events["tls::signature_algorithm"].word(), Some(0x0804));
        let pk_sign = sign.spans[0].borrow();
        assert_eq!(pk_sign.name(), Some("pk::sign"));
        assert_eq!(pk_sign.events["pk::algorithm"].string(), Some("RSA-PSS"));
        assert!(pk_sign.start > sign.start);
        assert!(pk_sign.start < SystemTime::now());
    }

    #[test]
    fn test_to_trace_file() {
        let trace = trace().unwrap();
        let log = trace.to_trace_file().unwrap();
        let records: Vec<(Duration, Vec<u8>)> = Deserializer::from_slice(&log)
            .into_iter()
            .collect::<std::result::Result<_, _>>()
            .unwrap();
        assert_eq!(records.len(), trace.records.len());

        // Elapsed times are relative to the start of tracing, and
        // monotonically increasing
        assert_eq!(records[0].0, Duration::from_nanos(500));
        assert!(records.windows(2).all(|w| w[0].0 < w[1].0));
        let last = &records[records.len() - 1];
        assert!(last.0 > Duration::from_secs(1));

        for (elapsed, record) in &records {
            let group = EventGroup::from_bytes(record).unwrap();
            assert_eq!(group.start(), Duration::from_secs(10) + *elapsed);
        }
    }

    #[test]
    fn test_errors() {
        let process = Process::new(1234, &[0; 65], "a");
        let mut trace = Trace::new(BOOT_TIME, Duration::ZERO);
        assert!(matches!(
            trace.new_context(&process, 1, 1),
            Err(TraceError::Encode(EncodeError::TooLong {
                field: "origin",
                ..
            }))
        ));
        let process = Process::new(1234, &[], "a");
        assert!(matches!(
            trace.word(&process, 1, &"k".repeat(64), 1),
            Err(TraceError::Encode(EncodeError::TooLong {
                field: "key",
                ..
            }))
        ));
        assert!(matches!(
            trace.string(&process, 1, "k", "a\0b"),
            Err(TraceError::Encode(EncodeError::ContainsNul {
                field: "value"
            }))
        ));
        // Failed records are not added
        assert!(trace.records.is_empty());
    }
}
