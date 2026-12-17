// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2022-2023 The crypto-auditing developers.

//! Client library for the [crypto-auditing] project.
//!
//! The crypto-auditing agent (`crau-agent`) monitors cryptographic
//! libraries instrumented with USDT probe points, and writes the
//! events it observes to a log as a [CBOR sequence] of
//! [`EventGroup`](types::EventGroup)s.  This crate provides the
//! building blocks to consume such a log:
//!
//! - [`types`]: the event data model, i.e., [`EventGroup`](types::EventGroup),
//!   [`Event`](types::Event), and [`Context`](types::Context)
//! - [`ContextTracker`]: reconstructs the tree of contexts (e.g., a
//!   TLS handshake and the signing operations performed during it)
//!   from a stream of event groups
//! - [`schema`]: the event schema, which describes the possible
//!   contexts and their relationships
//! - `trace` (behind the `encode` feature): synthesizes raw records
//!   and logs, for generating test fixtures
//!
//! # Example
//!
//! The following example reads a log file written by `crau-agent`
//! and prints the reconstructed root contexts:
//!
//! ```no_run
//! use crypto_auditing::{ContextTracker, schema::Schema, types::EventGroup};
//! use serde_cbor::Deserializer;
//! use std::time::{Duration, UNIX_EPOCH};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let file = std::fs::File::open("audit.cborseq")?;
//! let mut groups = Deserializer::from_reader(std::io::BufReader::new(file))
//!     .into_iter::<EventGroup>()
//!     .peekable();
//!
//! // The first group in the log may carry metadata, such as the
//! // system boot time, which is needed to resolve timestamps
//! let mut boot_time = None;
//! if let Some(Ok(group)) = groups.peek()
//!     && group.is_metadata()
//! {
//!     boot_time = group
//!         .events()
//!         .iter()
//!         .find_map(|event| event.data("boot_time")?.word())
//!         .map(|secs| UNIX_EPOCH + Duration::from_secs(secs as u64));
//!     groups.next();
//! }
//!
//! let mut tracker = ContextTracker::new(boot_time);
//! tracker.set_schema(Schema::builtin());
//! for group in groups {
//!     tracker.handle_event_group(&group?);
//! }
//! for context in tracker.flush_all() {
//!     println!("{:?}", context);
//! }
//! # Ok(())
//! # }
//! ```
//!
//! [crypto-auditing]: https://github.com/latchset/crypto-auditing
//! [CBOR sequence]: https://www.rfc-editor.org/rfc/rfc8742

extern crate pest;
#[macro_use]
extern crate pest_derive;

mod context_tracker;
pub mod types;
pub use context_tracker::ContextTracker;
pub mod cbor;
#[cfg(any(feature = "encode", test))]
mod encode;
pub mod schema;
#[cfg(any(feature = "encode", test))]
pub mod trace;
