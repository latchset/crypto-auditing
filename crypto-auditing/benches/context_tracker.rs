// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The crypto-auditing developers.

//! Benchmark of reading a log and reconstructing contexts, as
//! `crau-query` does.
//!
//! Without arguments, as run by `cargo bench`, this generates a log
//! in memory and prints the wall-clock time of processing it.  The
//! CI workflow instead runs the subcommands separately, so that only
//! the processing is measured under cachegrind:
//!
//! ```console
//! $ context_tracker generate audit.cborseq
//! $ valgrind --tool=cachegrind context_tracker process audit.cborseq 10000
//! ```

use crypto_auditing::{
    ContextTracker,
    schema::Schema,
    trace::{Process, Result, Trace, Value::*},
    types::EventGroup,
};
use serde_cbor::Deserializer;
use std::time::{Duration, Instant, UNIX_EPOCH};

const BOOT_TIME: u64 = 1_700_000_000;

/// Number of handshakes in the generated log
const HANDSHAKES: i64 = 20_000;

/// Number of distinct addresses the contexts are allocated at, which
/// are reused after the contexts are released
const SLOTS: i64 = 64;

/// Returns a log of TLS handshakes, mixing explicit parents (key
/// exchange and key generation, allocated on the heap) and implicit
/// parents (signing, reusing the handshake context, which is thus
/// also created with an implicit parent)
fn generate() -> Result<Vec<u8>> {
    let process = Process::new(1234, &[0xde, 0xad, 0xbe, 0xef], "/usr/bin/tls-client");
    let mut t = Trace::new(BOOT_TIME, Duration::from_secs(10));
    for i in 0..HANDSHAKES {
        let handshake = 0x1000 + (i % SLOTS) * 0x100;
        let key_exchange = handshake + 0x10;
        let generate = handshake + 0x20;

        t.sleep(Duration::from_millis(1));
        t.span(
            &process,
            handshake,
            handshake,
            "tls::handshake",
            &[("tls::role", String("client"))],
        )?;
        t.span(
            &process,
            key_exchange,
            handshake,
            "tls::key_exchange",
            &[("tls::group", Word(0x11ec))],
        )?;
        t.span(
            &process,
            generate,
            key_exchange,
            "pk::generate",
            &[("pk::algorithm", String("ML-KEM-768"))],
        )?;
        t.span(
            &process,
            handshake,
            handshake,
            "tls::sign",
            &[("tls::signature_algorithm", Word(0x0804))],
        )?;
        t.span(
            &process,
            handshake,
            handshake,
            "pk::sign",
            &[("pk::algorithm", String("RSA-PSS"))],
        )?;
        t.data(
            &process,
            handshake,
            &[
                ("tls::protocol_version", Word(0x0304)),
                ("tls::ciphersuite", Word(0x1302)),
            ],
        )?;
        for context in [generate, key_exchange, handshake] {
            t.release_context(&process, context);
        }
    }
    t.to_log_file()
}

/// Reads `log` and returns the number of root contexts, flushing them
/// every `window` if given, as `crau-query` does with its event window
fn process(log: &[u8], window: Option<Duration>) -> usize {
    let mut groups = Deserializer::from_slice(log).into_iter::<EventGroup>();
    let metadata = groups.next().unwrap().unwrap();
    assert!(metadata.is_metadata());

    let mut tracker = ContextTracker::new(Some(UNIX_EPOCH + Duration::from_secs(BOOT_TIME)));
    tracker.set_schema(Schema::builtin());

    let mut count = 0;
    let mut next_flush = None;
    for group in groups {
        tracker.handle_event_group(&group.unwrap());
        let (Some(window), Some(now)) = (window, tracker.latest()) else {
            continue;
        };
        match next_flush {
            Some(next_flush) if now < next_flush => continue,
            Some(_) => {
                if let Some(before) = now.checked_sub(window) {
                    count += tracker.flush(before).count();
                }
            }
            None => (),
        }
        next_flush = now.checked_add(window);
    }
    count + tracker.flush_all().count()
}

fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    match args.iter().map(|arg| arg.as_str()).collect::<Vec<_>>()[..] {
        ["generate", path] => std::fs::write(path, generate()?).expect("unable to write log"),
        ["process", path, window] => {
            let log = std::fs::read(path).expect("unable to read log");
            let window = match window.parse().expect("window must be in milliseconds") {
                0 => None,
                millis => Some(Duration::from_millis(millis)),
            };
            assert_eq!(process(&log, window), HANDSHAKES as usize);
        }
        // `cargo bench` passes "--bench"
        [] | ["--bench"] => {
            let log = generate()?;
            for (label, window) in [
                ("flush at end", None),
                ("flush every 100ms", Some(Duration::from_millis(100))),
            ] {
                let elapsed = (0..5)
                    .map(|_| {
                        let start = Instant::now();
                        assert_eq!(process(&log, window), HANDSHAKES as usize);
                        start.elapsed()
                    })
                    .min()
                    .unwrap();
                println!("{label:20} {elapsed:?}");
            }
        }
        _ => panic!("usage: context_tracker [generate PATH | process PATH WINDOW_MS]"),
    }
    Ok(())
}
