// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The crypto-auditing developers.

use crypto_auditing_agent_dev::*;

use crypto_auditing::types::{Event, EventData, EventGroup};
use libc::{c_long, c_uchar, c_void};
use probe::probe;
use serde_cbor::de::Deserializer;
use std::env;
use std::ffi::CString;
use std::mem::MaybeUninit;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::thread;
use std::time::Duration;
use tempfile::tempdir;

// Must match MAX_EVENTS in audit.bpf.c
const MAX_EVENTS: usize = 16;

fn fixture_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures")
}

struct AgentProcess(Child);

impl Drop for AgentProcess {
    fn drop(&mut self) {
        self.0.kill().expect("unable to kill event-broker");
    }
}

#[repr(C)]
struct RawEventData {
    key_ptr: *const c_uchar,
    value_ptr: *const c_void,
    value_size: c_long,
}

#[test]
fn test_probe_max_events() {
    bump_memlock_rlimit().expect("unable to bump memlock rlimit");

    let agent_path = Path::new(env!("CARGO_BIN_EXE_crau-agent"));
    let log_dir = tempdir().expect("unable to create temporary directory");
    let log_path = log_dir.path().join("agent.log");
    let process = Command::new(agent_path)
        .arg("-c")
        .arg(fixture_dir().join("conf").join("agent.conf"))
        .arg("--log-file")
        .arg(&log_path)
        .arg("--library")
        .arg(env::current_exe().unwrap())
        .spawn()
        .expect("unable to spawn agent");

    // Make sure the agent process will be killed at exit
    let process = AgentProcess(process);

    // Wait until the agent starts up
    for _ in 0..5 {
        if log_path.exists() {
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    assert!(log_path.exists());

    // One more entry than the maximum, so the array can be passed
    // either in full or with the maximum number of entries.  Word
    // values are used, as they are read without user memory access.
    let keys: Vec<CString> = (0..=MAX_EVENTS)
        .map(|i| CString::new(format!("key{i}")).unwrap())
        .collect();
    let events: Vec<RawEventData> = keys
        .iter()
        .enumerate()
        .map(|(i, key)| RawEventData {
            key_ptr: key.as_ptr() as *const c_uchar,
            value_ptr: i as *const c_void,
            value_size: -2,
        })
        .collect();

    let mut storage = MaybeUninit::uninit();
    let (_link, skel) =
        attach_bpf(&process.0, agent_path, &mut storage).expect("unable to attach agent.bpf.o");

    let timeout = Duration::from_secs(10);

    let result = with_ringbuffer(
        &skel.maps.ringbuf,
        || {
            probe!(crypto_auditing, new_context, 1, 2);
        },
        timeout,
    )
    .expect("unable to exercise probe points");
    assert_eq!(result, 1);

    // An array with the maximum number of entries is recorded in full
    let result = with_ringbuffer(
        &skel.maps.ringbuf,
        || {
            probe!(crypto_auditing, data, 1, events.as_ptr(), MAX_EVENTS);
        },
        timeout,
    )
    .expect("unable to exercise probe points");
    assert_eq!(result, 1);

    // An array exceeding the maximum is rejected as a whole; the
    // release_context event is recorded after it so that the test
    // does not need to wait for a timeout
    let result = with_ringbuffer(
        &skel.maps.ringbuf,
        || {
            probe!(crypto_auditing, data, 1, events.as_ptr(), MAX_EVENTS + 1);
            probe!(crypto_auditing, release_context, 1);
        },
        timeout,
    )
    .expect("unable to exercise probe points");
    assert_eq!(result, 1);

    // The agent may still be writing the remaining groups; wait until
    // the release_context event, which is the last one, appears
    let mut groups = Vec::new();
    for _ in 0..100 {
        let log_file = std::fs::File::open(&log_path)
            .unwrap_or_else(|_| panic!("unable to read file `{}`", log_path.display()));
        groups = Deserializer::from_reader(&log_file)
            .into_iter::<EventGroup>()
            .map_while(Result::ok)
            .collect();
        if groups
            .iter()
            .any(|group| matches!(group.events()[..], [Event::ReleaseContext { .. }]))
        {
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(groups.len(), MAX_EVENTS + 3);
    assert!(groups[0].is_metadata());
    assert_eq!(groups[1].events().len(), 1);
    assert!(matches!(groups[1].events()[0], Event::NewContext { .. }));
    for (i, group) in groups[2..MAX_EVENTS + 2].iter().enumerate() {
        assert_eq!(group.events().len(), 1);
        match &group.events()[0] {
            Event::Data {
                key,
                value: EventData::Word(value),
            } => {
                assert_eq!(key, &format!("key{i}"));
                assert_eq!(*value, i as i64);
            }
            event => panic!("unexpected event {event:?}"),
        }
    }
    let last = &groups[MAX_EVENTS + 2];
    assert_eq!(last.events().len(), 1);
    assert!(matches!(last.events()[0], Event::ReleaseContext { .. }));
}
