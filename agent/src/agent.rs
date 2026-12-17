// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2022-2023 The crypto-auditing developers.

use anyhow::{Context as _, Result, bail};
use caps::{CapSet, Capability, CapsHashSet};
use core::future::Future;
use crypto_auditing::types::{BuildId, EventGroup};
use libbpf_rs::{
    MapCore, MapFlags, RingBufferBuilder, UsdtOpts,
    skel::{OpenSkel, SkelBuilder},
};
use libbpf_sys::BPF_F_SLEEPABLE;
use object::{Object as _, ReadCache};
use std::fs::File;
use std::io::prelude::*;
use std::mem::{self, MaybeUninit};
use std::path::Path;
use tokio::{
    io::{Interest, unix::AsyncFd},
    sync::mpsc,
    time::{Duration, Instant, Interval, MissedTickBehavior},
};
use tracing::{debug, info, warn};
use tracing_subscriber::{EnvFilter, filter::LevelFilter, fmt, prelude::*};

mod config;
mod log_writer;
mod permissions;

mod skel {
    include!(concat!(env!("OUT_DIR"), "/audit.skel.rs"));
}
use skel::*;

/// Default interval of polling the BPF ring buffer, when the wakeup
/// threshold is set
const DEFAULT_POLL_INTERVAL: Duration = Duration::from_millis(100);

/// Waits for the next tick of `interval`, or forever if it is unset
async fn tick(interval: &mut Option<Interval>) {
    match interval {
        Some(interval) => {
            interval.tick().await;
        }
        None => std::future::pending().await,
    }
}

fn bump_memlock_rlimit() -> Result<()> {
    let rlimit = libc::rlimit {
        rlim_cur: 128 << 20,
        rlim_max: 128 << 20,
    };

    if unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &rlimit) } != 0 {
        bail!("Failed to increase rlimit");
    }

    Ok(())
}

/// Returns the GNU build-ID of the ELF `file`, reading only the
/// necessary parts of it
fn read_build_id(file: &File) -> object::Result<Option<Vec<u8>>> {
    let cache = ReadCache::new(file);
    let object = object::File::parse(&cache)?;
    Ok(object.build_id()?.map(<[u8]>::to_vec))
}

struct Tracer {
    writer: Box<dyn std::io::Write>,
    instant: Instant,
}

impl Tracer {
    fn write(&mut self, data: &[u8]) -> Result<(), Box<dyn std::error::Error>> {
        let trace = serde_cbor::ser::to_vec(&(self.instant.elapsed(), data))?;
        let _ = self.writer.write(&trace)?;
        self.writer.flush()?;
        Ok(())
    }

    fn new(path: impl AsRef<Path>) -> Result<Self> {
        Ok(Self {
            writer: Box::new(std::fs::File::create(path.as_ref())?),
            instant: Instant::now(),
        })
    }

    fn empty() -> Result<Self> {
        Ok(Self {
            writer: Box::new(std::io::empty()),
            instant: Instant::now(),
        })
    }
}

#[cfg(feature = "tokio-uring")]
fn start<F: Future>(future: F) -> F::Output {
    tokio_uring::start(future)
}

#[cfg(not(feature = "tokio-uring"))]
fn start<F: Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(future)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = config::Config::new()?;

    tracing_subscriber::registry()
        .with(fmt::layer())
        .with(
            EnvFilter::builder()
                .with_default_directive(LevelFilter::WARN.into())
                .from_env_lossy(),
        )
        .try_init()?;

    let mut tracer = match config.trace_file {
        Some(ref path) => Tracer::new(path)?,
        None => Tracer::empty()?,
    };

    bump_memlock_rlimit()?;

    // Check if we can read a capability set
    caps::read(None, CapSet::Effective)?;

    // First, prepare the capabilities we want to end up with
    let capset = CapsHashSet::from([
        Capability::CAP_BPF,
        Capability::CAP_PERFMON,
        Capability::CAP_SETGID,
        Capability::CAP_SETUID,
    ]);
    // Set only necessary capabilities in effective and permitted sets
    caps::set(None, CapSet::Effective, &capset)?;
    caps::set(None, CapSet::Permitted, &capset)?;

    let skel_builder = AuditSkelBuilder::default();
    let mut storage = MaybeUninit::uninit();
    let mut open_skel = skel_builder.open(&mut storage)?;
    let ringbuf_size = config.ringbuf_size.unwrap_or(256 * 1024);
    open_skel.maps.ringbuf.set_max_entries(ringbuf_size)?;
    open_skel
        .maps
        .origins
        .set_max_entries(config.library.len().try_into()?)?;
    if let Some(threshold) = config.wakeup_threshold {
        open_skel
            .maps
            .rodata_data
            .as_deref_mut()
            .expect("rodata is not memory mapped")
            .wakeup_threshold = threshold;
    }
    open_skel.progs.string_data.set_flags(BPF_F_SLEEPABLE);
    open_skel.progs.word_data.set_flags(BPF_F_SLEEPABLE);
    open_skel.progs.blob_data.set_flags(BPF_F_SLEEPABLE);
    open_skel
        .progs
        .new_context_with_data
        .set_flags(BPF_F_SLEEPABLE);
    open_skel.progs.data.set_flags(BPF_F_SLEEPABLE);
    let skel = open_skel.load()?;

    // Each probe is named after the BPF program that handles it
    macro_rules! probes {
        ($($name:ident),* $(,)?) => {
            [$((stringify!($name), &skel.progs.$name)),*]
        };
    }
    let probes = probes![
        new_context,
        word_data,
        string_data,
        blob_data,
        data,
        new_context_with_data,
        release_context,
    ];

    let mut links = Vec::new();
    for (index, library) in config.library.iter().enumerate() {
        let file = match File::open(library) {
            Ok(file) => file,
            Err(e) => {
                warn!(library = %library.display(), error = %e, "unable to open library, no events will be collected from library");
                continue;
            }
        };

        let build_id = match read_build_id(&file) {
            Ok(Some(build_id)) => match BuildId::try_from(build_id.as_slice()) {
                Ok(build_id) => build_id,
                Err(e) => {
                    info!(library = %library.display(), error = %e, "invalid build-ID");
                    BuildId::default()
                }
            },
            Ok(None) => {
                info!(library = %library.display(), "no build-ID found");
                BuildId::default()
            }
            Err(e) => {
                info!(library = %library.display(), error = %e, "unable to read build-ID");
                BuildId::default()
            }
        };
        let index = u32::try_from(index)?;
        skel.maps
            .origins
            .update(&index.to_ne_bytes(), &build_id.to_bytes(), MapFlags::ANY)?;

        // Only new_context and new_context_with_data use the cookie,
        // though it is set for all probes for simplicity
        let opts = || UsdtOpts {
            cookie: index.into(),
            ..Default::default()
        };

        // A library may define only a subset of the probes, so a
        // failure to attach one of them is not fatal
        let attached: Vec<_> = probes
            .iter()
            .filter_map(|&(probe, prog)| {
                prog.attach_usdt_with_opts(
                    -1, // any process
                    library,
                    "crypto_auditing",
                    probe,
                    opts(),
                )
                .inspect_err(|e| {
                    info!(library = %library.display(), probe, error = %format_args!("{e:#}"), "unable to attach probe");
                })
                .ok()
            })
            .collect();

        if attached.is_empty() {
            warn!(library = %library.display(), "no probes attached, no events will be collected from library");
        } else {
            info!(library = %library.display(), attached = attached.len(), total = probes.len(), "attached probes");
        }
        links.extend(attached);
    }

    start(async {
        let (event_tx, mut event_rx) = mpsc::unbounded_channel::<EventGroup>();
        let mut builder = RingBufferBuilder::new();
        builder.add(&skel.maps.ringbuf, |data| {
            if let Err(e) = tracer.write(data) {
                info!(error = %e, "error writing trace");
            }
            match EventGroup::from_bytes(data) {
                Ok(group) => {
                    if let Err(e) = event_tx.send(group) {
                        info!(error = %e, "error sending event group");
                    }
                }
                Err(e) => info!(error = %e, "error deserializing event group"),
            }
            0
        })?;
        let rb = builder.build()?;

        if let Some((ref user, ref group)) = config.user {
            permissions::run_as(user, group)?;
        }

        // Drop capabilities no longer needed
        caps::drop(None, CapSet::Effective, Capability::CAP_SETGID)?;
        caps::drop(None, CapSet::Effective, Capability::CAP_SETUID)?;
        caps::drop(None, CapSet::Permitted, Capability::CAP_SETGID)?;
        caps::drop(None, CapSet::Permitted, Capability::CAP_SETUID)?;

        let fd = unsafe { AsyncFd::register_with_interest(rb.epoll_fd(), Interest::READABLE)? };
        let pid = unsafe { libc::getpid() };
        let mut writer = log_writer::LogWriter::from_config(&config).await?;
        let mut groups = Vec::new();

        // With the wakeup threshold, the BPF program does not wake us
        // up until enough data is pending; poll the ring buffer
        // periodically so that events are not delayed indefinitely
        let mut poll_interval = config.wakeup_threshold.map(|_| {
            let mut interval =
                tokio::time::interval(config.poll_interval.unwrap_or(DEFAULT_POLL_INTERVAL));
            interval.set_missed_tick_behavior(MissedTickBehavior::Delay);
            interval
        });

        loop {
            tokio::select! {
                res = fd.readable() => {
                    match res {
                        Ok(mut guard) => {
                            guard.clear_ready();
                            if let Err(e) = rb.consume() {
                                info!(error = %e, "error polling ringbuf");
                                break;
                            }
                        },
                        Err(e) => {
                            info!(error = %e, "error polling ringbuf");
                            break;
                        },
                    }
                },

                _ = event_rx.recv_many(&mut groups, ringbuf_size as usize) => {
                    for group in mem::take(&mut groups) {
                        // Ignore groups from ourselves
                        if group.matches_pid(pid) {
                            debug!("skipping group as pid matches the self");
                            continue;
                        }

                        writer.push_group(group);
                    }
                },

                () = tokio::time::sleep(writer.timeout()) => {},
            }

            if !writer.coalesce_window_elapsed() && !writer.should_rotate() {
                continue;
            }
            if let Err(e) = writer.flush().await {
                info!(error = %e, "error flushing events");
            }
        }

        writer
            .close()
            .await
            .with_context(|| format!("unable to close file `{}`", config.log_file.display()))?;
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_cbor::de::Deserializer;
    use std::path::Path;
    use tokio::time::Duration;

    // This test assumes input.cborseq (trace file) and output.cborseq
    // (log file) in $CARGO_MANIFEST_DIR/fixtures/normal.  These files
    // are generated by the build script of the agent/dev crate, which
    // synthesizes the records that the agent would receive from the
    // BPF program.
    //
    #[test]
    fn test_normal() {
        let fixtures_path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("fixtures")
            .join("normal");

        let input_file_path = fixtures_path.join("input.cborseq");
        let input_file = std::fs::File::open(&input_file_path).expect("unable to open input file");

        // Copy metadata from the fixture and prepend it to the output
        let output_file_path = fixtures_path.join("output.cborseq");
        let expected = std::fs::read(&output_file_path).expect("unable to read output file");
        let mut iter = Deserializer::from_reader(expected.as_slice()).into_iter::<EventGroup>();
        let metadata: EventGroup = iter.next().unwrap().expect("unable to read metadata");
        let mut output = Vec::new();
        let mut v = serde_cbor::ser::to_vec(&metadata).expect("unable to serialize to CBOR");
        output.append(&mut v);

        for res in Deserializer::from_reader(&input_file).into_iter::<(Duration, Vec<u8>)>() {
            let (_duration, buffer) = res.expect("unable to deserialize trace");
            let group =
                EventGroup::from_bytes(&buffer).expect("unable to deserialize to EventGroup");
            let mut v = serde_cbor::ser::to_vec(&group).expect("unable to serialize to CBOR");
            output.append(&mut v);
        }

        assert_eq!(expected, output);
    }
}
