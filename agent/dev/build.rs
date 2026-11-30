// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The crypto-auditing developers.

//! Build script for `crypto-auditing-agent-dev`, which generates the
//! test fixtures of `crypto-auditing-agent` from the event sequences
//! defined in [scenarios.rs](scenarios.rs), and the BPF skeleton used
//! by the integration tests.

use libbpf_cargo::SkeletonBuilder;
use std::env;
use std::ffi::OsStr;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::Command;

mod scenarios;

/// Writes `content` to `path` unless it is already up-to-date, so
/// that the build script is not rerun needlessly
fn write(path: &Path, content: &[u8]) {
    println!("cargo:rerun-if-changed={}", path.display());
    if fs::read(path).ok().as_deref() == Some(content) {
        return;
    }
    let dir = path.parent().unwrap();
    fs::create_dir_all(dir).unwrap_or_else(|e| panic!("unable to create `{}`: {e}", dir.display()));
    fs::write(path, content)
        .unwrap_or_else(|e| panic!("unable to write `{}`: {e}", path.display()));
}

/// Generates the BPF skeleton from [bpf/agent.bpf.c](bpf/agent.bpf.c)
fn build_skeleton() {
    let builddir =
        PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR must be set in build script"));
    let srcdir = PathBuf::from(
        env::var_os("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR must be set in build script"),
    );

    let vmlinux_h = srcdir.join("bpf").join("vmlinux.h");
    if vmlinux_h.exists() {
        fs::copy(&vmlinux_h, builddir.join("vmlinux.h")).expect("unable to copy vmlinux.h");
    } else {
        let file = File::create(builddir.join("vmlinux.h")).expect("unable to create vmlinux.h");
        Command::new("bpftool")
            .arg("btf")
            .arg("dump")
            .arg("file")
            .arg("/sys/kernel/btf/vmlinux")
            .arg("format")
            .arg("c")
            .stdout(file)
            .status()
            .expect("unable to run bpftool");
    }
    let src = srcdir.join("bpf").join("agent.bpf.c");
    SkeletonBuilder::new()
        .source(&src)
        .clang_args([OsStr::new("-I"), builddir.as_os_str()])
        .build_and_generate(builddir.join("agent.skel.rs"))
        .unwrap();
    println!("cargo:rerun-if-changed={}", src.display());
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=scenarios.rs");

    let crate_dir = Path::new(&env::var("CARGO_MANIFEST_DIR").unwrap())
        .parent()
        .unwrap()
        .to_path_buf();

    let normal = scenarios::agent_normal().expect("unable to generate trace");
    let dir = crate_dir.join("fixtures").join("normal");
    write(
        &dir.join("input.cborseq"),
        &normal
            .to_trace_file()
            .expect("unable to serialize trace file"),
    );
    write(
        &dir.join("output.cborseq"),
        &normal.to_log_file().expect("unable to serialize log file"),
    );

    build_skeleton();
}
