# crypto-auditing

[![crates.io badge](https://img.shields.io/crates/v/crypto-auditing.svg)](https://crates.io/crates/crypto-auditing)

This crate provides a library interface to interact with the
crypto-auditing event broker. To see the whole architecture, see the design [document](https://github.com/latchset/crypto-auditing/blob/main/docs/architecture.md).

To use in your project, add into your `Cargo.toml`:
```toml
[dependencies]
crypto-auditing = "0.4"
```

## Overview

- `types`: the event data model; `EventGroup` is the unit of records
  written by `crau-agent` to its log as a CBOR sequence, and `Context`
  is the reconstructed view of a single operation
- `ContextTracker`: reconstructs the tree of contexts from a stream of
  event groups
- `schema`: the event schema, which describes the possible contexts and
  their parent-child relationships
- `trace` (behind the `encode` feature): synthesizes raw records and
  logs, for generating test fixtures

## Example

The following example reads a log file written by `crau-agent` and
prints the reconstructed root contexts.

```rust
use crypto_auditing::{ContextTracker, schema::Schema, types::EventGroup};
use serde_cbor::Deserializer;

fn main() -> anyhow::Result<()> {
    let file = std::fs::File::open("audit.cborseq")?;
    let groups = Deserializer::from_reader(std::io::BufReader::new(file))
        .into_iter::<EventGroup>();

    let mut tracker = ContextTracker::new(None);
    tracker.set_schema(Schema::builtin());
    for group in groups {
        tracker.handle_event_group(&group?);
    }
    for context in tracker.flush_all() {
        println!("{:?}", context);
    }

    Ok(())
}
```

See [full documentation here](https://docs.rs/crypto-auditing).
