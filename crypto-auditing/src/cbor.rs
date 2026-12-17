// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The crypto-auditing developers.

//! Helpers for reading CBOR sequences (RFC 8742)

use serde::de::DeserializeOwned;
use std::marker::PhantomData;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("truncated CBOR item at offset {0}")]
    Truncated(usize),
    #[error("malformed CBOR item at offset {0}: {1}")]
    Decode(usize, String),
}

/// An iterator that deserializes items from a CBOR sequence
///
/// The iteration stops at the first error.  If the sequence ends with
/// an incomplete item, `Error::Truncated` is returned, and `position`
/// points to the beginning of that item, so the caller can resume
/// once more data is available.
pub struct SequenceIter<'a, T> {
    buffer: &'a [u8],
    position: usize,
    done: bool,
    _marker: PhantomData<T>,
}

impl<'a, T> SequenceIter<'a, T> {
    pub fn new(buffer: &'a [u8]) -> Self {
        Self {
            buffer,
            position: 0,
            done: false,
            _marker: PhantomData,
        }
    }

    /// Returns the offset just after the last successfully read item
    pub fn position(&self) -> usize {
        self.position
    }
}

impl<T: DeserializeOwned> Iterator for SequenceIter<'_, T> {
    type Item = Result<T, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done || self.position >= self.buffer.len() {
            return None;
        }

        let rest = &self.buffer[self.position..];
        let mut decoder = minicbor::Decoder::new(rest);
        let result = match decoder.skip() {
            Ok(()) => {
                let end = decoder.position();
                minicbor_serde::from_slice(&rest[..end])
                    .map(|item| {
                        self.position += end;
                        item
                    })
                    .map_err(|e| Error::Decode(self.position, e.to_string()))
            }
            Err(e) if e.is_end_of_input() => Err(Error::Truncated(self.position)),
            Err(e) => Err(Error::Decode(self.position, e.to_string())),
        };
        self.done = result.is_err();
        Some(result)
    }
}
