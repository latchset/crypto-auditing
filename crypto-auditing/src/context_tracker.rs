// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2022-2023 The crypto-auditing developers.

use crate::{
    schema::{self, Schema},
    types::{Context, ContextId, Event, EventGroup},
};
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::ops::{Bound, RangeBounds};
use std::rc::{Rc, Weak};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use sysinfo::System;
use tracing::{debug, info};

struct Ancestors<'a> {
    parents: &'a HashMap<ContextId, ContextId>,
    current: &'a ContextId,
}

impl<'a> Ancestors<'a> {
    fn new(parents: &'a HashMap<ContextId, ContextId>, current: &'a ContextId) -> Self {
        Self { parents, current }
    }
}

impl<'a> Iterator for Ancestors<'a> {
    type Item = &'a ContextId;

    fn next(&mut self) -> Option<Self::Item> {
        if let Some(parent) = self.parents.get(self.current) {
            self.current = parent;
            Some(parent)
        } else {
            None
        }
    }
}

/// Reconstructs the tree of [`Context`]s from a stream of
/// [`EventGroup`]s.
///
/// A context is created by a `NewContext` event, and becomes visible
/// once its `name` data event is seen; until then it is called
/// *larval*.  Its parent is determined in one of two ways:
///
/// - *explicitly*, when the `NewContext` event names a parent
///   context ID different from its own; or
/// - *implicitly*, when the parent is the context itself, which
///   happens when the instrumented library does not know the
///   enclosing operation (e.g., `pk::sign` called from within
///   `tls::sign`).  If a [`Schema`] is set with
///   [`set_schema`](Self::set_schema), the most recent context with
///   the same ID which the schema allows as a parent is chosen;
///   otherwise the most recent context with the same ID is.
///
/// Contexts without a parent become *root* contexts.  As events keep
/// arriving, call [`flush`](Self::flush) periodically to retrieve
/// the root contexts old enough to be complete and to bound memory
/// usage, and [`flush_all`](Self::flush_all) at the end of the
/// stream.
///
/// ```
/// use crypto_auditing::ContextTracker;
/// use crypto_auditing::types::{Event, EventData, EventGroupBuilder};
/// use std::time::{Duration, UNIX_EPOCH};
///
/// let mut tracker = ContextTracker::new(Some(UNIX_EPOCH));
/// let group = EventGroupBuilder::new([1; 16])
///     .start(Duration::from_secs(1))
///     .end(Duration::from_secs(1))
///     .event(Event::NewContext {
///         parent: [0; 16],
///         origin: Default::default(),
///         executable: Default::default(),
///     })
///     .event(Event::Data {
///         key: "name".to_string(),
///         value: EventData::String("tls::handshake".to_string()),
///     })
///     .build();
/// assert_eq!(tracker.handle_event_group(&group), 1);
///
/// let contexts: Vec<_> = tracker.flush_all().collect();
/// assert_eq!(contexts[0].name(), Some("tls::handshake"));
/// ```
#[derive(Debug)]
pub struct ContextTracker {
    all_contexts: Vec<Weak<RefCell<Context>>>,
    root_contexts: Vec<Rc<RefCell<Context>>>,
    larval_contexts: HashMap<ContextId, Rc<RefCell<Context>>>,
    parents: HashMap<ContextId, ContextId>,
    explicit_parents: HashMap<ContextId, ContextId>,
    schema: Option<Schema>,
    implicit_contexts: HashMap<ContextId, Vec<Weak<RefCell<Context>>>>,
    boot_time: SystemTime,
    latest: Option<SystemTime>,
    range: (Bound<SystemTime>, Bound<SystemTime>),
    flushed_before: Option<SystemTime>,
}

impl ContextTracker {
    /// Creates a new tracker.
    ///
    /// `boot_time` is used to convert the timestamps of event groups,
    /// which are relative to the system boot, to absolute time; if
    /// `None`, the boot time of the current system is used, which is
    /// only correct when processing events from the same boot.
    pub fn new(boot_time: Option<SystemTime>) -> Self {
        Self {
            all_contexts: Vec::new(),
            root_contexts: Vec::new(),
            larval_contexts: HashMap::new(),
            parents: HashMap::new(),
            explicit_parents: HashMap::new(),
            schema: Default::default(),
            implicit_contexts: Default::default(),
            boot_time: boot_time.unwrap_or_else(|| {
                UNIX_EPOCH
                    .checked_add(Duration::from_secs(System::boot_time()))
                    .unwrap()
            }),
            latest: None,
            range: (Bound::Unbounded, Bound::Unbounded),
            flushed_before: None,
        }
    }

    /// Removes the root contexts started at or before `before`, along
    /// with their descendants, and returns those within the range set
    /// with [`set_range`](Self::set_range).
    ///
    /// Larval contexts started at or before `before` are discarded.
    /// Events arriving later for the flushed contexts are no longer
    /// attached to them, so `before` should leave enough margin for
    /// the operations in progress to complete.
    pub fn flush(&mut self, before: SystemTime) -> impl Iterator<Item = Context> {
        self.flushed_before = self.flushed_before.max(Some(before));
        self.evict(Some(before))
    }

    /// Removes all the root contexts, along with their descendants,
    /// and returns those within the range
    pub fn flush_all(&mut self) -> impl Iterator<Item = Context> {
        self.evict(None)
    }

    /// Returns the end time of the most recent event group handled
    pub fn latest(&self) -> Option<SystemTime> {
        self.latest
    }

    fn evict(&mut self, before: Option<SystemTime>) -> impl Iterator<Item = Context> {
        debug!(root_contexts = %self.root_contexts.len(),
               larval_contexts = %self.larval_contexts.len(),
               all_contexts = %self.all_contexts.len(),
               implicit_contexts = %self.implicit_contexts.len(),
               parents = %self.parents.len(),
               explicit_parents = %self.explicit_parents.len(),
               "usage statistics before flushing");

        let mut removed = Vec::new();
        let mut root_contexts = Vec::new();
        let not_expired = |context: &Rc<RefCell<Context>>| matches!(before, Some(before) if context.borrow().start > before);
        self.root_contexts.retain(|context| {
            if not_expired(context) {
                true
            } else {
                root_contexts.push(context.clone());
                removed.push(context.clone());
                false
            }
        });
        self.larval_contexts.retain(|_id, context| {
            if not_expired(context) {
                true
            } else {
                removed.push(context.clone());
                false
            }
        });
        // Collect the removed contexts and their descendants, so the
        // lookup tables can be pruned without traversing the trees
        // for each entry
        let mut removed_ptrs = HashSet::new();
        let mut stack = removed;
        while let Some(context) = stack.pop() {
            removed_ptrs.insert(Rc::as_ptr(&context));
            stack.extend(context.borrow().spans.iter().cloned());
        }
        let contains = |context: &Weak<RefCell<Context>>| removed_ptrs.contains(&context.as_ptr());
        self.all_contexts.retain(|context| !contains(context));
        self.implicit_contexts
            .values_mut()
            .for_each(|contexts| contexts.retain(|context| !contains(context)));
        self.implicit_contexts
            .retain(|_id, contexts| !contexts.is_empty());
        // Keep the parent links of the remaining larval contexts as
        // well, as they are only resolved once the name is known
        let ids: HashSet<ContextId> = self
            .all_contexts
            .iter()
            .filter_map(|c| c.upgrade().map(|c| c.borrow().id))
            .chain(self.larval_contexts.keys().copied())
            .collect();
        self.explicit_parents
            .retain(|id, _parent_id| ids.contains(id));
        self.parents.retain(|id, _parent_id| ids.contains(id));

        debug!(root_contexts = %self.root_contexts.len(),
               larval_contexts = %self.larval_contexts.len(),
               all_contexts = %self.all_contexts.len(),
               implicit_contexts = %self.implicit_contexts.len(),
               parents = %self.parents.len(),
               explicit_parents = %self.explicit_parents.len(),
               "usage statistics after flushing");

        let range = self.range;
        root_contexts
            .into_iter()
            .map(|context| Rc::into_inner(context).unwrap().into_inner())
            .filter(move |context| range.contains(&context.start) && range.contains(&context.end))
    }

    fn last_context(&self, id: &ContextId) -> Option<Rc<RefCell<Context>>> {
        self.all_contexts
            .iter()
            .rev()
            .find_map(|context| context.upgrade().filter(|c| c.borrow().id == *id))
    }

    fn resolve_system_time(&self, time: Duration) -> SystemTime {
        self.boot_time.checked_add(time).unwrap_or(UNIX_EPOCH)
    }

    fn is_potential_parent(
        schema: &Schema,
        parent_context: &Context,
        child_name: &schema::Name,
    ) -> bool {
        parent_context
            .name()
            .map(
                |parent_name| match TryInto::<schema::Name>::try_into(parent_name) {
                    Ok(parent_name) => schema.is_parent(&parent_name, child_name),
                    Err(e) => {
                        debug!(error = %e, "unable to parse parent name");
                        false
                    }
                },
            )
            .unwrap_or(false)
    }

    fn ancestor(
        &self,
        parents: &HashMap<ContextId, ContextId>,
        id: &ContextId,
    ) -> Option<Rc<RefCell<Context>>> {
        Ancestors::new(parents, id).find_map(move |ancestor_id| self.last_context(ancestor_id))
    }

    fn handle_implicit_context(
        &mut self,
        context: Rc<RefCell<Context>>,
        name: &schema::Name,
    ) -> Result<bool, Box<dyn std::error::Error>> {
        let id = context.borrow().id;
        let schema = self.schema.as_ref().expect("schema must be set");

        {
            let implicit_contexts = self.implicit_contexts.entry(id).or_default();

            while let Some(c) = implicit_contexts.pop_if(|c| {
                c.upgrade()
                    .filter(|c| !Self::is_potential_parent(schema, &c.borrow(), name))
                    .is_some()
            }) {
                if let Some(c) = c.upgrade() {
                    debug!("{:?} cannot be a parent of {}", c.borrow().name(), name);
                }
            }

            if let Some(last) = implicit_contexts.iter().last() {
                self.all_contexts.push(Rc::downgrade(&context));
                if let Some(last) = last.upgrade() {
                    debug!(
                        "adding {:?} as a child of {:?} (id {:02x?})",
                        context.borrow().name(),
                        last.borrow().name(),
                        &context.borrow().id[..]
                    );
                    implicit_contexts.push(Rc::downgrade(&context));
                    last.borrow_mut().spans.push(context);
                }
                return Ok(false);
            }

            implicit_contexts.push(Rc::downgrade(&context));
        }

        if let Some(parent) = self.ancestor(&self.explicit_parents, &id) {
            debug!(
                "no implicit parent of {:?} found, but explicit parent is {:?} (id {:02x?}, parent_id {:02x?})",
                context.borrow().name(),
                parent.borrow().name(),
                &id[..],
                &parent.borrow().id[..],
            );
            if Self::is_potential_parent(schema, &parent.borrow(), name) {
                return self.add_to_parent(parent, context);
            } else {
                debug!(
                    "schema doesn't allow {:?} to be a child of {:?} (id {:02x?})",
                    context.borrow().name(),
                    parent.borrow().name(),
                    &context.borrow().id[..]
                );
            }
        }

        self.add_to_root(context)
    }

    fn handle_explicit_context(
        &mut self,
        context: Rc<RefCell<Context>>,
        parent_id: ContextId,
    ) -> Result<bool, Box<dyn std::error::Error>> {
        if let Some(parent_context) = self.last_context(&parent_id) {
            self.add_to_parent(parent_context, context)
        } else {
            self.add_to_root(context)
        }
    }

    fn add_to_parent(
        &mut self,
        parent_context: Rc<RefCell<Context>>,
        context: Rc<RefCell<Context>>,
    ) -> Result<bool, Box<dyn std::error::Error>> {
        debug!(
            "adding {:?} as a child of {:?} (id {:02x?})",
            context.borrow().name(),
            parent_context.borrow().name(),
            &context.borrow().id[..]
        );
        self.all_contexts.push(Rc::downgrade(&context));
        parent_context.borrow_mut().spans.push(context);
        Ok(false)
    }

    fn add_to_root(
        &mut self,
        context: Rc<RefCell<Context>>,
    ) -> Result<bool, Box<dyn std::error::Error>> {
        debug!(
            "adding {:?} at top-level (id {:02x?})",
            context.borrow().name(),
            &context.borrow().id[..]
        );
        self.all_contexts.push(Rc::downgrade(&context));
        self.root_contexts.push(context);
        Ok(true)
    }

    // Retires all the contexts in the lookup table, associated with
    // `id`, so that any subsequent events with the same `id` are not
    // attached to them
    fn release_context(&mut self, id: &ContextId) -> Result<bool, Box<dyn std::error::Error>> {
        debug!("releasing context (id {:02x?})", &id[..]);
        self.larval_contexts.remove(id);
        self.parents.remove(id);
        self.explicit_parents.remove(id);
        self.implicit_contexts.remove(id);
        self.all_contexts
            .retain(|context| !matches!(context.upgrade(), Some(c) if c.borrow().id == *id));
        Ok(false)
    }

    // Returns `true` if a root context is created
    fn handle_event(
        &mut self,
        id: &ContextId,
        start: SystemTime,
        end: SystemTime,
        event: &Event,
    ) -> Result<bool, Box<dyn std::error::Error>> {
        match event {
            Event::NewContext {
                parent: parent_id,
                origin,
                executable,
            } => {
                // Carry over the data events already attached to the
                // larval context with the same `id`, if any
                let events = self
                    .larval_contexts
                    .remove(id)
                    .map(|context| std::mem::take(&mut context.borrow_mut().events))
                    .unwrap_or_default();
                let larval_context = Rc::new(RefCell::new(Context {
                    id: *id,
                    origin: origin.to_owned(),
                    executable: executable.to_owned(),
                    start,
                    end,
                    events,
                    ..Default::default()
                }));
                self.larval_contexts.insert(*id, larval_context);
                if parent_id != id {
                    self.explicit_parents.insert(*id, *parent_id);
                }
                self.parents.insert(*id, *parent_id);
                Ok(false)
            }
            Event::Data { key, value } if key == "name" => {
                let name = value.string().ok_or(schema::ValueError {})?;
                let larval_context = self.larval_contexts.remove(id).unwrap_or_else(|| {
                    Rc::new(RefCell::new(Context {
                        id: *id,
                        start,
                        end,
                        ..Default::default()
                    }))
                });
                larval_context
                    .borrow_mut()
                    .events
                    .insert(key.to_string(), value.clone());
                if let Some(parent_id) = self.parents.remove(id) {
                    if self.schema.is_some() && parent_id == *id {
                        self.handle_implicit_context(larval_context, &name.try_into()?)
                    } else {
                        self.handle_explicit_context(larval_context, parent_id)
                    }
                } else {
                    self.add_to_root(larval_context)
                }
            }
            Event::Data { key, value } => {
                // A larval context is always newer than the named
                // contexts with the same `id`.  This is not done in
                // `last_context`, as unnamed contexts must not be
                // considered as parents.
                if let Some(context) = self
                    .larval_contexts
                    .get(id)
                    .cloned()
                    .or_else(|| self.last_context(id))
                {
                    context
                        .borrow_mut()
                        .events
                        .insert(key.to_string(), value.clone());
                    Ok(false)
                } else {
                    info!(key = ?key, value = ?value,
                          "event received for {:02x?} but no corresponding context found, skipping", id);
                    Ok(false)
                }
            }
            Event::ReleaseContext {} => self.release_context(id),
        }
    }

    /// Processes the events in `group`, and returns the number of root
    /// contexts created from it.
    ///
    /// Events which cannot be processed (e.g., a `name` event with a
    /// non-string value) are skipped and reported through `tracing`.
    pub fn handle_event_group(&mut self, group: &EventGroup) -> usize {
        let start = self.resolve_system_time(group.start());
        let end = self.resolve_system_time(group.end());
        self.latest = self.latest.max(Some(end));
        let mut count = 0;
        for event in group.events() {
            match self.handle_event(group.context(), start, end, event) {
                Ok(res) => {
                    if res {
                        count += 1;
                    }
                }
                Err(e) => info!(error = %e, "error while handling event {:#?}",
                                event),
            }
        }
        count
    }

    /// Sets the schema used to infer the parent of contexts created
    /// without an explicit parent
    pub fn set_schema(&mut self, schema: Schema) {
        self.schema = Some(schema);
    }

    /// Restricts the root contexts returned from `flush` and
    /// `flush_all` to those started and ended within `range`.  The
    /// contexts outside the range are still tracked until flushed, so
    /// that their descendants are not mistaken for root contexts.
    pub fn set_range(&mut self, range: impl RangeBounds<SystemTime>) {
        self.range = (range.start_bound().cloned(), range.end_bound().cloned());
    }

    /// Returns `true` if no root contexts within the range can be
    /// returned from any subsequent flush, i.e., `flush` has been
    /// called with a time past the end of the range.  This assumes
    /// that event groups are handled in the order of their timestamps.
    pub fn is_range_exhausted(&self) -> bool {
        match (self.flushed_before, self.range.end_bound()) {
            (Some(before), Bound::Included(until) | Bound::Excluded(until)) => before > *until,
            _ => false,
        }
    }

    /// Returns the number of root contexts currently tracked
    pub fn root_context_count(&self) -> usize {
        self.root_contexts.len()
    }

    /// Returns the number of named contexts currently tracked,
    /// including root contexts and their descendants
    pub fn context_count(&self) -> usize {
        self.all_contexts.len()
    }
}
