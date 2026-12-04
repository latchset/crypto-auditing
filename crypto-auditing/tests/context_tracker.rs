use crypto_auditing::{
    ContextTracker,
    schema::Schema,
    types::{ContextId, Event, EventData, EventGroup, EventGroupBuilder},
};
use std::time::{Duration, UNIX_EPOCH};
use tracing_test::traced_test;

const ROOT: ContextId = [0xff; 16];
const C1: ContextId = [1; 16];
const C2: ContextId = [2; 16];
const C3: ContextId = [3; 16];

fn context_event(parent: ContextId) -> Event {
    Event::NewContext {
        parent,
        origin: Default::default(),
        executable: Default::default(),
    }
}

fn name_event(name: &str) -> Event {
    Event::Data {
        key: "name".to_string(),
        value: EventData::String(name.to_string()),
    }
}

#[traced_test]
#[test]
fn test_explicit() {
    let mut tracker = ContextTracker::new(None);
    // explicit parent-child assertion: ROOT->C1
    let g1 = EventGroupBuilder::new(C1)
        .start(Duration::from_secs(1))
        .end(Duration::from_secs(2))
        .event(context_event(ROOT))
        .event(name_event("c1"))
        .build();
    // explicit parent-child assertion: C1->C2
    let g2 = EventGroupBuilder::new(C2)
        .start(Duration::from_secs(1))
        .end(Duration::from_secs(2))
        .event(context_event(C1))
        .event(name_event("c2"))
        .build();
    // explicit parent-child assertion: C1->C3
    let g3 = EventGroupBuilder::new(C3)
        .start(Duration::from_secs(1))
        .end(Duration::from_secs(2))
        .event(context_event(C1))
        .event(name_event("c3"))
        .build();

    assert_eq!(tracker.handle_event_group(&g1), 1);
    assert_eq!(tracker.handle_event_group(&g2), 0);
    assert_eq!(tracker.handle_event_group(&g3), 0);

    assert_eq!(tracker.root_context_count(), 1);
    assert_eq!(tracker.context_count(), 3);

    assert_eq!(tracker.flush_all().count(), 1);

    assert_eq!(tracker.root_context_count(), 0);
    assert_eq!(tracker.context_count(), 0);
}

const SCHEMA: &'static str = r#"
scope a {
  context a1 {
    context a2 {
      allowed_children b::b1, b::b3;
    }
  }
}

scope b {
  context b1 {
    context b2 {}
  }
  context b3 {}
  context b4 {}
}
        "#;

// This results in the following tree:
//
// ROOT -> C1 ("a::a1") -> C2 ("b::b1") -> C2 ("b::b2")
//   |                  -> C2 ("b::b3")
//   +---> C2 ("b::b4")
//   |
//   +---> C3 ("b::b1")
//
// * an explicit parent-child relationship between C1 and C2 is
//   asserted, before creating C2 ("b::b1")
// * C2 ("b::b4") is rejected to be a child of C1 ("a::a1"), based
//   on the schema, thus becomes a top-level
#[traced_test]
#[test]
fn test_implicit_explicit() {
    let mut tracker = ContextTracker::new(None);
    tracker.set_schema(Schema::parse(SCHEMA).expect("unable to parse schema"));
    // implicit parent-child assertion: C1->C1
    let g1 = EventGroupBuilder::new(C1)
        .start(Duration::from_secs(1))
        .end(Duration::from_secs(2))
        .event(context_event(C1))
        .event(name_event("a::a1"))
        .build();
    // implicit parent-child assertion: C1->C1
    let g2 = EventGroupBuilder::new(C1)
        .start(Duration::from_secs(1))
        .end(Duration::from_secs(2))
        .event(context_event(C1))
        .event(name_event("a::a2"))
        .build();
    // explicit parent-child assertion: C1->C2 (no name)
    let g3 = EventGroupBuilder::new(C2)
        .start(Duration::from_secs(1))
        .end(Duration::from_secs(2))
        .event(context_event(C1))
        .build();
    // implicit parent-child assertion: C2->C2
    let g4 = EventGroupBuilder::new(C2)
        .start(Duration::from_secs(1))
        .end(Duration::from_secs(2))
        .event(context_event(C2))
        .event(name_event("b::b1"))
        .build();
    // implicit parent-child assertion: C2->C2
    let g5 = EventGroupBuilder::new(C2)
        .start(Duration::from_secs(1))
        .end(Duration::from_secs(2))
        .event(context_event(C2))
        .event(name_event("b::b2"))
        .build();
    // implicit parent-child assertion: C2->C2
    let g6 = EventGroupBuilder::new(C2)
        .start(Duration::from_secs(1))
        .end(Duration::from_secs(2))
        .event(context_event(C2))
        .event(name_event("b::b3"))
        .build();
    // implicit parent-child assertion: C2->C2 (forbidden)
    let g7 = EventGroupBuilder::new(C2)
        .start(Duration::from_secs(1))
        .end(Duration::from_secs(2))
        .event(context_event(C2))
        .event(name_event("b::b4"))
        .build();
    // implicit parent-child assertion: C3->C3
    let g8 = EventGroupBuilder::new(C3)
        .start(Duration::from_secs(1))
        .end(Duration::from_secs(2))
        .event(context_event(C3))
        .event(name_event("b::b1"))
        .build();

    assert_eq!(tracker.handle_event_group(&g1), 1);
    assert_eq!(tracker.handle_event_group(&g2), 0);
    assert_eq!(tracker.handle_event_group(&g3), 0);
    assert_eq!(tracker.handle_event_group(&g4), 0);
    assert_eq!(tracker.handle_event_group(&g5), 0);
    assert_eq!(tracker.handle_event_group(&g6), 0);
    assert_eq!(tracker.handle_event_group(&g7), 1);
    assert_eq!(tracker.handle_event_group(&g8), 1);

    assert_eq!(tracker.root_context_count(), 3);
    assert_eq!(tracker.context_count(), 7);

    assert_eq!(tracker.flush_all().count(), 3);

    assert_eq!(tracker.root_context_count(), 0);
    assert_eq!(tracker.context_count(), 0);
}

// This results in the following tree:
//
// ROOT -> C1 ("a::a1") -> C3 ("b::b1") -> C3 ("b::b2")
//
// * an explicit parent-child relationships C1->C2 and C2->C3 are
//   asserted
// * C3 ("b::b1") becomes a child of C1 ("a::a1") because of those
#[traced_test]
#[test]
fn test_implicit_explicit_gaps() {
    let mut tracker = ContextTracker::new(None);
    tracker.set_schema(Schema::parse(SCHEMA).expect("unable to parse schema"));
    // implicit parent-child assertion: C1->C1
    let g1 = EventGroupBuilder::new(C1)
        .start(Duration::from_secs(1))
        .end(Duration::from_secs(2))
        .event(context_event(C1))
        .event(name_event("a::a1"))
        .build();
    // implicit parent-child assertion: C1->C1
    let g2 = EventGroupBuilder::new(C1)
        .start(Duration::from_secs(1))
        .end(Duration::from_secs(2))
        .event(context_event(C1))
        .event(name_event("a::a2"))
        .build();
    // explicit parent-child assertion: C1->C2 (no name)
    let g3 = EventGroupBuilder::new(C2)
        .start(Duration::from_secs(1))
        .end(Duration::from_secs(2))
        .event(context_event(C1))
        .build();
    // explicit parent-child assertion: C2->C3 (no name)
    let g4 = EventGroupBuilder::new(C3)
        .start(Duration::from_secs(1))
        .end(Duration::from_secs(2))
        .event(context_event(C2))
        .build();
    // implicit parent-child assertion: C3->C3
    let g5 = EventGroupBuilder::new(C3)
        .start(Duration::from_secs(1))
        .end(Duration::from_secs(2))
        .event(context_event(C3))
        .event(name_event("b::b1"))
        .build();
    // implicit parent-child assertion: C3->C3
    let g6 = EventGroupBuilder::new(C3)
        .start(Duration::from_secs(1))
        .end(Duration::from_secs(2))
        .event(context_event(C3))
        .event(name_event("b::b2"))
        .build();

    assert_eq!(tracker.handle_event_group(&g1), 1);
    assert_eq!(tracker.handle_event_group(&g2), 0);
    assert_eq!(tracker.handle_event_group(&g3), 0);
    assert_eq!(tracker.handle_event_group(&g4), 0);
    assert_eq!(tracker.handle_event_group(&g5), 0);
    assert_eq!(tracker.handle_event_group(&g6), 0);

    assert_eq!(tracker.root_context_count(), 1);
    assert_eq!(tracker.context_count(), 4);

    assert_eq!(tracker.flush_all().count(), 1);

    assert_eq!(tracker.root_context_count(), 0);
    assert_eq!(tracker.context_count(), 0);
}

fn data_event(key: &str, value: i64) -> Event {
    Event::Data {
        key: key.to_string(),
        value: EventData::Word(value),
    }
}

// This results in the following tree:
//
// ROOT -> C1 ("a::a2") -> C2 ("b::b1")
//
// * the data events sent to C2 before it is named are attached to
//   C2 ("b::b1"), even if a new context is created for C2 in between
#[traced_test]
#[test]
fn test_larval_data() {
    let mut tracker = ContextTracker::new(None);
    tracker.set_schema(Schema::parse(SCHEMA).expect("unable to parse schema"));
    // implicit parent-child assertion: C1->C1
    let g1 = EventGroupBuilder::new(C1)
        .start(Duration::from_secs(1))
        .end(Duration::from_secs(2))
        .event(context_event(C1))
        .event(name_event("a::a2"))
        .build();
    // explicit parent-child assertion: C1->C2, followed by data
    // events before C2 is named
    let g2 = EventGroupBuilder::new(C2)
        .start(Duration::from_secs(1))
        .end(Duration::from_secs(2))
        .event(context_event(C1))
        .event(data_event("b::k1", 1))
        .event(context_event(C2))
        .event(data_event("b::k2", 2))
        .event(name_event("b::b1"))
        .build();

    assert_eq!(tracker.handle_event_group(&g1), 1);
    assert_eq!(tracker.handle_event_group(&g2), 0);

    let contexts: Vec<_> = tracker.flush_all().collect();
    assert_eq!(contexts.len(), 1);
    assert_eq!(contexts[0].spans.len(), 1);
    let child = contexts[0].spans[0].borrow();
    assert_eq!(child.name(), Some("b::b1"));
    assert!(matches!(
        child.events.get("b::k1"),
        Some(EventData::Word(1))
    ));
    assert!(matches!(
        child.events.get("b::k2"),
        Some(EventData::Word(2))
    ));
}

fn release_event() -> Event {
    Event::ReleaseContext {}
}

// This results in the following tree:
//
// ROOT -> C1 ("a::a1")
//   |
//   +---> C1 ("a::a2")
//   |
//   +---> C2 ("b::b1")
//
// * C1 ("a::a1") is released before C1 is reused for "a::a2", thus
//   C1 ("a::a2") becomes a top-level instead of a child of C1
//   ("a::a1")
// * C1 ("a::a2") is released before an explicit parent-child
//   relationship between C1 and C2 is asserted, thus C2 ("b::b1")
//   becomes a top-level
// * the data event sent to the released C1 is discarded
#[traced_test]
#[test]
fn test_release() {
    let mut tracker = ContextTracker::new(None);
    tracker.set_schema(Schema::parse(SCHEMA).expect("unable to parse schema"));
    // implicit parent-child assertion: C1->C1
    let g1 = EventGroupBuilder::new(C1)
        .start(Duration::from_secs(1))
        .end(Duration::from_secs(2))
        .event(context_event(C1))
        .event(name_event("a::a1"))
        .event(release_event())
        .build();
    // implicit parent-child assertion: C1->C1, after release
    let g2 = EventGroupBuilder::new(C1)
        .start(Duration::from_secs(1))
        .end(Duration::from_secs(2))
        .event(context_event(C1))
        .event(name_event("a::a2"))
        .build();
    let g3 = EventGroupBuilder::new(C1)
        .start(Duration::from_secs(1))
        .end(Duration::from_secs(2))
        .event(release_event())
        .event(Event::Data {
            key: "a::k".to_string(),
            value: EventData::Word(1),
        })
        .build();
    // explicit parent-child assertion: C1->C2, after release
    let g4 = EventGroupBuilder::new(C2)
        .start(Duration::from_secs(1))
        .end(Duration::from_secs(2))
        .event(context_event(C1))
        .event(name_event("b::b1"))
        .build();

    assert_eq!(tracker.handle_event_group(&g1), 1);
    assert_eq!(tracker.context_count(), 0);
    assert_eq!(tracker.handle_event_group(&g2), 1);
    assert_eq!(tracker.handle_event_group(&g3), 0);
    assert_eq!(tracker.handle_event_group(&g4), 1);

    assert_eq!(tracker.root_context_count(), 3);
    assert_eq!(tracker.context_count(), 1);

    let contexts: Vec<_> = tracker.flush_all().collect();
    assert_eq!(contexts.len(), 3);
    assert!(contexts.iter().all(|c| c.spans.is_empty()));
    assert!(contexts.iter().all(|c| !c.events.contains_key("a::k")));

    assert_eq!(tracker.root_context_count(), 0);
    assert_eq!(tracker.context_count(), 0);
}

fn root_group(id: ContextId, secs: u64) -> EventGroup {
    EventGroupBuilder::new(id)
        .start(Duration::from_secs(secs))
        .end(Duration::from_secs(secs))
        .event(context_event(id))
        .event(name_event("root"))
        .build()
}

#[traced_test]
#[test]
fn test_range() {
    let at = |secs| UNIX_EPOCH + Duration::from_secs(secs);
    let mut tracker = ContextTracker::new(Some(UNIX_EPOCH));
    tracker.set_range(at(2)..=at(3));
    assert_eq!(tracker.handle_event_group(&root_group(C1, 1)), 1);
    assert_eq!(tracker.handle_event_group(&root_group(C2, 2)), 1);
    assert_eq!(tracker.handle_event_group(&root_group(C3, 4)), 1);
    assert_eq!(tracker.latest(), Some(at(4)));

    // C1 is evicted but outside the range
    assert_eq!(tracker.flush(at(1)).count(), 0);
    assert_eq!(tracker.root_context_count(), 2);
    assert!(!tracker.is_range_exhausted());

    // C2 is evicted and within the range
    let contexts: Vec<_> = tracker.flush(at(3)).collect();
    assert_eq!(contexts.len(), 1);
    assert_eq!(contexts[0].id, C2);
    assert_eq!(tracker.root_context_count(), 1);
    assert!(!tracker.is_range_exhausted());

    // C3 is outside the range
    assert_eq!(tracker.flush_all().count(), 0);
    assert_eq!(tracker.root_context_count(), 0);

    tracker.flush(at(4)).for_each(drop);
    assert!(tracker.is_range_exhausted());
}

#[traced_test]
#[test]
fn test_range_unbounded() {
    let mut tracker = ContextTracker::new(Some(UNIX_EPOCH));
    assert_eq!(tracker.handle_event_group(&root_group(C1, 1)), 1);
    assert_eq!(tracker.handle_event_group(&root_group(C2, 2)), 1);
    assert_eq!(
        tracker.flush(UNIX_EPOCH + Duration::from_secs(3)).count(),
        2
    );
    assert!(!tracker.is_range_exhausted());
}

// This results in the following tree:
//
// ROOT -> C1 ("c1") -> C2 ("c2")
//      -> C3 ("a::a1") -> C3 ("a::a2")
//
// * C2 and C3 ("a::a1") are created before a flush which removes
//   nothing, but named after it; their parent links must survive the
//   flush
#[traced_test]
#[test]
fn test_flush_keeps_larval_parents() {
    let at = |secs| UNIX_EPOCH + Duration::from_secs(secs);
    let mut tracker = ContextTracker::new(Some(UNIX_EPOCH));
    tracker.set_schema(Schema::parse(SCHEMA).expect("unable to parse schema"));
    let group = |id, events: Vec<Event>| {
        events
            .into_iter()
            .fold(
                EventGroupBuilder::new(id)
                    .start(Duration::from_secs(5))
                    .end(Duration::from_secs(5)),
                |builder, event| builder.event(event),
            )
            .build()
    };

    assert_eq!(
        tracker.handle_event_group(&group(C1, vec![context_event(ROOT), name_event("c1")])),
        1
    );
    // Larval contexts with an explicit and an implicit parent
    assert_eq!(
        tracker.handle_event_group(&group(C2, vec![context_event(C1)])),
        0
    );
    assert_eq!(
        tracker.handle_event_group(&group(C3, vec![context_event(C3)])),
        0
    );

    assert_eq!(tracker.flush(at(1)).count(), 0);

    assert_eq!(
        tracker.handle_event_group(&group(C2, vec![name_event("c2")])),
        0
    );
    assert_eq!(
        tracker.handle_event_group(&group(C3, vec![name_event("a::a1")])),
        1
    );
    assert_eq!(
        tracker.handle_event_group(&group(C3, vec![context_event(C3), name_event("a::a2")])),
        0
    );

    let roots: Vec<_> = tracker.flush_all().collect();
    let names: Vec<_> = roots.iter().map(|c| c.name()).collect();
    assert_eq!(names, [Some("c1"), Some("a::a1")]);
    assert_eq!(roots[0].spans[0].borrow().name(), Some("c2"));
    assert_eq!(roots[1].spans[0].borrow().name(), Some("a::a2"));
}

// A `name` event without a preceding `new_context` creates a root
// context, as does a second `name` event for an already named context
#[traced_test]
#[test]
fn test_name_without_new_context() {
    let mut tracker = ContextTracker::new(None);
    tracker.set_schema(Schema::parse(SCHEMA).expect("unable to parse schema"));
    let g1 = EventGroupBuilder::new(C1)
        .start(Duration::from_secs(1))
        .end(Duration::from_secs(2))
        .event(name_event("a::a1"))
        .event(name_event("a::a2"))
        .build();

    assert_eq!(tracker.handle_event_group(&g1), 2);
    let roots: Vec<_> = tracker.flush_all().collect();
    let names: Vec<_> = roots.iter().map(|c| c.name()).collect();
    assert_eq!(names, [Some("a::a1"), Some("a::a2")]);
}

// Events which cannot be handled are skipped, without affecting the
// subsequent events in the same group
#[traced_test]
#[test]
fn test_invalid_events() {
    let mut tracker = ContextTracker::new(None);
    let g1 = EventGroupBuilder::new(C1)
        .start(Duration::from_secs(1))
        .end(Duration::from_secs(2))
        .event(context_event(ROOT))
        .event(Event::Data {
            key: "name".to_string(),
            value: EventData::Word(1),
        })
        .event(name_event("c1"))
        .build();
    // Data for an unknown context
    let g2 = EventGroupBuilder::new(C2)
        .start(Duration::from_secs(1))
        .end(Duration::from_secs(2))
        .event(Event::Data {
            key: "k".to_string(),
            value: EventData::Word(1),
        })
        .build();

    assert_eq!(tracker.handle_event_group(&g1), 1);
    assert!(logs_contain("error while handling event"));
    assert_eq!(tracker.handle_event_group(&g2), 0);
    assert!(logs_contain("no corresponding context found"));
    assert_eq!(tracker.context_count(), 1);

    let roots: Vec<_> = tracker.flush_all().collect();
    assert_eq!(roots.len(), 1);
    assert_eq!(roots[0].name(), Some("c1"));
}

// This results in the following tree:
//
// ROOT -> C1 ("unscoped")
//   |
//   +---> C2 ("b::b1")
//
// * an explicit parent-child relationship between C1 and C2 is
//   asserted, but the schema cannot be consulted for C1 ("unscoped"),
//   thus C2 ("b::b1") becomes a top-level
#[traced_test]
#[test]
fn test_implicit_unscoped_parent() {
    let mut tracker = ContextTracker::new(None);
    tracker.set_schema(Schema::parse(SCHEMA).expect("unable to parse schema"));
    let g1 = EventGroupBuilder::new(C1)
        .start(Duration::from_secs(1))
        .end(Duration::from_secs(2))
        .event(context_event(ROOT))
        .event(name_event("unscoped"))
        .build();
    let g2 = EventGroupBuilder::new(C2)
        .start(Duration::from_secs(1))
        .end(Duration::from_secs(2))
        .event(context_event(C1))
        .build();
    let g3 = EventGroupBuilder::new(C2)
        .start(Duration::from_secs(1))
        .end(Duration::from_secs(2))
        .event(context_event(C2))
        .event(name_event("b::b1"))
        .build();

    assert_eq!(tracker.handle_event_group(&g1), 1);
    assert_eq!(tracker.handle_event_group(&g2), 0);
    assert_eq!(tracker.handle_event_group(&g3), 1);
    assert!(logs_contain("unable to parse parent name"));

    let roots: Vec<_> = tracker.flush_all().collect();
    let names: Vec<_> = roots.iter().map(|c| c.name()).collect();
    assert_eq!(names, [Some("unscoped"), Some("b::b1")]);
}

// Larval contexts are discarded when flushed, unless they are newer
#[traced_test]
#[test]
fn test_flush_larval() {
    let at = |secs| UNIX_EPOCH + Duration::from_secs(secs);
    let mut tracker = ContextTracker::new(Some(UNIX_EPOCH));
    let larval = |id, secs| {
        EventGroupBuilder::new(id)
            .start(Duration::from_secs(secs))
            .end(Duration::from_secs(secs))
            .event(context_event(id))
            .build()
    };
    assert_eq!(tracker.handle_event_group(&larval(C1, 1)), 0);
    assert_eq!(tracker.handle_event_group(&larval(C2, 3)), 0);
    assert_eq!(tracker.flush(at(2)).count(), 0);

    // C1 is no longer known, while C2 is
    let named = |id| {
        EventGroupBuilder::new(id)
            .start(Duration::from_secs(4))
            .end(Duration::from_secs(4))
            .event(name_event("named"))
            .build()
    };
    assert_eq!(tracker.handle_event_group(&named(C1)), 1);
    assert_eq!(tracker.handle_event_group(&named(C2)), 1);
    let roots: Vec<_> = tracker.flush_all().collect();
    // C1 is created anew, while C2 keeps the start time of the larval
    // context
    let starts: Vec<_> = roots.iter().map(|c| (c.id, c.start)).collect();
    assert_eq!(starts, [(C1, at(4)), (C2, at(3))]);
}
