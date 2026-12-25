use super::*;
use crate::MAXIMUM_GENERATION;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Object {
    Console,
    PageFrame(u64),
}

/// The key of a slot never emptied: generation zero, so its bits are the index itself.
fn fresh(slot: u64) -> Key {
    Key::from_bits(slot)
}

/// **The occupied masks are the occupied slots and nothing above them.** A sweep walks these
/// words in place of `0..N`, so a bit set for a free slot, or for a slot past the size, is a visit
/// to something that is not there; the sweep's own guard would hide it, so the words are checked
/// themselves.
#[test]
fn the_occupied_mask_is_exactly_the_occupied_slots() {
    let capability = |n| Capability::new(Object::PageFrame(n), Rights::ALL);
    let mut cs: CapabilityTable<Object, 8> = CapabilityTable::new();
    assert_eq!(cs.occupied_word(0), 0);
    cs.insert_at(2, capability(1)).unwrap();
    cs.insert_at(5, capability(2)).unwrap();
    assert_eq!(cs.occupied_word(0), 0b0010_0100);
    cs.remove(fresh(2)).unwrap();
    assert_eq!(cs.occupied_word(0), 0b0010_0000);
    let mut full: CapabilityTable<Object, 64> = CapabilityTable::new();
    assert_eq!(full.occupied_word(0), 0);
    full.insert_at(63, capability(3)).unwrap();
    assert_eq!(full.occupied_word(0), 1 << 63);
    // Across a word: slot 64 is bit 0 of the second word, and the first word does not see it.
    let mut wide: CapabilityTable<Object, 130> = CapabilityTable::new();
    wide.insert_at(64, capability(4)).unwrap();
    wide.insert_at(129, capability(5)).unwrap();
    assert_eq!(
        [
            wide.occupied_word(0),
            wide.occupied_word(1),
            wide.occupied_word(2)
        ],
        [0, 1, 1 << 1]
    );
}

/// **A new table holds nothing.** The decision, as an assertion.
#[test]
fn a_new_capability_table_can_name_nothing() {
    let cs: CapabilityTable<Object, 16> = CapabilityTable::new();

    assert!(cs.is_empty());
    for slot in 0..cs.capacity() as u64 {
        assert_eq!(cs.get(fresh(slot)).err(), Some(Error::NoSuchSlot));
    }
}

/// `remove_matching` is `get`-then-`remove` over every slot, done in place: everything the
/// predicate matches goes, and **a non-matching neighbor survives untouched**, rights and all.
/// The second half is the property worth the test: a revocation sweep that took a bystander's
/// capability would be a denial of service wearing a security fix's clothes.
#[test]
fn remove_matching_takes_the_matched_and_spares_the_neighbor() {
    let mut cs: CapabilityTable<Object, 16> = CapabilityTable::new();
    cs.insert_at(0, Capability::new(Object::PageFrame(0x1000), Rights::READ))
        .unwrap();
    cs.insert_at(1, Capability::new(Object::Console, Rights::WRITE))
        .unwrap();
    cs.insert_at(15, Capability::new(Object::PageFrame(0x2000), Rights::ALL))
        .unwrap();

    cs.remove_matching(|o| matches!(o, Object::PageFrame(_)));

    // Both frames are gone, wherever they sat, including the last slot.
    assert_eq!(cs.get(fresh(0)).err(), Some(Error::StaleKey));
    assert_eq!(cs.get(fresh(15)).err(), Some(Error::StaleKey));
    // The bystander keeps its object and its rights.
    let survivor = cs.get(fresh(1)).unwrap();
    assert_eq!(*survivor.object(), Object::Console);
    assert_eq!(survivor.rights(), Rights::WRITE);
}

/// You cannot fabricate a capability. There is nothing to guess.
#[test]
fn an_unheld_slot_is_not_permission_denied_it_is_nothing() {
    let mut cs: CapabilityTable<Object, 16> = CapabilityTable::new();
    cs.insert_at(0, Capability::new(Object::Console, Rights::WRITE))
        .unwrap();

    assert_eq!(*cs.get(fresh(0)).unwrap().object(), Object::Console);

    // Every other slot, and every slot past the end.
    assert_eq!(cs.get(fresh(1)).err(), Some(Error::NoSuchSlot));
    assert_eq!(cs.get(fresh(15)).err(), Some(Error::NoSuchSlot));
    assert_eq!(cs.get(fresh(16)).err(), Some(Error::NoSuchSlot));
    assert_eq!(
        cs.get(Key::from_bits(u64::MAX)).err(),
        Some(Error::NoSuchSlot)
    );
}

/// **Rights only ever narrow.** If delegation could widen, the model is theater: you would
/// simply derive yourself a better capability from the one you have.
#[test]
fn derive_cannot_widen_rights() {
    let mut cs: CapabilityTable<Object, 16> = CapabilityTable::new();
    cs.insert_at(
        0,
        Capability::new(Object::PageFrame(0x1000), Rights::READ.union(Rights::GRANT)),
    )
    .unwrap();

    // Narrowing to nothing: fine.
    assert!(cs.derive(fresh(0), Rights::NONE).is_ok());
    // Same rights: fine.
    assert!(
        cs.derive(fresh(0), Rights::READ.union(Rights::GRANT))
            .is_ok()
    );

    // **Asking for WRITE when we only hold READ.**
    assert_eq!(
        cs.derive(fresh(0), Rights::WRITE).err(),
        Some(Error::CannotWiden)
    );
    assert_eq!(
        cs.derive(fresh(0), Rights::ALL).err(),
        Some(Error::CannotWiden)
    );

    // And deriving filed nothing: the copy is the caller's to file.
    assert_eq!(cs.len(), 1);
}

/// A narrowed capability names the **same object**. Delegation moves authority, not identity.
#[test]
fn a_derived_capability_names_the_same_object_with_less_authority() {
    let mut cs: CapabilityTable<Object, 16> = CapabilityTable::new();
    cs.insert_at(
        0,
        Capability::new(
            Object::PageFrame(0x4000),
            Rights::READ.union(Rights::WRITE).union(Rights::GRANT),
        ),
    )
    .unwrap();

    let copy = cs.derive(fresh(0), Rights::READ).unwrap();
    cs.insert_at(5, copy).unwrap();

    let original = cs.get(fresh(0)).unwrap();
    let copy = cs.get(fresh(5)).unwrap();

    assert_eq!(*original.object(), *copy.object(), "not the same object");
    assert!(original.rights().allows(Rights::WRITE));
    assert!(!copy.rights().allows(Rights::WRITE), "the copy kept WRITE");
}

/// Deriving from an empty slot fails. You cannot lend what you do not hold.
#[test]
fn you_cannot_delegate_what_you_do_not_hold() {
    let cs: CapabilityTable<Object, 16> = CapabilityTable::new();
    assert_eq!(
        cs.derive(fresh(3), Rights::READ).err(),
        Some(Error::NoSuchSlot)
    );
}

/// **A capability without `GRANT` cannot be passed on, whatever is asked for.** The refusal is
/// its own answer, distinct from asking for more than is held.
#[test]
fn a_capability_without_grant_cannot_be_passed_on() {
    let mut cs: CapabilityTable<Object, 16> = CapabilityTable::new();
    let source = Capability::new(Object::Console, Rights::READ.union(Rights::WRITE));
    cs.insert_at(0, source).unwrap();

    assert_eq!(
        source.delegate(Rights::READ).err(),
        Some(Error::GrantRequired)
    );
    assert_eq!(
        source.delegate(Rights::NONE).err(),
        Some(Error::GrantRequired)
    );
    assert_eq!(
        cs.derive(fresh(0), Rights::READ).err(),
        Some(Error::GrantRequired)
    );
}

/// With `GRANT`, `delegate` narrows to exactly what was asked, names the same object, and refuses
/// a right the source lacks as `CannotWiden`.
#[test]
fn delegate_narrows_to_what_was_asked_and_refuses_more() {
    let source = Capability::new(Object::PageFrame(0x8000), Rights::READ.union(Rights::GRANT));
    let copy = source.delegate(Rights::READ).unwrap();
    assert_eq!(*copy.object(), *source.object());
    assert_eq!(copy.rights(), Rights::READ);
    assert_eq!(
        source.delegate(Rights::WRITE).err(),
        Some(Error::CannotWiden)
    );
}

/// `iter` walks exactly the occupied slots, lowest first, and agrees with `get`.
#[test]
fn iter_walks_the_occupied_slots_in_order() {
    let capability = |n| Capability::new(Object::PageFrame(n), Rights::READ);
    let mut cs: CapabilityTable<Object, 64> = CapabilityTable::new();
    assert_eq!(cs.iter().count(), 0);
    cs.insert_at(40, capability(4)).unwrap();
    cs.insert_at(3, capability(1)).unwrap();
    cs.insert_at(63, capability(6)).unwrap();
    cs.remove(fresh(40)).unwrap();
    let mut walk = cs.iter();
    assert_eq!(walk.next(), Some((fresh(3), &capability(1))));
    assert_eq!(walk.next(), Some((fresh(63), &capability(6))));
    assert_eq!(walk.next(), None);
    for (slot, held) in cs.iter() {
        assert_eq!(cs.get(slot), Ok(held));
    }
    // A `for` loop over `&table` is the same walk.
    let mut count = 0;
    for (slot, held) in &cs {
        assert_eq!(cs.get(slot), Ok(held));
        count += 1;
    }
    assert_eq!(count, 2);
}

/// **The walk crosses words, skips empty ones and stays ended.** Its state is one word of
/// occupied bits at a time, so a word with nothing in it, the last slot of a word and the first
/// of the next are where it could go wrong.
#[test]
fn the_walk_crosses_empty_words_and_stays_ended() {
    extern crate std;
    let capability = |n| Capability::new(Object::PageFrame(n), Rights::READ);
    let mut cs: CapabilityTable<Object, 256> = CapabilityTable::new();
    for slot in [0, 63, 64, 255] {
        cs.insert_at(slot, capability(slot)).unwrap();
    }
    let mut walk = cs.iter();
    for slot in [0, 63, 64, 255] {
        assert_eq!(walk.next(), Some((fresh(slot), &capability(slot))));
    }
    assert_eq!(walk.next(), None);
    assert_eq!(walk.next(), None);
    // Only the last word holds anything: the walk skips three empty words to reach it.
    let mut last: CapabilityTable<Object, 256> = CapabilityTable::new();
    last.insert_at(200, capability(1)).unwrap();
    assert_eq!(
        last.iter().collect::<std::vec::Vec<_>>(),
        [(fresh(200), &capability(1))]
    );
    // A table of no slots and a table smaller than one word walk nothing past their size.
    let empty: CapabilityTable<Object, 0> = CapabilityTable::new();
    assert_eq!(empty.iter().next(), None);
    let small = CapabilityTable::<Object, 8>::with_capacity(3).unwrap();
    assert_eq!(small.iter().next(), None);
}

/// A specific slot that is occupied is `SlotOccupied`, and a full table is `NoFreeSlot`: two
/// different facts.
#[test]
fn an_occupied_slot_is_not_a_full_table() {
    let capability = Capability::new(Object::Console, Rights::READ);
    let mut cs: CapabilityTable<Object, 2> = CapabilityTable::new();
    cs.insert_at(0, capability).unwrap();
    assert_eq!(cs.insert_at(0, capability), Err(Error::SlotOccupied));
    cs.insert_at(1, capability).unwrap();
    assert_eq!(cs.insert(capability), Err(Error::NoFreeSlot));
}

/// **A removed capability's key is refused, and refused as stale**: the table can tell a key that
/// once named something from one that never did.
#[test]
fn removing_a_capability_makes_its_key_stale() {
    let mut cs: CapabilityTable<Object, 16> = CapabilityTable::new();
    let key = cs
        .insert_at(0, Capability::new(Object::Console, Rights::ALL))
        .unwrap();

    cs.remove(key).unwrap();
    assert_eq!(cs.get(key).err(), Some(Error::StaleKey));
    assert_eq!(cs.remove(key).err(), Some(Error::StaleKey));
    assert_eq!(cs.derive(key, Rights::NONE).err(), Some(Error::StaleKey));
}

#[test]
fn rights_arithmetic() {
    assert!(Rights::ALL.allows(Rights::WRITE));
    assert!(!Rights::READ.allows(Rights::WRITE));
    assert!(Rights::NONE.is_subset(Rights::READ));
    assert!(Rights::READ.is_subset(Rights::ALL));
    assert!(!Rights::ALL.is_subset(Rights::READ));
    assert_eq!(Rights::ALL.intersection(Rights::READ), Rights::READ);
}

/// **The free-slot word at its edge, and first-free after a hole.** Sixty-four slots is the
/// case where every bit of the `u64` is a slot, so "all free" is `u64::MAX` and "full" is zero
/// with no bits above `N` to mistake for room. A hole punched in the middle must be the next
/// slot `insert` takes, lowest first, because an owner may rely on first-free.
#[test]
fn the_free_slot_word_fills_to_zero_and_hands_back_the_lowest_hole() {
    let capability = Capability::new(Object::PageFrame(1), Rights::READ);
    let mut cs: CapabilityTable<Object, 64> = CapabilityTable::new();
    assert_eq!(cs.free_mask(), [u64::MAX, 0, 0, 0]);
    for want in 0..64u64 {
        assert_eq!(cs.insert(capability), Ok(fresh(want)));
    }
    assert_eq!(cs.free_mask(), [0; 4], "a full table is zero words");
    assert_eq!(cs.insert(capability), Err(Error::NoFreeSlot));

    cs.remove(fresh(20)).unwrap();
    cs.remove(fresh(7)).unwrap();
    assert_eq!(cs.free_mask(), [(1 << 20) | (1 << 7), 0, 0, 0]);
    assert_eq!(
        cs.insert(capability).map(Key::index),
        Ok(7),
        "lowest hole first"
    );
    assert_eq!(cs.insert(capability).map(Key::index), Ok(20));
    assert_eq!(cs.len(), 64);

    // A small table's bits above N stay clear, so full is still zero there too.
    let mut small: CapabilityTable<Object, 3> = CapabilityTable::new();
    assert_eq!(small.free_mask(), [0b111, 0, 0, 0]);
    for _ in 0..3 {
        small.insert(capability).unwrap();
    }
    assert_eq!(small.free_mask(), [0; 4]);
    assert_eq!(small.insert(capability), Err(Error::NoFreeSlot));
}

#[test]
fn a_full_table_says_so() {
    let mut cs: CapabilityTable<Object, 2> = CapabilityTable::new();
    let capability = Capability::new(Object::Console, Rights::ALL);
    assert_eq!(cs.insert(capability), Ok(fresh(0)));
    assert_eq!(cs.insert(capability), Ok(fresh(1)));
    assert_eq!(cs.insert(capability).err(), Some(Error::NoFreeSlot));
}

/// **`insert_at_or_above` never lands below its floor**, finds the first free slot at or above
/// it, and is `insert` at floor 0.
#[test]
fn insert_at_or_above_respects_its_floor() {
    let mut t: CapabilityTable<u8, 64> = CapabilityTable::new();
    let capability = |o| Capability::new(o, Rights::ALL);
    assert_eq!(t.insert_at_or_above(12, capability(1)), Ok(fresh(12)));
    assert_eq!(t.insert_at_or_above(12, capability(2)), Ok(fresh(13)));
    assert_eq!(
        t.insert_at_or_above(0, capability(3)),
        Ok(fresh(0)),
        "floor 0 is first free"
    );
    assert_eq!(
        t.insert_at_or_above(64, capability(4)),
        Err(Error::NoFreeSlot)
    );
    for s in 14..64 {
        t.insert_at(s, capability(5)).unwrap();
    }
    assert_eq!(
        t.insert_at_or_above(12, capability(6)),
        Err(Error::NoFreeSlot),
        "slots below the floor do not count"
    );
}

/// The rights bits are a wire format: a holder may pass them across a boundary as a word, and
/// `from_bits_truncate` turns the word back into authority, masking off undefined bits. The exact
/// values are pinned because mutants (`1 << 1` as `1 >> 1`, `from_bits_truncate` using `|`
/// instead of a mask) survived when nothing pinned them. The `ALL` union is spelled out by hand,
/// since a right missing from `ALL` is dropped at every delegation and a check that read `ALL` to
/// check `ALL` would pass whatever it was given.
#[test]
fn rights_bits_are_the_wire_format() {
    assert_eq!(
        [
            Rights::READ.bits(),
            Rights::WRITE.bits(),
            Rights::GRANT.bits(),
            Rights::ENUMERATE.bits(),
            Rights::BIND.bits(),
            Rights::REVOKE.bits()
        ],
        [1, 2, 4, 8, 16, 32]
    );
    // Every defined bit is in ALL, and ALL defines nothing that is not a named right.
    assert_eq!(
        Rights::ALL.bits(),
        Rights::READ.bits()
            | Rights::WRITE.bits()
            | Rights::GRANT.bits()
            | Rights::ENUMERATE.bits()
            | Rights::BIND.bits()
            | Rights::REVOKE.bits()
    );
    // Undefined bits are dropped, never reinterpreted.
    assert_eq!(
        Rights::from_bits_truncate(!Rights::ALL.bits()),
        Rights::NONE
    );
    // Defined bits come back as exactly the rights they name.
    assert_eq!(
        Rights::from_bits_truncate(0b101),
        Rights::READ.union(Rights::GRANT)
    );
    // Union is a union, not a toggle: adding a right twice cannot remove it.
    assert_eq!(Rights::READ.union(Rights::READ), Rights::READ);
}

/// `insert_at` is how an owner fills a slot fixed by agreement, so what matters is that the
/// capability lands in THAT slot, its key comes back as the receipt, and an occupied slot
/// refuses rather than replaces (two things must never share a slot a holder reads by number).
#[test]
fn insert_at_fills_exactly_the_named_slot() {
    let mut cs: CapabilityTable<Object, 4> = CapabilityTable::new();
    let capability = Capability::new(Object::PageFrame(7), Rights::READ);
    assert_eq!(cs.insert_at(2, capability), Ok(fresh(2)));
    assert_eq!(*cs.get(fresh(2)).unwrap().object(), Object::PageFrame(7));
    assert!(!cs.is_empty());
    // The other slots are still empty, so it did not spray.
    assert_eq!(cs.get(fresh(0)).err(), Some(Error::NoSuchSlot));
    // Occupied refuses; out of range is a different answer, as everywhere.
    assert_eq!(cs.insert_at(2, capability).err(), Some(Error::SlotOccupied));
    assert_eq!(cs.insert_at(9, capability).err(), Some(Error::NoSuchSlot));
    // capacity is the table's size in slots, not its population.
    assert_eq!(cs.capacity(), 4);
}

/// **The high-water mark is a mark, not a level**, which is the whole reason it exists: a program
/// that filled the table and then emptied it reached the wall, and a count sampled afterwards
/// says it did not.
///
/// Every mutator that can occupy an empty slot is exercised here (`insert`, `insert_at` and
/// `insert_at_or_above`), because each has its own call to the private growth path and a
/// missed one would be invisible: the number would simply be a little too low, forever.
#[test]
fn peak_occupied_slots_records_what_was_reached_and_never_what_is_left() {
    let capability = Capability::new(Object::PageFrame(1), Rights::READ);
    let mut cs: CapabilityTable<Object, 4> = CapabilityTable::new();
    assert_eq!((cs.len(), cs.peak_occupied_slots()), (0, 0));

    assert_eq!(cs.insert(capability), Ok(fresh(0)));
    assert_eq!(cs.insert_at(2, capability), Ok(fresh(2)));
    assert_eq!(cs.insert_at_or_above(3, capability), Ok(fresh(3)));
    assert_eq!((cs.len(), cs.peak_occupied_slots()), (3, 3));

    // A refused occupant is not growth.
    assert_eq!(cs.insert_at(3, capability), Err(Error::SlotOccupied));
    assert_eq!((cs.len(), cs.peak_occupied_slots()), (3, 3));

    // And emptying it does not lower the mark.
    cs.remove(fresh(0)).expect("slot 0 is occupied");
    cs.remove_matching(|o| matches!(o, Object::PageFrame(_)));
    assert_eq!((cs.len(), cs.peak_occupied_slots()), (0, 3));

    // Refusals leave the count alone. Both of `insert_at`'s, and `remove`'s.
    assert!(cs.insert_at(9, capability).is_err());
    assert!(cs.remove(fresh(1)).is_err());
    assert_eq!((cs.len(), cs.peak_occupied_slots()), (0, 3));

    // A full table refuses, and the mark is the capacity rather than one past it.
    let mut full: CapabilityTable<Object, 2> = CapabilityTable::new();
    assert!(full.insert(capability).is_ok());
    assert!(full.insert(capability).is_ok());
    assert_eq!(full.insert(capability).err(), Some(Error::NoFreeSlot));
    assert_eq!((full.len(), full.peak_occupied_slots()), (2, 2));
}

/// **The high 48 bits of a key are its generation, never more index.** A key whose index matches an
/// occupied slot but whose generation does not is stale, and a key whose low 16 bits are past the
/// size names nothing, whatever its generation bits. A slot number too wide for the table stays
/// [`Error::NoSuchSlot`] to `insert_at`, which takes an index rather than a key.
#[test]
fn the_high_half_of_a_key_is_its_generation() {
    let mut cs: CapabilityTable<Object, 16> = CapabilityTable::new();
    cs.insert_at(0, Capability::new(Object::Console, Rights::READ))
        .unwrap();
    for bits in [
        1u64 << 16,
        (1 << 16) + 1,
        (1 << 32) + 1,
        (MAXIMUM_GENERATION << 16) | 3,
    ] {
        let key = Key::from_bits(bits);
        assert_eq!(cs.get(key).err(), Some(Error::StaleKey), "{bits:#x}");
        assert_eq!(cs.remove(key).err(), Some(Error::StaleKey), "{bits:#x}");
    }
    for bits in [
        16,
        255,
        256,
        0xFFFF,
        u64::from(u32::MAX),
        (1 << 16) | 16,
        u64::MAX,
    ] {
        let key = Key::from_bits(bits);
        assert_eq!(cs.get(key).err(), Some(Error::NoSuchSlot), "{bits:#x}");
        assert_eq!(cs.remove(key).err(), Some(Error::NoSuchSlot), "{bits:#x}");
    }
    for slot in [16, 1u64 << 16, 1u64 << 32, u64::MAX] {
        let again = Capability::new(Object::Console, Rights::READ);
        assert_eq!(
            cs.insert_at(slot, again).err(),
            Some(Error::NoSuchSlot),
            "{slot:#x}"
        );
    }
    assert!(cs.get(fresh(0)).is_ok());
}

/// **A refilled slot answers to its new key only.** Each of the three doors that fill a slot
/// hands back a key at the slot's new generation, and the old key stays stale beside it.
#[test]
fn a_refilled_slot_answers_to_its_new_key_only() {
    let held = |n| Capability::new(Object::PageFrame(n), Rights::READ);
    let mut cs: CapabilityTable<Object, 4> = CapabilityTable::new();
    let old = cs.insert(held(1)).unwrap();
    cs.remove(old).unwrap();
    let by_insert = cs.insert(held(2)).unwrap();
    assert_eq!(by_insert.index(), old.index());
    assert_eq!(by_insert.generation(), 1);
    assert_eq!(cs.get(old), Err(Error::StaleKey));
    assert_eq!(cs.get(by_insert), Ok(&held(2)));

    cs.remove(by_insert).unwrap();
    let by_floor = cs.insert_at_or_above(0, held(3)).unwrap();
    assert_eq!(by_floor.generation(), 2);
    cs.remove(by_floor).unwrap();
    let by_index = cs.insert_at(0, held(4)).unwrap();
    assert_eq!(by_index, Key::new(0, 3));
    for stale in [old, by_insert, by_floor] {
        assert_eq!(cs.get(stale), Err(Error::StaleKey));
    }
    assert_eq!(cs.iter().next(), Some((by_index, &held(4))));
    // A sweep advances the counter too.
    assert_eq!(cs.remove_matching(|_| true), 1);
    assert_eq!(cs.get(by_index), Err(Error::StaleKey));
}

/// **A slot whose counter runs out is retired, not reused.** Its removal at the last generation,
/// 2^48 - 1, would bring the counter round to zero, where the slot's first keys would match
/// again, so the slot leaves the
/// free set for good: no door fills it, and the walks skip it.
#[test]
fn a_slot_whose_counter_runs_out_is_retired() {
    let held = Capability::new(Object::Console, Rights::READ);
    let mut cs: CapabilityTable<Object, 3> = CapabilityTable::new();
    cs.set_generation(1, MAXIMUM_GENERATION);
    let last = cs.insert_at(1, held).unwrap();
    assert_eq!(last.generation(), MAXIMUM_GENERATION);
    assert_eq!(MAXIMUM_GENERATION, (1 << 48) - 1);
    cs.remove(last).unwrap();
    assert_eq!(cs.retired_mask(), [0b010, 0, 0, 0]);
    assert_eq!(cs.free_mask(), [0b101, 0, 0, 0]);
    assert_eq!(cs.occupied_word(0), 0);
    assert_eq!(cs.get(last), Err(Error::StaleKey));
    assert_eq!(cs.get(fresh(1)), Err(Error::StaleKey));
    assert_eq!(cs.get(Key::new(1, 0)), Err(Error::StaleKey));
    assert_eq!(cs.insert_at(1, held), Err(Error::NoSuchSlot));
    assert_eq!(cs.insert(held), Ok(fresh(0)));
    assert_eq!(cs.insert(held), Ok(fresh(2)));
    assert_eq!(cs.insert(held), Err(Error::NoFreeSlot));
    assert_eq!(cs.insert_at_or_above(1, held), Err(Error::NoFreeSlot));
    assert_eq!(
        cs.capacity(),
        3,
        "a retired slot still counts toward the capacity"
    );
    assert_eq!(cs.remove_matching(|_| true), 2);
    assert!(cs.is_empty());
}

/// **One removal short of the last generation, a slot is freed and keeps going.** The slot
/// retires only when the counter passes 2^48 - 1.
#[test]
fn a_slot_one_generation_short_of_the_last_is_reused() {
    let held = Capability::new(Object::Console, Rights::READ);
    let mut cs: CapabilityTable<Object, 2> = CapabilityTable::new();
    cs.set_generation(0, MAXIMUM_GENERATION - 1);
    let key = cs.insert_at(0, held).unwrap();
    cs.remove(key).unwrap();
    assert_eq!(cs.retired_mask(), [0, 0, 0, 0]);
    let next = cs.insert_at(0, held).unwrap();
    assert_eq!(next.generation(), MAXIMUM_GENERATION);
    assert_eq!(cs.get(key), Err(Error::StaleKey));
    cs.remove(next).unwrap();
    assert_eq!(cs.retired_mask(), [1, 0, 0, 0]);
}

/// A key goes to its word and back unchanged, and prints as its two halves.
#[test]
fn a_key_is_its_word_and_prints_its_halves() {
    extern crate std;
    for bits in [0, 3, 1 << 16, 1 << 32, u64::MAX] {
        assert_eq!(Key::from_bits(bits).bits(), bits);
    }
    assert_eq!(Key::new(3, 1).bits(), (1 << 16) | 3);
    assert_eq!(Key::new(0xFFFF, 0).bits(), 0xFFFF);
    assert_eq!(Key::new(3, MAXIMUM_GENERATION).bits(), (u64::MAX << 16) | 3);
    let last = Key::new(0xFFFF, MAXIMUM_GENERATION);
    assert_eq!(
        (last.index(), last.generation()),
        (0xFFFF, MAXIMUM_GENERATION)
    );
    assert_eq!(
        std::format!("{:?}", Key::new(3, 1)),
        "Key { index: 3, generation: 1 }"
    );
}

/// A sweep may keep state between slots, which is why it takes `FnMut`, as `retain` does.
#[test]
fn a_sweep_may_count_what_it_removes() {
    let mut cs: CapabilityTable<Object, 16> = CapabilityTable::new();
    for _ in 0..3 {
        cs.insert(Capability::new(Object::Console, Rights::READ))
            .unwrap();
    }
    let mut seen = 0;
    let emptied = cs.remove_matching(|_| {
        seen += 1;
        true
    });
    assert_eq!(seen, 3);
    assert_eq!(emptied, 3, "the sweep miscounted what it emptied");
    assert!(cs.is_empty());
}

/// `remove_matching` counts only the slots it emptied, so a sweep that reached nothing says so.
#[test]
fn a_sweep_counts_only_what_it_emptied() {
    let mut cs: CapabilityTable<Object, 16> = CapabilityTable::new();
    cs.insert(Capability::new(Object::Console, Rights::READ))
        .unwrap();
    cs.insert(Capability::new(Object::PageFrame(1), Rights::READ))
        .unwrap();
    assert_eq!(cs.remove_matching(|o| *o == Object::PageFrame(1)), 1);
    assert_eq!(cs.remove_matching(|o| *o == Object::PageFrame(1)), 0);
    assert_eq!(cs.get(fresh(0)).map(|c| *c.object()), Ok(Object::Console));
}

/// `remove` hands back what it took, so a caller can file the capability elsewhere.
#[test]
fn remove_hands_back_the_capability() {
    let mut cs: CapabilityTable<Object, 16> = CapabilityTable::new();
    let held = Capability::new(Object::PageFrame(9), Rights::READ.union(Rights::GRANT));
    let slot = cs.insert(held).unwrap();
    assert_eq!(cs.remove(slot), Ok(held));
    assert_eq!(cs.remove(slot), Err(Error::StaleKey));
}

/// `Error` prints, so it sits behind `?` into a boxed error.
#[test]
fn an_error_prints_and_is_an_error() {
    extern crate std;
    use std::string::ToString;
    let error: &dyn core::error::Error = &Error::NoFreeSlot;
    assert_eq!(error.to_string(), "the table is full");
}

/// **An empty slot costs nothing beyond its capability.** `Rights` never holds the zero word, so
/// `Option` takes it for `None`, even over an object type with no spare bit pattern of its own.
#[test]
fn an_empty_slot_is_no_larger_than_a_capability() {
    use core::mem::{align_of, size_of};
    assert_eq!(size_of::<Option<Rights>>(), size_of::<Rights>());
    assert_eq!(
        size_of::<Option<Capability<u64>>>(),
        size_of::<Capability<u64>>()
    );
    // The sizes follow the alignment of `u64`, not the pointer width. Where `u64` aligns to eight
    // bytes, the four-byte rights pad a `Capability<u64>` to 16 bytes. Where it aligns to four, as
    // on 32-bit x86 Linux, the capability is 12 bytes.
    let (capability, sixty_four_slots, maximum_slots) = match align_of::<u64>() {
        8 => (16, 1608, 6216),
        4 => (12, 1352, 5192),
        other => panic!("no sizes are stated for a `u64` aligned to {other} bytes"),
    };
    assert_eq!(size_of::<Capability<u64>>(), capability);
    // 64 slots of 16 or 12 bytes, 64 eight-byte counters, the four `u64` free words, the four
    // `u64` retired words and three `u16` counts, rounded to the alignment of `u64`.
    assert_eq!(size_of::<CapabilityTable<u64, 64>>(), sixty_four_slots);
    // At the bound: 4,096 or 3,072 bytes of slots, 2,048 of counters and 70 of bookkeeping,
    // rounded the same way.
    assert_eq!(
        size_of::<CapabilityTable<u64, MAXIMUM_SLOTS>>(),
        maximum_slots
    );
    // The figure `MAXIMUM_SLOTS` gives: 8,192 bytes of 32-byte capabilities, 2,048 of counters.
    assert_eq!(size_of::<Capability<[u8; 28]>>(), 32);
    assert_eq!(
        size_of::<CapabilityTable<[u8; 28], MAXIMUM_SLOTS>>(),
        10_312
    );
    assert_eq!(size_of::<Key>(), 8);
}

/// The marker bit is no right: `from_bits_truncate` drops bit 31 with every other undefined bit, and
/// `Debug` shows the rights alone.
#[test]
fn the_marker_bit_is_no_right() {
    assert_eq!(Rights::from_bits_truncate(u32::MAX), Rights::ALL);
    assert_eq!(Rights::from_bits_truncate(1 << 31), Rights::NONE);
    assert_eq!(Rights::NONE.bits(), 0);
    assert_eq!(Rights::ALL.bits(), 0b11_1111);
    extern crate std;
    assert_eq!(
        std::format!("{:?}", Rights::READ.union(Rights::GRANT)),
        "Rights(READ | GRANT)"
    );
}

/// **`Rights` prints the names it holds**, in bit order, `NONE` for the empty set, and any bit
/// without a name in hexadecimal; `{:x}` and `{:b}` print the bits without the marker.
#[test]
fn rights_print_their_names_and_their_bits() {
    extern crate std;
    use std::format;
    assert_eq!(format!("{:?}", Rights::NONE), "Rights(NONE)");
    assert_eq!(format!("{:?}", Rights::REVOKE), "Rights(REVOKE)");
    assert_eq!(
        format!("{:?}", Rights::ALL),
        "Rights(READ | WRITE | GRANT | ENUMERATE | BIND | REVOKE)"
    );
    assert_eq!(
        format!(
            "{:?}",
            Rights::WRITE.union(Rights::ENUMERATE).union(Rights::BIND)
        ),
        "Rights(WRITE | ENUMERATE | BIND)"
    );
    // No public constructor keeps an undefined bit; the private one shows how one would print.
    assert_eq!(format!("{:?}", Rights::from_word(1 << 10)), "Rights(0x400)");
    assert_eq!(
        format!("{:?}", Rights::from_word(1 | 1 << 10)),
        "Rights(READ | 0x400)"
    );
    assert_eq!(format!("{:x}", Rights::ALL), "3f");
    assert_eq!(format!("{:#x}", Rights::GRANT), "0x4");
    assert_eq!(format!("{:b}", Rights::READ.union(Rights::GRANT)), "101");
    assert_eq!(format!("{:#b}", Rights::NONE), "0b0");
}

/// **The common traits**: `Rights::default()` is no rights, and equal rights and equal
/// capabilities hash alike, so a caller can key a map on either.
#[test]
fn rights_and_capabilities_default_and_hash() {
    extern crate std;
    use core::hash::{BuildHasher, Hash};
    assert_eq!(Rights::default(), Rights::NONE);
    let state = std::hash::RandomState::new();
    let hash = |value: &dyn Fn(&mut std::hash::DefaultHasher)| {
        let mut hasher = state.build_hasher();
        value(&mut hasher);
        core::hash::Hasher::finish(&hasher)
    };
    let read = Rights::READ;
    let read_again = Rights::from_bits_truncate(1);
    assert_eq!(hash(&|h| read.hash(h)), hash(&|h| read_again.hash(h)));
    assert_ne!(hash(&|h| read.hash(h)), hash(&|h| Rights::WRITE.hash(h)));
    let one = Capability::new(Object::Console, Rights::READ);
    let same = Capability::new(Object::Console, Rights::READ);
    let other = Capability::new(Object::Console, Rights::WRITE);
    assert_eq!(hash(&|h| one.hash(h)), hash(&|h| same.hash(h)));
    assert_ne!(hash(&|h| one.hash(h)), hash(&|h| other.hash(h)));
    let mut set = std::collections::HashSet::new();
    assert!(set.insert(one));
    assert!(!set.insert(same));
    assert!(set.insert(other));
}

/// **A table prints its occupied slots as a map** from key to capability, lowest first.
#[test]
fn a_table_prints_its_occupied_slots() {
    extern crate std;
    let mut cs: CapabilityTable<u8, 8> = CapabilityTable::new();
    assert_eq!(std::format!("{cs:?}"), "{}");
    cs.insert_at(5, Capability::new(9, Rights::READ)).unwrap();
    cs.insert_at(1, Capability::new(4, Rights::NONE)).unwrap();
    assert_eq!(
        std::format!("{cs:?}"),
        "{Key { index: 1, generation: 0 }: Capability { object: 4, rights: Rights(NONE) }, \
         Key { index: 5, generation: 0 }: Capability { object: 9, rights: Rights(READ) }}"
    );
}

/// **A table sized at creation answers to its size, not its storage.** Slots at and above the size
/// are out of range to every door, and the size never changes: deleting cannot shrink it and
/// filling cannot grow it.
#[test]
fn a_table_sized_at_creation_answers_to_its_size() {
    let capability = |n| Capability::new(Object::PageFrame(n), Rights::ALL);
    assert!(CapabilityTable::<Object, 8>::with_capacity(9).is_none());
    let mut cs = CapabilityTable::<Object, 8>::with_capacity(5).unwrap();
    assert_eq!(cs.capacity(), 5);
    assert_eq!(cs.free_mask(), [0b1_1111, 0, 0, 0]);
    // A size that ends inside a later word sets that word's bits only up to the size.
    let partial = CapabilityTable::<Object, 256>::with_capacity(100).unwrap();
    assert_eq!(partial.free_mask(), [u64::MAX, (1 << 36) - 1, 0, 0]);
    for want in 0..5 {
        assert_eq!(cs.insert(capability(want)), Ok(fresh(want)));
    }
    assert_eq!(cs.insert(capability(9)), Err(Error::NoFreeSlot));
    assert_eq!(
        cs.insert_at_or_above(5, capability(9)),
        Err(Error::NoFreeSlot)
    );
    assert_eq!(cs.insert_at(5, capability(9)), Err(Error::NoSuchSlot));
    assert_eq!(cs.derive(fresh(6), Rights::READ), Err(Error::NoSuchSlot));
    assert_eq!(cs.get(fresh(5)), Err(Error::NoSuchSlot));
    cs.remove_matching(|_| true);
    assert!(cs.is_empty());
    assert_eq!(cs.capacity(), 5);
    // A table of no slots holds nothing and refuses everything.
    let mut none = CapabilityTable::<Object, 8>::with_capacity(0).unwrap();
    assert_eq!(none.insert(capability(1)), Err(Error::NoFreeSlot));
    assert_eq!(none.free_mask(), [0; 4]);
}

/// **The free-slot set crosses its words.** At the bound every word is in use, first-free carries
/// from one word to the next, a floor in a later word skips the earlier ones, and the walks visit
/// every word in order.
#[test]
fn the_free_slot_set_spans_its_words() {
    let capability = |n| Capability::new(Object::PageFrame(n), Rights::READ);
    let mut cs: CapabilityTable<Object, MAXIMUM_SLOTS> = CapabilityTable::new();
    assert_eq!(cs.free_mask(), [u64::MAX; 4]);
    for want in 0..MAXIMUM_SLOTS as u64 {
        assert_eq!(cs.insert(capability(want % 3)), Ok(fresh(want)));
    }
    assert_eq!(cs.free_mask(), [0; 4]);
    cs.remove(fresh(200)).unwrap();
    cs.remove(fresh(65)).unwrap();
    assert_eq!(cs.free_mask(), [0, 1 << 1, 0, 1 << 8]);
    assert_eq!(
        cs.insert_at_or_above(66, capability(0)).map(Key::index),
        Ok(200)
    );
    assert_eq!(cs.insert(capability(2)).map(Key::index), Ok(65));
    assert_eq!(
        cs.insert_at_or_above(255, capability(0)),
        Err(Error::NoFreeSlot)
    );
    assert_eq!(
        cs.insert_at_or_above(256, capability(0)),
        Err(Error::NoFreeSlot)
    );
    // The walk visits every occupied slot of every word, lowest first.
    extern crate std;
    let slots: std::vec::Vec<u64> = cs.iter().map(|(key, _)| key.index() as u64).collect();
    assert_eq!(
        slots,
        (0..MAXIMUM_SLOTS as u64).collect::<std::vec::Vec<_>>()
    );
    // The sweep reaches every word: a third of the slots hold object 1.
    cs.remove_matching(|o| *o == Object::PageFrame(1));
    assert_eq!(cs.len(), MAXIMUM_SLOTS - MAXIMUM_SLOTS / 3);
    assert!(cs.iter().all(|(_, c)| *c.object() != Object::PageFrame(1)));
    assert_eq!(cs.free_mask()[3] & (1 << 62), 0, "slot 254 holds object 2");
    assert_ne!(cs.free_mask()[3] & (1 << 61), 0, "slot 253 held object 1");
    // A floor in a later word lands there.
    assert_eq!(
        cs.insert_at_or_above(130, capability(1)).map(Key::index),
        Ok(130)
    );
}

/// **The object type need not be `Copy`.** A table lends its capability by reference, and
/// `delegate` and `derive` clone the object, so an owner whose objects are cloned rather than
/// copied (a name, a counted handle) holds them in the same table.
#[test]
fn an_object_that_is_only_clone_is_lent_and_cloned() {
    #[derive(Debug, Clone, PartialEq, Eq)]
    struct Named(&'static str);

    const TABLE: CapabilityTable<Named, 4> = CapabilityTable::new();
    let mut cs = TABLE;
    let key = cs
        .insert(Capability::new(
            Named("console"),
            Rights::READ.union(Rights::GRANT),
        ))
        .unwrap();
    let lent: &Capability<Named> = cs.get(key).unwrap();
    assert_eq!(lent.object(), &Named("console"));
    let copy = cs.derive(key, Rights::READ).unwrap();
    assert_eq!(copy, Capability::new(Named("console"), Rights::READ));
    assert_eq!(cs.iter().next(), Some((key, lent)));
    assert_eq!(cs.remove(key).unwrap().object(), &Named("console"));
}

/// **A capacity equal to the storage is allowed, one more is refused.** The boundary of
/// `with_capacity`, which `new` also takes.
#[test]
fn with_capacity_takes_the_whole_storage_and_no_more() {
    let full = CapabilityTable::<Object, 8>::with_capacity(8).unwrap();
    assert_eq!(full.capacity(), 8);
    assert!(CapabilityTable::<Object, 8>::with_capacity(9).is_none());
    let none = CapabilityTable::<Object, 0>::with_capacity(0).unwrap();
    assert_eq!(none.capacity(), 0);
}

/// **`contains_key` is `get` that says only yes or no.** It answers `true` for a live key and
/// `false` for every key `get` refuses: one made stale by `remove`, one past the capacity, one to
/// a slot never filled, and one with a later generation than its slot has reached.
#[test]
fn contains_key_is_true_exactly_when_get_lends() {
    let held = Capability::new(Object::Console, Rights::READ);
    let mut cs = CapabilityTable::<Object, 8>::with_capacity(4).unwrap();
    let key = cs.insert(held).unwrap();
    assert!(cs.contains_key(key));
    assert!(!cs.contains_key(fresh(1)), "a never-filled slot");
    assert!(!cs.contains_key(fresh(4)), "an index at the capacity");
    assert!(!cs.contains_key(fresh(7)), "an index past the capacity");
    assert!(!cs.contains_key(Key::new(0, 5)), "a later generation");
    cs.remove(key).unwrap();
    assert!(!cs.contains_key(key), "a stale key");
    let again = cs.insert(held).unwrap();
    assert!(cs.contains_key(again));
    assert!(
        !cs.contains_key(key),
        "the old key after the slot is refilled"
    );
}

/// **`clear` empties slots in two free-slot words and refuses every old key.** It is a removal of
/// every occupied slot, so the table is empty, the mark and the capacity stay, and a slot refilled
/// afterwards answers to a new key only.
#[test]
fn clear_empties_every_slot_and_refuses_every_old_key() {
    let held = Capability::new(Object::Console, Rights::READ);
    let mut cs: CapabilityTable<Object, 130> = CapabilityTable::new();
    let old = [3, 64, 129].map(|slot| cs.insert_at(slot, held).unwrap());
    let mark = cs.peak_occupied_slots();
    cs.clear();
    assert_eq!(cs.len(), 0);
    assert!(cs.is_empty());
    assert_eq!(cs.peak_occupied_slots(), mark);
    assert_eq!(cs.capacity(), 130);
    assert_eq!(cs.iter().next(), None);
    for key in old {
        assert_eq!(cs.get(key), Err(Error::StaleKey));
        assert!(!cs.contains_key(key));
    }
    let new = cs.insert(held).unwrap();
    assert_eq!(new.index(), 0);
    let new_at_three = cs.insert_at(3, held).unwrap();
    assert_ne!(new_at_three, old[0]);
    assert_eq!(cs.get(old[0]), Err(Error::StaleKey));
    assert_eq!(cs.get(new_at_three), Ok(&held));
}

/// **`clear` retires a slot at the last generation, as `remove` does.** Without that the counter
/// would come round to zero and the slot's first keys would match again.
#[test]
fn clear_retires_a_slot_at_the_last_generation() {
    let held = Capability::new(Object::Console, Rights::READ);
    let mut cs: CapabilityTable<Object, 3> = CapabilityTable::new();
    cs.set_generation(1, MAXIMUM_GENERATION);
    cs.insert_at(1, held).unwrap();
    cs.clear();
    assert_eq!(cs.insert_at(1, held), Err(Error::NoSuchSlot));
    assert_eq!(cs.capacity(), 3);
}

/// **`clear` on an empty table changes nothing.** A slot never filled keeps generation zero, so
/// its first key is still the slot's index.
#[test]
fn clear_on_an_empty_table_changes_nothing() {
    let held = Capability::new(Object::Console, Rights::READ);
    let mut cs: CapabilityTable<Object, 4> = CapabilityTable::new();
    cs.clear();
    assert_eq!(cs.len(), 0);
    assert_eq!(cs.peak_occupied_slots(), 0);
    assert_eq!(cs.insert_at(0, held), Ok(fresh(0)));
}

/// **`clear` on a full table empties all of it and every slot fills again.**
#[test]
fn clear_on_a_full_table_frees_every_slot() {
    let held = Capability::new(Object::Console, Rights::READ);
    let mut cs: CapabilityTable<Object, MAXIMUM_SLOTS> = CapabilityTable::new();
    for _ in 0..MAXIMUM_SLOTS {
        cs.insert(held).unwrap();
    }
    assert_eq!(cs.insert(held), Err(Error::NoFreeSlot));
    cs.clear();
    assert_eq!(cs.len(), 0);
    for _ in 0..MAXIMUM_SLOTS {
        cs.insert(held).unwrap();
    }
    assert_eq!(cs.len(), MAXIMUM_SLOTS);
}

/// **`keys` and `values` are `iter` with one half dropped**, in the same order, across two
/// free-slot words, and each stays ended once it has ended.
#[test]
fn keys_and_values_follow_iter_and_stay_ended() {
    extern crate std;
    let capability = |n| Capability::new(Object::PageFrame(n), Rights::READ);
    let mut cs: CapabilityTable<Object, 130> = CapabilityTable::new();
    for slot in [2, 63, 64, 129] {
        cs.insert_at(slot, capability(slot)).unwrap();
    }
    assert_eq!(
        cs.keys().collect::<std::vec::Vec<_>>(),
        cs.iter().map(|(k, _)| k).collect::<std::vec::Vec<_>>()
    );
    assert_eq!(
        cs.values().collect::<std::vec::Vec<_>>(),
        cs.iter().map(|(_, c)| c).collect::<std::vec::Vec<_>>()
    );
    assert_eq!(cs.keys().count(), 4);
    let mut keys = cs.keys();
    let mut values = cs.values();
    for _ in 0..4 {
        assert!(keys.next().is_some());
        assert!(values.next().is_some());
    }
    assert_eq!(keys.next(), None);
    assert_eq!(keys.next(), None);
    assert_eq!(values.next(), None);
    assert_eq!(values.next(), None);
}

/// **`clear` keeps refusing a key that `remove` made stale before it.** The promise is that every
/// key handed out earlier stays refused, not only the keys that still reached a capability: a
/// reset of the slots would forget the removal's generation, and the old key would then reach the
/// slot's next occupant.
#[test]
fn clear_keeps_refusing_a_key_removed_before_it() {
    let held = Capability::new(Object::Console, Rights::READ);
    let mut cs: CapabilityTable<Object, 8> = CapabilityTable::new();
    let stale = cs.insert(held).unwrap();
    cs.remove(stale).unwrap();
    cs.insert_at(5, held).unwrap();
    cs.clear();
    assert_eq!(cs.get(stale), Err(Error::StaleKey));
    let new = cs.insert_at(stale.index() as u64, held).unwrap();
    assert_ne!(new, stale);
    assert_eq!(cs.get(stale), Err(Error::StaleKey));
    assert_eq!(cs.get(new), Ok(&held));
}

/// **A cloned walk resumes where the original was, and the two walk on alone.** A clone copies the
/// walk's place and borrows the same table: spending the clone must not move the original, and a
/// clone of a spent walk is spent. The three walks share one cursor, so each is checked.
#[test]
fn a_cloned_walk_resumes_where_it_was_and_walks_on_alone() {
    extern crate std;
    let capability = |n| Capability::new(Object::PageFrame(n), Rights::ALL);
    let mut cs: CapabilityTable<Object, 130> = CapabilityTable::new();
    let mut keys = std::vec::Vec::new();
    for slot in [3, 64, 129] {
        keys.push(cs.insert_at(slot, capability(slot)).unwrap());
    }
    let rest_keys = [keys[1], keys[2]];
    let rest_capabilities = [capability(64), capability(129)];

    let mut walk = cs.iter();
    walk.next();
    let mut copy = walk.clone();
    for (key, held) in rest_keys.iter().zip(&rest_capabilities) {
        assert_eq!(copy.next(), Some((*key, held)));
    }
    assert_eq!(copy.next(), None);
    for (key, held) in rest_keys.iter().zip(&rest_capabilities) {
        assert_eq!(walk.next(), Some((*key, held)));
    }
    assert_eq!(walk.next(), None);
    assert_eq!(walk.clone().next(), None);

    let mut walk = cs.keys();
    walk.next();
    let mut copy = walk.clone();
    for key in rest_keys {
        assert_eq!(copy.next(), Some(key));
    }
    assert_eq!(copy.next(), None);
    for key in rest_keys {
        assert_eq!(walk.next(), Some(key));
    }
    assert_eq!(walk.next(), None);
    assert_eq!(walk.clone().next(), None);

    let mut walk = cs.values();
    walk.next();
    let mut copy = walk.clone();
    for held in &rest_capabilities {
        assert_eq!(copy.next(), Some(held));
    }
    assert_eq!(copy.next(), None);
    for held in &rest_capabilities {
        assert_eq!(walk.next(), Some(held));
    }
    assert_eq!(walk.next(), None);
    assert_eq!(walk.clone().next(), None);
}

/// **A walk prints what it has left as a list, and printing does not advance it.** std's map
/// iterators print the entries not yet walked, so a caller already knows the form. The text is
/// compared with the clone's collected entries, which also pins the body of each `fmt`.
#[test]
fn a_walk_prints_what_it_has_left_as_a_list() {
    extern crate std;
    let capability = |n| Capability::new(Object::PageFrame(n), Rights::ALL);
    let mut cs: CapabilityTable<Object, 130> = CapabilityTable::new();
    let mut keys = std::vec::Vec::new();
    for slot in [3, 64, 129] {
        keys.push(cs.insert_at(slot, capability(slot)).unwrap());
    }

    let mut walk = cs.iter();
    walk.next();
    let printed = std::format!("{walk:?}");
    assert_eq!(
        printed,
        std::format!("{:?}", walk.clone().collect::<std::vec::Vec<_>>())
    );
    assert!(printed.starts_with('[') && printed.ends_with(']'));
    assert_eq!(walk.next(), Some((keys[1], &capability(64))));
    walk.by_ref().for_each(drop);
    assert_eq!(std::format!("{walk:?}"), "[]");

    let mut walk = cs.keys();
    walk.next();
    let printed = std::format!("{walk:?}");
    assert_eq!(
        printed,
        std::format!("{:?}", walk.clone().collect::<std::vec::Vec<_>>())
    );
    assert!(printed.starts_with('[') && printed.ends_with(']'));
    assert_eq!(walk.next(), Some(keys[1]));
    walk.by_ref().for_each(drop);
    assert_eq!(std::format!("{walk:?}"), "[]");

    let mut walk = cs.values();
    walk.next();
    let printed = std::format!("{walk:?}");
    assert_eq!(
        printed,
        std::format!("{:?}", walk.clone().collect::<std::vec::Vec<_>>())
    );
    assert!(printed.starts_with('[') && printed.ends_with(']'));
    assert_eq!(walk.next(), Some(&capability(64)));
    walk.by_ref().for_each(drop);
    assert_eq!(std::format!("{walk:?}"), "[]");
}

/// **The walks ask nothing of the object to be cloned, and `Keys` nothing to print.** A walk copies
/// its place, never an object, and a key prints without the object. The test stops compiling if
/// `Clone` asks `O: Clone` or the `Debug` of `Keys` asks `O: Debug`.
#[test]
fn the_walks_ask_nothing_of_the_object_to_clone_or_to_print_keys() {
    extern crate std;
    struct Opaque;
    let mut cs: CapabilityTable<Opaque, 4> = CapabilityTable::new();
    let key = cs.insert(Capability::new(Opaque, Rights::ALL)).unwrap();
    let iter = cs.iter();
    assert_eq!((iter.clone().count(), iter.count()), (1, 1));
    let keys = cs.keys();
    assert_eq!((keys.clone().count(), keys.count()), (1, 1));
    let values = cs.values();
    assert_eq!((values.clone().count(), values.count()), (1, 1));
    assert_eq!(std::format!("{:?}", cs.keys()), std::format!("[{key:?}]"));
}
