//! Drives a `CapabilityTable` through a random sequence of operations and checks every answer
//! against a model that is a plain list of slots: each slot's entry (object and rights) and its
//! generation.
//!
//! The first byte picks the capacity (1 to 70 slots, so a table is often full and the free-slot
//! set spans two words), and the rest of the input is the operations. Keys come three ways: one
//! the table handed out earlier (often stale by now), the current key of a slot (which may name
//! an empty slot), and a word made up from a slot and a generation (often out of range or from a
//! generation the slot never reached). So full tables, stale keys, empty slots and out-of-range
//! keys are all reached, and `clear` makes every key handed out before stale at once.

#![no_main]

use capability_table::{Capability, CapabilityTable, Error, Key, Rights};
use libfuzzer_sys::fuzz_target;

const STORAGE: usize = 70;

type Table = CapabilityTable<u32, STORAGE>;

/// The input as a stream of bytes.
struct Input<'a>(&'a [u8]);

impl Input<'_> {
    fn byte(&mut self) -> Option<u8> {
        let (&first, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(first)
    }
}

/// One occupied slot of the model.
#[derive(Clone, Copy)]
struct Entry {
    object: u32,
    rights: u32,
}

struct Model {
    slots: Vec<Option<Entry>>,
    generations: Vec<u64>,
    peak: usize,
}

impl Model {
    fn len(&self) -> usize {
        self.slots.iter().flatten().count()
    }

    fn first_free_from(&self, floor: usize) -> Option<usize> {
        (floor..self.slots.len()).find(|&slot| self.slots[slot].is_none())
    }

    fn key_bits(&self, slot: usize) -> u64 {
        (self.generations[slot] << 16) | slot as u64
    }

    /// The slot a key names, or the error, in the order the table documents.
    fn resolve(&self, key: Key) -> Result<usize, Error> {
        let bits = key.bits();
        let slot = (bits & 0xffff) as usize;
        if slot >= self.slots.len() {
            return Err(Error::NoSuchSlot);
        }
        if self.generations[slot] != bits >> 16 {
            return Err(Error::StaleKey);
        }
        Ok(slot)
    }

    fn get(&self, key: Key) -> Result<Entry, Error> {
        let slot = self.resolve(key)?;
        self.slots[slot].ok_or(Error::NoSuchSlot)
    }

    fn fill(&mut self, slot: usize, entry: Entry) -> u64 {
        self.slots[slot] = Some(entry);
        self.peak = self.peak.max(self.len());
        self.key_bits(slot)
    }

    fn empty(&mut self, slot: usize) {
        self.slots[slot] = None;
        self.generations[slot] += 1;
    }
}

fn check_capability(got: &Capability<u32>, want: Entry, what: &str) {
    assert_eq!(*got.object(), want.object, "{what}: object");
    assert_eq!(got.rights().bits(), want.rights, "{what}: rights");
}

fn check_whole(table: &Table, model: &Model) {
    assert_eq!(table.capacity(), model.slots.len(), "capacity");
    assert_eq!(table.len(), model.len(), "len");
    assert_eq!(table.is_empty(), model.len() == 0, "is_empty");
    assert_eq!(
        table.peak_occupied_slots(),
        model.peak,
        "peak_occupied_slots"
    );
    let mut walked = table.iter();
    for (slot, entry) in model.slots.iter().enumerate() {
        if let Some(entry) = entry {
            let (key, capability) = walked.next().expect("iter ended early");
            assert_eq!(key.bits(), model.key_bits(slot), "iter key");
            check_capability(capability, *entry, "iter");
        }
    }
    assert!(walked.next().is_none(), "iter ran past the occupied slots");
}

/// A key chosen by three input bytes.
fn pick(input: &mut Input<'_>, model: &Model, issued: &[Key]) -> Option<Key> {
    let kind = input.byte()?;
    let a = input.byte()?;
    let b = input.byte()?;
    Some(match kind % 3 {
        0 if !issued.is_empty() => issued[usize::from(a) % issued.len()],
        0 | 1 => Key::from_bits(model.key_bits(usize::from(a) % model.slots.len())),
        // A slot that may be out of range, at a generation that may not be the slot's.
        _ => Key::from_bits(u64::from(a) | (u64::from(b % 4) << 16)),
    })
}

fn new_entry(input: &mut Input<'_>, next_object: &mut u32) -> Option<Entry> {
    let rights = u32::from(input.byte()?) & Rights::ALL.bits();
    *next_object += 1;
    Some(Entry {
        object: *next_object,
        rights,
    })
}

fn capability(entry: Entry) -> Capability<u32> {
    Capability::new(entry.object, Rights::from_bits_truncate(entry.rights))
}

/// The table under test, its model, and what the run has handed out so far.
struct Run {
    table: Table,
    model: Model,
    /// Every key the table has handed out, oldest first.
    issued: Vec<Key>,
    next_object: u32,
}

impl Run {
    fn entry(&mut self, input: &mut Input<'_>) -> Option<Entry> {
        new_entry(input, &mut self.next_object)
    }

    fn key(&self, input: &mut Input<'_>) -> Option<Key> {
        pick(input, &self.model, &self.issued)
    }

    fn insert(&mut self, input: &mut Input<'_>) -> Option<()> {
        let entry = self.entry(input)?;
        let got = self.table.insert(capability(entry));
        match self.model.first_free_from(0) {
            Some(slot) => self.filled(got, slot, entry, "insert"),
            None => assert_eq!(got, Err(Error::NoFreeSlot), "insert into a full table"),
        }
        Some(())
    }

    fn insert_at(&mut self, input: &mut Input<'_>) -> Option<()> {
        let capacity = self.model.slots.len();
        let slot = usize::from(input.byte()?) % (capacity + 2);
        let entry = self.entry(input)?;
        let got = self.table.insert_at(slot as u64, capability(entry));
        if slot >= capacity {
            assert_eq!(got, Err(Error::NoSuchSlot), "insert_at past the capacity");
        } else if self.model.slots[slot].is_some() {
            assert_eq!(got, Err(Error::SlotOccupied), "insert_at an occupied slot");
        } else {
            self.filled(got, slot, entry, "insert_at");
        }
        Some(())
    }

    fn insert_at_or_above(&mut self, input: &mut Input<'_>) -> Option<()> {
        let floor = usize::from(input.byte()?) % (self.model.slots.len() + 2);
        let entry = self.entry(input)?;
        let got = self
            .table
            .insert_at_or_above(floor as u64, capability(entry));
        match self.model.first_free_from(floor) {
            Some(slot) => self.filled(got, slot, entry, "insert_at_or_above"),
            None => assert_eq!(got, Err(Error::NoFreeSlot), "no free slot above the floor"),
        }
        Some(())
    }

    /// A fill the model expects to have succeeded in `slot`: the table must name the same key.
    fn filled(&mut self, got: Result<Key, Error>, slot: usize, entry: Entry, what: &str) {
        let bits = self.model.fill(slot, entry);
        let key = got.unwrap_or_else(|error| panic!("{what} refused: {error:?}"));
        assert_eq!(key.bits(), bits, "{what} key");
        self.issued.push(key);
    }

    fn get(&mut self, input: &mut Input<'_>) -> Option<()> {
        let key = self.key(input)?;
        match (self.table.get(key), self.model.get(key)) {
            (Ok(got), Ok(want)) => check_capability(got, want, "get"),
            (Err(got), Err(want)) => assert_eq!(got, want, "get error"),
            (got, want) => panic!("get: table {got:?}, model ok = {}", want.is_ok()),
        }
        Some(())
    }

    /// `contains_key`: `true` exactly when `get` lends a capability, by the model and by the table.
    fn contains_key(&self, input: &mut Input<'_>) -> Option<()> {
        let key = self.key(input)?;
        let got = self.table.contains_key(key);
        assert_eq!(
            got,
            self.model.get(key).is_ok(),
            "contains_key against the model"
        );
        assert_eq!(got, self.table.get(key).is_ok(), "contains_key against get");
        Some(())
    }

    fn remove(&mut self, input: &mut Input<'_>) -> Option<()> {
        let key = self.key(input)?;
        let got = self.table.remove(key);
        match self.model.get(key) {
            Ok(want) => {
                let slot = self.model.resolve(key).expect("resolved above");
                self.model.empty(slot);
                check_capability(&got.expect("remove of a held key"), want, "remove");
            }
            Err(want) => assert_eq!(got.err(), Some(want), "remove error"),
        }
        Some(())
    }

    /// The rule both `delegate` and `derive` answer to, given the held entry and the request.
    fn check_narrowing(got: Result<Capability<u32>, Error>, want: Entry, rights: u32, what: &str) {
        if want.rights & Rights::GRANT.bits() == 0 {
            assert_eq!(
                got.err(),
                Some(Error::GrantRequired),
                "{what} without GRANT"
            );
        } else if rights & !want.rights != 0 {
            assert_eq!(got.err(), Some(Error::CannotWiden), "{what} widening");
        } else {
            let copy = got.unwrap_or_else(|error| panic!("{what} refused: {error:?}"));
            check_capability(
                &copy,
                Entry {
                    object: want.object,
                    rights,
                },
                what,
            );
        }
    }

    fn delegate(&mut self, input: &mut Input<'_>) -> Option<()> {
        let key = self.key(input)?;
        let rights = u32::from(input.byte()?) & Rights::ALL.bits();
        if let Ok(held) = self.table.get(key) {
            let want = self
                .model
                .get(key)
                .expect("model holds what the table holds");
            let got = held.delegate(Rights::from_bits_truncate(rights));
            Self::check_narrowing(got, want, rights, "delegate");
        }
        Some(())
    }

    fn derive(&mut self, input: &mut Input<'_>) -> Option<()> {
        let key = self.key(input)?;
        let rights = u32::from(input.byte()?) & Rights::ALL.bits();
        let got = self.table.derive(key, Rights::from_bits_truncate(rights));
        match self.model.get(key) {
            Err(want) => assert_eq!(got.err(), Some(want), "derive lookup error"),
            Ok(want) => Self::check_narrowing(got, want, rights, "derive"),
        }
        Some(())
    }

    /// `mint_child`: exactly the parent's rights, a new object.
    fn mint_child(&mut self, input: &mut Input<'_>) -> Option<()> {
        let key = self.key(input)?;
        if let Ok(parent) = self.table.get(key) {
            let want = self
                .model
                .get(key)
                .expect("model holds what the table holds");
            self.next_object += 1;
            let child = parent.mint_child(self.next_object);
            let expected = Entry {
                object: self.next_object,
                rights: want.rights,
            };
            check_capability(&child, expected, "mint_child");
        }
        Some(())
    }

    fn remove_matching(&mut self, input: &mut Input<'_>) -> Option<()> {
        let modulus = u32::from(input.byte()? % 5) + 1;
        let remainder = u32::from(input.byte()?) % modulus;
        let got = self
            .table
            .remove_matching(|object| object % modulus == remainder);
        let mut emptied = 0;
        for slot in 0..self.model.slots.len() {
            if matches!(self.model.slots[slot], Some(e) if e.object % modulus == remainder) {
                self.model.empty(slot);
                emptied += 1;
            }
        }
        assert_eq!(got, emptied, "remove_matching count");
        Some(())
    }

    /// `clear`: every slot empties as `remove` would empty it, so an occupied slot's generation
    /// advances, an empty slot's stays, and every key handed out before is refused as stale.
    fn clear(&mut self) {
        self.table.clear();
        for slot in 0..self.model.slots.len() {
            if self.model.slots[slot].is_some() {
                self.model.empty(slot);
            }
        }
        for &key in &self.issued {
            assert_eq!(
                self.table.get(key).err(),
                Some(Error::StaleKey),
                "a key handed out before clear"
            );
        }
    }
}

fn run(data: &[u8]) -> Option<()> {
    let mut input = Input(data);
    let capacity = usize::from(input.byte()?) % STORAGE + 1;
    let mut state = Run {
        table: Table::with_capacity(capacity).expect("capacity within the storage"),
        model: Model {
            slots: vec![None; capacity],
            generations: vec![0; capacity],
            peak: 0,
        },
        issued: Vec::new(),
        next_object: 0,
    };
    while let Some(operation) = input.byte() {
        match operation % 11 {
            0 => state.insert(&mut input)?,
            1 => state.insert_at(&mut input)?,
            2 => state.insert_at_or_above(&mut input)?,
            3 => state.get(&mut input)?,
            4 => state.remove(&mut input)?,
            5 => state.delegate(&mut input)?,
            6 => state.derive(&mut input)?,
            7 => state.mint_child(&mut input)?,
            8 => state.remove_matching(&mut input)?,
            9 => state.contains_key(&mut input)?,
            _ => state.clear(),
        }
        check_whole(&state.table, &state.model);
    }
    Some(())
}

fuzz_target!(|data: &[u8]| {
    let _ = run(data);
});
