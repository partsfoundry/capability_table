//! Drives a `CapabilityTable` through a random sequence of operations and checks every answer
//! against a model that is a plain list of slots: each slot's entry (object and rights) and its
//! generation.
//!
//! The first byte picks the capacity (1 to 70 slots, so a table is often full and the free-slot
//! set spans two words), and the rest of the input is the operations. Keys come three ways: one
//! the table handed out earlier (often stale by now), the current key of a slot (which may name
//! an empty slot), and a word made up from a slot and a generation (often out of range or from a
//! generation the slot never reached). So full tables, stale keys, empty slots and out-of-range
//! keys are all reached.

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
    assert_eq!(table.highest_len(), model.peak, "highest_len");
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
    Some(Entry { object: *next_object, rights })
}

fn capability(entry: Entry) -> Capability<u32> {
    Capability::new(entry.object, Rights::from_bits_truncate(entry.rights))
}

fn run(data: &[u8]) -> Option<()> {
    let mut input = Input(data);
    let capacity = usize::from(input.byte()?) % STORAGE + 1;
    let mut table = Table::with_capacity(capacity).expect("capacity within the storage");
    let mut model = Model {
        slots: vec![None; capacity],
        generations: vec![0; capacity],
        peak: 0,
    };
    // Every key the table has handed out, oldest first, and a counter for fresh objects.
    let mut issued: Vec<Key> = Vec::new();
    let mut next_object = 0u32;

    while let Some(op) = input.byte() {
        match op % 9 {
            0 => {
                let entry = new_entry(&mut input, &mut next_object)?;
                let got = table.insert(capability(entry));
                match model.first_free_from(0) {
                    Some(slot) => {
                        let bits = model.fill(slot, entry);
                        let key = got.expect("insert into a table with a free slot");
                        assert_eq!(key.bits(), bits, "insert key");
                        issued.push(key);
                    }
                    None => assert_eq!(got, Err(Error::NoFreeSlot), "insert into a full table"),
                }
            }
            1 => {
                let slot = u64::from(input.byte()?) % (capacity as u64 + 2);
                let entry = new_entry(&mut input, &mut next_object)?;
                let got = table.insert_at(slot, capability(entry));
                if slot >= capacity as u64 {
                    assert_eq!(got, Err(Error::NoSuchSlot), "insert_at past the capacity");
                } else if model.slots[slot as usize].is_some() {
                    assert_eq!(got, Err(Error::SlotOccupied), "insert_at an occupied slot");
                } else {
                    let bits = model.fill(slot as usize, entry);
                    let key = got.expect("insert_at an empty slot");
                    assert_eq!(key.bits(), bits, "insert_at key");
                    issued.push(key);
                }
            }
            2 => {
                let floor = u64::from(input.byte()?) % (capacity as u64 + 2);
                let entry = new_entry(&mut input, &mut next_object)?;
                let got = table.insert_at_or_above(floor, capability(entry));
                match model.first_free_from(floor as usize) {
                    Some(slot) => {
                        let bits = model.fill(slot, entry);
                        let key = got.expect("insert_at_or_above with a free slot above");
                        assert_eq!(key.bits(), bits, "insert_at_or_above key");
                        issued.push(key);
                    }
                    None => assert_eq!(
                        got,
                        Err(Error::NoFreeSlot),
                        "insert_at_or_above with no free slot above"
                    ),
                }
            }
            3 => {
                let key = pick(&mut input, &model, &issued)?;
                match (table.get(key), model.get(key)) {
                    (Ok(got), Ok(want)) => check_capability(got, want, "get"),
                    (Err(got), Err(want)) => assert_eq!(got, want, "get error"),
                    (got, want) => panic!("get: table {got:?}, model ok = {}", want.is_ok()),
                }
            }
            4 => {
                let key = pick(&mut input, &model, &issued)?;
                let got = table.remove(key);
                match model.get(key) {
                    Ok(want) => {
                        let slot = model.resolve(key).expect("resolved above");
                        model.empty(slot);
                        check_capability(&got.expect("remove of a held key"), want, "remove");
                    }
                    Err(want) => assert_eq!(got.err(), Some(want), "remove error"),
                }
            }
            5 => {
                // delegate on the capability a key names.
                let key = pick(&mut input, &model, &issued)?;
                let rights = u32::from(input.byte()?) & Rights::ALL.bits();
                if let Ok(held) = table.get(key) {
                    let want = model.get(key).expect("model holds what the table holds");
                    let got = held.delegate(Rights::from_bits_truncate(rights));
                    if want.rights & Rights::GRANT.bits() == 0 {
                        assert_eq!(got.err(), Some(Error::GrantRequired), "delegate without GRANT");
                    } else if rights & !want.rights != 0 {
                        assert_eq!(got.err(), Some(Error::CannotWiden), "delegate widening");
                    } else {
                        let copy = got.expect("delegate within the held rights");
                        check_capability(&copy, Entry { object: want.object, rights }, "delegate");
                    }
                }
            }
            6 => {
                // derive: the same rule through the table, lookup errors included.
                let key = pick(&mut input, &model, &issued)?;
                let rights = u32::from(input.byte()?) & Rights::ALL.bits();
                let got = table.derive(key, Rights::from_bits_truncate(rights));
                match model.get(key) {
                    Err(want) => assert_eq!(got.err(), Some(want), "derive lookup error"),
                    Ok(want) if want.rights & Rights::GRANT.bits() == 0 => {
                        assert_eq!(got.err(), Some(Error::GrantRequired), "derive without GRANT");
                    }
                    Ok(want) if rights & !want.rights != 0 => {
                        assert_eq!(got.err(), Some(Error::CannotWiden), "derive widening");
                    }
                    Ok(want) => {
                        let copy = got.expect("derive within the held rights");
                        check_capability(&copy, Entry { object: want.object, rights }, "derive");
                    }
                }
            }
            7 => {
                // mint_child: exactly the parent's rights, a new object.
                let key = pick(&mut input, &model, &issued)?;
                if let Ok(parent) = table.get(key) {
                    let want = model.get(key).expect("model holds what the table holds");
                    next_object += 1;
                    let child = parent.mint_child(next_object);
                    let expected = Entry { object: next_object, rights: want.rights };
                    check_capability(&child, expected, "mint_child");
                }
            }
            _ => {
                let modulus = u32::from(input.byte()? % 5) + 1;
                let remainder = u32::from(input.byte()?) % modulus;
                let got = table.remove_matching(|object| object % modulus == remainder);
                let mut emptied = 0;
                for slot in 0..model.slots.len() {
                    if matches!(model.slots[slot], Some(e) if e.object % modulus == remainder) {
                        model.empty(slot);
                        emptied += 1;
                    }
                }
                assert_eq!(got, emptied, "remove_matching count");
            }
        }
        check_whole(&table, &model);
    }
    Some(())
}

fuzz_target!(|data: &[u8]| {
    let _ = run(data);
});
