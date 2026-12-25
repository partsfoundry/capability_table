//! Capability tables: a table of handles that can point at anything, each carrying its rights.
//!
//! The table lives where its holder cannot write, and the holder sees only a key, so the
//! unforgeability is an array, a bounds check and a compare. Pure logic, host-tested and
//! Kani-proved; the owner supplies the object type and picks the size, which is part of the type,
//! so creating a table allocates nothing.
//!
//! # Examples
//!
//! A table holds what one holder may name. The owner files a capability, passes a narrower copy
//! into a second holder's table, and takes the first one back.
//!
//! ```
//! use capability_table::{Capability, CapabilityTable, Error, Rights};
//!
//! let mut lender: CapabilityTable<u32, 16> = CapabilityTable::new();
//! let mut borrower: CapabilityTable<u32, 16> = CapabilityTable::new();
//!
//! // The lender may read and write object 7, and pass it on.
//! let held = Rights::READ.union(Rights::WRITE).union(Rights::GRANT);
//! let key = lender.insert(Capability::new(7, held))?;
//!
//! // The borrower gets a read-only copy, filed in its own table.
//! let copy = lender.derive(key, Rights::READ)?;
//! let borrowed = borrower.insert(copy)?;
//! assert_eq!(borrower.get(borrowed)?.rights(), Rights::READ);
//!
//! // Asking for more than the lender holds is refused, not clamped.
//! assert_eq!(lender.derive(key, Rights::ALL), Err(Error::CannotWiden));
//!
//! // The lender's own capability leaves its table; the old key now names nothing.
//! lender.remove(key)?;
//! assert_eq!(lender.get(key), Err(Error::StaleKey));
//! # Ok::<(), Error>(())
//! ```

//! Rights narrow by intersection, so a capability passed on never carries more than was held.
//!
//! ```
//! use capability_table::Rights;
//!
//! let held = Rights::READ.union(Rights::WRITE);
//! assert!(held.allows(Rights::READ));
//! assert!(!held.allows(Rights::GRANT));
//!
//! // Handing it on with a mask can only ever narrow it.
//! let passed_on = held.intersection(Rights::READ.union(Rights::GRANT));
//! assert_eq!(passed_on, Rights::READ);
//! assert!(passed_on.is_subset(held));
//! ```
//!
//! Intersection never widens. `union` does, which is why delegation goes through
//! [`Capability::delegate`] and [`CapabilityTable::derive`], and never through `union`:
//!
//! ```
//! use capability_table::Rights;
//!
//! let read_only = Rights::READ;
//! // The best you can do with ALL on the other side is get back what you already had.
//! assert_eq!(read_only.intersection(Rights::ALL), read_only);
//! assert!(!read_only.intersection(Rights::ALL).allows(Rights::WRITE));
//! ```
//!
//! Name: ratified 2026-12-16 (UTC).

#![no_std]
#![forbid(unsafe_code)]

use core::num::NonZeroU32;

/// What you may do with a capability.
///
/// Rights only narrow on the way from one holder to the next: [`Capability::delegate`] and
/// [`CapabilityTable::derive`] refuse a copy that holds a right its source lacks. [`union`]
/// widens a set; an owner uses it to build the rights it hands out, and a holder never reaches it
/// through a table.
///
/// [`union`]: Self::union
///
/// # The bit layout
///
/// Bits 0 to 5 are the six rights below. Bits 6 to 19 are this crate's to assign in a later
/// release. Bits 20 to 30 are reserved: [`from_bits_truncate`](Self::from_bits_truncate) drops
/// them today, and this crate keeps them free for rights an owner may define in a later release.
/// Bit 31 is the marker described next. A word from an older or newer release therefore never
/// grants a right this release does not know.
///
/// The word keeps its top bit set as a presence marker, so it is never zero. `Option<Rights>` and
/// `Option<Capability<O>>` use the zero word for `None`, and an empty slot costs no space beyond the
/// capability, whatever the object type.
///
/// Name: ratified 2026-12-16 (UTC).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Rights(NonZeroU32);

/// The bit [`Rights`] keeps set in its word, which is no right. [`Rights::bits`] clears it.
const PRESENT: u32 = 1 << 31;

impl Rights {
    /// No rights at all.
    ///
    /// Name: ratified 2026-12-16 (UTC).
    pub const NONE: Rights = Rights::from_word(0);
    /// The right to read the object's contents.
    ///
    /// Name: ratified 2026-12-16 (UTC).
    pub const READ: Rights = Rights::from_word(1 << 0);
    /// The right to modify the object's contents.
    ///
    /// Name: ratified 2026-12-16 (UTC).
    pub const WRITE: Rights = Rights::from_word(1 << 1);

    /// The right to **pass this capability on**. Without it, you may use a thing and not lend it,
    /// which makes delegation a decision rather than an accident.
    ///
    /// Name: ratified 2026-12-16 (UTC).
    pub const GRANT: Rights = Rights::from_word(1 << 2);

    /// The right to **learn what exists**, as distinct from acting on it: to list what a
    /// container holds without reading or changing any member. An owner decides which objects
    /// consult it.
    ///
    /// Name: ratified 2026-12-16 (UTC).
    pub const ENUMERATE: Rights = Rights::from_word(1 << 3);

    /// **The right to attach something to the object.** Held on a container, it lets a new
    /// member join the container without consuming the capability. An owner decides which
    /// objects consult it.
    ///
    /// Name: ratified 2026-12-16 (UTC).
    pub const BIND: Rights = Rights::from_word(1 << 4);

    /// **The right to revoke: to withdraw what was passed on from this capability.** Distinct from
    /// [`GRANT`](Self::GRANT), so a holder may lend a thing without the power to take back what
    /// others lent from it, or the other way round. An owner decides which objects consult it.
    ///
    /// Name: ratified 2026-12-16 (UTC).
    pub const REVOKE: Rights = Rights::from_word(1 << 5);

    /// **Every defined bit.** [`from_bits_truncate`](Self::from_bits_truncate) masks against this,
    /// so a right that is missing here is silently dropped at every delegation: adding a constant
    /// above without widening this mask produces a right that cannot survive being passed on.
    ///
    /// Name: ratified 2026-12-16 (UTC).
    pub const ALL: Rights = Rights::READ
        .union(Rights::WRITE)
        .union(Rights::GRANT)
        .union(Rights::ENUMERATE)
        .union(Rights::BIND)
        .union(Rights::REVOKE);

    /// The raw bit pattern, for carrying rights across a boundary as an integer.
    /// [`from_bits_truncate`](Self::from_bits_truncate) is the inverse.
    ///
    /// The word holds only rights: bit 0 is [`READ`](Self::READ), bit 1 [`WRITE`](Self::WRITE),
    /// bit 2 [`GRANT`](Self::GRANT), bit 3 [`ENUMERATE`](Self::ENUMERATE), bit 4
    /// [`BIND`](Self::BIND) and bit 5 [`REVOKE`](Self::REVOKE). The presence marker, bit 31, is
    /// never in it, so [`ALL`](Self::ALL) is `0x3f`.
    ///
    /// Name: ratified 2026-12-16 (UTC).
    #[must_use]
    pub const fn bits(self) -> u32 {
        self.0.get() & !PRESENT
    }

    /// Rights from a word as it stands, every bit but the marker kept: the one constructor, which
    /// sets the marker. [`from_bits_truncate`](Self::from_bits_truncate) is the public way in, and it
    /// masks first.
    const fn from_word(bits: u32) -> Rights {
        match NonZeroU32::new(bits | PRESENT) {
            Some(word) => Rights(word),
            None => unreachable!(),
        }
    }

    /// Rebuild rights from a raw bit pattern, keeping only defined bits: the inverse of
    /// [`bits`](Self::bits), for rights that crossed a boundary as an integer. Undefined bits are
    /// dropped, so a caller cannot conjure a right that does not exist. The name follows the
    /// `bitflags` convention: `from_bits_truncate` drops what it does not know, where a plain
    /// `from_bits` would refuse it.
    ///
    /// Name: ratified 2026-12-16 (UTC).
    #[must_use]
    pub const fn from_bits_truncate(bits: u32) -> Rights {
        Rights::from_word(bits & Rights::ALL.bits())
    }

    /// Every right either side holds. This widens, so it builds a set of rights for the owner to
    /// hand out; passing a capability on goes through [`Capability::delegate`] instead.
    ///
    /// Name: ratified 2026-12-16 (UTC).
    #[must_use]
    pub const fn union(self, other: Rights) -> Rights {
        Rights::from_word(self.bits() | other.bits())
    }

    /// Only the rights both sides hold, named as `BTreeSet::intersection` is. The one operation on
    /// the delegation path: it can only narrow, never widen, which is the monotonicity the whole
    /// model rests on.
    ///
    /// Name: ratified 2026-12-16 (UTC).
    #[must_use]
    pub const fn intersection(self, other: Rights) -> Rights {
        Rights::from_word(self.bits() & other.bits())
    }

    /// Do I hold *at least* these rights? This is a superset test, `needed.is_subset(self)`,
    /// named for what a check asks rather than for the set relation.
    ///
    /// Name: ratified 2026-12-16 (UTC).
    #[doc(alias = "is_superset")]
    #[doc(alias = "contains")]
    #[must_use]
    pub const fn allows(self, needed: Rights) -> bool {
        self.bits() & needed.bits() == needed.bits()
    }

    /// Is `self` no more than `other`? The subset test that [`CapabilityTable::derive`] turns on,
    /// named as `BTreeSet::is_subset` is.
    ///
    /// Name: ratified 2026-12-16 (UTC).
    #[must_use]
    pub const fn is_subset(self, other: Rights) -> bool {
        self.bits() & !other.bits() == 0
    }
}

impl Default for Rights {
    /// [`Rights::NONE`], as an empty set is the default of the standard library's sets.
    fn default() -> Rights {
        Rights::NONE
    }
}

/// The six rights with their names, in bit order, for [`Debug`](core::fmt::Debug).
const NAMES: [(Rights, &str); 6] = [
    (Rights::READ, "READ"),
    (Rights::WRITE, "WRITE"),
    (Rights::GRANT, "GRANT"),
    (Rights::ENUMERATE, "ENUMERATE"),
    (Rights::BIND, "BIND"),
    (Rights::REVOKE, "REVOKE"),
];

impl core::fmt::Debug for Rights {
    /// The names of the rights held, as `bitflags` prints them: `Rights(READ | GRANT)`, and
    /// `Rights(NONE)` for no rights at all.
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("Rights(")?;
        let mut rest = self.bits();
        if rest == 0 {
            formatter.write_str("NONE")?;
        }
        let mut separator = "";
        for (right, name) in NAMES {
            if self.allows(right) {
                formatter.write_str(separator)?;
                formatter.write_str(name)?;
                separator = " | ";
                rest &= !right.bits();
            }
        }
        // No public constructor keeps an undefined bit, but the word is printed whole.
        if rest != 0 {
            write!(formatter, "{separator}{rest:#x}")?;
        }
        formatter.write_str(")")
    }
}

impl core::fmt::Binary for Rights {
    /// [`bits`](Rights::bits) in binary, as `bitflags` prints it.
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        core::fmt::Binary::fmt(&self.bits(), formatter)
    }
}

impl core::fmt::LowerHex for Rights {
    /// [`bits`](Rights::bits) in hexadecimal, as `bitflags` prints it.
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        core::fmt::LowerHex::fmt(&self.bits(), formatter)
    }
}

/// A capability: **an object, and what you may do with it.**
///
/// Name: ratified 2026-12-16 (UTC).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Capability<O> {
    object: O,
    rights: Rights,
}

impl<O> Capability<O> {
    /// **A capability to `object` carrying `rights`.** Building one is not a grant of authority by
    /// itself: authority exists only where a table holds the capability, and a table only ever
    /// narrows what it was given.
    ///
    /// ```
    /// use capability_table::{Capability, Rights};
    ///
    /// let handle = Capability::new(7u32, Rights::READ);
    /// assert_eq!(*handle.object(), 7);
    /// assert_eq!(handle.rights(), Rights::READ);
    /// ```
    ///
    /// Name: ratified 2026-12-16 (UTC).
    #[must_use]
    pub const fn new(object: O, rights: Rights) -> Self {
        Self { object, rights }
    }

    /// What this capability names.
    ///
    /// Name: ratified 2026-12-16 (UTC).
    #[must_use]
    pub const fn object(&self) -> &O {
        &self.object
    }

    /// What the holder may do with the object.
    ///
    /// Name: ratified 2026-12-16 (UTC).
    #[must_use]
    pub const fn rights(&self) -> Rights {
        self.rights
    }
}

impl<O: Clone> Capability<O> {
    /// **Pass this capability on with `rights`, or refuse.** The one delegation rule: the holder
    /// must hold [`Rights::GRANT`], and the copy may only narrow. The copy names the same object.
    /// [`CapabilityTable::derive`] applies it to a slot, so the rule has one body.
    ///
    /// ```
    /// use capability_table::{Capability, Error, Rights};
    ///
    /// let held = Capability::new(7u32, Rights::READ.union(Rights::GRANT));
    /// let copy = held.delegate(Rights::READ)?;
    /// assert_eq!(copy.rights(), Rights::READ);
    ///
    /// // The copy lacks GRANT, so it cannot be passed on again.
    /// assert_eq!(copy.delegate(Rights::READ), Err(Error::GrantRequired));
    /// // Nor can the source hand on a right it does not hold.
    /// assert_eq!(held.delegate(Rights::WRITE), Err(Error::CannotWiden));
    /// # Ok::<(), Error>(())
    /// ```
    ///
    /// # Errors
    ///
    /// - [`Error::GrantRequired`] when this capability lacks [`Rights::GRANT`], whatever `rights`
    ///   asks for.
    /// - [`Error::CannotWiden`] when `rights` holds a right this capability lacks. The copy is
    ///   refused, not clamped.
    ///
    /// Name: ratified 2026-12-16 (UTC).
    pub fn delegate(&self, rights: Rights) -> Result<Capability<O>, Error> {
        if !self.rights.allows(Rights::GRANT) {
            return Err(Error::GrantRequired);
        }
        if !rights.is_subset(self.rights) {
            return Err(Error::CannotWiden);
        }
        Ok(Capability::new(self.object.clone(), rights))
    }
}

impl<O> Capability<O> {
    /// **Mint a fresh capability to `object` with exactly this one's rights.** The call for
    /// authority made outside [`CapabilityTable::derive`], such as carving a child resource
    /// out of a parent. The Kani proof `split_never_widens_rights` covers it, so a `GRANT`-less parent
    /// cannot mint itself a `GRANT`-bearing child.
    ///
    /// Name: ratified 2026-12-16 (UTC).
    #[must_use]
    pub fn mint_child(&self, object: O) -> Capability<O> {
        Capability::new(object, self.rights)
    }
}

/// Why a capability table operation was refused.
///
/// The enum is `#[non_exhaustive]`: a later release may add a reason, so a `match` outside this
/// crate ends with a wildcard arm.
///
/// Name: ratified 2026-12-16 (UTC).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// **The slot is empty.** Note what this is *not*: it is not "permission denied." There is
    /// nothing there. The thing you tried to name does not exist, for you.
    ///
    /// A key gets it when its index is at or above the table's capacity, or when its generation
    /// is the slot's and the slot is empty. A table checks a key in that order: the index, then
    /// the generation, then whether the slot is full.
    ///
    /// Name: ratified 2026-12-16 (UTC).
    NoSuchSlot,
    /// You asked to derive a capability with rights you do not hold.
    ///
    /// Name: ratified 2026-12-16 (UTC).
    CannotWiden,
    /// **The capability may not be passed on.** Its holder lacks [`Rights::GRANT`].
    ///
    /// Name: ratified 2026-12-16 (UTC).
    GrantRequired,
    /// The table is full.
    ///
    /// Name: ratified 2026-12-16 (UTC).
    NoFreeSlot,
    /// **The slot asked for is already occupied.** Distinct from [`NoFreeSlot`](Self::NoFreeSlot),
    /// which says the whole table is full.
    ///
    /// Name: ratified 2026-12-16 (UTC).
    SlotOccupied,
    /// **The key's generation is not its slot's.** Usually the slot has been emptied since the
    /// key was made, and it may be empty or hold something else now; either way the key no longer
    /// reaches it. A key this table never made, with a generation the slot has not reached, gets
    /// it too. The generation is checked before the slot's contents, so a stale key to a slot that
    /// is now empty gets this error, not [`NoSuchSlot`](Self::NoSuchSlot).
    ///
    /// Name: ratified 2026-12-16 (UTC).
    StaleKey,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Error::NoSuchSlot => "the slot is empty or out of range",
            Error::CannotWiden => "the rights asked for are not all held",
            Error::GrantRequired => "the capability may not be passed on",
            Error::NoFreeSlot => "the table is full",
            Error::SlotOccupied => "the slot is already occupied",
            Error::StaleKey => "the key's generation is not its slot's",
        })
    }
}

impl core::error::Error for Error {}

/// **The name of one slot of a [`CapabilityTable`], at one generation.** Every method that takes
/// a slot takes a key, and every method that fills a slot hands one back.
///
/// The low 16 bits are the slot's index and the high 48 bits are the slot's generation counter
/// when the key was made. Each removal advances the counter, so a key outlives its capability
/// only as a refusal: the table answers [`Error::StaleKey`] to it, even after the slot is filled
/// again. A slot whose counter has reached its last value, 2^48 - 1, is retired by its next
/// removal and never filled again, so no key comes back round to match. A slot reused once every
/// microsecond retires after about nine years. A slot named by [`CapabilityTable::insert_at`] for the first time has generation zero,
/// so a fixed slot's first key is the index itself.
///
/// ```
/// use capability_table::{Capability, CapabilityTable, Error, Key, Rights};
///
/// let mut table: CapabilityTable<u32, 8> = CapabilityTable::new();
/// let first = table.insert_at(3, Capability::new(7, Rights::READ))?;
/// assert_eq!(first, Key::from_bits(3));
///
/// table.remove(first)?;
/// let second = table.insert_at(3, Capability::new(8, Rights::ALL))?;
/// assert_ne!(first, second);
/// assert_eq!(table.get(first), Err(Error::StaleKey));
/// assert_eq!(*table.get(second)?.object(), 8);
/// # Ok::<(), Error>(())
/// ```
///
/// Name: ratified 2026-12-16 (UTC).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Key(u64);

/// The bits of a [`Key`] that hold the slot index; the generation sits above them.
const INDEX_BITS: u32 = 16;

/// The mask of the index bits of a [`Key`].
const INDEX_MASK: u64 = (1 << INDEX_BITS) - 1;

/// **The last generation a slot has**, 2^48 - 1, the most that fit above the index bits. The
/// removal of a capability at this generation retires the slot instead of freeing it.
const MAXIMUM_GENERATION: u64 = u64::MAX >> INDEX_BITS;

impl Key {
    /// The key of slot `index` at `generation`.
    const fn new(index: usize, generation: u64) -> Key {
        Key((generation << INDEX_BITS) | index as u64)
    }

    /// **A key from its raw word**, for a key that crossed a boundary as an integer. Every word is
    /// a key: the table, not this constructor, decides whether it names anything. The inverse of
    /// [`bits`](Self::bits).
    ///
    /// Name: ratified 2026-12-16 (UTC).
    #[must_use]
    pub const fn from_bits(bits: u64) -> Key {
        Key(bits)
    }

    /// The raw word, for carrying a key across a boundary as an integer.
    ///
    /// Name: ratified 2026-12-16 (UTC).
    #[must_use]
    pub const fn bits(self) -> u64 {
        self.0
    }

    /// The slot this key names.
    const fn index(self) -> usize {
        // The index is the low 16 bits, which fit every `usize` this crate builds for.
        (self.0 & INDEX_MASK) as usize
    }

    /// The generation this key was made at.
    const fn generation(self) -> u64 {
        self.0 >> INDEX_BITS
    }
}

impl core::fmt::Debug for Key {
    /// The two halves: `Key { index: 3, generation: 1 }`.
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("Key")
            .field("index", &self.index())
            .field("generation", &self.generation())
            .finish()
    }
}

/// **The most slots a [`CapabilityTable`] may have**, whatever its storage.
///
/// 256, set from the most slots one table has been measured to hold, 39, with generous headroom:
/// six and a half times that peak and four times the 64 slots a table was limited to before. The
/// free-slot set is four 64-bit words at this bound, 32 bytes in every table, and a search for a
/// free slot reads at most those four. A 256-slot table of 32-byte capabilities is 10,312 bytes:
/// 8,192 of capabilities, 2,048 of the 8-byte generation counters, and 72 of free-slot words,
/// retired-slot words and counts.
///
/// It may only grow. A table that was legal stays legal when it grows, and a lower bound would
/// refuse a table some owner already builds. Growing it widens the free-slot set of every table by
/// one word per 64 slots.
///
/// Name: ratified 2026-12-16 (UTC).
pub const MAXIMUM_SLOTS: usize = 256;

/// The words of the free-slot set: one bit per slot, up to [`MAXIMUM_SLOTS`].
const FREE_WORDS: usize = MAXIMUM_SLOTS / WORD_BITS;

/// The slots one free-slot word covers.
const WORD_BITS: usize = u64::BITS as usize;

// The bound fills its words exactly, and the counts that hold a slot number fit their `u16`.
const _: () = assert!(MAXIMUM_SLOTS % WORD_BITS == 0);
const _: () = assert!(MAXIMUM_SLOTS <= u16::MAX as usize);
// Every slot index fits the index bits of a key, and the generation takes the rest of the word.
const _: () = assert!(MAXIMUM_SLOTS - 1 <= INDEX_MASK as usize);
const _: () = assert!(MAXIMUM_GENERATION == (1 << 48) - 1);

pub use storage::CapabilityTable;

/// **The only code that can touch a slot**, and that is the mechanism rather than a convention.
///
/// The free-slot set, the size, the occupancy count and the high-water mark are private to this
/// module, which changes a slot only through [`fill`](CapabilityTable::fill) and
/// [`empty`](CapabilityTable::empty). Every other mutator is written in terms of those two, so it
/// cannot forget the bookkeeping. The harnesses `the_free_mask_is_the_empty_slots` and
/// `the_count_is_the_slots` check the two doors against the array.
mod storage {
    use super::{Capability, Error, FREE_WORDS, Key, MAXIMUM_GENERATION, MAXIMUM_SLOTS, WORD_BITS};

    /// A capability table: a flat array of capabilities, each slot an object and its rights,
    /// rather than a tree of table objects.
    ///
    /// `N` is the storage, the most slots this type can hold. The table's size is chosen when it is
    /// made, at most `N`, and never changes: [`new`](Self::new) takes all `N`, and
    /// [`with_capacity`](Self::with_capacity) fewer. A slot at or above the size is always empty, so a
    /// lookup needs no check beyond the array's own.
    ///
    /// Name: ratified 2026-12-16 (UTC).
    pub struct CapabilityTable<O, const N: usize> {
        slots: [Option<Capability<O>>; N],
        /// **Bit `i % 64` of word `i / 64` set means slot `i` is empty**, so `insert`'s first free
        /// slot is one `trailing_zeros` in the first word that is not zero. Bits at and above the
        /// size stay clear, so a full table is all zero words.
        free: [u64; FREE_WORDS],
        /// **Each slot's generation counter**, advanced by every removal, so a key made before the
        /// removal no longer matches. Starts at zero.
        generations: [u64; N],
        /// **Bit set means the slot is retired**: its counter has passed its last value, so it
        /// is never filled again and no key can come back round to match. Neither free nor
        /// occupied, and only ever set below the size.
        retired: [u64; FREE_WORDS],
        /// How many slots the table has: every slot below it may be filled, and none at or above.
        /// Set when the table is made, and never changed after.
        size_slots: u16,
        /// How many of the slots are occupied right now. Maintained by the two doors rather than
        /// counted on demand, because the thing that wants it is a high-water mark and a mark
        /// sampled at a convenient moment is not one.
        used: u16,
        /// The largest `used` this table has ever held. **Never decreases**, which is the whole
        /// point: the number a program reports is what it *reached*, not what it happens to be
        /// holding when somebody looks. [`peak_occupied_slots`](Self::peak_occupied_slots) answers it.
        peak: u16,
    }

    /// The free-slot word `word` of a table of `size` slots with every slot empty: the bits of
    /// the slots from `word * 64` up to `size`.
    pub(super) const fn all_free_word(size: usize, word: usize) -> u64 {
        let low = word * WORD_BITS;
        if size <= low {
            0
        } else if size - low >= WORD_BITS {
            u64::MAX
        } else {
            (1u64 << (size - low)) - 1
        }
    }

    impl<O, const N: usize> CapabilityTable<O, N> {
        /// The free-slot words a table of this storage reads: enough for `N` slots, which
        /// [`with_capacity`](Self::with_capacity) bounds by [`MAXIMUM_SLOTS`].
        pub(super) const WORDS: usize = N.div_ceil(WORD_BITS);

        /// **A new table holds nothing**: its holder can name nothing until somebody hands it
        /// something. The table has all `N` slots.
        ///
        /// Name: ratified 2026-12-16 (UTC).
        #[must_use]
        pub const fn new() -> Self {
            Self::sized(N)
        }

        /// **An empty table of `capacity` slots**, or `None` when `capacity` is more than the
        /// storage `N` holds. The capacity never changes after: a slot a holder was told it may
        /// fill stays one it may fill. Unlike `Vec::with_capacity`, the number is a limit, not a
        /// hint: the table never grows past it.
        ///
        /// Storage `N` above [`MAXIMUM_SLOTS`] is no `None`: a table of that type does not compile,
        /// whether it is made with this or with [`new`](Self::new). The error names the private
        /// constructor both of them call.
        ///
        /// ```
        /// use capability_table::CapabilityTable;
        ///
        /// let table = CapabilityTable::<u32, 64>::with_capacity(16).unwrap();
        /// assert_eq!(table.capacity(), 16);
        /// assert!(CapabilityTable::<u32, 64>::with_capacity(65).is_none());
        /// ```
        ///
        /// Name: ratified 2026-12-16 (UTC).
        #[must_use]
        pub const fn with_capacity(capacity: usize) -> Option<Self> {
            if capacity > N {
                return None;
            }
            Some(Self::sized(capacity))
        }

        /// The table of `capacity` slots, at most `N`, built without a destructor in sight so
        /// that `const fn` can return it whatever the object type.
        const fn sized(capacity: usize) -> Self {
            // The compile-time wall `MAXIMUM_SLOTS` describes, evaluated for each `N` that is
            // instantiated: the one constructor refuses storage the free-slot set cannot cover.
            const {
                assert!(
                    N <= MAXIMUM_SLOTS,
                    "a capability table has at most MAXIMUM_SLOTS slots"
                );
            }
            // One entry per word, written out: a `const fn` has no `for`, and a hand-advanced
            // counter is a loop nothing bounds. The array's type is `[u64; FREE_WORDS]`, so a
            // bound that changes the word count fails to compile here until the list follows.
            let free = [
                all_free_word(capacity, 0),
                all_free_word(capacity, 1),
                all_free_word(capacity, 2),
                all_free_word(capacity, 3),
            ];
            CapabilityTable {
                slots: [const { None }; N],
                free,
                generations: [0; N],
                retired: [0; FREE_WORDS],
                // At most `N`, which the assertion bounds by `MAXIMUM_SLOTS`, which fits a `u16`.
                size_slots: capacity as u16,
                used: 0,
                peak: 0,
            }
        }

        /// How many slots the table has, set when it was made. [`capacity`] is the public door.
        ///
        /// [`capacity`]: super::CapabilityTable::capacity
        pub(super) const fn size(&self) -> usize {
            self.size_slots as usize
        }

        /// The capability in `slot`, or `None` for an empty or out-of-range one. A slot at or above
        /// the size is empty, which every caller of [`fill`](Self::fill) keeps true, so the array's
        /// bound is the only check.
        pub(super) fn slot(&self, slot: usize) -> Option<&Capability<O>> {
            self.slots.get(slot)?.as_ref()
        }

        /// The lowest-numbered empty slot, or `None` when the table is full. One count of trailing
        /// zeros in the first free-slot word that is not zero.
        pub(super) fn first_free(&self) -> Option<usize> {
            self.first_free_from(0)
        }

        /// The lowest empty slot at or above `floor`, or `None` when there is none.
        pub(super) fn first_free_from(&self, floor: usize) -> Option<usize> {
            let first = floor / WORD_BITS;
            (first..Self::WORDS).find_map(|word| {
                // The first word drops the slots below the floor; the words after it count whole.
                let bits = if word == first {
                    self.free[word] & (u64::MAX << (floor % WORD_BITS))
                } else {
                    self.free[word]
                };
                (bits != 0).then(|| word * WORD_BITS + bits.trailing_zeros() as usize)
            })
        }

        /// The free-slot set itself, for the proofs and the tests that check it against the array.
        #[cfg_attr(not(any(test, kani)), allow(dead_code))]
        pub(super) fn free_mask(&self) -> [u64; FREE_WORDS] {
            self.free
        }

        /// The occupied slots of word `word`, as a mask: the slots neither free nor retired,
        /// restricted to the slots below the size (inverting `free` alone would set the bits above
        /// it).
        /// [`remove_matching`](super::CapabilityTable::remove_matching) walks these so a sweep
        /// costs a table's occupancy, not its capacity.
        pub(super) fn occupied_word(&self, word: usize) -> u64 {
            // Not free and not retired, each complemented on its own: the two sets never share a
            // bit, so `!(free | retired)` would equal `!(free ^ retired)` and hide a mutant.
            !self.free[word] & !self.retired[word] & all_free_word(self.size_slots as usize, word)
        }

        /// Whether every slot is empty: one compare, because the count already knows.
        pub(super) fn all_free(&self) -> bool {
            self.used == 0
        }

        /// The key that names slot `slot`, below the size, at its current generation.
        pub(super) fn key(&self, slot: usize) -> Key {
            Key::new(slot, self.generations[slot])
        }

        /// **The slot `key` names, or why it names none.** An index at or above the size is
        /// [`Error::NoSuchSlot`]; a generation other than the slot's is [`Error::StaleKey`]. The
        /// slot itself may still be empty, which the caller reads from [`slot`](Self::slot).
        pub(super) fn resolve(&self, key: Key) -> Result<usize, Error> {
            let slot = key.index();
            if slot >= self.size() {
                return Err(Error::NoSuchSlot);
            }
            if self.generations[slot] != key.generation() {
                return Err(Error::StaleKey);
            }
            Ok(slot)
        }

        /// Whether `slot`, below the size, is retired and so may never be filled again.
        pub(super) fn is_retired(&self, slot: usize) -> bool {
            self.retired[slot / WORD_BITS] & (1u64 << (slot % WORD_BITS)) != 0
        }

        /// The retired-slot set itself, for the proofs and the tests.
        #[cfg_attr(not(any(test, kani)), allow(dead_code))]
        pub(super) fn retired_mask(&self) -> [u64; FREE_WORDS] {
            self.retired
        }

        /// Set the counter of the empty `slot`, for the proofs and the tests: a state that real
        /// use reaches only after `generation` removals of that slot.
        #[cfg(any(test, kani))]
        pub(super) fn set_generation(&mut self, slot: usize, generation: u64) {
            assert!(self.slot(slot).is_none() && !self.is_retired(slot));
            assert!(generation <= MAXIMUM_GENERATION);
            self.generations[slot] = generation;
        }

        /// **Door one: put `capability` in the empty `slot`**, which is below the size. Every
        /// caller found the slot in the free-slot set or checked it, so no slot is overwritten and
        /// none at or above the size is filled. Clears the slot's free bit, counts the growth and
        /// raises the high-water mark.
        pub(super) fn fill(&mut self, slot: usize, capability: Capability<O>) {
            self.slots[slot] = Some(capability);
            self.free[slot / WORD_BITS] &= !(1u64 << (slot % WORD_BITS));
            // Wrapping, because the wrap cannot happen and this is on every insert (release
            // builds check overflow). `used` counts occupied slots
            // (`the_count_is_the_slots` proves it), this slot was empty, so the result is at most
            // the size, which `MAXIMUM_SLOTS` bounds below `u16::MAX`.
            self.used = self.used.wrapping_add(1);
            if self.used > self.peak {
                self.peak = self.used;
            }
        }

        /// **Door two: take whatever is in `slot`**, leaving it empty. `None` if `slot` is out of
        /// range or already empty, and then nothing changes. Advances the slot's generation, so
        /// every key made before stops matching, sets the slot's free bit and counts the loss.
        /// When the counter passes its last value, 2^48 - 1, the slot is retired instead of freed: a
        /// key from its first generation would otherwise match once the counter came round.
        /// `peak` is untouched: a mark that fell when the table drained would report what a
        /// program holds, not what it reached.
        pub(super) fn empty(&mut self, slot: usize) -> Option<Capability<O>> {
            let capability = self.slots.get_mut(slot)?.take()?;
            let generation = self.generations[slot].wrapping_add(1);
            self.generations[slot] = generation;
            let bit = 1u64 << (slot % WORD_BITS);
            if generation > MAXIMUM_GENERATION {
                self.retired[slot / WORD_BITS] |= bit;
            } else {
                self.free[slot / WORD_BITS] |= bit;
            }
            self.used -= 1;
            Some(capability)
        }

        /// How many slots are occupied right now, as `len` counts the elements of a std collection.
        ///
        /// Name: ratified 2026-12-16 (UTC).
        #[must_use]
        pub fn len(&self) -> usize {
            self.used as usize
        }

        /// **The most slots this table has ever had occupied at once.** It never falls: removing a
        /// capability lowers [`len`](Self::len) and leaves this alone, so it answers how close the
        /// table has come to its capacity.
        ///
        /// ```
        /// use capability_table::{Capability, CapabilityTable, Rights};
        ///
        /// let mut table: CapabilityTable<u32, 16> = CapabilityTable::new();
        /// let key = table.insert(Capability::new(7, Rights::READ)).unwrap();
        /// table.remove(key).unwrap();
        /// assert_eq!((table.len(), table.peak_occupied_slots()), (0, 1));
        /// ```
        ///
        /// Name: ratified 2026-12-16 (UTC).
        #[doc(alias = "highest_len")]
        #[must_use]
        pub fn peak_occupied_slots(&self) -> usize {
            self.peak as usize
        }
    }
}

impl<O, const N: usize> Default for CapabilityTable<O, N> {
    fn default() -> Self {
        Self::new()
    }
}

/// The set bits of `word`, lowest first, each once. The walk takes exactly as many steps as the
/// word has set bits, counted before it starts, so it ends whatever the body does to the word.
fn set_bits(mut word: u64) -> impl Iterator<Item = usize> {
    (0..word.count_ones()).map(move |_| {
        let bit = word.trailing_zeros() as usize;
        word &= word - 1; // clear the lowest set bit; each slot visited once
        bit
    })
}

impl<O, const N: usize> CapabilityTable<O, N> {
    /// How many slots the table has, occupied or not: chosen when it was made, by
    /// [`new`](Self::new) or [`with_capacity`](Self::with_capacity), and never changed.
    /// [`len`](Self::len) counts the occupied ones.
    ///
    /// Name: ratified 2026-12-16 (UTC).
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.size()
    }

    /// Whether every slot is currently empty.
    ///
    /// Name: ratified 2026-12-16 (UTC).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.all_free()
    }

    /// Look up a key. **The entire security mechanism, and it is a bounds check and a compare.**
    ///
    /// # Errors
    ///
    /// The checks run in this order, and the first that fails answers:
    ///
    /// - [`Error::NoSuchSlot`] when the key's index is at or above the capacity.
    /// - [`Error::StaleKey`] when the key's generation is not the slot's: the slot has been
    ///   emptied since the key was made, or this table never made the key.
    /// - [`Error::NoSuchSlot`] when the slot is empty.
    ///
    /// Name: ratified 2026-12-16 (UTC).
    pub fn get(&self, key: Key) -> Result<&Capability<O>, Error> {
        let slot = self.resolve(key)?;
        self.slot(slot).ok_or(Error::NoSuchSlot)
    }

    /// Whether `key` reaches a capability now, exactly when [`get`](Self::get) would lend one. A
    /// stale key, an out-of-range key and a key to an empty slot all answer `false`.
    ///
    /// ```
    /// use capability_table::{Capability, CapabilityTable, Rights};
    ///
    /// let mut table: CapabilityTable<u8, 4> = CapabilityTable::new();
    /// let key = table.insert(Capability::new(7, Rights::ALL)).unwrap();
    /// assert!(table.contains_key(key));
    /// table.remove(key).unwrap();
    /// assert!(!table.contains_key(key));
    /// ```
    ///
    /// Name: ratified 2026-12-16 (UTC).
    #[must_use]
    pub fn contains_key(&self, key: Key) -> bool {
        self.get(key).is_ok()
    }

    /// Put a capability in the first free slot. An owner may call it for every short-lived
    /// capability it hands out, which is why it is one `trailing_zeros` per word and not a scan of
    /// the slots.
    ///
    /// # Errors
    ///
    /// [`Error::NoFreeSlot`] when every slot is occupied or retired. The capability is dropped.
    ///
    /// Name: ratified 2026-12-16 (UTC).
    pub fn insert(&mut self, capability: Capability<O>) -> Result<Key, Error> {
        let slot = self.first_free().ok_or(Error::NoFreeSlot)?;
        self.fill(slot, capability);
        Ok(self.key(slot))
    }

    /// Put a capability in the **first free slot at or above `floor`**. [`insert`](Self::insert) is
    /// `floor` 0. A program's low slots can be fixed by number, with an empty one meaning "not
    /// granted", so what the program makes for itself must land above them.
    ///
    /// # Errors
    ///
    /// [`Error::NoFreeSlot`] when no slot at or above `floor` is free, including when `floor` is at
    /// or above the capacity.
    ///
    /// Name: ratified 2026-12-16 (UTC).
    pub fn insert_at_or_above(
        &mut self,
        floor: u64,
        capability: Capability<O>,
    ) -> Result<Key, Error> {
        let floor = usize::try_from(floor).unwrap_or(usize::MAX);
        let slot = self.first_free_from(floor).ok_or(Error::NoFreeSlot)?;
        self.fill(slot, capability);
        Ok(self.key(slot))
    }

    /// Put a capability in a **specific free slot**, refusing an occupied or out-of-range one.
    ///
    /// The targeted counterpart of [`insert`](Self::insert). An owner uses it to place a
    /// capability in a slot fixed by agreement rather than wherever first-free would fall, and
    /// refusing an occupied slot keeps that agreement honest: two things must never share the
    /// slot a holder reads by number.
    ///
    /// `slot` is an index, not a key: the owner chose it, and the key handed back names it at its
    /// current generation, zero on first use.
    ///
    /// # Errors
    ///
    /// - [`Error::NoSuchSlot`] when `slot` is at or above the capacity, or the slot is retired and
    ///   will never hold anything again.
    /// - [`Error::SlotOccupied`] when the slot holds a capability.
    ///
    /// Name: ratified 2026-12-16 (UTC).
    pub fn insert_at(&mut self, slot: u64, capability: Capability<O>) -> Result<Key, Error> {
        if slot >= self.size() as u64 {
            return Err(Error::NoSuchSlot);
        }
        let slot = slot as usize;
        if self.slot(slot).is_some() {
            return Err(Error::SlotOccupied);
        }
        if self.is_retired(slot) {
            return Err(Error::NoSuchSlot);
        }
        self.fill(slot, capability);
        Ok(self.key(slot))
    }

    /// **A copy of the capability `from` names, with rights that are no greater**, for the
    /// caller to file.
    ///
    /// The way authority is passed on: [`get`](Self::get), then [`Capability::delegate`]. A
    /// request for rights the source does not hold is refused rather than clamped, because an
    /// owner that quietly grants less than was asked for is one nobody can reason about.
    ///
    /// The copy is returned rather than filed because it usually lands somewhere else: another
    /// table, or a message waiting for its receiver. An owner that must read the source and file
    /// the copy with nothing between them calls this under the hold that files it, then
    /// [`insert`](Self::insert) or [`insert_at`](Self::insert_at) on the table that receives it.
    ///
    /// # Errors
    ///
    /// - [`Error::NoSuchSlot`] and [`Error::StaleKey`] as [`get`](Self::get) answers them.
    /// - [`Error::GrantRequired`] and [`Error::CannotWiden`] as [`Capability::delegate`] answers
    ///   them.
    ///
    /// Name: ratified 2026-12-16 (UTC).
    pub fn derive(&self, from: Key, rights: Rights) -> Result<Capability<O>, Error>
    where
        O: Clone,
    {
        self.get(from)?.delegate(rights)
    }

    /// **Take a capability out of the table and hand it back.** The object may still exist; the
    /// table simply can no longer name it. The caller may drop the capability or file it
    /// elsewhere, as `Vec::remove` and `HashMap::remove` hand back what they took.
    ///
    /// ```
    /// use capability_table::{Capability, CapabilityTable, Error, Rights};
    ///
    /// let mut table: CapabilityTable<u32, 8> = CapabilityTable::new();
    /// let key = table.insert(Capability::new(7, Rights::READ))?;
    /// assert_eq!(table.remove(key)?, Capability::new(7, Rights::READ));
    /// assert_eq!(table.remove(key), Err(Error::StaleKey));
    /// # Ok::<(), Error>(())
    /// ```
    ///
    /// The removal advances the slot's generation, so `key` and every copy of it are refused from
    /// now on with [`Error::StaleKey`], even once the slot holds something else.
    ///
    /// # Errors
    ///
    /// [`Error::NoSuchSlot`] and [`Error::StaleKey`] as [`get`](Self::get) answers them. Nothing
    /// changes.
    ///
    /// Name: ratified 2026-12-16 (UTC).
    #[doc(alias = "delete")]
    pub fn remove(&mut self, key: Key) -> Result<Capability<O>, Error> {
        let slot = self.resolve(key)?;
        self.empty(slot).ok_or(Error::NoSuchSlot)
    }

    /// **The occupied slots, lowest first, as `(key, capability)`**: a read-only walk that costs a
    /// table's occupancy and not its capacity, because it follows the occupied masks as
    /// [`remove_matching`](Self::remove_matching) does. `for (key, capability) in &table` walks
    /// the same way.
    ///
    /// Name: ratified 2026-12-16 (UTC).
    #[must_use]
    pub fn iter(&self) -> Iter<'_, O, N> {
        Iter {
            table: self,
            words: 0..Self::WORDS,
            word: 0,
            occupied: 0,
            left: 0..0,
        }
    }

    /// The keys of the occupied slots, lowest first, in the order [`iter`](Self::iter) walks
    /// them.
    ///
    /// Name: ratified 2026-12-16 (UTC).
    #[must_use]
    pub fn keys(&self) -> Keys<'_, O, N> {
        Keys { inner: self.iter() }
    }

    /// The capabilities of the occupied slots, lowest first, in the order [`iter`](Self::iter)
    /// walks them.
    ///
    /// Name: ratified 2026-12-16 (UTC).
    #[must_use]
    pub fn values(&self) -> Values<'_, O, N> {
        Values { inner: self.iter() }
    }

    /// Empty every occupied slot whose object satisfies `matches`, in place, and answer how many
    /// it emptied: the revocation sweep's primitive, behaviorally a `get`-then-`remove` per slot.
    /// It reads each slot once and walks the occupied masks, not `0..N`, because a sweep may visit
    /// many tables for every object it revokes and should cost what a table holds, not its
    /// capacity. The count lets a sweep tell a revocation that reached nothing from one that did.
    ///
    /// Name: ratified 2026-12-16 (UTC).
    #[doc(alias = "delete_matching")]
    pub fn remove_matching(&mut self, mut matches: impl FnMut(&O) -> bool) -> usize {
        let mut emptied = 0;
        for word in 0..Self::WORDS {
            for bit in set_bits(self.occupied_word(word)) {
                let slot = word * u64::BITS as usize + bit;
                if matches!(self.slot(slot), Some(c) if matches(&c.object)) {
                    self.empty(slot);
                    emptied += 1;
                }
            }
        }
        emptied
    }

    /// **Empty every slot, as [`remove`](Self::remove) would empty each one.** Every key the table
    /// handed out is refused from then on with [`Error::StaleKey`], even once its slot holds
    /// something new. A slot whose counter ran out is retired, as `remove` retires it.
    /// [`capacity`](Self::capacity) is unchanged, and so is [`peak_occupied_slots`](Self::peak_occupied_slots),
    /// because it never falls. It costs the table's occupancy, not its capacity, like
    /// [`remove_matching`](Self::remove_matching). Unlike making a new table, it keeps every
    /// slot's generation, which is what keeps old keys refused.
    ///
    /// ```
    /// use capability_table::{Capability, CapabilityTable, Error, Rights};
    ///
    /// let mut table: CapabilityTable<u8, 4> = CapabilityTable::new();
    /// let first = table.insert(Capability::new(1, Rights::ALL)).unwrap();
    /// table.insert(Capability::new(2, Rights::ALL)).unwrap();
    /// table.clear();
    /// assert!(table.is_empty());
    /// assert_eq!(table.get(first).err(), Some(Error::StaleKey));
    /// assert_eq!(table.peak_occupied_slots(), 2);
    /// ```
    ///
    /// Name: ratified 2026-12-16 (UTC).
    #[doc(alias = "remove_all")]
    pub fn clear(&mut self) {
        self.remove_matching(|_| true);
    }
}

/// **The walk over a table's occupied slots**, lowest first, as `(key, capability)`. Made by
/// [`CapabilityTable::iter`], and by a `for` loop over `&table`.
///
/// It reads each occupied slot once and skips a word of 64 empty slots with one compare.
///
/// Name: ratified 2026-12-16 (UTC).
pub struct Iter<'a, O, const N: usize> {
    table: &'a CapabilityTable<O, N>,
    /// The free-slot words not yet entered.
    words: core::ops::Range<usize>,
    /// The free-slot word the walk is in.
    word: usize,
    /// The occupied slots of that word not yet visited.
    occupied: u64,
    /// How many of them are left, counted when the walk entered the word.
    left: core::ops::Range<u32>,
}

impl<'a, O, const N: usize> Iterator for Iter<'a, O, N> {
    type Item = (Key, &'a Capability<O>);

    fn next(&mut self) -> Option<Self::Item> {
        // Both ranges are counted, not computed, so the walk ends whatever the words hold.
        let slot = loop {
            if self.left.next().is_some() {
                let bit = self.occupied.trailing_zeros() as usize;
                self.occupied &= self.occupied - 1; // clear the lowest set bit
                break self.word * WORD_BITS + bit;
            }
            self.word = self.words.next()?;
            self.occupied = self.table.occupied_word(self.word);
            self.left = 0..self.occupied.count_ones();
        };
        // An occupied bit means a filled slot, which `the_free_mask_is_the_empty_slots` proves.
        let capability = self.table.slot(slot)?;
        Some((self.table.key(slot), capability))
    }
}

impl<O, const N: usize> core::iter::FusedIterator for Iter<'_, O, N> {}

// By hand: a derive would ask `O: Clone`, and a walk copies only its place, never an object.
impl<O, const N: usize> Clone for Iter<'_, O, N> {
    fn clone(&self) -> Self {
        Self {
            table: self.table,
            words: self.words.clone(),
            word: self.word,
            occupied: self.occupied,
            left: self.left.clone(),
        }
    }
}

impl<O: core::fmt::Debug, const N: usize> core::fmt::Debug for Iter<'_, O, N> {
    /// The entries the walk has not reached yet, as a list of `(key, capability)`, lowest slot
    /// first. Printing does not advance the walk.
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.debug_list().entries(self.clone()).finish()
    }
}

/// **The keys of a table's occupied slots**, lowest first. Made by [`CapabilityTable::keys`].
///
/// Name: ratified 2026-12-16 (UTC).
pub struct Keys<'a, O, const N: usize> {
    inner: Iter<'a, O, N>,
}

impl<O, const N: usize> Iterator for Keys<'_, O, N> {
    type Item = Key;

    fn next(&mut self) -> Option<Key> {
        self.inner.next().map(|(key, _)| key)
    }
}

impl<O, const N: usize> core::iter::FusedIterator for Keys<'_, O, N> {}

// By hand: a derive would ask `O: Clone`, and a walk copies only its place, never an object.
impl<O, const N: usize> Clone for Keys<'_, O, N> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
        }
    }
}

impl<O, const N: usize> core::fmt::Debug for Keys<'_, O, N> {
    /// The keys the walk has not reached yet, as a list, lowest slot first. Printing does not
    /// advance the walk.
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.debug_list().entries(self.clone()).finish()
    }
}

/// **The capabilities of a table's occupied slots**, lowest first. Made by
/// [`CapabilityTable::values`].
///
/// Name: ratified 2026-12-16 (UTC).
pub struct Values<'a, O, const N: usize> {
    inner: Iter<'a, O, N>,
}

impl<'a, O, const N: usize> Iterator for Values<'a, O, N> {
    type Item = &'a Capability<O>;

    fn next(&mut self) -> Option<&'a Capability<O>> {
        self.inner.next().map(|(_, capability)| capability)
    }
}

impl<O, const N: usize> core::iter::FusedIterator for Values<'_, O, N> {}

// By hand: a derive would ask `O: Clone`, and a walk copies only its place, never an object.
impl<O, const N: usize> Clone for Values<'_, O, N> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
        }
    }
}

impl<O: core::fmt::Debug, const N: usize> core::fmt::Debug for Values<'_, O, N> {
    /// The capabilities the walk has not reached yet, as a list, lowest slot first. Printing
    /// does not advance the walk.
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.debug_list().entries(self.clone()).finish()
    }
}

impl<'a, O, const N: usize> IntoIterator for &'a CapabilityTable<O, N> {
    type Item = (Key, &'a Capability<O>);
    type IntoIter = Iter<'a, O, N>;

    fn into_iter(self) -> Iter<'a, O, N> {
        self.iter()
    }
}

impl<O: core::fmt::Debug, const N: usize> core::fmt::Debug for CapabilityTable<O, N> {
    /// The occupied slots as a map from key to capability, lowest slot first.
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.debug_map().entries(self.iter()).finish()
    }
}

/// Machine-checked proofs of the capability model.
///
/// Each harness proves its property for every input, symbolically: `derive_never_widens_rights`
/// covers all 2^31 source and requested rights words (every bit but the marker) at once. Behind `#[cfg(kani)]`, so only `cargo
/// kani` builds it.
#[cfg(kani)]
mod verification {
    use super::*;

    /// Falsification: replayable `falsifications/verification.subset_is_reflexive.patch`
    /// Every capability is a subset of itself: the reflexive base case of the derivation order.
    #[kani::proof]
    fn subset_is_reflexive() {
        let a = Rights::from_word(kani::any());
        assert!(a.is_subset(a));
    }

    /// Falsification: replayable `falsifications/verification.subset_is_transitive.patch`
    /// **Rights cannot be laundered through a chain.** If B is derived from A and C from B, then C
    /// is no more than A. This is why a *flat* subset check suffices and we never need to walk a
    /// derivation tree to bound a capability: subset is transitive, so the chain can only narrow.
    #[kani::proof]
    fn subset_is_transitive() {
        let (a, b, c) = (
            Rights::from_word(kani::any()),
            Rights::from_word(kani::any()),
            Rights::from_word(kani::any()),
        );
        kani::assume(a.is_subset(b));
        kani::assume(b.is_subset(c));
        assert!(a.is_subset(c));
    }

    /// Falsification: replayable
    /// `falsifications/verification.from_bits_truncate_cannot_forge_a_right.patch`
    /// **An untrusted caller cannot forge a right.** `from_bits_truncate` takes a word the caller
    /// chose (any u32) and the result holds only defined rights, for every possible input.
    #[kani::proof]
    fn from_bits_truncate_cannot_forge_a_right() {
        let raw: u32 = kani::any();
        assert!(Rights::from_bits_truncate(raw).is_subset(Rights::ALL));
    }

    /// Falsification: replayable `falsifications/verification.subset_matches_allows.patch`
    /// The two ways of asking the question agree: "a is no more than b" is exactly "b holds at
    /// least a". Proving them equivalent means a bug in one would show up against the other.
    #[kani::proof]
    fn subset_matches_allows() {
        let (a, b) = (
            Rights::from_word(kani::any()),
            Rights::from_word(kani::any()),
        );
        assert_eq!(a.is_subset(b), b.allows(a));
    }

    /// The storage of every table a harness builds: 67 slots, so a table may cross from the first
    /// free-slot word into the second, at slot 64.
    const PROOF_STORAGE: usize = 67;

    /// The slots whose state is arbitrary in [`any_capability_table`]. Three is enough to exhibit
    /// "the slot in question, a different slot, and an empty one" in every combination.
    const WINDOW: usize = 3;

    /// Where [`any_capability_table`]'s window may start: at slot 0, or across the boundary
    /// between the first two free-slot words (slots 62, 63 and 64).
    const WINDOW_AT_THE_WORD_BOUNDARY: usize = 62;

    /// A table of `size` slots in an arbitrary state of its window: the window starts at slot 0 or
    /// at slot 62, every slot in it below `size` has a symbolic generation and is independently
    /// empty, holds a capability with symbolic object and rights, or (at the last generation) is
    /// retired, and every other slot is empty at generation zero. With the window at 0 and `size`
    /// at most three, that is every state of every table of up to three slots, the old proofs'
    /// whole domain; with it at 62, the same freedom where one free-slot word ends and the next
    /// begins, so a floor at 62 or 63 searches across the boundary. `size` is the caller's, and
    /// each harness states its bound on it as an assumption.
    fn any_capability_table(size: usize) -> CapabilityTable<u8, PROOF_STORAGE> {
        let start: usize = kani::any();
        kani::assume(start == 0 || start == WINDOW_AT_THE_WORD_BOUNDARY);
        let mut cs = CapabilityTable::<u8, PROOF_STORAGE>::with_capacity(size)
            .expect("each harness assumes a size the storage holds");
        for offset in 0..WINDOW {
            let slot = start + offset;
            if slot >= size {
                continue;
            }
            let generation: u64 = kani::any();
            kani::assume(generation <= MAXIMUM_GENERATION);
            cs.set_generation(slot, generation);
            let state: u8 = kani::any();
            if state == 1 || (state == 2 && generation == MAXIMUM_GENERATION) {
                let key = cs
                    .insert_at(
                        slot as u64,
                        Capability::new(kani::any(), Rights::from_word(kani::any())),
                    )
                    .unwrap();
                if state == 2 {
                    cs.remove(key).unwrap();
                }
            }
        }
        cs
    }

    /// An arbitrary key: any index, in range or not, at any generation.
    fn any_key() -> Key {
        Key::from_bits(kani::any())
    }

    /// An arbitrary bit position of the free-slot set: a slot of the storage, or a bit past it.
    /// A claim checked at it holds at every position, so the harnesses quantify over slots with
    /// one symbolic index in place of a walk over the storage, which keeps every loop short.
    fn any_position() -> usize {
        let position: usize = kani::any();
        kani::assume(position < FREE_WORDS * 64);
        position
    }

    /// The free-slot set's bit at `position`.
    fn is_free_bit_set(cs: &CapabilityTable<u8, PROOF_STORAGE>, position: usize) -> bool {
        cs.free_mask()[position / 64] & (1 << (position % 64)) != 0
    }

    /// Whether the free-slot set agrees with the array at `position`: its bit is set exactly when
    /// the slot is below the size, empty and not retired, a slot at or above the size is always
    /// empty, and a retired slot is always empty and below the size.
    fn is_free_set_right_at(cs: &CapabilityTable<u8, PROOF_STORAGE>, position: usize) -> bool {
        let empty = cs.slot(position).is_none();
        let below = position < cs.size();
        let retired = cs.retired_mask()[position / 64] & (1 << (position % 64)) != 0;
        is_free_bit_set(cs, position) == (below && empty && !retired)
            && (below || empty)
            && (!retired || (below && empty))
    }

    /// Whether the count agrees with the array: `used` is the number of occupied bits, and the
    /// occupied bit at `position` is set exactly when the slot holds a capability. Over every
    /// `position`, the two together say `used` is the number of occupied slots.
    fn is_count_right_at(cs: &CapabilityTable<u8, PROOF_STORAGE>, position: usize) -> bool {
        let occupied_bits: u32 = (0..FREE_WORDS)
            .map(|word| cs.occupied_word(word).count_ones())
            .sum();
        let occupied_bit = cs.occupied_word(position / 64) & (1 << (position % 64)) != 0;
        cs.len() == occupied_bits as usize && occupied_bit == cs.slot(position).is_some()
    }

    /// Falsification: replayable `falsifications/verification.the_count_is_the_slots.patch`
    /// **The occupancy count is the slots, for every reachable table state.**
    ///
    /// A drifted count reports a high-water mark that was never true. Covers both freeing paths,
    /// `remove` and `remove_matching`; `any_capability_table` builds through `insert_at`.
    ///
    /// The bound: every size up to [`PROOF_STORAGE`], 67 slots, assumed below, and every slot
    /// index, through one symbolic position. `#[kani::unwind(5)]`: the longest loops are over
    /// the four free-slot words, and the sweep's walk over one word's occupied bits, which clears
    /// one bit per iteration and sees at most the window's three. The unwinding assertion fails if
    /// any loop could run once more.
    ///
    #[kani::proof]
    #[kani::unwind(5)]
    fn the_count_is_the_slots() {
        let position = any_position();
        let size: usize = kani::any();
        kani::assume(size <= PROOF_STORAGE);
        let mut cs = any_capability_table(size);
        assert!(
            is_count_right_at(&cs, position),
            "the count is wrong at the start"
        );

        // The sweep, which frees any number of slots in one pass and is the other freeing path.
        // It runs first, on the window's arbitrary state, so its walk sees at most three bits.
        let wanted: u8 = kani::any();
        cs.remove_matching(|o| *o == wanted);
        assert!(
            is_count_right_at(&cs, position),
            "remove_matching left the count behind"
        );

        // The floor insert, and a targeted insert at a slot that may be occupied, which refuses.
        let _ = cs.insert_at_or_above(
            kani::any(),
            Capability::new(kani::any(), Rights::from_word(kani::any())),
        );
        assert!(
            is_count_right_at(&cs, position),
            "insert_at_or_above left the count behind"
        );
        let _ = cs.insert_at(
            kani::any(),
            Capability::new(kani::any(), Rights::from_word(kani::any())),
        );
        assert!(
            is_count_right_at(&cs, position),
            "insert_at left the count behind"
        );

        let _ = cs.remove(any_key());
        assert!(
            is_count_right_at(&cs, position),
            "remove left the count behind"
        );

        // And the mark never fell while all that was happening, which is what makes it a mark.
        assert!(cs.peak_occupied_slots() >= cs.len());
    }

    /// Falsification: replayable `falsifications/verification.the_free_mask_is_the_empty_slots.patch`
    /// **The free-slot word is the set of empty slots, after every mutator.**
    ///
    /// `insert` believes the word: "free" over an occupied slot overwrites a live capability, and
    /// "occupied" over an empty one leaks it. Bits at and above the size must stay clear too, or a
    /// full table would not be zero words, and no slot at or above the size may ever be filled.
    /// Checked over every state `any_capability_table` builds and every slot index, through every
    /// mutator. The bound: every size up to [`PROOF_STORAGE`], assumed below, and every bit
    /// position, through one symbolic position. `#[kani::unwind(5)]`, by
    /// `the_count_is_the_slots`'s argument.
    ///
    #[kani::proof]
    #[kani::unwind(5)]
    fn the_free_mask_is_the_empty_slots() {
        let position = any_position();
        let capability = || Capability::new(kani::any(), Rights::from_word(kani::any()));
        let size: usize = kani::any();
        kani::assume(size <= PROOF_STORAGE);
        let mut cs = any_capability_table(size);
        assert!(is_free_set_right_at(&cs, position), "wrong after the build");

        // The sweep runs first, on the window's arbitrary state, so its walk sees at most three
        // bits.
        let wanted: u8 = kani::any();
        cs.remove_matching(|o| *o == wanted);
        assert!(
            is_free_set_right_at(&cs, position),
            "wrong after remove_matching"
        );

        let _ = cs.insert(capability());
        assert!(is_free_set_right_at(&cs, position), "wrong after insert");

        let _ = cs.insert_at_or_above(kani::any(), capability());
        assert!(
            is_free_set_right_at(&cs, position),
            "wrong after insert_at_or_above"
        );

        let _ = cs.remove(any_key());
        assert!(is_free_set_right_at(&cs, position), "wrong after remove");

        let _ = cs.insert_at(kani::any(), capability());
        assert!(is_free_set_right_at(&cs, position), "wrong after insert_at");

        assert_eq!(
            cs.is_empty(),
            (0..FREE_WORDS).all(|w| {
                cs.free_mask()[w] | cs.retired_mask()[w] == storage::all_free_word(size, w)
            }),
            "is_empty disagrees with the free and retired words"
        );
        // `is_free_set_right_at` also said no door filled a slot at or above the size; nor did the
        // size move.
        assert_eq!(cs.size(), size, "the size changed");
    }

    /// Falsification: replayable `falsifications/verification.the_peak_occupied_slots_never_falls_and_a_floor_insert_stays_above_its_floor.patch`
    /// **The high-water mark is the larger of what it was and the new `len` after any operation, so
    /// it never falls, and a floor insert never lands below its floor.** One symbolic operation of any kind, applied to a symbolic table. The
    /// bound: every size up to [`PROOF_STORAGE`], assumed below. `#[kani::unwind(5)]`, by
    /// `the_count_is_the_slots`'s argument: a word holds at most the window's three occupied bits,
    /// and the four free-slot words are the longest loop.
    ///
    #[kani::proof]
    #[kani::unwind(5)]
    fn the_peak_occupied_slots_never_falls_and_a_floor_insert_stays_above_its_floor() {
        let capability = Capability::new(kani::any(), Rights::from_word(kani::any()));
        let size: usize = kani::any();
        kani::assume(size <= PROOF_STORAGE);
        let mut cs = any_capability_table(size);
        let before = cs.peak_occupied_slots();
        let floor: u64 = kani::any();
        let wanted: u8 = kani::any();
        let operation: u8 = kani::any();
        kani::assume(operation < 5);
        let mut landed = None;
        match operation {
            0 => landed = cs.insert_at_or_above(floor, capability).ok(),
            1 => drop(cs.insert(capability)),
            2 => drop(cs.remove(any_key())),
            3 => drop(cs.insert_at(kani::any(), capability)),
            _ => drop(cs.remove_matching(|o| *o == wanted)),
        }
        assert_eq!(
            cs.peak_occupied_slots(),
            before.max(cs.len()),
            "the mark is not the most slots ever occupied"
        );
        if let Some(key) = landed {
            assert!(
                key.index() as u64 >= floor,
                "a floor insert landed below its floor"
            );
        }
    }

    /// Falsification: replayable `falsifications/verification.a_removed_capability_stays_removed.patch`
    /// **Consume-on-use is final.** For every table state and every key (in bounds or not), once
    /// `remove` succeeds the slot is empty and refuses both `get` and a second `remove`. This is
    /// the mechanism that makes a single-use capability single-use: its holder removes it the
    /// instant it is used. The bound: every size up to [`PROOF_STORAGE`], assumed below.
    #[kani::proof]
    fn a_removed_capability_stays_removed() {
        let size: usize = kani::any();
        kani::assume(size <= PROOF_STORAGE);
        let mut cs = any_capability_table(size);
        let key = any_key();
        if cs.remove(key).is_ok() {
            // The storage itself, before the accessors, so the claim rests on the array rather than
            // on two readers of it.
            assert!(
                cs.slot(key.index()).is_none(),
                "the slot still holds a capability"
            );
            assert!(cs.get(key).is_err());
            assert!(cs.remove(key).is_err());
        }
    }

    /// Falsification: replayable `falsifications/verification.a_removed_key_is_refused.patch`
    /// **A removed key is refused as stale, by every door that takes a key.** For every table
    /// state and every key, once `remove` succeeds, `get`, `remove` and `derive` all answer
    /// [`Error::StaleKey`] to that key: the slot's counter moved on, so the key no longer matches,
    /// and the refusal says why rather than looking like a key that never named anything. The
    /// bound: every size up to [`PROOF_STORAGE`], assumed below.
    #[kani::proof]
    fn a_removed_key_is_refused() {
        let size: usize = kani::any();
        kani::assume(size <= PROOF_STORAGE);
        let mut cs = any_capability_table(size);
        let key = any_key();
        if cs.remove(key).is_ok() {
            assert_eq!(cs.get(key).err(), Some(Error::StaleKey));
            assert_eq!(cs.derive(key, Rights::NONE).err(), Some(Error::StaleKey));
            assert_eq!(cs.remove(key).err(), Some(Error::StaleKey));
        }
    }

    /// Falsification: replayable `falsifications/verification.a_stale_key_never_reaches_the_new_occupant.patch`
    /// **A key to an emptied slot never reaches what fills the slot next.** For every table state
    /// and every key, remove through the key, then refill through any of the three filling doors:
    /// the old key is still refused as stale by `get` and `derive`, and a refill that lands in the
    /// same slot hands back a different key that reaches the new occupant. Covers the slot whose
    /// counter ran out, which `any_capability_table` builds, and which is retired rather than
    /// filled. The bound: every size up to [`PROOF_STORAGE`], assumed below.
    /// `#[kani::unwind(5)]`: the longest loop is the first-free search over the four free-slot
    /// words.
    #[kani::proof]
    #[kani::unwind(5)]
    fn a_stale_key_never_reaches_the_new_occupant() {
        let size: usize = kani::any();
        kani::assume(size <= PROOF_STORAGE);
        let mut cs = any_capability_table(size);
        let old = any_key();
        if cs.remove(old).is_ok() {
            let capability = Capability::new(kani::any(), Rights::from_word(kani::any()));
            let door: u8 = kani::any();
            let refill = match door {
                0 => cs.insert(capability),
                1 => cs.insert_at_or_above(kani::any(), capability),
                _ => cs.insert_at(old.index() as u64, capability),
            };
            assert_eq!(cs.get(old).err(), Some(Error::StaleKey));
            assert_eq!(cs.derive(old, Rights::NONE).err(), Some(Error::StaleKey));
            if let Ok(new) = refill {
                assert_ne!(new, old, "the refill handed back the old key");
                assert_eq!(cs.get(new), Ok(&capability));
            }
        }
    }

    /// Falsification: replayable `falsifications/verification.remove_touches_only_its_slot.patch`
    /// **Removal is slot-local.** Removing through any key, in bounds or not, leaves every other
    /// slot exactly as it was, its generation included. A holder of two single-use capabilities
    /// spends one and must still hold the other, and still reach it through the key it had.
    /// The bound: every size up to [`PROOF_STORAGE`], assumed below.
    #[kani::proof]
    fn remove_touches_only_its_slot() {
        let size: usize = kani::any();
        kani::assume(size <= PROOF_STORAGE);
        let mut cs = any_capability_table(size);
        let victim = any_key();
        let other: usize = kani::any();
        kani::assume(other < PROOF_STORAGE);
        kani::assume(victim.index() != other);

        let before = (cs.slot(other).cloned(), cs.key(other));
        let _ = cs.remove(victim);
        assert_eq!((cs.slot(other).cloned(), cs.key(other)), before);
    }

    /// Falsification: replayable `falsifications/verification.clear_empties_every_slot_and_refuses_every_old_key.patch`
    /// **`clear` empties every slot as `remove` would, so every old key stays refused.** After
    /// `clear` the table is empty, its free set and count are right, its mark and size are
    /// unchanged, every retired slot is still retired, and a key that reached a capability before
    /// answers `StaleKey`, even once its slot is filled again. The bound: every size up to
    /// [`PROOF_STORAGE`], assumed below. `#[kani::unwind(5)]`, by `the_count_is_the_slots`'s
    /// argument: `clear` walks the occupied bits, at most the window's three in a word, over the
    /// four free-slot words.
    #[kani::proof]
    #[kani::unwind(5)]
    fn clear_empties_every_slot_and_refuses_every_old_key() {
        let position = any_position();
        let size: usize = kani::any();
        kani::assume(size <= PROOF_STORAGE);
        let mut cs = any_capability_table(size);
        let old = any_key();
        let reached = cs.get(old).is_ok();
        // A key the table could have handed out and since retired: in range, below its slot's
        // generation. A key ahead of the slot was never made, and `clear` may reach it.
        let stale_before =
            old.index() < size && old.generation() < cs.key(old.index()).generation();
        let mark = cs.peak_occupied_slots();
        let retired = cs.retired_mask();

        cs.clear();

        if stale_before {
            assert!(
                cs.get(old).err() == Some(Error::StaleKey),
                "a key removed before clear is not stale after clear"
            );
        }
        if reached {
            assert!(
                cs.get(old).err() == Some(Error::StaleKey),
                "an old key is not stale after clear"
            );
        }
        assert!(cs.is_empty(), "the table is not empty after clear");
        assert_eq!(cs.len(), 0, "the count is not zero after clear");
        assert!(
            is_free_set_right_at(&cs, position),
            "the free set is wrong after clear"
        );
        assert!(
            is_count_right_at(&cs, position),
            "the count is wrong after clear"
        );
        assert_eq!(cs.peak_occupied_slots(), mark, "clear moved the mark");
        assert_eq!(cs.size(), size, "clear changed the size");
        let after = cs.retired_mask();
        assert!(
            (0..FREE_WORDS).all(|w| retired[w] & !after[w] == 0),
            "clear un-retired a slot"
        );
        if reached {
            let _ = cs.insert_at(
                old.index() as u64,
                Capability::new(kani::any(), Rights::from_word(kani::any())),
            );
            assert!(
                cs.get(old).err() == Some(Error::StaleKey),
                "an old key reaches the slot's next occupant"
            );
        }
    }

    /// Falsification: replayable `falsifications/verification.derive_never_widens_rights.patch`
    /// **The central theorem, on the real `CapabilityTable::derive`.** For any source rights and any request,
    /// if the derive succeeds then the copy it returns holds no more than the source did, and
    /// holds exactly what was asked (no silent grant of more). There is no reachable input that
    /// widens authority.
    ///
    /// The bound: every size from one, the source, up to [`PROOF_STORAGE`], assumed below.
    #[kani::proof]
    fn derive_never_widens_rights() {
        let source_rights = Rights::from_word(kani::any());
        let requested = Rights::from_word(kani::any());

        let size: usize = kani::any();
        kani::assume((1..=PROOF_STORAGE).contains(&size));
        let mut cs = CapabilityTable::<u8, PROOF_STORAGE>::with_capacity(size).unwrap();
        let source = cs
            .insert_at(0, Capability::new(0u8, source_rights))
            .unwrap();

        if let Ok(derived) = cs.derive(source, requested) {
            // In raw bits, not through `is_subset`: `derive` guards on that predicate, so a
            // claim phrased through it would hold for any consistently wrong `is_subset`.
            assert_eq!(
                derived.rights().0.get() & !source_rights.0.get(),
                0,
                "a derived capability holds a right the source did not",
            );
            assert_eq!(
                requested.0.get() & !source_rights.0.get(),
                0,
                "a request wider than the source got past the guard",
            );
            // And it holds exactly what was asked: no silent grant of more, no silent clamp to
            // less. Field equality, so no predicate stands between the claim and the bits.
            assert_eq!(derived.rights().0.get(), requested.0.get());
            assert_eq!(*derived.object(), 0u8);
        }
    }

    /// Falsification: replayable `falsifications/verification.delegation_needs_grant_and_never_widens.patch`
    /// **Delegation needs `GRANT`, and never widens.** For every one of the 2^31 source rights words and
    /// every request, `delegate` succeeds only when the source held the `GRANT` bit and the copy's
    /// bits sit inside the source's, and the copy holds exactly what was asked. The other way too:
    /// a source with `GRANT` and a request inside it is never refused. Stated in raw bits, as
    /// `derive_never_widens_rights` is, so no predicate of the crate stands between the claim and
    /// the bits.
    #[kani::proof]
    fn delegation_needs_grant_and_never_widens() {
        const GRANT_BIT: u32 = 1 << 2;
        let source = Capability::new(5u8, Rights::from_word(kani::any()));
        let requested = Rights::from_word(kani::any());

        match source.delegate(requested) {
            Ok(copy) => {
                assert_ne!(
                    source.rights().0.get() & GRANT_BIT,
                    0,
                    "a capability without GRANT was passed on"
                );
                assert_eq!(copy.rights().0.get() & !source.rights().0.get(), 0);
                assert_eq!(copy.rights().0.get(), requested.0.get());
                assert_eq!(*copy.object(), 5u8);
            }
            Err(Error::GrantRequired) => assert_eq!(source.rights().0.get() & GRANT_BIT, 0),
            Err(Error::CannotWiden) => {
                assert_ne!(source.rights().0.get() & GRANT_BIT, 0);
                assert_ne!(requested.0.get() & !source.rights().0.get(), 0);
            }
            Err(_) => panic!("delegate gave an answer it has no reason for"),
        }
    }

    /// Falsification: replayable `falsifications/verification.split_never_widens_rights.patch`
    /// **Authority never widens at the other mint site either: a split inherits, it does not
    /// grant.** An owner that splits one object into parts mints outside
    /// [`CapabilityTable::derive`] through [`Capability::mint_child`], and this proves the child's
    /// rights are exactly the parent's, which implies the subset relation. Equality is the precise
    /// claim because a split passes `GRANT` down only when the parent holds it, so delegability
    /// comes from the root's mint, and rights down a tree of splits never increase.
    #[kani::proof]
    fn split_never_widens_rights() {
        let parent = Capability::new(7u8, Rights::from_word(kani::any()));
        let child_object: u8 = kani::any();

        let child = parent.mint_child(child_object);

        // Exactly the parent's, for every one of the 2^31 rights words: inheritance, not a grant.
        assert_eq!(
            child.rights(),
            parent.rights(),
            "an inheriting mint changed the child's rights",
        );
        // The weaker relation the capability model is phrased in, which the above implies.
        assert!(child.rights().is_subset(parent.rights()));
        assert_eq!(*child.object(), child_object);
    }
}

#[cfg(test)]
mod tests;
