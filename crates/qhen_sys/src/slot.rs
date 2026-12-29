//! Android A/B boot slot identifier and string formatting helpers.

use std::fmt;
use std::str::FromStr;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BootSlot {
    SlotA,
    SlotB,
}

impl BootSlot {
    pub const ALL: [Self; 2] = [Self::SlotA, Self::SlotB];

    pub fn index(self) -> usize {
        self.pick(0, 1)
    }

    pub fn other(self) -> Self {
        self.pick(Self::SlotB, Self::SlotA)
    }

    pub fn suffix(self) -> &'static str {
        self.pick("_a", "_b")
    }

    pub fn ch(self) -> char {
        self.pick('a', 'b')
    }

    pub fn partition_name(self, base: &str) -> String {
        format!("{base}{}", self.suffix())
    }

    pub fn pick<T>(self, slot_a: T, slot_b: T) -> T {
        match self {
            Self::SlotA => slot_a,
            Self::SlotB => slot_b,
        }
    }
}

impl FromStr for BootSlot {
    type Err = ();

    fn from_str(spec: &str) -> Result<Self, Self::Err> {
        match spec {
            "a" | "_a" | "0" => Ok(Self::SlotA),
            "b" | "_b" | "1" => Ok(Self::SlotB),
            _ => Err(()),
        }
    }
}

impl fmt::Display for BootSlot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.suffix())
    }
}
