//! A capability for the tests of this crate.

use serde::{Deserialize, Serialize};

use crate::Lattice;

/// A set of up to eight rights, one per bit.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Bits(pub(crate) u8);

impl Bits {
    pub(crate) const ALL: Self = Self(u8::MAX);
}

impl rcan::Capability for Bits {
    fn permits(&self, other: &Self) -> bool {
        self.0 & other.0 == other.0
    }
}

impl Lattice for Bits {
    fn empty() -> Self {
        Self(0)
    }

    fn meet(&self, other: &Self) -> Self {
        Self(self.0 & other.0)
    }

    fn join(&self, other: &Self) -> Self {
        Self(self.0 | other.0)
    }
}

proptest::proptest! {
    #[test]
    fn bits_keep_the_lattice_laws(a: u8, b: u8, c: u8) {
        crate::testing::check_lattice_laws(&Bits(a), &Bits(b), &Bits(c));
    }
}
