//! Closed lists: enums whose variants each carry one constant.

/// Declares an enum whose variants each carry one constant, and derives
/// from the same entries `ALL` (every variant, in declaration order) and
/// `value` (the variant's constant), so neither can miss a variant and
/// tests iterate `ALL` instead of retyping the list.
macro_rules! closed_enum {
    (
        $(#[$meta:meta])*
        $visibility:vis enum $name:ident: $value_type:ty {
            $( $(#[$variant_meta:meta])* $variant:ident => $value:expr, )+
        }
    ) => {
        $(#[$meta])*
        $visibility enum $name {
            $( $(#[$variant_meta])* $variant, )+
        }

        impl $name {
            /// Every variant, in declaration order.
            pub const ALL: &'static [Self] = &[$( Self::$variant ),+];

            pub(crate) const fn value(self) -> $value_type {
                match self {
                    $( Self::$variant => $value, )+
                }
            }
        }
    };
}

pub(crate) use closed_enum;
