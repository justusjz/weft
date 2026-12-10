//! Counters that one thread counts in a plain struct, at no cost, and
//! publishes now and then to an atomic copy that others read (e.g. a
//! worker's counters for `weft status`). There is a single writer per copy,
//! so publishing is plain stores, and the copy only lags behind.

/// Defines a struct of `u64` counters (with `Default`, `Debug`, `Clone`,
/// `Copy`, `PartialEq`, `Eq`, serde and `+=`), and its atomic copy
/// `$shared` with `publish` (one writer) and `load`.
macro_rules! counters {
    (
        $(#[$meta:meta])*
        pub struct $name:ident, shared as $shared:ident {
            $(
                $(#[$field_meta:meta])*
                pub $field:ident: u64,
            )*
        }
    ) => {
        $(#[$meta])*
        #[derive(
            Default, Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize,
        )]
        #[serde(default)]
        pub struct $name {
            $(
                $(#[$field_meta])*
                pub $field: u64,
            )*
        }

        impl std::ops::AddAssign for $name {
            fn add_assign(&mut self, other: $name) {
                $(self.$field += other.$field;)*
            }
        }

        #[doc = concat!("The atomic copy of `", stringify!($name), "` (see `util::counters`).")]
        #[derive(Default, Debug)]
        pub struct $shared {
            $($field: std::sync::atomic::AtomicU64,)*
        }

        impl $shared {
            /// Store `counters`; only ever from one thread.
            pub fn publish(&self, counters: &$name) {
                $(self.$field.store(counters.$field, std::sync::atomic::Ordering::Relaxed);)*
            }

            pub fn load(&self) -> $name {
                $name {
                    $($field: self.$field.load(std::sync::atomic::Ordering::Relaxed),)*
                }
            }
        }
    };
}

pub(crate) use counters;

#[cfg(test)]
mod tests {
    counters! {
        /// Test counters.
        pub struct Test, shared as SharedTest {
            /// One.
            pub a: u64,
            pub b: u64,
        }
    }

    #[test]
    fn publishes_adds_and_serializes() {
        let shared = SharedTest::default();
        let mut t = Test { a: 1, b: 2 };
        shared.publish(&t);
        t += Test { a: 10, b: 20 };
        assert_eq!(shared.load(), Test { a: 1, b: 2 });
        shared.publish(&t);
        assert_eq!(shared.load(), Test { a: 11, b: 22 });
        assert_eq!(serde_json::to_string(&t).unwrap(), r#"{"a":11,"b":22}"#);
        assert_eq!(serde_json::from_str::<Test>("{}").unwrap(), Test::default());
    }
}
