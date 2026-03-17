/// Create a list wrapping newtype that encodes its length with the given type
///
/// Adapted from `parse_encode::make_zerocopy_list!` to work with the `test_encode.rs`
/// `StorageType` abstraction that uses `Local<Elem, Next>` and `Remote` markers.
///
/// # Syntax
/// ```ignore
/// make_zerocopy_list! {
///     #[derive(Debug, Clone)]
///     #[length = u8]  // optional: specify length prefix type (u8, u16, u16 default)
///     pub struct MyListWithU8Length<'a, Location>(u32);
/// }
/// ```
///
/// # Generated Code
/// The macro generates:
/// - A struct `MyListWithU8Length<'a, Location>` that wraps `Location::ListT<'a, u32>`
/// - `Parse` implementation for `Remote` - parses list from encoded bytes
/// - `Encode` implementation for `Local` - encodes list with length prefix
/// - `new()` constructor for `Local` - constructs from an iterator
///
/// # Example
/// ```ignore
/// // Define a u8 list
/// make_zerocopy_list! {
///     #[length = u8]
///     struct U8List<'a, Location>(u8);
/// }
///
/// // Define a u16 list (uses default u16 length prefix)
/// make_zerocopy_list! {
///     struct U16List<'a, Location>(u16);
/// }
///
/// // Use with Local storage (encoding)
/// let iter = vec![1, 2, 3].into_iter();
/// let list = U8List::new(iter);
/// let mut buf = CryptoBuffer::wrap(&mut [0u8; 256]);
/// list.encode(&mut buf)?;
///
/// // Use with Remote storage (parsing)
/// let mut parse_buf = ParseBuffer::new(&encoded_bytes);
/// let list = U8List::parse(&mut parse_buf)?;
/// ```
///
/// # Length Prefix
/// The `#[length = ...]` attribute specifies the type used to encode the list length:
/// - `#[length = u8]` - 1-byte length prefix (max 255 elements)
/// - `#[length = u16]` - 2-byte length prefix (default, max 65535 elements)
/// - `#[length = u32]` - 4-byte length prefix (max 4GB elements)
macro_rules! make_zerocopy_list {
    (@read u8, $buf:ident) => {
        $buf.read_u8()
    };
    (@read u16, $buf:ident) => {
        $buf.read_u16()
    };
    (@read u32, $buf:ident) => {
        $buf.read_u32()
    };

    (@encode u8, |$buf:ident| $fn:expr) => {
        $buf.with_u8_length(|$buf| $fn)
    };
    (@encode u16, |$buf:ident| $fn:expr) => {
        $buf.with_u16_length(|$buf| $fn)
    };
    (@encode u32, |$buf:ident| $fn:expr) => {
        $buf.with_u32_length(|$buf| $fn)
    };

    // Entry point: collect attributes and delegate to parsing logic
    (
        $(#[$($attr:tt)*])*
        $vis:vis struct $name:ident<'a, Location>($item:ty);
    ) => {
        make_zerocopy_list!(
            @vis $vis,
            @name $name,
            @item $item,
            @attr ,
            @attr_to_parse $(#[$($attr)*])*
        );
    };

    // No length attribute found, use default u16
    (
        @vis $vis:vis,
        @name $name:ident,
        @item $item:ty,
        @attr $(#[$attr:meta])*,
        @attr_to_parse
    ) => {
        make_zerocopy_list!(
            @vis $vis,
            @name $name,
            @item $item,
            @len u16,
            @attr $(#[$attr])*
        );
    };

    // Found length attribute
    (
        @vis $vis:vis,
        @name $name:ident,
        @item $item:ty,
        @attr $(#[$attr:meta])*,
        @attr_to_parse #[length=$len:tt] $(#[$attr2:meta])*
    ) => {
        make_zerocopy_list!(
            @vis $vis,
            @name $name,
            @item $item,
            @len $len,
            @attr $(#[$attr])* $(#[$attr2])*
        );
    };

    // Skip non-length attributes
    (
        @vis $vis:vis,
        @name $name:ident,
        @item $item:ty,
        @attr $(#[$attr:meta])*,
        @attr_to_parse #[$attr2:meta] $($rest:tt)*
    ) => {
        make_zerocopy_list!(
            @vis $vis,
            @name $name,
            @item $item,
            @attr $(#[$attr])* #[$attr2],
            @attr_to_parse $($rest)*
        );
    };

    // Generate the struct and trait impls
    (
        @vis $vis:vis,
        @name $name:ident,
        @item $item:ty,
        @len $len:tt,
        @attr $(#[$attr:meta])*
    ) => {
        $(#[$attr])*
        $vis struct $name<'a, Location>(<Location as $crate::test_encode::StorageType>::ListT<'a, $item>)
        where
            Location: $crate::test_encode::StorageType;

        // Parse implementation for Remote
        impl<'a> crate::parse_encode::Parse<'a> for $name<'a, $crate::test_encode::Remote> {
            fn parse(
                buf: &mut crate::parse_buffer::ParseBuffer<'a>,
            ) -> Result<Self, crate::TlsError> {
                let len = make_zerocopy_list!(@read $len, buf)? as usize;
                let mut buf = buf.slice(len)?;
                let inner: <$crate::test_encode::Remote as $crate::test_encode::StorageType>::ListT<'a, $item>
                    = crate::parse_encode::Parse::parse(&mut buf)?;
                Ok(Self(inner))
            }
        }

        // Encode implementation for Local
        impl<'a, Iter> crate::parse_encode::Encode for $name<'a, $crate::test_encode::Local<Iter>>
        where
            <$crate::test_encode::Local<Iter> as $crate::test_encode::StorageType>::ListT<'a, $item>: crate::parse_encode::Encode,
        {
            fn encode(self, buf: &mut crate::buffer::CryptoBuffer) -> Result<(), crate::TlsError> {
                make_zerocopy_list!(@encode $len, |buf| self.0.encode(buf))
            }
        }

        // Constructor for Local types
        #[allow(unused)]
        impl<'a, Iter> $name<'a, $crate::test_encode::Local<Iter>>
        where
            Iter: Iterator<Item = $item> + 'a,
        {
            pub fn new(iter: Iter) -> Self {
                Self($crate::test_encode::ZeroCopyList::new(iter))
            }
        }

        // Debug implementation - conditional on ListT implementing Debug
        impl<'a, Location> core::fmt::Debug for $name<'a, Location>
        where
            Location: $crate::test_encode::StorageType,
            <Location as $crate::test_encode::StorageType>::ListT<'a, $item>: core::fmt::Debug,
        {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.debug_tuple(stringify!($name)).field(&self.0).finish()
            }
        }

        // Clone implementation - conditional on ListT implementing Clone
        impl<'a, Location> Clone for $name<'a, Location>
        where
            Location: $crate::test_encode::StorageType,
            <Location as $crate::test_encode::StorageType>::ListT<'a, $item>: Clone,
        {
            fn clone(&self) -> Self {
                Self(self.0.clone())
            }
        }

        // PartialEq implementation - conditional on ListT implementing PartialEq
        impl<'a, Location> PartialEq for $name<'a, Location>
        where
            Location: $crate::test_encode::StorageType,
            <Location as $crate::test_encode::StorageType>::ListT<'a, $item>: PartialEq,
        {
            fn eq(&self, other: &Self) -> bool {
                self.0 == other.0
            }
        }

        // Eq implementation - conditional on ListT implementing Eq
        impl<'a, Location> Eq for $name<'a, Location>
        where
            Location: $crate::test_encode::StorageType,
            <Location as $crate::test_encode::StorageType>::ListT<'a, $item>: Eq,
        {
        }
    };
}

pub(crate) use make_zerocopy_list;

#[cfg(test)]
mod tests {
    use super::*;
    make_zerocopy_list! {
        pub struct GeneratedTestList<'a, Location>(u16);
    }

    make_zerocopy_list! {
        #[length = u8]
        pub struct GeneratedTestList2<'a, Location>(u16);
    }
}
