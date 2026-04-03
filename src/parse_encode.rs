use crate::{TlsError, buffer::CryptoBuffer, parse_buffer::ParseBuffer};
use core::convert::identity;
use core::fmt::Debug;
use core::iter;
use std::marker::PhantomData;

pub trait Parse<'a>: Sized {
    fn parse(buf: &mut ParseBuffer<'a>) -> Result<Self, TlsError>;
}

pub trait Encode {
    fn encode(self, buf: &mut CryptoBuffer) -> Result<(), TlsError>;
}

macro_rules! int_p_e {
    ($t:ty, $parse:tt, $encode:tt) => {
        impl<'a> Parse<'a> for $t {
            fn parse(buf: &mut ParseBuffer<'a>) -> Result<Self, TlsError> {
                buf.$parse().map_err(From::from)
            }
        }
        impl Encode for $t {
            fn encode(self, buf: &mut CryptoBuffer) -> Result<(), TlsError> {
                buf.$encode(self)
            }
        }
    };
}
int_p_e!(u8, read_u8, push);
int_p_e!(u16, read_u16, push_u16);
int_p_e!(u32, read_u32, push_u32);

/// A slice of u8 with the size encoded as a u8
#[derive(Debug, Clone)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct SliceU8<'a>(pub &'a [u8]);

impl<'a> Parse<'a> for SliceU8<'a> {
    fn parse(buf: &mut ParseBuffer<'a>) -> Result<Self, TlsError> {
        let len = buf.read_u8()? as usize;
        Ok(Self(buf.slice(len)?.as_slice()))
    }
}

impl Encode for SliceU8<'_> {
    fn encode(self, buf: &mut CryptoBuffer) -> Result<(), TlsError> {
        buf.with_u8_length(|buf| buf.extend_from_slice(self.0))
    }
}

/// The storage type trait can provide the storage for a struct via a generic parameter
///
/// Currently only the `ListType` is provided, used by the [`List`] as its internal data storage.
/// This may be extende with more associated types for different containers in the future.
pub(crate) trait StorageType {
    /// The right element of a type tree
    type Right: StorageType;
    /// The left element of a type tree
    type Left: StorageType;

    /// Storage type for lists
    type ListType<'a, Item>;
    type Binders<'a>;
}

/// marker type that provides the [`StorageType`] for structures recieved from a remote peer
#[derive(Debug)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct Remote;
impl StorageType for Remote {
    type Left = Remote;
    type Right = Remote;
    type ListType<'a, Item> = ZeroCopyList<&'a [u8], Item>;
    type Binders<'a> = ZeroCopyList<&'a [u8], SliceU8<'a>>;
}
/// marker type that provides the [`StorageType`] for structures sent to a remote peer
///
/// this is usually the leaf node in a [`TypeTree`] and provides the actual type of that node.
#[derive(Debug)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct Local<T>(PhantomData<T>);
impl<T> StorageType for Local<T> {
    type Left = Nil;
    type Right = Nil;
    type ListType<'a, Item> = ZeroCopyList<T, Item>;
    type Binders<'a> = T; // for binders we only provide the lengh for each binder locally
}
/// generic type that allows for nesting of [`StorageType`] implementors in a binary tree like pattern
#[derive(Debug)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct TypeTree<Left, Right = Nil>(PhantomData<(Left, Right)>);
impl<Left: StorageType, Right: StorageType> StorageType for TypeTree<Left, Right> {
    type Left = Left;
    type Right = Right;
    type ListType<'a, Item> = ();
    type Binders<'a> = ();
}
///
#[derive(Debug)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct Nil;
impl StorageType for Nil {
    type Left = Nil;
    type Right = Nil;
    type ListType<'a, Item> = ZeroCopyList<core::iter::Empty<Item>, Item>;
    type Binders<'a> = Nil;
}
impl<Item> Encode for ZeroCopyList<Nil, Item> {
    fn encode(self, _: &mut crate::buffer::CryptoBuffer) -> Result<(), crate::TlsError> {
        // this impl is provided so that we can encode structs with optional fields where the actual value was never provided.
        // Those fields have a (simplified) type of `Option<Nil>` and a value of `None`.
        unreachable!()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub(crate) struct ZeroCopyList<T, Item>(pub T, PhantomData<Item>);

impl<'a, Item: Parse<'a>> Parse<'a> for ZeroCopyList<&'a [u8], Item> {
    fn parse(buf: &mut crate::parse_buffer::ParseBuffer<'a>) -> Result<Self, crate::TlsError> {
        let data = buf.as_slice();
        iter::from_fn(|| (!buf.is_empty()).then(|| Item::parse(buf).map(|_| ())))
            .try_for_each(identity)?;
        Ok(Self(data, PhantomData))
    }
}

impl<T, Item> Encode for ZeroCopyList<T, Item>
where
    T: Iterator<Item = Item>,
    Item: Encode,
{
    fn encode(mut self, buf: &mut crate::buffer::CryptoBuffer) -> Result<(), crate::TlsError> {
        self.0.try_for_each(|item| item.encode(buf))
    }
}

impl<T, Item> ZeroCopyList<T, Item> {
    pub fn new(iter: T) -> Self {
        Self(iter, PhantomData)
    }
}

impl<'a, Item: Parse<'a>> ZeroCopyList<&'a [u8], Item> {
    pub fn iter(&self) -> impl Iterator<Item = Item> {
        let mut buf = ParseBuffer::new(self.0);
        iter::from_fn(move || Item::parse(&mut buf).ok())
    }
}

/// create a [`List`] wrapping newtype that encodes its lenght with the given type
///
/// The macro:
/// ``` ignore
/// # // we cannot doctest private items sadly
/// parse_encode_list!{
///     #[derive(Debug, Clone)]
///     #[lenght = u8] // the lenght attribute defaults to u16
///     pub struct MyListWithU8Lengh<'a, Location>(u32);
/// }
/// ```
/// will generate the following type:
/// ```ignore
/// #[derive(Debug, Clone)]
/// pub struct MyListWithU8Lenght<'a, Location>(Location::List<u32>)
/// where Location: StorageType;
/// ```
///
/// The [`Parse`](crate::parse_encode::Parse) and [`Encode`](crate::parse_encode::Encode) traits will be implemented where
/// the `Location` is [`Remote`](crate::parse_encode::Remote) and [`Local`](crate::parse_encode::Local) respecively.
///
/// For the remote type a `pub fn iter(&self) -> impl Iterator<Item = ...>`  and `pub fn len(&self) -> usize` is implemented.
/// For the local type a `pub fn new(iter: &mut dyn Iterator<Item = ...>) -> Self` is impelmented.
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
        $vis struct $name<'a, Location>(<Location as $crate::parse_encode::StorageType>::ListType<'a, $item>)
        where
            Location: $crate::parse_encode::StorageType;

        // Parse implementation for Remote
        impl<'a> crate::parse_encode::Parse<'a> for $name<'a, $crate::parse_encode::Remote> {
            fn parse(
                buf: &mut crate::parse_buffer::ParseBuffer<'a>,
            ) -> Result<Self, crate::TlsError> {
                let len = make_zerocopy_list!(@read $len, buf)? as usize;
                let mut buf = buf.slice(len)?;
                let inner: <$crate::parse_encode::Remote as $crate::parse_encode::StorageType>::ListType<'a, $item>
                    = crate::parse_encode::Parse::parse(&mut buf)?;
                Ok(Self(inner))
            }
        }

        // Encode implementation for Local
        impl<'a, Iter> crate::parse_encode::Encode for $name<'a, $crate::parse_encode::Local<Iter>>
        where
            <$crate::parse_encode::Local<Iter> as $crate::parse_encode::StorageType>::ListType<'a, $item>: crate::parse_encode::Encode,
        {
            fn encode(self, buf: &mut crate::buffer::CryptoBuffer) -> Result<(), crate::TlsError> {
                make_zerocopy_list!(@encode $len, |buf| self.0.encode(buf))
            }
        }

        impl<'a> crate::parse_encode::Encode for $name<'a, $crate::parse_encode::Nil> {
            fn encode(self, _: &mut crate::buffer::CryptoBuffer) -> Result<(), crate::TlsError> {
                #[cfg(feature = "defmt")]
                use defmt::unreachable;
                unreachable!();
            }
        }

        // Constructor for Local types
        #[allow(unused)]
        impl<'a, Iter> $name<'a, $crate::parse_encode::Local<Iter>>
        where
            Iter: Iterator<Item = $item> + 'a,
        {
            pub fn new(iter: Iter) -> Self {
                Self($crate::parse_encode::ZeroCopyList::new(iter))
            }
        }

        // impl for remote types
        #[allow(unused)]
        impl<'a> $name<'a, crate::parse_encode::Remote> {
            pub fn len(&self) -> usize {
                let mut buf = crate::parse_buffer::ParseBuffer::new(&self.0.0);
                core::iter::from_fn(||{
                    let len = make_zerocopy_list!(@read $len, buf).ok()? as usize;
                    let _ = buf.slice(len);
                    Some(())
                }).count()
            }
        }

        // Debug implementation - conditional on ListT implementing Debug
        impl<'a, Location> core::fmt::Debug for $name<'a, Location>
        where
            Location: $crate::parse_encode::StorageType,
            <Location as $crate::parse_encode::StorageType>::ListType<'a, $item>: core::fmt::Debug,
        {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.debug_tuple(stringify!($name)).field(&self.0).finish()
            }
        }

        #[cfg(feature="defmt")]
        impl<'a, Location> defmt::Format for $name<'a, Location>
        where
            Location: $crate::parse_encode::StorageType,
            <Location as $crate::parse_encode::StorageType>::ListType<'a, $item>: defmt::Format,
        {
            fn format(&self, f: &mut defmt::Formatter<'_>) {
                defmt::write!("{}({})", stringify!($name), &self.0)
            }
        }

        // Clone implementation - conditional on ListT implementing Clone
        impl<'a, Location> Clone for $name<'a, Location>
        where
            Location: $crate::parse_encode::StorageType,
            <Location as $crate::parse_encode::StorageType>::ListType<'a, $item>: Clone,
        {
            fn clone(&self) -> Self {
                Self(self.0.clone())
            }
        }

        // PartialEq implementation - conditional on ListT implementing PartialEq
        impl<'a, Location> PartialEq for $name<'a, Location>
        where
            Location: $crate::parse_encode::StorageType,
            <Location as $crate::parse_encode::StorageType>::ListType<'a, $item>: PartialEq,
        {
            fn eq(&self, other: &Self) -> bool {
                self.0 == other.0
            }
        }

        // Eq implementation - conditional on ListT implementing Eq
        impl<'a, Location> Eq for $name<'a, Location>
        where
            Location: $crate::parse_encode::StorageType,
            <Location as $crate::parse_encode::StorageType>::ListType<'a, $item>: Eq,
        {
        }
    };
}
pub(crate) use make_zerocopy_list;
