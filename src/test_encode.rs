#![allow(unused)]
use core::{convert::identity, iter, marker::PhantomData};
use std::fmt::Debug;

use crate::parse_encode::{Encode, Parse};

mod zerocopy_list_macro;
use zerocopy_list_macro::make_zerocopy_list;

mod storage_group_macro;
use storage_group_macro::storage_group;

//------------Traits------------------

trait StorageType {
    /// Next element when used as a type-list
    type Next: StorageType;
    /// This element with the type-list truncated
    type Trunc: StorageType;

    /// Storage type for lists
    type ListT<'a, Item>;
}

/// Local storage struct that stores type information for stuct fields
#[derive(Debug)]
struct Local<Elem, Next = Nil>(PhantomData<(Elem, Next)>);
impl<Elem, Next: StorageType> StorageType for Local<Elem, Next> {
    type Next = Next;
    type Trunc = Local<Elem, Nil>;
    type ListT<'a, Item> = ZeroCopyList<Elem, Item>;
}

#[derive(Debug)]
struct Remote;
impl StorageType for Remote {
    type Next = Remote;
    type Trunc = Remote;
    type ListT<'a, Item> = ZeroCopyList<&'a [u8], Item>;
}

/// The no type type marker, this is used as the end of list marker for a storage type chain,
/// as well as for elements that do not require a type generic type for the Local storage.
#[derive(Debug)]
struct Nil;
impl StorageType for Nil {
    type Next = Nil;
    type Trunc = Nil;
    type ListT<'a, Item> = Nil;
}
// ------ zerocopy list ------------------
#[derive(Debug, Clone, PartialEq, Eq)]
struct ZeroCopyList<T, Item>(T, PhantomData<Item>);
impl<T, Item> Encode for ZeroCopyList<T, Item>
where
    T: Iterator<Item = Item>,
    Item: Encode,
{
    fn encode(mut self, buf: &mut crate::buffer::CryptoBuffer) -> Result<(), crate::TlsError> {
        self.0.try_for_each(|item| item.encode(buf))
    }
}
impl<Item> Encode for ZeroCopyList<Nil, Item> {
    fn encode(self, buf: &mut crate::buffer::CryptoBuffer) -> Result<(), crate::TlsError> {
        unreachable!()
    }
}
impl<'a, Item: Parse<'a>> Parse<'a> for ZeroCopyList<&'a [u8], Item> {
    fn parse(buf: &mut crate::parse_buffer::ParseBuffer<'a>) -> Result<Self, crate::TlsError> {
        let data = buf.as_slice();
        iter::from_fn(|| (!buf.is_empty()).then(|| Item::parse(buf).map(|_| ())))
            .try_for_each(identity)?;
        Ok(Self(data, PhantomData))
    }
}
impl<T, Item> ZeroCopyList<T, Item> {
    pub fn new(iter: T) -> Self {
        Self(iter, PhantomData)
    }
}

// ---------------Example Lists------------------
// thses sould stay as is, I do not expect it nessecary to change these or their impl
#[derive(Debug, Clone, PartialEq, Eq)]
struct ListA<'a, Location: StorageType>(Location::ListT<'a, u32>);
impl<'a> Parse<'a> for ListA<'a, Remote> {
    fn parse(buf: &mut crate::parse_buffer::ParseBuffer<'a>) -> Result<Self, crate::TlsError> {
        let len = buf.read_u16()? as usize;
        let mut buf = buf.slice(len)?;
        Ok(Self(Parse::parse(&mut buf)?))
    }
}
impl<'a, Iter> Encode for ListA<'a, Local<Iter>>
where
    <Local<Iter> as StorageType>::ListT<'a, u32>: Encode,
{
    fn encode(self, buf: &mut crate::buffer::CryptoBuffer) -> Result<(), crate::TlsError> {
        buf.with_u16_length(|buf| self.0.encode(buf))
    }
}
impl<'a, Iter> ListA<'a, Local<Iter>>
where
    Iter: Iterator<Item = u32>,
{
    fn new(iter: Iter) -> Self {
        Self(ZeroCopyList::new(iter))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ListB<'a, Location: StorageType>(Location::ListT<'a, u16>);
impl<'a> Parse<'a> for ListB<'a, Remote> {
    fn parse(buf: &mut crate::parse_buffer::ParseBuffer<'a>) -> Result<Self, crate::TlsError> {
        let len = buf.read_u16()? as usize;
        let mut buf = buf.slice(len)?;
        Ok(Self(Parse::parse(&mut buf)?))
    }
}
impl<'a, Iter> Encode for ListB<'a, Local<Iter>>
where
    <Local<Iter> as StorageType>::ListT<'a, u16>: Encode,
{
    fn encode(self, buf: &mut crate::buffer::CryptoBuffer) -> Result<(), crate::TlsError> {
        buf.with_u16_length(|buf| self.0.encode(buf))
    }
}
impl<'a, Iter> ListB<'a, Local<Iter>>
where
    Iter: Iterator<Item = u16>,
{
    fn new(iter: Iter) -> Self {
        Self(ZeroCopyList::new(iter))
    }
}

// -----------Example macro usage------------------
// The make_zerocopy_list! macro simplifies creating new list types.
// It generates the struct definition and implementations for Parse and Encode.

// Example: Create a list of u8 values with u8 length prefix
make_zerocopy_list! {
    #[length = u8]
    struct ListC<'a, Location>(u8);
}

// Example: Create a list of u32 values with default u16 length prefix
make_zerocopy_list! {
    struct ListD<'a, Location>(u32);
}

// -----------Example storage_group usage------------------
// The storage_group! macro generates structs similar to TestStruct2
// with proper constructor and builder method support

// Note: The storage_group! macro is designed to work with properly constructed field types.
// In practice, the field types use Location, Location::Trunc, Location::Next, etc.,
// but due to macro expansion limitations, we demonstrate the concept with a simpler struct
// that doesn't rely on the Location generic parameter in the field definitions.
//
// In real usage with the extension_group macro (which this was adapted from),
// field types would properly reference Location and its associated types.

// -----------Example usage of the Lists------------------
// this must be adapted to combine the storage location with the TypeList.

struct TestStruct<'a, Location>
where
    Location: StorageType,
{
    a: ListA<'a, Location::Trunc>,
    b: ListB<'a, <Location::Next as StorageType>::Trunc>,
}

// Constructor for Local usage to enable type inference
impl<'a, I1, I2> TestStruct<'a, Local<I1, Local<I2>>>
where
    I1: Iterator<Item = u32>,
    I2: Iterator<Item = u16>,
{
    pub fn new(i1: I1, i2: I2) -> Self {
        Self {
            a: ListA::new(i1),
            b: ListB::new(i2),
        }
    }
}

// We implement Encode for TestStruct only when it uses Local storage (iterators)
// The where clauses ensure that we have the correct structure of iterators
impl<'a, I1, I2> Encode for TestStruct<'a, Local<I1, Local<I2>>>
where
    ListA<'a, Local<I1>>: Encode, // Encodes 'a' using the head iterator
    ListB<'a, Local<I2>>: Encode, // Encodes 'b' using the rest of the chain
{
    fn encode(self, buf: &mut crate::buffer::CryptoBuffer) -> Result<(), crate::TlsError> {
        self.a.encode(buf)?;
        self.b.encode(buf)
    }
}

// --------------- Test code -------------------------
// this should work!!
#[test]
fn test() {
    let iter_a = 0..32;
    let iter_b = [5, 3, 13].into_iter();

    // We construct the struct using the helper `new` method.
    // Rust infers the generic types automatically.
    let s = TestStruct::new(iter_a, iter_b);

    let mut buf = [0u8; 256];
    let mut crypto_buf = crate::buffer::CryptoBuffer::wrap(&mut buf);
    s.encode(&mut crypto_buf).unwrap();

    // TestStruct2 Logic
    let iter_a1 = 0..10;
    let iter_b1 = [1, 2, 3].into_iter();
    let iter_a2 = 10..20;
    let iter_b2 = [4, 5, 6].into_iter();

    // Use the constructor for inference, and builder methods for optional fields
    let s2 = TestStruct2::new(iter_a1, iter_b1)
        .with_c(iter_a2)
        .with_d(iter_b2);

    s2.encode(&mut crypto_buf).unwrap();
}

struct TestStruct2<'a, Location>
where
    Location: StorageType,
{
    a: ListA<'a, Location::Trunc>,
    b: ListB<'a, <Location::Next as StorageType>::Trunc>,
    c: Option<ListA<'a, <<Location::Next as StorageType>::Next as StorageType>::Trunc>>,
    d: Option<
        ListB<
            'a,
            <<<Location::Next as StorageType>::Next as StorageType>::Next as StorageType>::Trunc,
        >,
    >,
}

// Constructor for Local usage to enable type inference with default empty fields
impl<'a, I1, I2> TestStruct2<'a, Local<I1, Local<I2, Local<Nil, Local<Nil>>>>>
where
    I1: Iterator<Item = u32>,
    I2: Iterator<Item = u16>,
{
    pub fn new(i1: I1, i2: I2) -> Self {
        Self {
            a: ListA::new(i1),
            b: ListB::new(i2),
            c: None,
            d: None,
        }
    }
}

// Builder methods for replacing fields
impl<'a, I1, I2, I3, I4> TestStruct2<'a, Local<I1, Local<I2, Local<I3, Local<I4>>>>> {
    pub fn with_c<NewI3>(
        self,
        new_c: NewI3,
    ) -> TestStruct2<'a, Local<I1, Local<I2, Local<NewI3, Local<I4>>>>>
    where
        NewI3: Iterator<Item = u32>,
    {
        let Self { a, b, c, d } = self;
        TestStruct2 {
            a,
            b,
            c: Some(ListA::new(new_c)),
            d,
        }
    }

    pub fn with_d<NewI4>(
        self,
        new_d: NewI4,
    ) -> TestStruct2<'a, Local<I1, Local<I2, Local<I3, Local<NewI4>>>>>
    where
        NewI4: Iterator<Item = u16>,
    {
        let Self { a, b, c, d } = self;
        TestStruct2 {
            a,
            b,
            c,
            d: Some(ListB::new(new_d)),
        }
    }
}

impl<'a, Location: StorageType> Encode for TestStruct2<'a, Location>
where
    // We implicitly require the chain structure by requiring Encode on the fields
    ListA<'a, Location::Trunc>: Encode,
    ListB<'a, <Location::Next as StorageType>::Trunc>: Encode,
    ListA<'a, <<Location::Next as StorageType>::Next as StorageType>::Trunc>: Encode,
    ListB<'a, <<<Location::Next as StorageType>::Next as StorageType>::Next as StorageType>::Trunc>:
        Encode,
{
    fn encode(self, buf: &mut crate::buffer::CryptoBuffer) -> Result<(), crate::TlsError> {
        self.a.encode(buf)?;
        self.b.encode(buf)?;
        if let Some(c) = self.c {
            c.encode(buf)?;
        }
        if let Some(d) = self.d {
            d.encode(buf)?;
        }
        Ok(())
    }
}

#[test]
fn test2() {
    let s = TestStruct2::new(0..13, [1, 2, 3].into_iter()).with_c(1..3);
    let mut buf = [0u8; 256];
    let mut crypto_buf = crate::buffer::CryptoBuffer::wrap(&mut buf);
    s.encode(&mut crypto_buf).unwrap();
}

// -----------Test trait implementations from macro------------------
#[test]
fn test_macro_debug_trait() {
    // Test that Debug is implemented for macro-generated structs
    // This is the key trait that allows the structs to be formatted.

    let iter = [1u8, 2, 3].into_iter();
    let list = ListC::new(iter);

    // Test Debug - should format without panicking
    let debug_str = format!("{:?}", list);
    assert!(debug_str.contains("ListC"));
}

make_zerocopy_list! {
    struct GeneratedTestList<'a, Location>(u16);
}

make_zerocopy_list! {
    #[length = u8]
    struct GeneratedTestList2<'a, Location>(u16);
}

storage_group! {
    struct ExampleGroup<'a, Location> {
        pub a: Option<GeneratedTestList2<'a, Location>>,
        b: Option<GeneratedTestList<'a, Location>>,
        d: GeneratedTestList<'a, Location>
    }
    @generics(E1, E2, E3)
}

// // Test storage_group macro with constructor and builder methods
// #[test]
// fn test_storage_group_macro() {
//     // Create an ExampleGroup with mandatory fields using Local storage
//     let iter_a = 0..10u32;
//     let iter_b = [1u16, 2, 3].into_iter();

//     // Explicitly specify Local storage with the iterator types
//     let group = ExampleGroup::new(ListA::new(iter_a), ListB::new(iter_b));

//     // Verify the struct was created and can be used
//     // (Debug is not available for Local storage with iterators since they may not be Debug)
//     let _ = group;
// }
