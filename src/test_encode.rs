#![allow(unused)]
use core::{convert::identity, iter, marker::PhantomData};

use crate::parse_encode::{Encode, Parse};

//------------Traits and zerocopy list type------------------
// these should stay as is, i do not expect these to change in any way
trait StorageType: TypeList {
    type ListT<'a, Item>;
}

trait TypeList {
    /// The iterator at the head of this list
    type Iter;
    /// the next List Element
    type Next: StorageType;
}

// Local storage wraps a TypeList that knows its own iterator and next element
struct Local<TL: TypeList>(PhantomData<TL>);

impl<TL: TypeList> StorageType for Local<TL> {
    type ListT<'a, Item> = ZeroCopyList<TL::Iter, Item>;
}

impl<TL: TypeList> TypeList for Local<TL> {
    type Iter = TL::Iter;
    type Next = TL::Next;
}

struct Remote;
impl StorageType for Remote {
    type ListT<'a, Item> = ZeroCopyList<&'a [u8], Item>;
}
impl TypeList for Remote {
    type Iter = ();
    type Next = Remote;
}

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
struct ListA<'a, Location: StorageType>(Location::ListT<'a, u32>);
impl<'a> Parse<'a> for ListA<'a, Remote> {
    fn parse(buf: &mut crate::parse_buffer::ParseBuffer<'a>) -> Result<Self, crate::TlsError> {
        let len = buf.read_u16()? as usize;
        let mut buf = buf.slice(len)?;
        Ok(Self(Parse::parse(&mut buf)?))
    }
}
impl<'a, TL: TypeList> Encode for ListA<'a, Local<TL>>
where
    TL::Iter: Iterator<Item = u32>,
{
    fn encode(self, buf: &mut crate::buffer::CryptoBuffer) -> Result<(), crate::TlsError> {
        buf.with_u16_length(|buf| self.0.encode(buf))
    }
}
impl<'a, TL: TypeList> ListA<'a, Local<TL>>
where
    TL::Iter: Iterator<Item = u32>,
{
    fn new(iter: TL::Iter) -> Self {
        Self(ZeroCopyList::new(iter))
    }
}

struct ListB<'a, Location: StorageType>(Location::ListT<'a, u16>);
impl<'a> Parse<'a> for ListB<'a, Remote> {
    fn parse(buf: &mut crate::parse_buffer::ParseBuffer<'a>) -> Result<Self, crate::TlsError> {
        let len = buf.read_u16()? as usize;
        let mut buf = buf.slice(len)?;
        Ok(Self(Parse::parse(&mut buf)?))
    }
}
impl<'a, TL: TypeList> Encode for ListB<'a, Local<TL>>
where
    TL::Iter: Iterator<Item = u16>,
{
    fn encode(self, buf: &mut crate::buffer::CryptoBuffer) -> Result<(), crate::TlsError> {
        buf.with_u16_length(|buf| self.0.encode(buf))
    }
}
impl<'a, TL: TypeList> ListB<'a, Local<TL>>
where
    TL::Iter: Iterator<Item = u16>,
{
    fn new(iter: TL::Iter) -> Self {
        Self(ZeroCopyList::new(iter))
    }
}

// Terminator for the Local list
struct TypeListEnd;
impl TypeList for TypeListEnd {
    type Iter = ();
    type Next = TypeListEnd;
}
impl StorageType for TypeListEnd {
    type ListT<'a, Item> = ();
}

// Helper struct to build type lists
// This represents a node with iterator I and continuation Next
struct LocalNode<I, Next: TypeList> {
    _phantom: PhantomData<(I, Next)>,
}

impl<I, Next: TypeList> TypeList for LocalNode<I, Next> {
    type Iter = I;
    type Next = Local<Next>;
}

impl<I, Next: TypeList> StorageType for LocalNode<I, Next> {
    type ListT<'a, Item> = ZeroCopyList<I, Item>;
}

// -----------Example usage of the Lists------------------
// this must be adapted to combine the storage location with the TypeList.

struct TestStruct<'a, Location>
where
    Location: StorageType,
{
    a: ListA<'a, Location>,       // Uses Location
    b: ListB<'a, Location::Next>, // Uses Location::Next
}

// Constructor for Local usage to enable type inference
impl<'a, I1, I2> TestStruct<'a, Local<LocalNode<I1, LocalNode<I2, TypeListEnd>>>>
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
impl<'a, TL: TypeList> Encode for TestStruct<'a, Local<TL>>
where
    Local<TL>: StorageType,
    TL::Next: StorageType,
    ListA<'a, Local<TL>>: Encode, // Encodes 'a' using the head iterator
    ListB<'a, <Local<TL> as TypeList>::Next>: Encode, // Encodes 'b' using the rest of the chain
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
    a: ListA<'a, Location>,
    b: ListB<'a, Location::Next>,
    c: Option<ListA<'a, <Location::Next as TypeList>::Next>>,
    d: Option<ListB<'a, <<Location::Next as TypeList>::Next as TypeList>::Next>>,
}

// Constructor for Local usage to enable type inference with default empty fields
impl<'a, I1, I2>
    TestStruct2<
        'a,
        Local<
            LocalNode<
                I1,
                LocalNode<
                    I2,
                    LocalNode<iter::Empty<u32>, LocalNode<iter::Empty<u16>, TypeListEnd>>,
                >,
            >,
        >,
    >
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
impl<'a, I1, I2, I3, I4>
    TestStruct2<'a, Local<LocalNode<I1, LocalNode<I2, LocalNode<I3, LocalNode<I4, TypeListEnd>>>>>>
where
    I1: Iterator<Item = u32>,
    I2: Iterator<Item = u16>,
    I3: Iterator<Item = u32>,
    I4: Iterator<Item = u16>,
{
    pub fn with_c<NewI3>(
        self,
        i3: NewI3,
    ) -> TestStruct2<
        'a,
        Local<LocalNode<I1, LocalNode<I2, LocalNode<NewI3, LocalNode<I4, TypeListEnd>>>>>,
    >
    where
        NewI3: Iterator<Item = u32>,
    {
        TestStruct2 {
            a: ListA::new(self.a.0.0),
            b: ListB::new(self.b.0.0),
            c: Some(ListA::new(i3)),
            d: self.d.map(|l| ListB::new(l.0.0)),
        }
    }

    pub fn with_d<NewI4>(
        self,
        i4: NewI4,
    ) -> TestStruct2<
        'a,
        Local<LocalNode<I1, LocalNode<I2, LocalNode<I3, LocalNode<NewI4, TypeListEnd>>>>>,
    >
    where
        NewI4: Iterator<Item = u16>,
    {
        TestStruct2 {
            a: ListA::new(self.a.0.0),
            b: ListB::new(self.b.0.0),
            c: self.c.map(|l| ListA::new(l.0.0)),
            d: Some(ListB::new(i4)),
        }
    }
}

impl<'a, TL: TypeList> Encode for TestStruct2<'a, Local<TL>>
where
    Local<TL>: StorageType,
    // We implicitly require the chain structure by requiring Encode on the fields
    ListA<'a, Local<TL>>: Encode,
    ListB<'a, <Local<TL> as TypeList>::Next>: Encode,
    ListA<'a, <<Local<TL> as TypeList>::Next as TypeList>::Next>: Encode,
    ListB<'a, <<<Local<TL> as TypeList>::Next as TypeList>::Next as TypeList>::Next>: Encode,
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
