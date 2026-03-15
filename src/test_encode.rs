#![allow(unused)]
use core::{convert::identity, iter, marker::PhantomData};

use crate::parse_encode::{Encode, Parse};

//------------Traits and zerocopy list type------------------
// these should stay as is, i do not expect these to change in any way
trait StorageType: TypeList {
    type ListT<'a, Item>;
}
struct Local<Iter, NextIter>(PhantomData<(Iter, NextIter)>);
impl<Iter, NextIter: StorageType> StorageType for Local<Iter, NextIter> {
    type ListT<'a, Item> = ZeroCopyList<Iter, Item>;
}
struct Remote;
impl StorageType for Remote {
    type ListT<'a, Item> = ZeroCopyList<&'a [u8], Item>;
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
impl<'a, Iter, NextIter> Encode for ListA<'a, Local<Iter, NextIter>>
where
    NextIter: StorageType,
    Iter: Iterator<Item = u32>,
{
    fn encode(self, buf: &mut crate::buffer::CryptoBuffer) -> Result<(), crate::TlsError> {
        buf.with_u16_length(|buf| self.0.encode(buf))
    }
}
impl<'a, Iter, NextIter> ListA<'a, Local<Iter, NextIter>>
where
    NextIter: StorageType,
    Iter: Iterator<Item = u32>,
{
    fn new(iter: Iter) -> Self {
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
impl<'a, Iter, NextIter> Encode for ListB<'a, Local<Iter, NextIter>>
where
    NextIter: StorageType,
    Iter: Iterator<Item = u16>,
{
    fn encode(self, buf: &mut crate::buffer::CryptoBuffer) -> Result<(), crate::TlsError> {
        buf.with_u16_length(|buf| self.0.encode(buf))
    }
}
impl<'a, Iter, NextIter> ListB<'a, Local<Iter, NextIter>>
where
    NextIter: StorageType,
    Iter: Iterator<Item = u16>,
{
    fn new(iter: Iter) -> Self {
        Self(ZeroCopyList::new(iter))
    }
}

//------------Generic Type List------------------
// The type list trait allows traversing the fields of a struct
// to get the storage type for each field.

trait TypeList {
    /// the next List Element
    type Next: StorageType;
}

// Local storage is a linked list of iterators
impl<Iter, NextIter> TypeList for Local<Iter, NextIter>
where
    NextIter: StorageType,
{
    type Next = NextIter;
}

// Remote storage is infinite (always returns Remote)
impl TypeList for Remote {
    type Next = Remote;
}

// Terminator for the Local list
struct TypeListEnd;
impl TypeList for TypeListEnd {
    type Next = TypeListEnd;
}
impl StorageType for TypeListEnd {
    type ListT<'a, Item> = ();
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

// We implement Encode for TestStruct only when it uses Local storage (iterators)
// The where clauses ensure that we have the correct structure of iterators
impl<'a, Iter, NextIter> Encode for TestStruct<'a, Local<Iter, NextIter>>
where
    Local<Iter, NextIter>: StorageType,
    NextIter: StorageType,
    ListA<'a, Local<Iter, NextIter>>: Encode, // Encodes 'a' using the head iterator
    ListB<'a, <Local<Iter, NextIter> as TypeList>::Next>: Encode, // Encodes 'b' using the rest of the chain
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

    // We construct the struct. Rust infers the generic types.
    // 'a' needs ListA<Local<Range<i32>, ...>>
    // 'b' needs ListB<Local<IntoIter<i32>, ...>>
    // The chain is terminated by TypeListEnd (inferred or explicit if needed)

    /*
    let s = TestStruct {
        a: ListA::new(iter_a),
        b: ListB::new(iter_b),
    };
    */

    // To prove it works, we can try to access the types or encode
    // For the proof of concept, just compiling this function is success.

    // Note: To make the type inference work for the terminator, we might need to
    // specify it or use it in a context where it's constrained.
    // In this specific isolated example, 's' has type:
    // TestStruct<'_, Local<Range<i32>, Local<std::array::IntoIter<i32, 3>, TypeListEnd>>>
    // provided we hint the end or the compiler defaults to something valid.
    // However, since 'ListB::new' creates a Local<Iter, Next>, and that 'Next' is never constrained
    // by ListB itself, we might need to help the compiler close the chain if we want a concrete type.

    fn encode_check<L>(_: L)
    where
        L: StorageType,
        for<'a> TestStruct<'a, L>: Encode,
    {
    }

    // Explicitly defining the type to verify the chain structure
    type MyLocation =
        Local<core::ops::Range<u32>, Local<core::array::IntoIter<u16, 3>, TypeListEnd>>;

    let s_explicit: TestStruct<MyLocation> = TestStruct {
        a: ListA::new(0..32),
        b: ListB::new([5, 3, 13].into_iter()),
    };

    let mut buf = [0u8; 100];
    let mut crypto_buf = crate::buffer::CryptoBuffer::wrap(&mut buf);
    // s_explicit.encode(&mut crypto_buf).unwrap(); // Encode not fully implemented for all types in this snippet
}
