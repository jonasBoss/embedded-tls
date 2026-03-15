#![allow(unused)]
use core::{convert::identity, iter, marker::PhantomData};

use crate::parse_encode::{Encode, Parse};

//------------Traits and zerocopy list type------------------
// these should stay as is, i do not expect these to change in any way
trait StorageType {
    type ListT<'a, Item>;
}
struct Local<Iter>(PhantomData<Iter>);
impl<Iter> StorageType for Local<Iter> {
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
    fn parse(
        buf: &mut crate::parse_buffer::ParseBuffer<'a>,
    ) -> Result<Self, crate::parse_buffer::ParseError> {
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
    fn parse(
        buf: &mut crate::parse_buffer::ParseBuffer<'a>,
    ) -> Result<Self, crate::parse_buffer::ParseError> {
        let len = buf.read_u16()? as usize;
        let mut buf = buf.slice(len)?;
        Ok(Self(Parse::parse(&mut buf)?))
    }
}
impl<'a, I> Encode for ListA<'a, Local<I>>
where
    <Local<I> as StorageType>::ListT<'a, u32>: Encode,
{
    fn encode(self, buf: &mut crate::buffer::CryptoBuffer) -> Result<(), crate::TlsError> {
        buf.with_u16_length(|buf| self.0.encode(buf))
    }
}
impl<'a, I> ListA<'a, Local<I>>
where
    <Local<I> as StorageType>::ListT<'a, u32>: Encode,
{
    fn new(iter: I) -> Self {
        Self(ZeroCopyList::new(iter))
    }
}

struct ListB<'a, Location: StorageType>(Location::ListT<'a, u16>);
impl<'a> Parse<'a> for ListB<'a, Remote> {
    fn parse(
        buf: &mut crate::parse_buffer::ParseBuffer<'a>,
    ) -> Result<Self, crate::parse_buffer::ParseError> {
        let len = buf.read_u16()? as usize;
        let mut buf = buf.slice(len)?;
        Ok(Self(Parse::parse(&mut buf)?))
    }
}
impl<'a, I> Encode for ListB<'a, Local<I>>
where
    <Local<I> as StorageType>::ListT<'a, u16>: Encode,
{
    fn encode(self, buf: &mut crate::buffer::CryptoBuffer) -> Result<(), crate::TlsError> {
        buf.with_u16_length(|buf| self.0.encode(buf))
    }
}
impl<'a, I> ListB<'a, Local<I>>
where
    <Local<I> as StorageType>::ListT<'a, u16>: Encode,
{
    fn new(iter: I) -> Self {
        Self(ZeroCopyList::new(iter))
    }
}

//------------Generic Type List------------------
// this probably needs some work

trait TypeList {
    type T;
    type Next: TypeList;
    type Trunc: TypeList;
}

struct TypeListT<T, Next>(PhantomData<(T, Next)>);
struct TypeListEnd;

impl<T, Next> TypeList for TypeListT<T, Next>
where
    Next: TypeList,
{
    type T = T;
    type Next = Next;
    type Trunc = TypeListT<T, TypeListEnd>;
}
impl TypeList for TypeListEnd {
    type T = ();
    type Next = TypeListEnd;
    type Trunc = TypeListEnd;
}

// -----------Example usage of the Lists------------------
// this must be adapted to combine the storage location with the TypeList.

struct TestStruct<'a, Location: StorageType> {
    a: ListA<'a, Location>, // for local storage this could be something like ListA(ZeroCopyList(Iter<u32>))
    b: ListB<'a, Location>, // for local storage this could be something like ListB(ZeroCopyList(FromFn<impl FnMut()->u16>))
}

impl<'a, IterTs> Encode for TestStruct<'a, Local<IterTs>> {
    fn encode(self, buf: &mut crate::buffer::CryptoBuffer) -> Result<(), crate::TlsError> {
        self.a.encode(buf)?;
        self.b.encode(buf)
    }
}


// --------------- Test code -------------------------
// this should work!!
fn test() {
    let iter_a = 0..32;
    let iter_b = [5, 3, 13].into_iter();
    let s = TestStruct {
        a: ListA::new(iter_a),
        b: ListB::new(iter_b),
    };
}
