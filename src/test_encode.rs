#![allow(unused)]
use core::{convert::identity, iter, marker::PhantomData};

use crate::parse_encode::{Encode, Parse};

//------------Traits and zerocopy list type------------------
// these should stay as is, i do not expect these to change in any way
trait StorageType: TypeList {
    type ListT<'a, Item>;
}
struct Local<Iter, NextIter>(PhantomData<(Iter, NextIter)>);
impl<Iter, NextIter> StorageType for Local<Iter, NextIter> {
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
impl<'a, Iter, NextIter> Encode for ListA<'a, Local<Iter, NextIter>>
where
    <Local<Iter, NextIter> as StorageType>::ListT<'a, u32>: Encode,
{
    fn encode(self, buf: &mut crate::buffer::CryptoBuffer) -> Result<(), crate::TlsError> {
        buf.with_u16_length(|buf| self.0.encode(buf))
    }
}
impl<'a, Iter, NextIter> ListA<'a, Local<Iter, NextIter>>
where
    <Local<Iter, NextIter> as StorageType>::ListT<'a, u32>: Encode,
{
    fn new(iter: Iter) -> Self {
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
impl<'a, Iter, NextIter> Encode for ListB<'a, Local<Iter, NextIter>>
where
    <Local<Iter, NextIter> as StorageType>::ListT<'a, u16>: Encode,
{
    fn encode(self, buf: &mut crate::buffer::CryptoBuffer) -> Result<(), crate::TlsError> {
        buf.with_u16_length(|buf| self.0.encode(buf))
    }
}
impl<'a, Iter, NextIter> ListB<'a, Local<Iter, NextIter>>
where
    <Local<Iter, NextIter> as StorageType>::ListT<'a, u16>: Encode,
{
    fn new(iter: Iter) -> Self {
        Self(ZeroCopyList::new(iter))
    }
}

//------------Generic Type List------------------
// this probably needs some work

trait TypeList {
    /// the next List Element
    type Next<T>: TypeList;
}

impl<Iter, NextIter> TypeList for Local<Iter, NextIter> {
    type Next<T> = Local<T, NextIter>;
}

impl TypeList for Remote {
    type Next<T> = Remote;
}

struct TypeListEnd;
impl TypeList for TypeListEnd {
    type Next<T> = TypeListEnd;
}

// -----------Example usage of the Lists------------------
// this must be adapted to combine the storage location with the TypeList.

struct TestStruct<'a, Location>
where
    Location: StorageType,
{
    a: ListA<'a, Location>, // for local storage this could be something like ListA(ZeroCopyList(Iter<u32>))
    b: ListB<'a, Location::Next>, // for local storage this could be something like ListB(ZeroCopyList(FromFn<impl FnMut()->u16>))
}

impl<'a, IterTs: TypeList> Encode for TestStruct<'a, Local<IterTs>> {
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
