#![allow(unused)]

use std::marker::PhantomData;

use crate::parse_encode::Encode;

use crate::parse_encode::{Nil, StorageType, ZeroCopyList, make_zerocopy_list};

pub struct LocalT<T>(PhantomData<T>);
impl<T> StorageType for LocalT<T> {
    type Next = Nil;
    type Inner = Nil;
    type Trunc = Nil;
    type ListType<'a, Item> = ZeroCopyList<T, Item>;
    type Binders<'a> = T;
}

pub struct TypeTree<T, Inner = Nil, Next = Nil>(PhantomData<(T, Inner, Next)>);
impl<T, Inner: StorageType, Next: StorageType> StorageType for TypeTree<T, Inner, Next> {
    type Next = Next;
    type Inner = Inner;
    type Trunc = TypeTree<T, Inner>;
    type ListType<'a, Item> = ZeroCopyList<T, Item>;
    type Binders<'a> = T;
}

pub struct TestStruct1<'a, Location: StorageType> {
    field_a: ListA<'a, Location::Inner>,
    field_b: ListA<'a, <Location::Next as StorageType>::Inner>,
}

impl<'a, I1, I2> TestStruct1<'a, TypeTree<Nil, I1, TypeTree<Nil, I2>>>
where
    I1: StorageType,
    I2: StorageType,
{
    fn new(field_a: ListA<'a, I1>, field_b: ListA<'a, I2>) -> Self {
        Self { field_a, field_b }
    }
}

impl<'a, I1, I2> Encode for TestStruct1<'a, TypeTree<Nil, I1, TypeTree<Nil, I2>>>
where
    I1: StorageType,
    I2: StorageType,
    ListA<'a, I1>: Encode,
    ListA<'a, I2>: Encode,
{
    fn encode(self, buf: &mut crate::buffer::CryptoBuffer) -> Result<(), crate::TlsError> {
        self.field_a.encode(buf)?;
        self.field_b.encode(buf)
    }
}

pub struct NestedStruct1<'a, Location: StorageType> {
    nest: Option<TestStruct1<'a, Location::Inner>>,
    field: Option<ListA<'a, <Location::Next as StorageType>::Inner>>,
}

impl<'a> NestedStruct1<'a, TypeTree<Nil, Nil, TypeTree<Nil>>> {
    fn new() -> Self {
        Self {
            nest: None,
            field: None,
        }
    }
}

impl<'a, I1, I2> NestedStruct1<'a, TypeTree<Nil, I1, TypeTree<Nil, I2>>>
where
    I1: StorageType,
    I2: StorageType,
{
    fn nest<I: StorageType>(
        self,
        new_nest: impl Into<Option<TestStruct1<'a, I>>>,
    ) -> NestedStruct1<'a, TypeTree<Nil, I, TypeTree<Nil, I2>>> {
        let Self { nest, field } = self;
        NestedStruct1 {
            nest: new_nest.into(),
            field,
        }
    }
    fn field<I: StorageType>(
        self,
        new_field: impl Into<Option<ListA<'a, I>>>,
    ) -> NestedStruct1<'a, TypeTree<Nil, I1, TypeTree<Nil, I>>> {
        let Self { nest, field } = self;
        NestedStruct1 {
            nest,
            field: new_field.into(),
        }
    }
}

impl<'a, I1, I2> Encode for NestedStruct1<'a, TypeTree<Nil, I1, TypeTree<Nil, I2>>>
where
    I1: StorageType,
    I2: StorageType,
    TestStruct1<'a, I1>: Encode,
    ListA<'a, I2>: Encode,
{
    fn encode(self, buf: &mut crate::buffer::CryptoBuffer) -> Result<(), crate::TlsError> {
        self.nest.map(|n| n.encode(buf)).transpose()?;
        self.field.map(|n| n.encode(buf)).transpose()?;
        Ok(())
    }
}
//make_zerocopy_list! {pub struct ListA<'a, Location>(u32);}

pub struct ListA<'a, Location: StorageType>(Location::ListType<'a, u32>);

impl<'a, Iter> Encode for ListA<'a, LocalT<Iter>>
where
    <LocalT<Iter> as StorageType>::ListType<'a, u32>: Encode,
{
    fn encode(self, buf: &mut crate::buffer::CryptoBuffer) -> Result<(), crate::TlsError> {
        buf.with_u16_length(|buf| self.0.encode(buf))
    }
}
impl<'a, Iter> ListA<'a, LocalT<Iter>>
where
    Iter: Iterator<Item = u32> + 'a,
{
    pub fn new(iter: Iter) -> Self {
        Self(ZeroCopyList::new(iter))
    }
}

#[cfg(test)]
mod tests {
    use crate::buffer::CryptoBuffer;

    use super::*;

    #[test]
    #[ignore = "must only compile"]
    fn construct() {
        let mut buf = CryptoBuffer::empty();
        let l1 = ListA::new(0..2);
        let l2 = ListA::new([2, 3, 4].into_iter());
        let l3 = ListA::new(
            [1, 2, 3, 3, 4]
                .into_iter()
                .filter_map(|n| (n % 2 == 0).then_some(n)),
        );

        let l4 = ListA::new((0..4).rev());

        let s = TestStruct1::new(l1, l2);
        let nested = NestedStruct1::new().field(l3).nest(s);

        let _ = nested.encode(&mut buf);
    }
}
