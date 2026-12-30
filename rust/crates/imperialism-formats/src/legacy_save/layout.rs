//! Fields of sequential retail records. The same layout determines read order,
//! v62 write order and the minimum space needed before allocating a list.
//! Short reads are sticky on LegacyStream. Sections with their own errors or
//! context (like a minister's policy) stay in the enclosing parser.

use super::{model::LegacyFixedRecordList, town_name};
use crate::legacy_stream::{LegacyStream, LegacyWriter};

pub(super) trait Field<Encoding = Native>: Sized {
    fn read(stream: &mut LegacyStream<'_>) -> Self;
    fn write(&self, writer: &mut LegacyWriter);
    fn min_bytes(version: u32) -> usize;
}

pub(super) struct Native;
pub(super) struct BigEndian;

macro_rules! scalar {
    ($ty:ty $(=> $encoding:ty)?, $read:ident, $write:ident) => {
        impl Field $(<$encoding>)? for $ty {
            fn read(stream: &mut LegacyStream<'_>) -> Self {
                stream.$read()
            }

            fn write(&self, writer: &mut LegacyWriter) {
                writer.$write(*self);
            }

            fn min_bytes(_: u32) -> usize {
                size_of::<Self>()
            }
        }
    };
}

scalar!(u8, read_u8, write_u8);
scalar!(i8, read_i8, write_i8);
scalar!(i16, read_le_i16, write_le_i16);
scalar!(i32, read_le_i32, write_le_i32);
scalar!(u32, read_le_u32, write_le_u32);
scalar!(i16 => BigEndian, read_be_i16, write_be_i16);
scalar!(i32 => BigEndian, read_be_i32, write_be_i32);

impl<T: Field<E>, E, const N: usize> Field<E> for [T; N] {
    fn read(stream: &mut LegacyStream<'_>) -> Self {
        std::array::from_fn(|_| T::read(stream))
    }

    fn write(&self, writer: &mut LegacyWriter) {
        for value in self {
            value.write(writer);
        }
    }

    fn min_bytes(version: u32) -> usize {
        N * T::min_bytes(version)
    }
}

// Enum order is the retail slot order for these tables. Only the values
// are on disk, with no count or discriminants.
impl<K: enum_map::Enum, T: Field<E>, E> Field<E> for enum_map::EnumMap<K, T> {
    fn read(stream: &mut LegacyStream<'_>) -> Self {
        Self::from_fn(|_| T::read(stream))
    }

    fn write(&self, writer: &mut LegacyWriter) {
        for value in self.values() {
            value.write(writer);
        }
    }

    fn min_bytes(version: u32) -> usize {
        enum_map::enum_len::<K>() * T::min_bytes(version)
    }
}

impl Field for String {
    fn read(stream: &mut LegacyStream<'_>) -> Self {
        stream.read_mfc_string()
    }

    fn write(&self, writer: &mut LegacyWriter) {
        writer.write_mfc_string(self);
    }

    fn min_bytes(_: u32) -> usize {
        1 // MFC's length prefix for an empty string
    }
}

impl<T: Field> Field for Vec<T> {
    fn read(stream: &mut LegacyStream<'_>) -> Self {
        let count = stream.read_list_count(T::min_bytes(stream.save_version));
        (0..count).map(|_| T::read(stream)).collect()
    }

    fn write(&self, writer: &mut LegacyWriter) {
        writer.write_le_u32(self.len() as u32);
        for value in self {
            value.write(writer);
        }
    }

    fn min_bytes(_: u32) -> usize {
        4
    }
}

pub(super) struct ShortList<const HEAD_FIRST: bool = false>;
// TSortedList inserts each deserialized ship at the head.
pub(super) type HeadFirstShips = ShortList<true>;

impl<T: Field, const HEAD_FIRST: bool> Field<ShortList<HEAD_FIRST>> for Vec<T> {
    fn read(stream: &mut LegacyStream<'_>) -> Self {
        let count = stream.read_short_count(T::min_bytes(stream.save_version));
        let mut items: Vec<_> = (0..count).map(|_| T::read(stream)).collect();
        if HEAD_FIRST {
            items.reverse();
        }
        items
    }

    fn write(&self, writer: &mut LegacyWriter) {
        writer.write_le_u16(self.len() as u16);
        if HEAD_FIRST {
            self.iter().rev().for_each(|item| item.write(writer));
        } else {
            self.iter().for_each(|item| item.write(writer));
        }
    }

    fn min_bytes(_: u32) -> usize {
        2
    }
}

impl Field for LegacyFixedRecordList {
    fn read(stream: &mut LegacyStream<'_>) -> Self {
        let record_size = stream.read_le_u16();
        let width = usize::from(record_size);
        Self {
            record_size,
            records: (0..stream.read_list_count(width))
                .map_while(|_| stream.read_bytes(width).map(<[u8]>::to_vec))
                .collect(),
        }
    }

    fn write(&self, writer: &mut LegacyWriter) {
        writer.write_le_u16(self.record_size);
        writer.write_le_u32(self.records.len() as u32);
        for record in &self.records {
            assert_eq!(record.len(), usize::from(self.record_size));
            writer.write_bytes(record);
        }
    }

    fn min_bytes(_: u32) -> usize {
        6
    }
}

pub(super) struct Since<const VERSION: u32>;

impl<const VERSION: u32> Field<Since<VERSION>> for i32 {
    fn read(stream: &mut LegacyStream<'_>) -> Self {
        stream.read_le_i32_since(VERSION)
    }

    fn write(&self, writer: &mut LegacyWriter) {
        writer.write_le_i32(*self);
    }

    fn min_bytes(version: u32) -> usize {
        if version >= VERSION { 4 } else { 0 }
    }
}

pub(super) struct BigEndianSince<const VERSION: u32, const MISSING: i16>;

impl<const VERSION: u32, const MISSING: i16> Field<BigEndianSince<VERSION, MISSING>> for i16 {
    fn read(stream: &mut LegacyStream<'_>) -> Self {
        if stream.save_version >= VERSION {
            stream.read_be_i16()
        } else {
            MISSING
        }
    }

    fn write(&self, writer: &mut LegacyWriter) {
        writer.write_be_i16(*self);
    }

    fn min_bytes(version: u32) -> usize {
        if version >= VERSION { 2 } else { 0 }
    }
}

pub(super) struct GrantCost;

impl Field<GrantCost> for i32 {
    fn read(stream: &mut LegacyStream<'_>) -> Self {
        if stream.save_version >= 0x3e {
            stream.read_le_i32()
        } else {
            i32::from(stream.read_le_u16())
        }
    }

    fn write(&self, writer: &mut LegacyWriter) {
        writer.write_le_i32(*self);
    }

    fn min_bytes(version: u32) -> usize {
        if version >= 0x3e { 4 } else { 2 }
    }
}

pub(super) struct TownName;

impl Field<TownName> for String {
    fn read(stream: &mut LegacyStream<'_>) -> Self {
        town_name::decode(stream.read_array())
    }

    fn write(&self, writer: &mut LegacyWriter) {
        writer.write_bytes(&town_name::encode(self));
    }

    fn min_bytes(_: u32) -> usize {
        town_name::TOWN_NAME_LENGTH
    }
}

// TProductionOrder::ReadFrom overwrites the constructor value with the
// second word. The writer emits the authoritative quantity in both places.
pub(super) struct OrderQuantity;

impl Field<OrderQuantity> for i16 {
    fn read(stream: &mut LegacyStream<'_>) -> Self {
        stream.skip(2);
        stream.read_le_i16()
    }

    fn write(&self, writer: &mut LegacyWriter) {
        writer.write_le_i16(*self);
        writer.write_le_i16(*self);
    }

    fn min_bytes(_: u32) -> usize {
        4
    }
}

pub(super) struct ReportText<const WIDTH: usize>;

impl<const WIDTH: usize> Field<ReportText<WIDTH>> for String {
    fn read(stream: &mut LegacyStream<'_>) -> Self {
        let len = if stream.save_version < 0x2c {
            usize::from(stream.read_le_u16())
        } else {
            WIDTH
        };
        crate::windows_1252::decode_fixed(stream.read_bytes(len).unwrap_or_default())
    }

    fn write(&self, writer: &mut LegacyWriter) {
        writer.write_fixed_text(self, WIDTH);
    }

    fn min_bytes(version: u32) -> usize {
        if version < 0x2c { 2 } else { WIDTH }
    }
}
