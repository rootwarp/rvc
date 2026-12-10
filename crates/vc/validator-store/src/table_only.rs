//! Read a validators-file struct only from a TOML table.
//!
//! A derived `Deserialize` also accepts a positional array (`visit_seq`). An
//! array has no keys, so `deny_unknown_fields` does not see an unknown key, and
//! a trailing element is dropped. These helpers pass only `visit_map` to the
//! derived visitor. An array is refused with `invalid type: …, expected a table`.

use std::fmt;
use std::marker::PhantomData;

use serde::de::{Deserialize, Deserializer, MapAccess, Visitor};

/// `#[serde(default, deserialize_with = "table_only::optional")]` for an
/// `Option<T>` field. An absent key stays `None` through `default`.
pub(crate) fn optional<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(TableDeserializer(deserializer)).map(Some)
}

/// `#[serde(default, deserialize_with = "table_only::rows")]` for a `Vec<T>`
/// field. Each element must be a table.
pub(crate) fn rows<'de, D, T>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    let rows = Vec::<Row<T>>::deserialize(deserializer)?;
    Ok(rows.into_iter().map(|Row(row)| row).collect())
}

struct Row<T>(T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Row<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        T::deserialize(TableDeserializer(deserializer)).map(Row)
    }
}

/// Gives the derived visitor of `T` to the inner deserializer inside
/// [`TableVisitor`].
struct TableDeserializer<D>(D);

impl<'de, D: Deserializer<'de>> Deserializer<'de> for TableDeserializer<D> {
    type Error = D::Error;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.0.deserialize_any(TableVisitor(visitor, PhantomData))
    }

    fn deserialize_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.0.deserialize_struct(name, fields, TableVisitor(visitor, PhantomData))
    }

    fn is_human_readable(&self) -> bool {
        self.0.is_human_readable()
    }

    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
        bytes byte_buf option unit unit_struct newtype_struct seq tuple
        tuple_struct map enum identifier ignored_any
    }
}

/// Forwards `visit_map` only. Each other input is an `invalid type` error.
struct TableVisitor<'de, V>(V, PhantomData<&'de ()>);

impl<'de, V: Visitor<'de>> Visitor<'de> for TableVisitor<'de, V> {
    type Value = V::Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a table")
    }

    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
        self.0.visit_map(map)
    }
}
