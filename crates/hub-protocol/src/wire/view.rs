use crate::{Decoder, Error};

use super::schema::{Form, Name};

/// A validated positional object. Named access uses the same schema as validation.
#[derive(Clone, Copy)]
pub struct View<'a> {
    form: Form,
    encoded: &'a [u8],
}

impl<'a> View<'a> {
    pub(super) fn new(form: Form, encoded: &'a [u8]) -> Self {
        Self { form, encoded }
    }

    #[cfg(feature = "client-crypto")]
    pub(crate) fn form(self) -> Form {
        self.form
    }

    pub fn encoded(self) -> &'a [u8] {
        self.encoded
    }

    pub fn field(self, index: usize) -> Result<Value<'a>, Error> {
        if self.form == Form::Inventory {
            return (index == 0)
                .then_some(Value(self.encoded))
                .ok_or(Error::Schema);
        }
        let mut fields = Value(self.encoded).items()?;
        if self.form.tag().is_some() {
            fields.next();
        }
        fields.nth(index).ok_or(Error::Schema)?
    }

    pub fn named(self, name: Name) -> Result<Value<'a>, Error> {
        let index = self.form.position(name).ok_or(Error::Schema)?;
        self.field(index)
    }

    pub(super) fn encoded_item_count(self) -> Result<usize, Error> {
        Decoder::new(self.encoded).array(self.encoded.len())
    }
}

#[derive(Clone, Copy)]
pub struct Value<'a>(&'a [u8]);

impl<'a> Value<'a> {
    pub fn encoded(self) -> &'a [u8] {
        self.0
    }

    pub fn is_null(self) -> bool {
        self.0 == [0xf6]
    }

    pub fn uint(self) -> Result<u64, Error> {
        Decoder::new(self.0).uint()
    }

    pub fn bytes(self) -> Result<&'a [u8], Error> {
        Decoder::new(self.0).bytes(self.0.len())
    }

    pub fn text(self) -> Result<&'a str, Error> {
        Decoder::new(self.0).text(self.0.len())
    }

    pub fn items(self) -> Result<impl Iterator<Item = Result<Value<'a>, Error>>, Error> {
        let mut decoder = Decoder::new(self.0);
        let count = decoder.array(self.0.len())?;
        Ok((0..count).map(move |_| decoder.item().map(Value)))
    }

    pub(crate) fn view(self, form: Form) -> View<'a> {
        View::new(form, self.0)
    }

    pub(crate) fn tag(self) -> Result<u64, Error> {
        self.items()?.next().ok_or(Error::Schema)??.uint()
    }
}
