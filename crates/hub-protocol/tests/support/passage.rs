//! A reference text model over generated books and a durable progress
//! store with scripted faults: the contract a reader engine's `Passage` and
//! `Progress` meet. Text is generated already normalized, so extraction
//! fidelity (drift from a real parser, entities, hidden and alt text, RTL
//! and CJK shaping) stays the engine's to prove.

use std::collections::VecDeque;

use newt_hub_protocol::{
    crypto::sha256,
    hub::{
        Hash,
        sync::{Commit, Locator, Passage, Progress, Resolved},
    },
};

pub const MODEL: u64 = 1;
const QUOTE_CHARS: usize = 24;
const QUOTE_BYTES: usize = 82;
const WORDS: [&str; 12] = [
    "lantern",
    "river",
    "café",
    "naïve",
    "שלום",
    "ספר",
    "كتاب",
    "نهر",
    "読書",
    "灯台の光",
    "川",
    "harbour",
];
/// Recurs in every chapter, so its quote is never unique.
pub const REFRAIN: &str = "and the tide came in again";

/// A position in code points: the reader's own layout-independent terms.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Spot {
    pub spine: usize,
    pub offset: usize,
}

#[derive(Clone)]
pub struct Book {
    pub chapters: Vec<(String, Vec<char>)>,
    /// Resolves that find the text unreadable before it reads again.
    pub unavailable: usize,
}

impl Book {
    /// `count` chapters of mixed scripts with a recurring refrain. `prefix`
    /// names the hrefs, so another edition can lay out its spine apart.
    pub fn generated(count: usize, prefix: &str, seed: u64) -> Self {
        let mut state = seed | 1;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let chapters = (0..count)
            .map(|spine| {
                let words = 60 + next() as usize % 400;
                let mut text = String::new();
                for word in 0..words {
                    if word > 0 {
                        text.push(' ');
                    }
                    if word % 37 == 20 {
                        text.push_str(REFRAIN);
                    } else {
                        text.push_str(WORDS[next() as usize % WORDS.len()]);
                    }
                }
                (format!("{prefix}-{spine:03}.xhtml"), text.chars().collect())
            })
            .collect();
        Self {
            chapters,
            unavailable: 0,
        }
    }

    /// The bounded quote at `spot`: up to 24 code points, cut on a code
    /// point boundary to fit 82 bytes.
    pub fn quote(&self, spot: Spot) -> String {
        let mut quote = String::new();
        let text = &self.chapters[spot.spine].1;
        for &char in text[spot.offset..].iter().take(QUOTE_CHARS) {
            if quote.len() + char.len_utf8() > QUOTE_BYTES {
                break;
            }
            quote.push(char);
        }
        quote
    }

    pub fn capture(&self, spot: Spot) -> Vec<u8> {
        let (href, text) = &self.chapters[spot.spine];
        Locator {
            text_model: MODEL,
            spine: spot.spine as u64,
            href,
            offset: spot.offset as u64,
            length: text.len() as u64,
            quote: &self.quote(spot),
        }
        .encode()
        .unwrap()
    }

    /// The start of the first refrain at or after `from` in `spine`.
    pub fn refrain(&self, spine: usize, from: usize) -> Spot {
        let text: String = self.chapters[spine].1[from..].iter().collect();
        let bytes = text.find(REFRAIN).unwrap();
        Spot {
            spine,
            offset: from + text[..bytes].chars().count(),
        }
    }

    /// Insert `words` at `at` in `spine`'s text, as a re-extraction might.
    pub fn drift(&mut self, spine: usize, at: usize, words: &str) {
        let text = &mut self.chapters[spine].1;
        let tail = text.split_off(at);
        text.extend(words.chars());
        text.extend(tail);
    }
}

impl Passage for Book {
    type Position = Spot;

    /// Book, spine, href, text model, length and anchor; then a unique
    /// quote in the same chapter; then the chapter fraction.
    fn resolve(&mut self, locator: &Locator<'_>) -> Resolved<Spot> {
        if self.unavailable > 0 {
            self.unavailable -= 1;
            return Resolved::Unavailable;
        }
        let Ok(spine) = usize::try_from(locator.spine) else {
            return Resolved::Refused;
        };
        let Some((href, text)) = self.chapters.get(spine) else {
            return Resolved::Refused;
        };
        if locator.text_model != MODEL
            || href != locator.href
            || locator.offset > locator.length
            || locator.length == 0
        {
            return Resolved::Refused;
        }
        let quote: Vec<char> = locator.quote.chars().collect();
        let at = |offset: usize| {
            text.get(offset..)
                .is_some_and(|rest| rest.starts_with(&quote))
        };
        let offset = locator.offset as usize;
        if text.len() as u64 == locator.length && at(offset) {
            return Resolved::Exact(Spot { spine, offset });
        }
        let mut found = (0..=text.len()).filter(|&offset| at(offset));
        if !quote.is_empty()
            && let (Some(offset), None) = (found.next(), found.next())
        {
            return Resolved::Recovered(Spot { spine, offset });
        }
        let offset =
            (u128::from(locator.offset) * text.len() as u128 / u128::from(locator.length)) as usize;
        Resolved::Approximate(Spot { spine, offset })
    }
}

/// A text model that places every locator where it says, for flows that
/// test the journal rather than the text.
pub struct Anywhere;

impl Passage for Anywhere {
    type Position = Spot;

    fn resolve(&mut self, locator: &Locator<'_>) -> Resolved<Spot> {
        Resolved::Exact(Spot {
            spine: locator.spine as usize,
            offset: locator.offset as usize,
        })
    }
}

/// A page layout of `.0` code points a page, for the page-number control.
pub struct Layout(pub usize);

impl Layout {
    pub fn page(&self, spot: Spot) -> usize {
        spot.offset / self.0
    }

    pub fn start(&self, spine: usize, page: usize) -> Spot {
        Spot {
            spine,
            offset: page * self.0,
        }
    }

    /// Whether the page showing `shown` holds `spot`'s passage.
    pub fn shows(&self, shown: Spot, spot: Spot) -> bool {
        shown.spine == spot.spine && self.page(shown) == self.page(spot)
    }
}

/// How the next commit fails.
#[derive(Clone, Copy, Debug)]
pub enum Fault {
    /// Nothing is written.
    Fail,
    /// Written, but sync or read-back is uncertain.
    Landed,
    /// Not written, and reported as uncertain.
    Lost,
    /// The device resets mid-commit, before anything is written.
    Reset,
}

/// Durable local progress: survives every reboot in these tests.
#[derive(Clone, Default)]
pub struct Store {
    pub record: Option<(u32, Spot, Option<Hash>)>,
    /// Writes that reached the record.
    pub writes: usize,
    pub faults: VecDeque<Fault>,
    /// Runs once the next commit is written, to fault what follows it.
    pub on_commit: Option<fn()>,
}

impl Store {
    pub fn at(spot: Spot) -> Self {
        let mut store = Self::default();
        store.read(spot);
        store.writes = 0;
        store
    }

    pub fn spot(&self) -> Option<Spot> {
        self.record.map(|(_, spot, _)| spot)
    }

    /// The reader turns to `spot`: an ordinary save with no apply.
    pub fn read(&mut self, spot: Spot) {
        self.write(spot, None);
    }

    fn write(&mut self, spot: Spot, apply: Option<Hash>) {
        let sequence = self.record.map_or(1, |(sequence, ..)| sequence + 1);
        self.record = Some((sequence, spot, apply));
        self.writes += 1;
    }
}

impl Progress for Store {
    type Position = Spot;

    fn identity(&self) -> Hash {
        sha256(format!("{:?}", self.record).as_bytes())
    }

    fn applied(&self, apply: &Hash, target: &Spot) -> bool {
        self.record
            .is_some_and(|(_, spot, applied)| spot == *target && applied == Some(*apply))
    }

    fn commit(&mut self, spot: Spot, apply: Hash) -> Commit {
        match self.faults.pop_front() {
            Some(Fault::Fail) => Commit::Failed,
            Some(Fault::Lost) => Commit::Unconfirmed,
            Some(Fault::Reset) => panic!("the device reset mid-commit"),
            Some(Fault::Landed) => {
                self.write(spot, Some(apply));
                Commit::Unconfirmed
            }
            None => {
                self.write(spot, Some(apply));
                if let Some(then) = self.on_commit.take() {
                    then();
                }
                Commit::Confirmed
            }
        }
    }
}
