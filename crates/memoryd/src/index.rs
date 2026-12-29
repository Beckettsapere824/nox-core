//! A derived text index (T65).
//!
//! The index is not the truth. It is a projection over objects, so it can be
//! dropped and rebuilt, and a deletion must purge it or a deleted document
//! remains findable. That is the whole reason this module is small: the index
//! has no facts of its own, only terms pointing at digests.
//!
//! Terms are lowercased ASCII word runs. This is deliberately not a real
//! tokenizer; it is enough to prove that a purge reaches the search path.

use std::collections::BTreeMap;

/// An inverted index from term to the digests that contain it.
#[derive(Clone, Debug, Default)]
pub struct TextIndex {
    terms: BTreeMap<String, Vec<String>>,
    /// The text of each digest, kept so a rebuild after purge is possible.
    bodies: BTreeMap<String, String>,
}

impl TextIndex {
    pub fn new() -> Self {
        Self::default()
    }

    /// Index one object's text.
    pub fn add(&mut self, digest: &str, text: &str) {
        self.remove(digest);
        self.bodies.insert(digest.to_string(), text.to_string());
        for term in terms_of(text) {
            let entry = self.terms.entry(term).or_default();
            if !entry.iter().any(|d| d == digest) {
                entry.push(digest.to_string());
            }
        }
    }

    /// Remove an object from the index.
    pub fn remove(&mut self, digest: &str) -> bool {
        let had = self.bodies.remove(digest).is_some();
        for digests in self.terms.values_mut() {
            digests.retain(|d| d != digest);
        }
        self.terms.retain(|_, digests| !digests.is_empty());
        had
    }

    /// Digests whose text contains every term.
    pub fn search(&self, query: &str) -> Vec<String> {
        let mut result: Option<Vec<String>> = None;
        for term in terms_of(query) {
            let hits = self.terms.get(&term).cloned().unwrap_or_default();
            result = Some(match result {
                None => hits,
                Some(prev) => prev.into_iter().filter(|d| hits.contains(d)).collect(),
            });
        }
        let mut out = result.unwrap_or_default();
        out.sort();
        out
    }

    /// True when the digest has any indexed text.
    pub fn contains(&self, digest: &str) -> bool {
        self.bodies.contains_key(digest)
    }

    pub fn len(&self) -> usize {
        self.bodies.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bodies.is_empty()
    }

    /// Every digest the index still points at.
    pub fn digests(&self) -> Vec<String> {
        let mut out: Vec<String> = self.bodies.keys().cloned().collect();
        out.sort();
        out
    }
}

fn terms_of(text: &str) -> Vec<String> {
    text.split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| w.len() >= 2)
        .map(|w| w.to_ascii_lowercase())
        .collect()
}
