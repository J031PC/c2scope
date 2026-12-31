//! The verdict and its JSON.
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Serialize, Deserialize, Hash)]
#[serde(rename_all = "kebab-case")]
pub enum Class {
    // the order of the classes: the first that applies wins (ORDER)
    Structure,
    Calls,
    TailMerge,
    SavedSet,
    #[serde(rename = "x87-fxch")]
    X87Fxch,
    Count,
    Values,
    FrameSize,
    BlockOrder,
    Motion,
    IssueOrder,
    OperandOrder,
    Slots,
    Registers,
    Pad,
    Match,
    Error,
}

pub const ORDER: [Class; 15] = [Class::Structure, Class::Calls, Class::TailMerge, Class::SavedSet, Class::X87Fxch, Class::Count,
    Class::Values, Class::FrameSize, Class::BlockOrder, Class::Motion, Class::IssueOrder, Class::OperandOrder, Class::Slots,
    Class::Registers, Class::Pad];

impl Class {
    pub fn name(self) -> &'static str {
        match self {
            Class::Structure => "structure", Class::Calls => "calls", Class::TailMerge => "tail-merge", Class::SavedSet => "saved-set",
            Class::X87Fxch => "x87-fxch", Class::Count => "count", Class::Values => "values", Class::FrameSize => "frame-size",
            Class::BlockOrder => "block-order", Class::Motion => "motion", Class::IssueOrder => "issue-order",
            Class::OperandOrder => "operand-order", Class::Slots => "slots", Class::Registers => "registers", Class::Pad => "pad",
            Class::Match => "match", Class::Error => "error",
        }
    }
    pub fn parse(s: &str) -> Option<Class> {
        ORDER.into_iter().chain([Class::Match, Class::Error]).find(|c| c.name() == s)
    }
    pub fn rank(self) -> usize {
        ORDER.iter().position(|c| *c == self).unwrap_or(ORDER.len())
    }
}

/// {class: count}, written as a JSON object.
#[derive(Clone, Default, Debug, PartialEq)]
pub struct Components(pub Vec<(Class, i64)>);

impl Components {
    pub fn get(&self, c: Class) -> i64 {
        self.0.iter().find(|x| x.0 == c).map_or(0, |x| x.1)
    }
}

impl Serialize for Components {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_map(self.0.iter().map(|x| (x.0.name(), x.1)))
    }
}

impl<'de> Deserialize<'de> for Components {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let m = std::collections::BTreeMap::<Class, i64>::deserialize(d)?;
        Ok(Components(m.into_iter().collect()))
    }
}

/// (symbol, our address, the original's address, our addend, the original's addend or null, exchanged)
pub type AddendRow = (String, i64, i64, i64, Option<i64>, bool);
/// (original va, draft va, original value, draft value)
pub type ConstDiff = (Option<i64>, Option<i64>, f64, f64);

#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct CaseOrder {
    pub order: Option<String>,
    pub draft_order: Option<String>,
    pub unread: Option<String>,
}

#[derive(Clone, Default, Serialize, Deserialize, Debug)]
#[serde(default)]
pub struct Res {
    #[serde(rename = "class", skip_serializing_if = "Option::is_none")]
    pub class: Option<Class>,
    pub sub: Option<String>,
    pub components: Components,
    pub detail: Vec<String>,
    pub n: [usize; 2],
    #[serde(skip_serializing_if = "Option::is_none")]
    pub regs: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reg_pairs: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub addends: Option<Vec<AddendRow>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub addends_order_only: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub addend_text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub frame: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notes: Option<Vec<String>>,
    /// absent: not computed (an error row); null: tsweep could not score
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bdiff: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub demoted: Option<Class>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub types: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub values: Option<Option<Vec<i64>>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub truth: Option<Truth>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub const_diffs: Option<Vec<ConstDiff>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub case_order: Option<Option<CaseOrder>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub in_place_share: Option<f64>,
}

impl Res {
    pub fn cls(&self) -> Class {
        self.class.unwrap_or(Class::Error)
    }
    pub fn label(&self) -> String {
        match self.sub.as_deref().filter(|s| !s.is_empty()) {
            Some(s) => format!("{}/{}", self.cls().name(), s),
            None => self.cls().name().to_string(),
        }
    }
    pub fn note(&mut self, at: Option<usize>, text: String) {
        let v = self.notes.get_or_insert_with(Vec::new);
        match at {
            Some(k) => v.insert(k, text),
            None => v.push(text),
        }
    }
}

#[derive(Clone, Serialize, Deserialize, Debug)]
#[serde(untagged)]
pub enum Truth {
    One(String),
    Any(Vec<String>),
}
