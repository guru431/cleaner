//! Preparation and finalization of one cleaning pass. The Python boundary
//! supplies the configured detectors and the live chat's entity resolver.
use crate::{
    entities::bare_label,
    restore::{TOLERANT, WRAPPED, label_bounds},
    text::Offsets,
};

#[derive(Default, Debug)]
pub struct Labels {
    pub reserved: Vec<String>,
    pub foreign: Vec<String>,
    pub notices: Vec<(usize, usize)>,
}

// The canonical spelling is protected in *both* display styles. Wrapped
// foreign labels also protect their exact range, except in strict .env mode.
pub fn scan_labels<E>(
    text: &str,
    strict: bool,
    answer: bool,
    mut issued: impl FnMut(&str) -> Result<bool, E>,
) -> Result<Labels, E> {
    let mut result = Labels::default();
    if !text.contains('_') {
        return Ok(result);
    }
    for caps in TOLERANT.captures_iter(text) {
        if label_bounds(text, &caps) {
            let bare = bare_label(&caps[2], &caps[3]);
            let angle = format!("<{bare}>");
            let square = format!("[[{bare}]]");
            if !issued(&angle)? && !issued(&square)? {
                result.reserved.extend([angle, square]);
            }
        }
    }
    if !strict {
        let mut offsets = None;
        for m in WRAPPED.find_iter(text) {
            let raw = m.as_str();
            if issued(raw)? {
                continue;
            }
            if answer {
                result.reserved.push(raw.to_uppercase());
            } else {
                result.foreign.extend([raw.to_owned(), raw.to_uppercase()]);
            }
            let offsets = offsets.get_or_insert_with(|| Offsets::new(text));
            result
                .notices
                .push((offsets.character(m.start()), offsets.character(m.end())));
        }
    }
    Ok(result)
}

#[cfg(feature = "python")]
#[path = "pipeline_py.rs"]
mod python;
#[cfg(feature = "python")]
pub(crate) use python::clear_strings;
#[cfg(feature = "python")]
pub use python::register;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protected_labels_track_original_characters_and_both_styles() {
        let text = r"🌿[[ext_1]] <ORG_2> EMAIL\_٠٣ xTERM_4";
        let scan = |strict, answer| {
            scan_labels(text, strict, answer, |s| Ok::<_, ()>(s == "<ORG_2>")).unwrap()
        };
        let normal = scan(false, false);
        assert_eq!(normal.notices, [(1, 10)]);
        assert_eq!(normal.foreign, ["[[ext_1]]", "[[EXT_1]]"]);
        assert_eq!(normal.reserved, ["<EMAIL_3>", "[[EMAIL_3]]"]);
        assert!(scan(true, false).notices.is_empty());
        let reply = scan(false, true);
        assert!(reply.foreign.is_empty());
        assert_eq!(reply.reserved.last().unwrap(), "[[EXT_1]]");
    }
}
