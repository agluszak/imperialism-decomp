use super::{NEWS_TAB_NAME, NEWS_TEX_NAME, RetailAssetError, installed_path, read_file};
use crate::windows_1252;
use imperialism_model::NationId;
use std::collections::BTreeMap;
use std::path::Path;

/// TLanguageMgr::ReadPrepLUT. The English installation does not need a table.
#[derive(Debug)]
pub struct LanguageTable {
    pub(super) news_tab: String,
    pub(super) news_tex: String,
    pub(super) name_nation: NationId,
    forms: BTreeMap<(u8, u8), String>,
    country_column: Option<u8>,
    country_rows: Vec<u8>,
}

impl Default for LanguageTable {
    fn default() -> Self {
        Self::parse(&[])
    }
}

impl LanguageTable {
    pub(super) fn load(root: &Path, code: u32) -> Result<Self, RetailAssetError> {
        let bytes = code.to_le_bytes();
        let code = windows_1252::decode(&bytes[..3]);
        if !code.chars().all(|c| c.is_ascii_alphanumeric()) {
            return Err(super::invalid_resource_shape(root, "invalid language code"));
        }
        let path = installed_path(root, &format!("Data/preplut.{code}"));
        let data = if path.is_file() {
            read_file(&path)?
        } else {
            Vec::new()
        };
        Ok(Self::parse(&data))
    }

    fn parse(data: &[u8]) -> Self {
        let mut table = Self {
            news_tab: NEWS_TAB_NAME.to_owned(),
            news_tex: NEWS_TEX_NAME.to_owned(),
            name_nation: NationId::new(6),
            forms: BTreeMap::new(),
            country_column: None,
            country_rows: Vec::new(),
        };
        let mut columns = Vec::new();
        let mut rows = Vec::new();
        for line in data.split(|&byte| byte == b'\n') {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            match line.strip_prefix(b">").unwrap_or(line) {
                [b'#', ..] => break,
                [b'%', b'G', column, ..] => table.country_column = Some(*column),
                [b'%', b'N', kind @ (b'B' | b'X'), _, name @ ..] => {
                    let name = windows_1252::decode_fixed(name);
                    if !name.is_empty()
                        && !name.contains(['/', '\\', ':'])
                        && !matches!(name.as_str(), "." | "..")
                    {
                        if *kind == b'B' {
                            table.news_tab = name;
                        } else {
                            table.news_tex = name;
                        }
                    }
                }
                [b'%', b'R', number @ ..] => {
                    if let Some(nation) = std::str::from_utf8(number)
                        .ok()
                        .and_then(|n| n.trim().parse().ok())
                        .and_then(NationId::try_new)
                    {
                        table.name_nation = nation;
                    }
                }
                [b'%', b'[', first, _, last, _, start, _, end, extra @ ..] => {
                    table.forms.clear();
                    table.country_rows.clear();
                    columns = (*first..=*last).collect();
                    rows = (*start..=*end).collect();
                    if let [b',', from, _, to, ..] = extra {
                        rows.extend(*from..=*to);
                    }
                }
                [b'.', row, fields @ ..] if rows.contains(row) => {
                    let fields = if let Some(fields) = fields.strip_prefix(b"_") {
                        table.country_rows.push(*row);
                        fields
                    } else {
                        fields
                    };
                    let cells = fields
                        .split(|b| matches!(b, b'\t' | b'\r' | 0))
                        .filter(|cell| !cell.is_empty());
                    for (&column, cell) in columns.iter().zip(cells) {
                        table
                            .forms
                            .insert((*row, column), windows_1252::decode(cell));
                    }
                }
                _ => {}
            }
        }
        table
            .country_rows
            .sort_by_key(|code| rows.iter().position(|row| row == code));
        table.country_rows.dedup();
        table
    }

    pub(super) fn country_name_forms(&self, name: &str) -> Vec<(char, String)> {
        let Some(column) = self.country_column else {
            return Vec::new();
        };
        self.country_rows
            .iter()
            .filter_map(|&row| {
                let pattern = self.forms.get(&(row, column))?;
                let code = windows_1252::decode(&[row]).chars().next()?;
                Some((code, pattern.replace('*', name)))
            })
            .collect()
    }

    /// Plain labels omit the grammatical marker that templates still need.
    pub fn plain_country_name<'a>(&self, name: &'a str) -> &'a str {
        let mut chars = name.chars();
        match chars.next().and_then(windows_1252::byte_for) {
            Some(row) if row == b' ' || self.country_rows.contains(&row) => chars.as_str(),
            _ => name,
        }
    }

    /// The digit selects an argument. An optional lower-case letter selects its form.
    pub fn fill_brackets(&self, template: &str, args: &[&str]) -> String {
        let mut result = String::with_capacity(template.len());
        let mut rest = template;
        while let Some((before, after)) = rest.split_once('[') {
            result.push_str(before);
            let (field, tail) = after.split_once(']').unwrap_or((after, ""));
            rest = tail;
            let Some(index) = field.find(|c: char| c.is_ascii_digit()) else {
                continue;
            };
            let slot = usize::from(field.as_bytes()[index] - b'0');
            let Some(&value) = slot.checked_sub(1).and_then(|i| args.get(i)) else {
                continue;
            };
            let Some(&letter) = field
                .as_bytes()
                .get(index + 1)
                .filter(|c| c.is_ascii_lowercase())
            else {
                result.push_str(value);
                continue;
            };
            let mut chars = value.chars();
            let form = chars
                .next()
                .and_then(windows_1252::byte_for)
                .and_then(|row| self.forms.get(&(row, letter)));
            if let Some(pattern) = form {
                result.push_str(&pattern.replace('*', chars.as_str()));
            } else {
                result.push_str(value.strip_prefix(' ').unwrap_or(value));
            }
        }
        result.push_str(rest);
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn language_table_selects_news_names_and_inflects_bracket_arguments() {
        let table = LanguageTable::parse(
            b">%NX newsfr.tex\r\n%NB newsfr.tab\n%R 3\n%[a,b,m,n,x,x]\n.m_de *\tdu *\n.x\td\x92*\t* / *\n#\n%R 1"
        );
        assert_eq!(table.plain_country_name("mNord"), "Nord");
        assert_eq!(table.plain_country_name("Nord"), "Nord");
        assert_eq!(table.news_tab, "newsfr.tab");
        assert_eq!(table.news_tex, "newsfr.tex");
        assert_eq!(table.name_nation, NationId::new(3));
        assert_eq!(
            table.fill_brackets(
                "[name 1b], [2a], [2b], [3a], [3]",
                &["mNord", "xEst", " Sud"]
            ),
            "du Nord, d’Est, Est / Est, Sud,  Sud",
        );
    }

    #[test]
    fn country_choices_follow_table_order_and_only_include_marked_rows() {
        let table =
            LanguageTable::parse(b"%Gb\n%[a,b,m,o]\n.o_foo\tles *\n.nfoo\tun *\n.m_foo\tle *");
        assert_eq!(
            table.country_name_forms("Nord"),
            [('m', "le Nord".into()), ('o', "les Nord".into())]
        );
        assert!(
            LanguageTable::default()
                .country_name_forms("North")
                .is_empty()
        );
    }

    #[test]
    fn absent_language_table_preserves_plain_arguments_and_uses_english_defaults() {
        let table = LanguageTable::parse(b"");
        assert_eq!(table.name_nation, NationId::new(6));
        assert_eq!(
            table.fill_brackets("[2] / [1a] / [3]", &[" West", "East"]),
            "East / West / "
        );
    }
}
