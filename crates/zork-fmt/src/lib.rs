//! Canonical formatter for flat clause-based Zork contracts.

pub fn format_source(source: &str) -> String {
    let mut out = String::new();
    for line in source.lines() {
        out.push_str(line.trim_end());
        out.push('\n');
    }
    out
}
