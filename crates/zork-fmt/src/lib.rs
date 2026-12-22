//! Canonical formatter for flat clause-based Zork contracts.

pub fn format_source(source: &str) -> String {
    let mut out = String::new();
    for line in source.lines() {
        out.push_str(line.trim_end());
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::format_source;

    #[test]
    fn normalizes_crlf_line_endings() {
        let input = "contract Token\r\n  version 1\r\n  entity State\r\n    supply: u128\r\n";
        let expected = "contract Token\n  version 1\n  entity State\n    supply: u128\n";
        assert_eq!(format_source(input), expected);
    }

    #[test]
    fn strips_trailing_whitespace_preserving_indentation() {
        let input = "contract Token   \n  version 1\t \n  entity State  \t\n    supply: u128   ";
        let expected = "contract Token\n  version 1\n  entity State\n    supply: u128\n";
        assert_eq!(format_source(input), expected);
    }

    #[test]
    fn formatting_is_idempotent() {
        let samples = [
            "",
            "contract A\r\n  version 1  \r\n",
            "contract B\n  entity S\n    x: u64\n",
            "  \t \r\n\ncontract C\n  action f()   \n    by anyone\t\n    does\n      return",
        ];
        for sample in samples {
            let once = format_source(sample);
            let twice = format_source(&once);
            assert_eq!(once, twice, "format_source should be idempotent for {:?}", sample);
        }
    }
}
