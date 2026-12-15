use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{text:?} is not a Go duration: {why}")]
pub struct BadDuration {
    pub text: String,
    pub why: &'static str,
}

pub fn parse(text: &str) -> Result<Duration, BadDuration> {
    let bad = |why| BadDuration {
        text: text.to_owned(),
        why,
    };
    if text == "0" {
        return Ok(Duration::ZERO);
    }
    if text.is_empty() {
        return Err(bad("empty"));
    }
    let mut rest = text;
    let mut nanos: u128 = 0;
    while !rest.is_empty() {
        let digits = rest
            .find(|c: char| !(c.is_ascii_digit() || c == '.'))
            .ok_or_else(|| bad("a number with no unit"))?;
        if digits == 0 {
            return Err(bad("a unit with no number"));
        }
        let (number, tail) = rest.split_at(digits);
        let unit_len = tail
            .find(|c: char| c.is_ascii_digit() || c == '.')
            .unwrap_or(tail.len());
        let (unit, next) = tail.split_at(unit_len);
        let scale: u128 = match unit {
            "ns" => 1,
            "us" | "µs" => 1_000,
            "ms" => 1_000_000,
            "s" => 1_000_000_000,
            "m" => 60_000_000_000,
            "h" => 3_600_000_000_000,
            _ => return Err(bad("an unknown unit")),
        };
        let (whole, fraction) = number.split_once('.').unwrap_or((number, ""));
        if whole.is_empty() && fraction.is_empty() {
            return Err(bad("a unit with no number"));
        }
        let whole: u128 = if whole.is_empty() {
            0
        } else {
            whole.parse().map_err(|_| bad("an unreadable number"))?
        };
        nanos = nanos
            .checked_add(whole.checked_mul(scale).ok_or_else(|| bad("too long"))?)
            .ok_or_else(|| bad("too long"))?;
        let mut place = scale;
        for digit in fraction.chars() {
            let d = u128::from(
                digit
                    .to_digit(10)
                    .ok_or_else(|| bad("an unreadable number"))?,
            );
            place /= 10;
            nanos += d * place;
        }
        rest = next;
    }
    let secs = u64::try_from(nanos / 1_000_000_000).map_err(|_| bad("too long"))?;
    let sub = u32::try_from(nanos % 1_000_000_000).map_err(|_| bad("too long"))?;
    Ok(Duration::new(secs, sub))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_forms_flux_manifests_use_parse_as_go_parses_them() {
        for (text, secs) in [
            ("1m", 60),
            ("1m0s", 60),
            ("10m", 600),
            ("5m30s", 330),
            ("1h", 3600),
            ("1h30m", 5400),
            ("30s", 30),
            ("0", 0),
        ] {
            assert_eq!(parse(text), Ok(Duration::from_secs(secs)), "{text}");
        }
        assert_eq!(parse("1.5s"), Ok(Duration::from_millis(1500)));
        assert_eq!(parse("500ms"), Ok(Duration::from_millis(500)));
    }

    #[test]
    fn what_go_refuses_is_refused() {
        for text in ["", "10", "m", "1d", "1 m", "-1m", "1m-"] {
            assert!(parse(text).is_err(), "{text}");
        }
    }
}
