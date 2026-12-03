//! Quartz/Canton 6-or-7-field UTC cron expression parser and next-trigger calculator (`Schedule.scala`, `CronTest.scala`).
//!
//! [CANTON-NOTE: SEMANTICS] Canton wraps Log4j2 `CronExpression` in GMT (`TimeZone.getTimeZone("GMT")`):
//! - Fields: `seconds minutes hours day-of-month month day-of-week [year]` (6 or 7 whitespace-separated fields).
//! - Maximum raw length: 300 characters (`String300`).
//! - Quartz day exclusivity: exactly one of `day-of-month` or `day-of-week` must be `?`.
//! - Day-of-week numbering: `1 = SUN` .. `7 = SAT` (named aliases `SUN..SAT` and `JAN..DEC` supported).

use std::collections::BTreeSet;
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_CRON_LEN: usize = 300;
const MIN_YEAR: i32 = 1970;
const MAX_YEAR: i32 = 2099;

/// Parsed 6-or-7-field Quartz/Canton UTC cron expression.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CronExpr {
    raw: String,
    seconds: Vec<u8>,
    minutes: Vec<u8>,
    hours: Vec<u8>,
    dom: Option<Vec<u8>>,
    months: Vec<u8>,
    dow: Option<Vec<u8>>,
    years: Option<BTreeSet<i32>>,
}

impl CronExpr {
    /// Parses and validates a Canton/Quartz cron expression (`Schedule.scala:99-115`).
    pub fn parse(raw: &str) -> Result<Self, String> {
        if raw.len() > MAX_CRON_LEN {
            return Err(format!(
                "Invalid cron expression \"{raw}\": length {} exceeds maximum {MAX_CRON_LEN}",
                raw.len()
            ));
        }
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("cron expression cannot be empty".to_string());
        }
        let fields: Vec<&str> = trimmed.split_whitespace().collect();
        if fields.len() < 6 {
            return Err(format!(
                "Invalid cron expression \"{raw}\": Unexpected end of expression (expected 6 or 7 fields)."
            ));
        }
        if fields.len() > 7 {
            return Err(format!(
                "Invalid cron expression \"{raw}\": too many fields (expected 6 or 7)."
            ));
        }

        let seconds = parse_range_field(fields[0], 0, 59, |_| None)
            .map_err(|e| format!("Invalid cron expression \"{raw}\": seconds: {e}"))?;
        let minutes = parse_range_field(fields[1], 0, 59, |_| None)
            .map_err(|e| format!("Invalid cron expression \"{raw}\": minutes: {e}"))?;
        let hours = parse_range_field(fields[2], 0, 23, |_| None)
            .map_err(|e| format!("Invalid cron expression \"{raw}\": hours: {e}"))?;

        let dom_is_q = fields[3] == "?";
        let dow_is_q = fields[5] == "?";
        if !dom_is_q && !dow_is_q {
            return Err(format!(
                "Invalid cron expression \"{raw}\": Support for specifying both a day-of-week AND a day-of-month parameter is not implemented."
            ));
        }
        if dom_is_q && dow_is_q {
            return Err(format!(
                "Invalid cron expression \"{raw}\": '?' cannot be specified for both day-of-month and day-of-week."
            ));
        }

        let dom = if dom_is_q {
            None
        } else {
            Some(
                parse_range_field(fields[3], 1, 31, |_| None)
                    .map_err(|e| format!("Invalid cron expression \"{raw}\": day-of-month: {e}"))?,
            )
        };
        let months = parse_range_field(fields[4], 1, 12, parse_month_name)
            .map_err(|e| format!("Invalid cron expression \"{raw}\": month: {e}"))?;
        let dow = if dow_is_q {
            None
        } else {
            Some(
                parse_range_field(fields[5], 1, 7, parse_dow_name)
                    .map_err(|e| format!("Invalid cron expression \"{raw}\": day-of-week: {e}"))?,
            )
        };

        let years = if fields.len() == 7 {
            if fields[6] == "*" {
                None
            } else {
                Some(
                    parse_year_field(fields[6])
                        .map_err(|e| format!("Invalid cron expression \"{raw}\": year: {e}"))?,
                )
            }
        } else {
            None
        };

        Ok(Self {
            raw: trimmed.to_string(),
            seconds,
            minutes,
            hours,
            dom,
            months,
            dow,
            years,
        })
    }

    pub fn as_str(&self) -> &str {
        &self.raw
    }

    /// Returns the earliest UTC Unix timestamp strictly after `after_secs` that satisfies this cron expression,
    /// or `None` if no valid time exists within `[1970..=2099]` (`Cron.NoNextValidTimeAfter`).
    pub fn next_valid_time_after(&self, after_secs: i64) -> Option<i64> {
        let start = after_secs.checked_add(1)?.max(0);
        let (mut year, mut month, mut day, mut hour, mut minute, mut second) =
            civil_ymdhms_from_unix(start);

        let max_year = self
            .years
            .as_ref()
            .and_then(|ys| ys.last().copied())
            .unwrap_or(MAX_YEAR)
            .min(MAX_YEAR);

        while year <= max_year {
            if let Some(ys) = &self.years {
                if !ys.contains(&year) {
                    year = *ys.range((year + 1)..).next()?;
                    month = 1;
                    day = 1;
                    hour = 0;
                    minute = 0;
                    second = 0;
                    continue;
                }
            }

            let Some(&next_month) = self.months.iter().find(|&&m| m >= month) else {
                year += 1;
                month = 1;
                day = 1;
                hour = 0;
                minute = 0;
                second = 0;
                continue;
            };
            if next_month > month {
                month = next_month;
                day = 1;
                hour = 0;
                minute = 0;
                second = 0;
            }

            let dim = days_in_month(year, month);
            let mut found_day = None;
            for d in day..=dim {
                if self.day_matches(year, month, d) {
                    found_day = Some(d);
                    break;
                }
            }
            let Some(next_day) = found_day else {
                if month == 12 {
                    year += 1;
                    month = 1;
                } else {
                    month += 1;
                }
                day = 1;
                hour = 0;
                minute = 0;
                second = 0;
                continue;
            };
            if next_day > day {
                day = next_day;
                hour = 0;
                minute = 0;
                second = 0;
            }

            let Some(&next_hour) = self.hours.iter().find(|&&h| h >= hour) else {
                advance_one_day(&mut year, &mut month, &mut day);
                hour = 0;
                minute = 0;
                second = 0;
                continue;
            };
            if next_hour > hour {
                hour = next_hour;
                minute = 0;
                second = 0;
            }

            let Some(&next_min) = self.minutes.iter().find(|&&m| m >= minute) else {
                if hour == 23 {
                    advance_one_day(&mut year, &mut month, &mut day);
                    hour = 0;
                } else {
                    hour += 1;
                }
                minute = 0;
                second = 0;
                continue;
            };
            if next_min > minute {
                minute = next_min;
                second = 0;
            }

            let Some(&next_sec) = self.seconds.iter().find(|&&s| s >= second) else {
                if minute == 59 {
                    if hour == 23 {
                        advance_one_day(&mut year, &mut month, &mut day);
                        hour = 0;
                    } else {
                        hour += 1;
                    }
                    minute = 0;
                } else {
                    minute += 1;
                }
                second = 0;
                continue;
            };

            return Some(unix_from_civil_ymdhms(
                year, month, day, hour, minute, next_sec,
            ));
        }

        None
    }

    fn day_matches(&self, year: i32, month: u8, day: u8) -> bool {
        if let Some(dom) = &self.dom {
            return dom.binary_search(&day).is_ok();
        }
        if let Some(dow) = &self.dow {
            // Quartz: 1 = Sunday .. 7 = Saturday
            let q_dow = quartz_weekday(year, month, day);
            return dow.binary_search(&q_dow).is_ok();
        }
        false
    }
}

/// Current UTC Unix timestamp in whole seconds.
pub fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

fn parse_month_name(tok: &str) -> Option<u8> {
    match tok.to_ascii_uppercase().as_str() {
        "JAN" => Some(1),
        "FEB" => Some(2),
        "MAR" => Some(3),
        "APR" => Some(4),
        "MAY" => Some(5),
        "JUN" => Some(6),
        "JUL" => Some(7),
        "AUG" => Some(8),
        "SEP" => Some(9),
        "OCT" => Some(10),
        "NOV" => Some(11),
        "DEC" => Some(12),
        _ => None,
    }
}

fn parse_dow_name(tok: &str) -> Option<u8> {
    match tok.to_ascii_uppercase().as_str() {
        "SUN" => Some(1),
        "MON" => Some(2),
        "TUE" => Some(3),
        "WED" => Some(4),
        "THU" => Some(5),
        "FRI" => Some(6),
        "SAT" => Some(7),
        _ => None,
    }
}

fn parse_value(
    tok: &str,
    min: u8,
    max: u8,
    named: impl Fn(&str) -> Option<u8>,
) -> Result<u8, String> {
    let val = if let Some(n) = named(tok) {
        n
    } else {
        tok.parse::<u8>()
            .map_err(|_| format!("invalid value '{tok}'"))?
    };
    if val < min || val > max {
        return Err(format!("value {val} out of range {min}..={max}"));
    }
    Ok(val)
}

fn parse_range_field(
    field: &str,
    min: u8,
    max: u8,
    named: impl Fn(&str) -> Option<u8> + Copy,
) -> Result<Vec<u8>, String> {
    let mut set = BTreeSet::new();
    for part in field.split(',') {
        if part.is_empty() {
            return Err("empty list item".into());
        }
        let (range_part, step) = match part.split_once('/') {
            Some((lhs, rhs)) => {
                let step = rhs
                    .parse::<u8>()
                    .map_err(|_| format!("invalid step '{rhs}'"))?;
                if step == 0 {
                    return Err("step must be positive".into());
                }
                (lhs, step)
            }
            None => (part, 1),
        };
        let (start, end) = if range_part == "*" || range_part.is_empty() {
            (min, max)
        } else if let Some((a, b)) = range_part.split_once('-') {
            let start = parse_value(a, min, max, named)?;
            let end = parse_value(b, min, max, named)?;
            if start > end {
                return Err(format!("range start {start} > end {end}"));
            }
            (start, end)
        } else {
            let start = parse_value(range_part, min, max, named)?;
            let end = if part.contains('/') { max } else { start };
            (start, end)
        };
        let mut cur = start;
        while cur <= end {
            set.insert(cur);
            match cur.checked_add(step) {
                Some(next) => cur = next,
                None => break,
            }
        }
    }
    if set.is_empty() {
        return Err("empty value set".into());
    }
    Ok(set.into_iter().collect())
}

fn parse_year_field(field: &str) -> Result<BTreeSet<i32>, String> {
    let mut set = BTreeSet::new();
    for part in field.split(',') {
        if part.is_empty() {
            return Err("empty year item".into());
        }
        let (range_part, step) = match part.split_once('/') {
            Some((lhs, rhs)) => {
                let step = rhs
                    .parse::<i32>()
                    .map_err(|_| format!("invalid year step '{rhs}'"))?;
                if step <= 0 {
                    return Err("year step must be positive".into());
                }
                (lhs, step)
            }
            None => (part, 1),
        };
        let parse_y = |s: &str| -> Result<i32, String> {
            let y = s
                .parse::<i32>()
                .map_err(|_| format!("invalid year '{s}'"))?;
            if !(MIN_YEAR..=MAX_YEAR).contains(&y) {
                return Err(format!("year {y} out of range {MIN_YEAR}..={MAX_YEAR}"));
            }
            Ok(y)
        };
        let (start, end) = if range_part == "*" || range_part.is_empty() {
            (MIN_YEAR, MAX_YEAR)
        } else if let Some((a, b)) = range_part.split_once('-') {
            let start = parse_y(a)?;
            let end = parse_y(b)?;
            if start > end {
                return Err(format!("year range start {start} > end {end}"));
            }
            (start, end)
        } else {
            let start = parse_y(range_part)?;
            let end = if part.contains('/') { MAX_YEAR } else { start };
            (start, end)
        };
        let mut cur = start;
        while cur <= end {
            set.insert(cur);
            cur += step;
        }
    }
    if set.is_empty() {
        return Err("empty year set".into());
    }
    Ok(set)
}

fn is_leap_year(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i32, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 30,
    }
}

fn advance_one_day(year: &mut i32, month: &mut u8, day: &mut u8) {
    let dim = days_in_month(*year, *month);
    if *day < dim {
        *day += 1;
    } else if *month < 12 {
        *month += 1;
        *day = 1;
    } else {
        *year += 1;
        *month = 1;
        *day = 1;
    }
}

/// Howard Hinnant's civil-from-days algorithm (`z` days since 1970-01-01).
fn civil_from_days(z: i64) -> (i32, u8, u8) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    (year as i32, m as u8, d as u8)
}

fn days_from_civil(year: i32, month: u8, day: u8) -> i64 {
    let y = i64::from(year) - i64::from(month <= 2);
    let m = i64::from(month);
    let d = i64::from(day);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Quartz weekday: `1 = SUN, 2 = MON, ..., 7 = SAT`. 1970-01-01 was Thursday (`5`).
fn quartz_weekday(year: i32, month: u8, day: u8) -> u8 {
    let days = days_from_civil(year, month, day);
    let sun0 = (days + 4).rem_euclid(7);
    (sun0 + 1) as u8
}

fn civil_ymdhms_from_unix(secs: i64) -> (i32, u8, u8, u8, u8, u8) {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    let h = (rem / 3_600) as u8;
    let min = ((rem % 3_600) / 60) as u8;
    let sec = (rem % 60) as u8;
    (y, m, d, h, min, sec)
}

fn unix_from_civil_ymdhms(year: i32, month: u8, day: u8, hour: u8, minute: u8, second: u8) -> i64 {
    days_from_civil(year, month, day) * 86_400
        + i64::from(hour) * 3_600
        + i64::from(minute) * 60
        + i64::from(second)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_canton_crons_are_accepted() {
        for expr in [
            "/10 * * * * ? *",
            "10-20 0 * * * ? *",
            "* 0-10 7,19 * * ? *",
            "* * * * * ?",
            "0 0 * * * ?",
            "0 */10 * * * ?",
            "0 0 8 ? * SAT",
            "* * * ? * *",
            "0 /10 8,20 * 12 ? 2022",
        ] {
            assert!(CronExpr::parse(expr).is_ok(), "should accept {expr}");
        }
    }

    #[test]
    fn invalid_canton_crons_are_rejected() {
        for expr in [
            "",
            "   ",
            "obviously wrong",
            "* * * * *",
            "* * * * * ? foo",
            "* * * * * * *",
            "* * * ? * ?",
            "60 * * * * ?",
            "* * * 32 * ?",
            "* * * ? * MON-SUN",
        ] {
            assert!(CronExpr::parse(expr).is_err(), "should reject {expr}");
        }
        let too_long = "1".repeat(301);
        assert!(CronExpr::parse(&too_long).is_err());
    }

    #[test]
    fn next_valid_time_matches_canton_cron_test_vectors() {
        // CronTest.scala:55-74: "0 /10 8,20 * 12 ? 2022"
        let cron = CronExpr::parse("0 /10 8,20 * 12 ? 2022").expect("valid");
        let mut expected = Vec::new();
        for day in 1..=31u8 {
            for hour in [8u8, 20u8] {
                for minute in (0..60u8).step_by(10) {
                    expected.push(unix_from_civil_ymdhms(2022, 12, day, hour, minute, 0));
                }
            }
        }
        for pair in expected.windows(2) {
            let actual = cron.next_valid_time_after(pair[0]);
            assert_eq!(actual, Some(pair[1]));
        }

        // CronTest.scala:79-83: "* * * * * ? 2021" after 2022-12-01 returns None
        let past = CronExpr::parse("* * * * * ? 2021").expect("valid");
        let after_2021 = unix_from_civil_ymdhms(2022, 12, 1, 0, 0, 0);
        assert_eq!(past.next_valid_time_after(after_2021), None);
    }

    #[test]
    fn weekday_matching_matches_quartz_sat_sunday() {
        // 2026-12-05 is Saturday (7)
        let cron = CronExpr::parse("0 0 8 ? * SAT").expect("valid");
        let friday_midnight = unix_from_civil_ymdhms(2026, 12, 4, 0, 0, 0);
        let sat_8am = unix_from_civil_ymdhms(2026, 12, 5, 8, 0, 0);
        assert_eq!(cron.next_valid_time_after(friday_midnight), Some(sat_8am));
    }
}
