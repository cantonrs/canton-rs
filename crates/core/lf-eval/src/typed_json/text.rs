//! Text forms of numerics, dates and timestamps, and their parsing.

use super::LfType;

pub(super) fn rescale_exact(coeff: i128, from_scale: u8, to_scale: u8) -> Option<i128> {
    if from_scale == to_scale {
        return Some(coeff);
    }
    if from_scale < to_scale {
        let factor = 10i128.checked_pow(u32::from(to_scale - from_scale))?;
        coeff.checked_mul(factor)
    } else {
        let factor = 10i128.checked_pow(u32::from(from_scale - to_scale))?;
        (coeff % factor == 0).then(|| coeff / factor)
    }
}

#[inline]
fn u128_to_ascii_digits(mut n: u128, buf: &mut [u8; 40]) -> usize {
    let mut pos = buf.len();
    if n == 0 {
        pos -= 1;
        buf[pos] = b'0';
        return pos;
    }
    while n > 0 {
        pos -= 1;
        buf[pos] = b'0' + (n % 10) as u8;
        n /= 10;
    }
    pos
}

/// A numeric without trailing zeros but with at least one decimal digit (`Numeric.toString`): `0.0`, `16.67`.
pub(super) fn numeric_trimmed(coeff: i128, scale: u8) -> String {
    let mut buf = [0u8; 40];
    let pos = u128_to_ascii_digits(coeff.unsigned_abs(), &mut buf);
    let dslice = &buf[pos..];
    let scale = usize::from(scale);
    let mut out = String::with_capacity(dslice.len() + scale + 3);
    if coeff < 0 {
        out.push('-');
    }
    if scale == 0 {
        out.push_str(std::str::from_utf8(dslice).unwrap_or(""));
        out.push_str(".0");
        return out;
    }
    let frac_bytes: &[u8];
    if dslice.len() > scale {
        let split = dslice.len() - scale;
        out.push_str(std::str::from_utf8(&dslice[..split]).unwrap_or(""));
        out.push('.');
        frac_bytes = &dslice[split..];
        let trimmed = trim_trailing_ascii_zeros(frac_bytes);
        if trimmed.is_empty() {
            out.push('0');
        } else {
            out.push_str(std::str::from_utf8(trimmed).unwrap_or(""));
        }
    } else {
        out.push_str("0.");
        let trimmed = trim_trailing_ascii_zeros(dslice);
        if trimmed.is_empty() {
            out.push('0');
        } else {
            for _ in 0..(scale - dslice.len()) {
                out.push('0');
            }
            out.push_str(std::str::from_utf8(trimmed).unwrap_or(""));
        }
    }
    out
}

#[inline]
fn trim_trailing_ascii_zeros(mut s: &[u8]) -> &[u8] {
    while let Some((&b'0', rest)) = s.split_last() {
        s = rest;
    }
    s
}

/// A numeric as a plain decimal at its scale (`Numeric.toString`): `100.0000000000`, `-0.5000000000`.
pub(super) fn numeric_plain(coeff: i128, scale: u8) -> String {
    crate::render_numeric(coeff, scale)
}

/// The civil date of a day count since 1970-01-01.
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

#[inline]
fn push_2(out: &mut String, v: u32) {
    out.push((b'0' + (v / 10) as u8) as char);
    out.push((b'0' + (v % 10) as u8) as char);
}

#[inline]
fn push_date(out: &mut String, days: i64) {
    let (y, m, d) = civil_from_days(days);
    if (0..=9999).contains(&y) {
        let y = y as u32;
        out.push((b'0' + (y / 1000) as u8) as char);
        out.push((b'0' + ((y / 100) % 10) as u8) as char);
        out.push((b'0' + ((y / 10) % 10) as u8) as char);
        out.push((b'0' + (y % 10) as u8) as char);
    } else {
        use std::fmt::Write;
        let _ = write!(out, "{y:04}");
    }
    out.push('-');
    push_2(out, m as u32);
    out.push('-');
    push_2(out, d as u32);
}

#[inline]
fn push_datetime_prefix(out: &mut String, micros: i64) -> u32 {
    let seconds = micros.div_euclid(1_000_000);
    let fraction = micros.rem_euclid(1_000_000) as u32;
    let (days, rest) = (
        seconds.div_euclid(86_400),
        seconds.rem_euclid(86_400) as u32,
    );
    push_date(out, days);
    out.push('T');
    push_2(out, rest / 3600);
    out.push(':');
    push_2(out, (rest % 3600) / 60);
    out.push(':');
    push_2(out, rest % 60);
    fraction
}

#[inline]
fn push_6_digits(out: &mut String, f: u32) {
    out.push((b'0' + (f / 100_000) as u8) as char);
    out.push((b'0' + ((f / 10_000) % 10) as u8) as char);
    out.push((b'0' + ((f / 1_000) % 10) as u8) as char);
    out.push((b'0' + ((f / 100) % 10) as u8) as char);
    out.push((b'0' + ((f / 10) % 10) as u8) as char);
    out.push((b'0' + (f % 10) as u8) as char);
}

/// `YYYY-MM-DD` of a day count since the epoch.
pub fn format_date(days: i64) -> String {
    let mut out = String::with_capacity(10);
    push_date(&mut out, days);
    out
}

/// `YYYY-MM-DDTHH:MM:SS[.fff[fff]]Z` of microseconds since the epoch as Java's `Instant.toString` writes it: no fraction at a whole second,
/// otherwise three digits (milliseconds) or six.
pub fn format_timestamp(micros: i64) -> String {
    let mut out = String::with_capacity(27);
    let fraction = push_datetime_prefix(&mut out, micros);
    if fraction == 0 {
        out.push('Z');
    } else if fraction.is_multiple_of(1000) {
        let ms = fraction / 1000;
        out.push('.');
        out.push((b'0' + (ms / 100) as u8) as char);
        out.push((b'0' + ((ms / 10) % 10) as u8) as char);
        out.push((b'0' + (ms % 10) as u8) as char);
        out.push('Z');
    } else {
        out.push('.');
        push_6_digits(&mut out, fraction);
        out.push('Z');
    }
    out
}

/// Like [`format_timestamp`] with the fraction's trailing zeros dropped (`...:21.53937Z`): how a scan prints a contract's `created_at`.
pub fn format_timestamp_trimmed(micros: i64) -> String {
    let mut out = String::with_capacity(27);
    let fraction = push_datetime_prefix(&mut out, micros);
    if fraction != 0 {
        let digits = [
            b'0' + (fraction / 100_000) as u8,
            b'0' + ((fraction / 10_000) % 10) as u8,
            b'0' + ((fraction / 1_000) % 10) as u8,
            b'0' + ((fraction / 100) % 10) as u8,
            b'0' + ((fraction / 10) % 10) as u8,
            b'0' + (fraction % 10) as u8,
        ];
        let trimmed = trim_trailing_ascii_zeros(&digits);
        out.push('.');
        out.push_str(std::str::from_utf8(trimmed).unwrap_or(""));
    }
    out.push('Z');
    out
}

/// Like [`format_timestamp`] with the six digits of microseconds always (the scan's `formatRecordTime`).
pub fn format_timestamp_micros(micros: i64) -> String {
    let mut out = String::with_capacity(27);
    let fraction = push_datetime_prefix(&mut out, micros);
    out.push('.');
    push_6_digits(&mut out, fraction);
    out.push('Z');
    out
}

/// A numeric as Java's `BigDecimal.toString` writes it: plain while the adjusted exponent is at least -6, scientific (`0E-10`, `1.000E-7`)
/// below that.
pub fn format_numeric(coeff: i128, scale: u8) -> String {
    let mut buf = [0u8; 40];
    let pos = u128_to_ascii_digits(coeff.unsigned_abs(), &mut buf);
    let dslice = &buf[pos..];
    let scale_i64 = i64::from(scale);
    if scale_i64 == 0 {
        let mut out = String::with_capacity(dslice.len() + usize::from(coeff < 0));
        if coeff < 0 {
            out.push('-');
        }
        out.push_str(std::str::from_utf8(dslice).unwrap_or(""));
        return out;
    }
    let adjusted = dslice.len() as i64 - 1 - scale_i64;
    if adjusted >= -6 {
        let scale = usize::from(scale);
        let extra_zeros = if dslice.len() > scale {
            0
        } else {
            scale - dslice.len()
        };
        let cap = usize::from(coeff < 0)
            + if dslice.len() > scale {
                dslice.len() + 1
            } else {
                2 + extra_zeros + dslice.len()
            };
        let mut out = String::with_capacity(cap);
        if coeff < 0 {
            out.push('-');
        }
        if dslice.len() > scale {
            let split = dslice.len() - scale;
            out.push_str(std::str::from_utf8(&dslice[..split]).unwrap_or(""));
            out.push('.');
            out.push_str(std::str::from_utf8(&dslice[split..]).unwrap_or(""));
        } else {
            out.push_str("0.");
            for _ in 0..extra_zeros {
                out.push('0');
            }
            out.push_str(std::str::from_utf8(dslice).unwrap_or(""));
        }
        return out;
    }
    let mut out = String::with_capacity(dslice.len() + 8);
    if coeff < 0 {
        out.push('-');
    }
    out.push(dslice[0] as char);
    if dslice.len() > 1 {
        out.push('.');
        out.push_str(std::str::from_utf8(&dslice[1..]).unwrap_or(""));
    }
    out.push('E');
    if adjusted < 0 {
        out.push('-');
    } else {
        out.push('+');
    }
    let exp = adjusted.unsigned_abs();
    let mut exp_buf = [0u8; 20];
    let mut epos = exp_buf.len();
    let mut e = exp;
    if e == 0 {
        epos -= 1;
        exp_buf[epos] = b'0';
    } else {
        while e > 0 {
            epos -= 1;
            exp_buf[epos] = b'0' + (e % 10) as u8;
            e /= 10;
        }
    }
    out.push_str(std::str::from_utf8(&exp_buf[epos..]).unwrap_or(""));
    out
}

/// `ty` with the type variables `params` replaced by `args`.
pub(super) fn substitute(ty: &LfType, params: &[String], args: &[LfType]) -> LfType {
    let sub = |t: &LfType| Box::new(substitute(t, params, args));
    match ty {
        LfType::Var(v) => params
            .iter()
            .position(|p| p == v)
            .map_or_else(|| ty.clone(), |i| args[i].clone()),
        LfType::List(t) => LfType::List(sub(t)),
        LfType::Optional(t) => LfType::Optional(sub(t)),
        LfType::TextMap(t) => LfType::TextMap(sub(t)),
        LfType::GenMap(k, v) => LfType::GenMap(sub(k), sub(v)),
        LfType::Numeric(None) => ty.clone(),
        LfType::Con {
            package_id,
            module,
            name,
            args: inner,
        } => LfType::Con {
            package_id: package_id.clone(),
            module: module.clone(),
            name: name.clone(),
            args: inner.iter().map(|t| substitute(t, params, args)).collect(),
        },
        other => other.clone(),
    }
}

/// A decimal as text (plain, or as Java's `BigDecimal.toString` writes it with an exponent) at exactly `scale` decimal places.
pub fn numeric(text: &str, scale: u8) -> Option<(i128, u8)> {
    let (mantissa, exponent) = match text.split_once(['E', 'e']) {
        Some((m, e)) => (m, e.parse::<i32>().ok()?),
        None => (text, 0),
    };
    let negative = mantissa.starts_with('-');
    let digits = mantissa.trim_start_matches(['+', '-']);
    let (whole, frac) = digits.split_once('.').unwrap_or((digits, ""));
    if whole.is_empty() && frac.is_empty()
        || !whole
            .chars()
            .chain(frac.chars())
            .all(|c| c.is_ascii_digit())
    {
        return None;
    }
    let mut coeff: i128 = format!("{whole}{frac}").parse().ok()?;
    // the value is coeff * 10^(exponent - frac.len()); wanted: coeff' * 10^(-scale)
    let shift = exponent - frac.len() as i32 + i32::from(scale);
    if shift >= 0 {
        coeff = coeff.checked_mul(10i128.checked_pow(shift as u32)?)?;
    } else {
        let by = 10i128.checked_pow((-shift) as u32)?;
        if coeff % by != 0 {
            return None;
        }
        coeff /= by;
    }
    Some((if negative { -coeff } else { coeff }, scale))
}

/// Days since 1970-01-01 of a civil date (the proleptic Gregorian calendar).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// `YYYY-MM-DD` as days since the epoch.
pub fn date_days(text: &str) -> Option<i64> {
    let mut parts = text.split('-');
    let (y, m, d) = (
        parts.next()?.parse().ok()?,
        parts.next()?.parse().ok()?,
        parts.next()?.parse().ok()?,
    );
    (parts.next().is_none() && (1..=12).contains(&m) && (1..=31).contains(&d))
        .then(|| days_from_civil(y, m, d))
}

/// `YYYY-MM-DDTHH:MM:SS[.ffffff]Z` as microseconds since the epoch.
pub fn timestamp_micros(text: &str) -> Option<i64> {
    let text = text.strip_suffix('Z')?;
    let (date, time) = text.split_once('T')?;
    let (clock, fraction) = time.split_once('.').unwrap_or((time, ""));
    let mut hms = clock.split(':');
    let (h, m, s): (i64, i64, i64) = (
        hms.next()?.parse().ok()?,
        hms.next()?.parse().ok()?,
        hms.next()?.parse().ok()?,
    );
    if fraction.len() > 6 || !fraction.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let micros: i64 = format!("{fraction:0<6}").parse().ok()?;
    Some(((date_days(date)? * 24 + h) * 60 + m) * 60 * 1_000_000 + s * 1_000_000 + micros)
}
