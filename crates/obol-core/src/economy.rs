/// Tracker economics ("Obols", required ratio, ratio watch, request tax).
pub const GIB: u64 = 1024 * 1024 * 1024;

/// Compute required ratio from downloaded bytes and percentage of snatched torrents actively seeded [0.0..=1.0].
pub fn required_ratio(downloaded_bytes: u64, seeding_fraction: f64) -> f64 {
    let clamped = seeding_fraction.clamp(0.0, 1.0);
    let (r0, r100) = match downloaded_bytes {
        0..=4_999_999_999 => (0.0, 0.0),
        5_000_000_000..=19_999_999_999 => (0.15, 0.0),
        20_000_000_000..=59_999_999_999 => (0.30, 0.15),
        60_000_000_000..=99_999_999_999 => (0.45, 0.25),
        _ => (0.60, 0.60),
    };
    let raw = r0 - (r0 - r100) * clamped;
    (raw * 100.0).round() / 100.0
}

pub fn current_ratio(uploaded_bytes: u64, downloaded_bytes: u64) -> Option<f64> {
    if downloaded_bytes == 0 {
        None
    } else {
        Some(uploaded_bytes as f64 / downloaded_bytes as f64)
    }
}

pub fn meets_ratio(uploaded_bytes: u64, downloaded_bytes: u64, seeding_fraction: f64) -> bool {
    let req = required_ratio(downloaded_bytes, seeding_fraction);
    if req <= 0.0 {
        return true;
    }
    match current_ratio(uploaded_bytes, downloaded_bytes) {
        None => true,
        Some(r) => r + 1e-9 >= req,
    }
}

#[derive(Debug, Clone, Copy)]
pub struct SeededTorrent {
    pub size_bytes: u64,
    pub seeders: u32,
}

/// Hourly Obol bonus accrual formula favoring rare/well-kept torrents and larger sizes cleanly.
pub fn hourly_obols(torrents: &[SeededTorrent]) -> f64 {
    torrents
        .iter()
        .map(|t| {
            let gb = (t.size_bytes as f64) / (GIB as f64);
            let scarcity = 1.0 / (f64::from(t.seeders.max(1))).sqrt();
            (0.05 + 0.12 * gb.powf(0.6)) * scarcity
        })
        .sum()
}

pub fn net_bounty(gross_bytes: u64, tax_bps: u16) -> (u64, u64) {
    let tax = (gross_bytes.saturating_mul(u64::from(tax_bps))) / 10_000;
    (gross_bytes.saturating_sub(tax), tax)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ratio_and_bonus_math() {
        assert_eq!(required_ratio(2 * GIB, 0.0), 0.0);
        assert_eq!(required_ratio(120 * GIB, 0.5), 0.60);
        assert!(!meets_ratio(10 * GIB, 120 * GIB, 1.0));
        assert!(meets_ratio(75 * GIB, 120 * GIB, 1.0));

        let obols = hourly_obols(&[SeededTorrent {
            size_bytes: GIB,
            seeders: 1,
        }]);
        assert!((obols - 0.17).abs() < 1e-6);

        assert_eq!(net_bounty(10_000, 1000), (9_000, 1_000));
    }
}
