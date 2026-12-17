//! One line-art glyph per metric, drawn on a 24×24 grid with round strokes.

use crate::metric::Metric;
use crate::render::TEXT;

/// System and disk temperature share it.
const THERMOMETER: &str =
    r#"<path d="M14 14.8V4a2 2 0 0 0-4 0v10.8a4 4 0 1 0 4 0z"/><path d="M12 18v-6"/>"#;

/// Each metric's glyph. A table rather than a `match`, so adding a metric
/// adds a row, not a branch; `every_metric_has_exactly_one_glyph` checks
/// the table is complete.
const GLYPHS: [(Metric, &str); 12] = [
    (
        Metric::Cpu,
        r#"<rect x="6" y="6" width="12" height="12" rx="1"/><path d="M9 2v4M15 2v4M9 18v4M15 18v4M2 9h4M2 15h4M18 9h4M18 15h4"/>"#,
    ),
    (
        Metric::Ram,
        r#"<rect x="2" y="7" width="20" height="10" rx="1"/><path d="M6 11v2M10 11v2M14 11v2M18 11v2M5 17v3M19 17v3"/>"#,
    ),
    (
        Metric::Network,
        r#"<path d="M7 4v14M3 14l4 4 4-4M17 20V6M13 10l4-4 4 4"/>"#,
    ),
    (Metric::SysTemp, THERMOMETER),
    (Metric::DiskTemp, THERMOMETER),
    (Metric::DiskHealth, r#"<path d="M3 12h4l2-5 4 10 2-5h6"/>"#),
    (
        Metric::Volume,
        r#"<ellipse cx="12" cy="6" rx="8" ry="3"/><path d="M4 6v12c0 1.7 3.6 3 8 3s8-1.3 8-3V6M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3"/>"#,
    ),
    (
        Metric::Pool,
        r#"<path d="M12 3l9 5-9 5-9-5z"/><path d="M3 13l9 5 9-5"/>"#,
    ),
    (
        Metric::Health,
        r#"<path d="M12 3l8 3v6c0 4.5-3.4 8.2-8 9-4.6-.8-8-4.5-8-9V6z"/><path d="M8.5 12l2.5 2.5 4.5-5"/>"#,
    ),
    (
        Metric::StorageIo,
        r#"<rect x="3" y="4" width="10" height="16" rx="2"/><path d="M6 16h4M18 4v16M15 7l3-3 3 3M15 17l3 3 3-3"/>"#,
    ),
    // A disk with a small clock: the LUN and the age of its snapshot.
    (
        Metric::Lun,
        r#"<ellipse cx="10" cy="5" rx="7" ry="2.5"/><path d="M3 5v11c0 1.4 3.1 2.5 7 2.5M17 5v4M3 10.5c0 1.4 3.1 2.5 7 2.5"/><circle cx="17" cy="17" r="5"/><path d="M17 14.5V17l2 1.2"/>"#,
    ),
    (
        Metric::Update,
        r#"<path d="M12 3v12M7 10l5 5 5-5M4 20h16"/>"#,
    ),
];

pub fn paths(metric: Metric) -> &'static str {
    GLYPHS
        .iter()
        .find(|(m, _)| *m == metric)
        .map_or("", |(_, p)| p)
}

/// The glyph's paths in its stroke style - defined once for every use.
fn group(metric: Metric) -> String {
    format!(
        r#"<g fill="none" stroke="{TEXT}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">{}</g>"#,
        paths(metric)
    )
}

/// A standalone SVG of the glyph, as a dial `pixmap` item accepts it.
pub fn svg(metric: Metric) -> String {
    format!(
        r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24">{}</svg>"#,
        group(metric)
    )
}

/// The glyph as a nested SVG, `size` units square at (`x`, `y`) of the
/// enclosing image.
pub fn placed(metric: Metric, x: u32, y: u32, size: u32) -> String {
    format!(
        r#"<svg x="{x}" y="{y}" width="{size}" height="{size}" viewBox="0 0 24 24">{}</svg>"#,
        group(metric)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_metric_has_a_glyph() {
        for m in Metric::ALL {
            let svg = svg(m);
            assert!(svg.starts_with("<svg") && svg.ends_with("</svg>"));
            assert!(!paths(m).is_empty(), "{m:?}");
        }
    }

    /// A 144×144 action icon: the glyph, white on the plugin's dark tile.
    fn icon_svg(metric: Metric) -> String {
        format!(
            r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 144 144"><rect width="144" height="144" rx="24" fill="#111827"/>{}</svg>"##,
            placed(metric, 30, 30, 84)
        )
    }

    fn icon_name(m: Metric) -> &'static str {
        m.uuid().rsplit('.').next().unwrap()
    }

    /// The committed icon sources match the glyphs, so a glyph edit can't
    /// leave the shipped key icons behind (run `scripts/render-icons.sh`).
    #[test]
    fn committed_icon_sources_match_the_glyphs() {
        let dir = format!("{}/assets/icon-src", env!("CARGO_MANIFEST_DIR"));
        for m in Metric::ALL {
            let path = format!("{dir}/{}.svg", icon_name(m));
            let committed = std::fs::read_to_string(&path).unwrap();
            assert_eq!(
                committed,
                icon_svg(m),
                "{path} is stale - run scripts/render-icons.sh"
            );
        }
        let plugin = std::fs::read_to_string(format!("{dir}/icon.svg")).unwrap();
        assert_eq!(plugin, icon_svg(Metric::Pool));
    }

    #[test]
    fn every_metric_has_exactly_one_glyph() {
        for m in Metric::ALL {
            let n = GLYPHS.iter().filter(|(g, _)| *g == m).count();
            assert_eq!(n, 1, "{m:?}");
            assert!(!paths(m).is_empty(), "{m:?}");
        }
        assert_eq!(GLYPHS.len(), Metric::ALL.len());
    }

    /// Writes the SVG sources of the PNG icons. Use `scripts/render-icons.sh`,
    /// which runs this and converts the result.
    #[test]
    #[ignore]
    fn write_icon_sources() {
        let dir = format!("{}/assets/icon-src", env!("CARGO_MANIFEST_DIR"));
        std::fs::create_dir_all(&dir).unwrap();
        for m in Metric::ALL {
            std::fs::write(format!("{dir}/{}.svg", icon_name(m)), icon_svg(m)).unwrap();
        }
        std::fs::write(format!("{dir}/icon.svg"), icon_svg(Metric::Pool)).unwrap();
    }
}
