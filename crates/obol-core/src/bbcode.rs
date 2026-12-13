use crate::crypto::Keyring;
use url::Url;

/// Escape HTML entities first, then apply safe BBCode transforms.
/// Neutralizes BBCode URL/XSS vectors by allowing ONLY http(s) or explicit '/'-relative paths,
/// blocking javascript:, data:, vbscript:, and protocol-relative '//'.
pub fn render_safe_bbcode(input: &str, keyring: Option<&Keyring>, proxy_host: &str) -> String {
    let mut out = String::with_capacity(input.len() + 32);
    let mut rest = input;

    while let Some(open) = rest.find('[') {
        out.push_str(&escape_html(&rest[..open]));
        let after_open = &rest[open..];
        if let Some((consumed, rendered)) = try_render_tag(after_open, keyring, proxy_host) {
            out.push_str(&rendered);
            rest = &after_open[consumed..];
        } else {
            out.push('[');
            rest = &after_open[1..];
        }
    }
    out.push_str(&escape_html(rest));
    out.replace('\n', "<br>\n")
}

fn try_render_tag(s: &str, keyring: Option<&Keyring>, proxy_host: &str) -> Option<(usize, String)> {
    for tag in ["b", "i", "u", "s", "code", "quote"] {
        let open = format!("[{tag}]");
        let close = format!("[/{tag}]");
        if s.len() >= open.len() && s[..open.len()].eq_ignore_ascii_case(&open) {
            if let Some(end) = find_ascii_ci(&s[open.len()..], &close) {
                let inner = &s[open.len()..open.len() + end];
                let total = open.len() + end + close.len();
                let rendered = match tag {
                    "b" => format!("<strong>{}</strong>", render_safe_bbcode(inner, keyring, proxy_host)),
                    "i" => format!("<em>{}</em>", render_safe_bbcode(inner, keyring, proxy_host)),
                    "u" => format!("<u>{}</u>", render_safe_bbcode(inner, keyring, proxy_host)),
                    "s" => format!("<del>{}</del>", render_safe_bbcode(inner, keyring, proxy_host)),
                    "code" => format!("<pre><code>{}</code></pre>", escape_html(inner)),
                    "quote" => format!("<blockquote>{}</blockquote>", render_safe_bbcode(inner, keyring, proxy_host)),
                    _ => unreachable!(),
                };
                return Some((total, rendered));
            }
        }
    }

    if s.len() >= 5 && s[..5].eq_ignore_ascii_case("[url=") {
        if let Some(bracket) = s.find(']') {
            let raw_href = &s[5..bracket];
            if let Some(end) = find_ascii_ci(&s[bracket + 1..], "[/url]") {
                let label = &s[bracket + 1..bracket + 1 + end];
                let total = bracket + 1 + end + 6;
                if let Some(safe) = sanitize_href(raw_href) {
                    let rendered = format!(
                        "<a href=\"{}\" rel=\"noopener noreferrer nofollow\">{}</a>",
                        escape_html(&safe),
                        render_safe_bbcode(label, keyring, proxy_host)
                    );
                    return Some((total, rendered));
                }
                return Some((total, escape_html(&s[..total])));
            }
        }
    }

    if s.len() >= 5 && s[..5].eq_ignore_ascii_case("[img]") {
        if let Some(end) = find_ascii_ci(&s[5..], "[/img]") {
            let raw_url = s[5..5 + end].trim();
            let total = 5 + end + 6;
            if let Some(safe) = sanitize_http_url(raw_url) {
                let final_src = if let Some(kr) = keyring {
                    let sig = kr.sign_image_proxy("bbcode", 0, 0, &safe);
                    let encoded = url_encode_component(&safe);
                    format!("{proxy_host}/api/v1/image-proxy?bucket=bbcode&w=0&h=0&sig={sig}&url={encoded}")
                } else {
                    safe
                };
                return Some((
                    total,
                    format!("<img src=\"{}\" loading=\"lazy\" alt=\"\">", escape_html(&final_src)),
                ));
            }
            return Some((total, escape_html(&s[..total])));
        }
    }

    None
}

pub fn sanitize_href(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.starts_with('/') && !trimmed.starts_with("//") {
        return Some(trimmed.to_string());
    }
    sanitize_http_url(trimmed)
}

pub fn sanitize_http_url(raw: &str) -> Option<String> {
    let parsed = Url::parse(raw.trim()).ok()?;
    match parsed.scheme() {
        "http" | "https" if parsed.host_str().is_some() => Some(parsed.to_string()),
        _ => None,
    }
}

pub fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(c),
        }
    }
    out
}

fn find_ascii_ci(haystack: &str, needle: &str) -> Option<usize> {
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.len() > h.len() {
        return None;
    }
    (0..=h.len() - n.len()).find(|&i| h[i..i + n.len()].eq_ignore_ascii_case(n))
}

fn url_encode_component(s: &str) -> String {
    let mut out = String::new();
    for b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(*b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_javascript_and_data_urls_and_escapes_html() {
        let xss = "[url=javascript:alert(1)]click[/url] [url=//evil.com]x[/url] <script>alert(1)</script>";
        let html = render_safe_bbcode(xss, None, "");
        assert!(!html.contains("href=\"javascript:"));
        assert!(!html.contains("href=\"//evil.com"));
        assert!(html.contains("&lt;script&gt;"));

        let safe = render_safe_bbcode("[b][url=https://example.org/x]ok[/url][/b]", None, "");
        assert!(safe.contains("<strong><a href=\"https://example.org/x\""));
    }

    #[test]
    fn proxies_images_with_signed_url() {
        let kr = Keyring::new("h", "i", "s");
        let html = render_safe_bbcode("[img]https://cdn.example/cover.jpg[/img]", Some(&kr), "");
        assert!(html.contains("/api/v1/image-proxy?bucket=bbcode&amp;w=0&amp;h=0&amp;sig="));
        assert!(!html.contains("src=\"https://cdn.example"));
    }
}
