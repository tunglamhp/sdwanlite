//! Thu nhỏ console lúc build: nguồn `src/console.html` giữ nguyên dễ đọc
//! và dễ rà soát, bản nhúng vào binary bỏ comment HTML, khoảng trắng đầu
//! dòng và khoảng trắng thừa trong CSS. Nội dung/chữ hiển thị không đổi;
//! test console kiểm các chuỗi bắt buộc trên bản đã thu nhỏ, ảnh chụp và
//! lab-test kiểm bản thật phục vụ qua HTTP/TLS.

use std::fmt::Write as _;

fn collapse_ws(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut last_space = true;
    for ch in text.chars() {
        if ch.is_whitespace() {
            if !last_space {
                out.push(' ');
                last_space = true;
            }
        } else {
            out.push(ch);
            last_space = false;
        }
    }
    out.trim().to_string()
}

fn minify_css(css: &str) -> String {
    let collapsed = collapse_ws(css);
    let mut out = String::with_capacity(collapsed.len());
    let chars: Vec<char> = collapsed.chars().collect();
    for (i, ch) in chars.iter().enumerate() {
        if *ch == ' ' {
            let prev = chars[..i].iter().rev().find(|c| **c != ' ');
            let next = chars[i + 1..].iter().find(|c| **c != ' ');
            // Bỏ khoảng trắng quanh dấu câu CSS; giữ khoảng trắng có nghĩa
            // (hậu duệ, giá trị nhiều phần, media query).
            if matches!(
                prev,
                Some('{') | Some('}') | Some(':') | Some(';') | Some(',')
            ) || matches!(
                next,
                Some('{') | Some('}') | Some(':') | Some(';') | Some(',')
            ) {
                continue;
            }
        }
        out.push(*ch);
    }
    out
}

fn minify_lines(text: &str, joiner: &str) -> String {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect::<Vec<_>>()
        .join(joiner)
}

fn strip_html_comments(html: &str) -> String {
    let mut out = String::with_capacity(html.len());
    let mut rest = html;
    while let Some(start) = rest.find("<!--") {
        out.push_str(&rest[..start]);
        match rest[start..].find("-->") {
            Some(end) => rest = &rest[start + end + 3..],
            None => return out,
        }
    }
    out.push_str(rest);
    out
}

fn minify(html: &str) -> String {
    let html = strip_html_comments(html);
    let mut out = String::with_capacity(html.len());
    let mut rest = html.as_str();
    loop {
        // Đoạn CSS/JS xử lý riêng; phần HTML còn lại gộp dòng bằng một
        // khoảng trắng để không dính chữ giữa hai dòng văn bản.
        let style_at = rest.find("<style>");
        let script_at = rest.find("<script>");
        let (at, open, close, is_css) = match (style_at, script_at) {
            (Some(a), Some(b)) if b < a => (b, "<script>", "</script>", false),
            (Some(a), _) => (a, "<style>", "</style>", true),
            (None, Some(b)) => (b, "<script>", "</script>", false),
            (None, None) => {
                let _ = write!(out, "{}", minify_lines(rest, " "));
                break;
            }
        };
        let _ = write!(out, "{}", minify_lines(&rest[..at], " "));
        let body_start = at + open.len();
        let Some(end) = rest[body_start..].find(close) else {
            let _ = write!(out, "{}", &rest[at..]);
            break;
        };
        let body = &rest[body_start..body_start + end];
        if is_css {
            let _ = write!(out, "{open}{}{close}", minify_css(body));
        } else {
            // JS giữ nguyên từng dòng (chỉ bỏ thụt lề/dòng trống) để không
            // đổi ngữ nghĩa chuỗi ký tự hay dấu chấm phẩy tự động.
            let _ = write!(out, "{open}{}{close}", minify_lines(body, "\n"));
        }
        rest = &rest[body_start + end + close.len()..];
    }
    out
}

fn main() {
    println!("cargo:rerun-if-changed=src/console.html");
    let html = std::fs::read_to_string("src/console.html").expect("read console.html");
    let out_dir = std::env::var("OUT_DIR").expect("OUT_DIR");
    std::fs::write(format!("{out_dir}/console.min.html"), minify(&html))
        .expect("write minified console");
}
