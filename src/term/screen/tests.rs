//! noiseshell_go's `term/screen_test.go`.

use super::*;

/// A screen row's contents, blanks as spaces, trailing blanks trimmed.
fn row(s: &Screen, r: isize) -> String {
    let (cols, _) = s.size();
    let mut out = String::new();
    for c in 0..cols as isize {
        let cell = s.cell(r, c);
        if cell.width == 0 {
            continue;
        }
        if cell.content.is_empty() {
            out.push(' ');
        } else {
            out.push_str(&cell.content);
        }
    }
    out.trim_end_matches(' ').to_string()
}

#[test]
fn print_and_wrap() {
    let mut s = Screen::new(5, 3);
    s.write(b"hello");
    assert_eq!(s.cursor(), (0, 4));
    assert!(s.wrap_pending());
    s.write(b"!");
    assert_eq!((row(&s, 0), row(&s, 1)), ("hello".into(), "!".into()));
    s.write(b"\r\nab\r\ncd");
    // The last line scrolled the screen up.
    assert_eq!(
        (row(&s, 0), row(&s, 1), row(&s, 2)),
        ("!".into(), "ab".into(), "cd".into())
    );
}

#[test]
fn cursor_and_erase() {
    let mut s = Screen::new(10, 4);
    s.write(b"0123456789\x1b[2;3Hab\x1b[1;5H\x1b[K\x1b[2D\x1b[1P");
    assert_eq!((row(&s, 0), row(&s, 1)), ("013".into(), "  ab".into()));
    assert_eq!(s.cursor(), (0, 2));
    s.write(b"\x1b[2J");
    assert_eq!((row(&s, 0), row(&s, 1)), (String::new(), String::new()));
    // Backspace, insert characters, tab.
    s.write(b"\x1b[Habc\x08\x08\x1b[2@X\tY");
    assert_eq!(row(&s, 0), "aX bc   Y");
}

#[test]
fn sgr() {
    let mut s = Screen::new(10, 2);
    s.write(b"\x1b[1;4;31;48;5;200mA\x1b[38;2;1;2;3mB\x1b[22;24;39mC\x1b[mD");
    let (a, b, c, d) = (
        s.cell(0, 0).rend,
        s.cell(0, 1).rend,
        s.cell(0, 2).rend,
        s.cell(0, 3).rend,
    );
    let want = Rendition {
        attrs: ATTR_BOLD | ATTR_UNDERLINE,
        fg: Color::indexed(1),
        bg: Color::indexed(200),
    };
    assert_eq!(a, want);
    assert_eq!(b.fg, Color::rgb(0x01_02_03));
    assert_eq!((c.attrs, c.fg, c.bg), (0, Color::default(), want.bg));
    assert_eq!(d, Rendition::default());
    // SGR round-trips through a fresh screen.
    let mut s2 = Screen::new(4, 1);
    s2.write(format!("{}x", a.sgr()).as_bytes());
    assert_eq!(s2.cell(0, 0).rend, a, "{:?}", a.sgr());
}

#[test]
fn wide_and_combining() {
    let mut s = Screen::new(4, 2);
    s.write("a界e\u{301}".as_bytes());
    let c = s.cell(0, 1);
    assert_eq!((c.content.as_str(), c.width), ("界", 2));
    assert_eq!(s.cell(0, 2).width, 0);
    assert_eq!(s.cell(0, 3).content, "e\u{301}");
    // Overwriting half a wide character blanks the other half.
    s.write(b"\x1b[1;3Hx");
    assert_eq!(s.cell(0, 1).content, "");
    assert_eq!(s.cell(0, 2).content, "x");
}

#[test]
fn alt_screen_and_region() {
    let mut s = Screen::new(6, 4);
    s.write(b"main\x1b[?1049h");
    assert_eq!(row(&s, 0), "", "alternate screen not blank");
    s.write(b"\x1b[2;3r\x1b[3;1Hx\n\ny");
    // Lines feed within rows 2..3 only.
    assert_eq!((row(&s, 1), row(&s, 2)), (String::new(), " y".into()));
    s.write(b"\x1b[?1049l");
    assert_eq!(row(&s, 0), "main");
    assert_eq!(s.cursor(), (0, 4), "cursor not restored");
}

#[test]
fn plain_printing() {
    let mut s = Screen::new(4, 2);
    for seq in ["\x1b[4h", "\x1b[?6h", "\x1b(0"] {
        s.write(seq.as_bytes());
        assert!(!s.plain_printing(), "{seq:?}: plain");
        s.write(b"\x1bc");
        assert!(s.plain_printing(), "{seq:?}: not plain after reset");
    }
    s.write(b"\x1b(0q\x1b(B");
    assert_eq!(s.cell(0, 0).content, "─");
}

#[test]
fn resize() {
    let mut s = Screen::new(4, 2);
    s.write(b"abcd\r\nef");
    s.resize(2, 3);
    assert_eq!((row(&s, 0), row(&s, 1)), ("ab".into(), "ef".into()));
    assert_eq!(s.cursor(), (1, 1));
}

/// Hostile input never panics and keeps the cursor on the screen.
#[test]
fn arbitrary_bytes() {
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    for cols in [1, 2, 7, 80] {
        let mut s = Screen::new(cols, 3);
        for _ in 0..200_000 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            // Bias towards the bytes sequences are made of.
            let b = match x % 4 {
                0 => 0x1b,
                1 => b"[;?0123456789hlmrHJKPLM@ABCDEFGSTXdg"[(x >> 8) as usize % 36],
                _ => (x >> 16) as u8,
            };
            s.write(&[b]);
            let (r, c) = s.cursor();
            assert!(r < 3 && c < cols, "cursor {r},{c} off a {cols}x3 screen");
        }
    }
}
