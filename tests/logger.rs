use rmbt_server::logger::{OneLine, cut_long_words};

#[test]
fn a_message_stays_on_one_line() {
    for (message, shown) in [
        ("a\r\nb\tc\0", r"a\r\nb\tc\0"),
        // Deletes the line in a terminal.
        ("\x1b[2K\x7f\u{9b}", r"\u{1b}[2K\u{7f}\u{9b}"),
        // A line separator, and text shown from right to left.
        ("\u{2028}\u{202e}", r"\u{2028}\u{202e}"),
    ] {
        assert_eq!(OneLine(message).to_string(), shown);
    }
    let harmless = r#"C:\new\key.pem "x" 'y' — für"#;
    assert_eq!(OneLine(harmless).to_string(), harmless);
}

#[test]
fn long_words_are_cut() {
    for (text, shown) in [
        (
            "token uuid-uuid-uuid_123456_signature",
            "token uuid-uuid-uu...",
        ),
        (
            "a  123456789012345678901\r\nb\n",
            "a  123456789012...\r\nb\n",
        ),
        ("ääääääääääääääää", "ääääääääääää..."),
    ] {
        assert_eq!(cut_long_words(text), shown);
    }
    for harmless in [
        "",
        " ",
        "GETCHUNKS 1000 4194304",
        "POST /rmbt HTTP/1.1\r\nUpgrade: RMBT",
        "12345678901234567890",
    ] {
        assert_eq!(cut_long_words(harmless), harmless);
    }
}
