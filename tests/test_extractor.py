"""Unit tests for main-content extraction before LLM analysis."""

from app.extractor import MAX_TEXT_CHARS, extract_main_text


def test_keeps_body_siblings_but_drops_navigation_and_small_footer():
    main_text = "Privacy Policy " + ("policy body " * 60)
    html = (
        "<html><body><nav>NAVIGATION</nav><div>OUTSIDE</div>"
        f"<main><h1>Privacy Policy</h1><p>{main_text}</p></main>"
        "<footer>FOOTER</footer></body></html>"
    )

    text = extract_main_text(html)

    assert "policy body" in text
    assert "OUTSIDE" in text
    assert "NAVIGATION" not in text
    assert "FOOTER" not in text


def test_falls_back_to_body_when_main_is_a_teaser():
    html = (
        "<html><body><main>Loading...</main><div>"
        + ("real content " * 100)
        + "</div></body></html>"
    )

    text = extract_main_text(html)

    assert "real content" in text
    assert "Loading..." in text


def test_drops_scripts_and_hidden_containers():
    html = (
        "<html><body><script>SECRET</script>"
        "<div hidden>HIDDEN</div><p>VISIBLE</p></body></html>"
    )

    text = extract_main_text(html)

    assert "VISIBLE" in text
    assert "SECRET" not in text
    assert "HIDDEN" not in text


def test_caps_text_for_the_prompt():
    html = "<html><body><p>" + ("x" * (MAX_TEXT_CHARS + 1_000)) + "</p></body></html>"

    assert len(extract_main_text(html)) == MAX_TEXT_CHARS


def test_empty_html_returns_empty_text():
    assert extract_main_text("") == ""
