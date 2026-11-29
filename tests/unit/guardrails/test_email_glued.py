import pytest

from guardrails.pii.detectors import detect_email

EMAIL = "priya.k@example.com"


@pytest.mark.parametrize("tail", ["2024", ".2024", "-ref7", "ABCPE1234FABCPE1234F", "x" * 80])
def test_text_glued_after_an_email_does_not_hide_it(tail: str) -> None:
    [found] = detect_email(EMAIL + tail)
    assert found.start == 0
    assert found.end >= len(EMAIL)


@pytest.mark.parametrize("text", ["lodash@4.17.21", "react@18.2.0-rc.1"])
def test_package_versions_are_not_emails(text: str) -> None:
    assert detect_email(text) == []
