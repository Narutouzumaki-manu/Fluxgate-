import random
import time

import pytest

from guardrails.stream.sliding_window import SlidingWindowRedactor
from tests.unit.guardrails import pii_corpus, secrets_corpus
from tests.unit.guardrails.test_stream_redactor import FILL, chop, make_vault, streamed, whole

pytestmark = pytest.mark.slow

Samples = list[tuple[str, str]]


def sizes_for(i: int) -> list[int]:
    rng = random.Random(i)
    return [rng.randint(1, 30) for _ in range(8)]


def golden_families() -> dict[str, Samples]:
    families: dict[str, Samples] = {
        f"pii:{kind.value}": pii_corpus.golden_samples(kind, n=40)
        for kind in pii_corpus.GOLDEN_MAKERS
    }
    for fmt in secrets_corpus.PROVIDER_MAKERS:
        families[f"key:{fmt}"] = secrets_corpus.provider_samples(fmt, n=12)
    families["bearer"] = secrets_corpus.bearer_samples(40)
    families["assign_random"] = secrets_corpus.assignment_samples(40)
    families["assign_human"] = secrets_corpus.human_password_samples(40)
    families["private_key"] = secrets_corpus.pem_samples(8)
    families["entropy"] = secrets_corpus.entropy_samples(32, 64, n=40)
    return families


def test_stream_leaks_and_differences_on_the_golden_corpora() -> None:
    """Target: 0 planted values in the output, and 0 differences from the one-shot answer."""
    total = leaks = diffs = 0
    for name, samples in golden_families().items():
        fam_leaks = fam_diffs = 0
        for i, (text, value) in enumerate(samples):
            padded = f"{FILL}{text} {FILL}"
            out = streamed(chop(padded, sizes_for(i)))
            fam_leaks += value in out
            fam_diffs += out != whole(padded)
        print(
            f"{name:<24}leaks {fam_leaks} of {len(samples):<3}  differs from one-shot {fam_diffs}"
        )
        total += len(samples)
        leaks += fam_leaks
        diffs += fam_diffs
    print(f"\nstream, golden corpora: {total} samples, {leaks} leaks, {diffs} differences")
    assert leaks == 0
    assert diffs == 0


def test_stream_matches_the_one_shot_on_the_benign_corpora() -> None:
    cats = {f"pii:{k}": v for k, v in pii_corpus.benign_corpus_by_category().items()}
    cats |= {f"sec:{k}": v for k, v in secrets_corpus.secrets_benign_by_category().items()}
    snippets = [s for items in cats.values() for s in items][::5]
    diffs = changed = 0
    for i, snippet in enumerate(snippets):
        text = f"{FILL}{snippet} {FILL}"
        out = streamed(chop(text, sizes_for(i)))
        expected = whole(text)
        diffs += out != expected
        changed += expected != text
    print(
        f"\nstream, benign corpora: {len(snippets)} snippets, {diffs} differ from the one-shot "
        f"answer, {changed} changed by redaction (false positives)"
    )
    assert diffs == 0


def _percentile(sorted_times: list[float], q: float) -> float:
    return sorted_times[min(len(sorted_times) - 1, int(len(sorted_times) * q))]


def test_cost_per_piece_is_measured_and_not_pathological() -> None:
    """Budget T-04 is 0.5 ms per piece; the number is reported, the limit here is loose."""
    cases = {
        "plain prose": FILL * 12,
        "prose with a value every ~200 chars": (FILL + "mail bob.smith@example.org ") * 10,
    }
    for label, text in cases.items():
        redactor = SlidingWindowRedactor(make_vault())
        times: list[float] = []
        for piece in chop(text, [20]):
            start = time.perf_counter()
            redactor.feed(piece)
            times.append(time.perf_counter() - start)
        redactor.flush()
        times.sort()
        p50, p95, worst = _percentile(times, 0.5), _percentile(times, 0.95), times[-1]
        print(
            f"\nper 20-char piece, {label}: p50 {p50 * 1000:.2f} ms, "
            f"p95 {p95 * 1000:.2f} ms, max {worst * 1000:.2f} ms ({len(times)} pieces)"
        )
        assert p95 < 0.25
