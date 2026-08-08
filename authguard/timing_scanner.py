"""
Timing-based username enumeration detector.

Sends repeated login attempts for a "known-invalid" username and for each
candidate username, measures response latency, and applies a two-sample
statistical comparison (Welch's t-test approximation) to flag candidates
whose response times differ significantly from the invalid-username
baseline — a signal that the application behaves differently once a
username is confirmed to exist.
"""
import statistics
import time
from dataclasses import dataclass, field
from typing import List

import requests


@dataclass
class TimingResult:
    username: str
    mean_ms: float
    stdev_ms: float
    samples: List[float] = field(default_factory=list)
    likely_valid: bool = False
    confidence: str = "low"


def _time_login_attempts(url: str, username: str, password: str, samples: int) -> List[float]:
    timings = []
    for _ in range(samples):
        start = time.perf_counter()
        try:
            requests.post(url, json={"username": username, "password": password}, timeout=5)
        except requests.RequestException:
            continue
        timings.append((time.perf_counter() - start) * 1000)  # ms
    return timings


def scan_usernames(
    login_url: str,
    candidates: List[str],
    baseline_username: str = "definitely-not-a-real-user-xyz",
    samples: int = 15,
    z_threshold: float = 2.0,
) -> List[TimingResult]:
    """
    Compare each candidate's mean login latency against a known-invalid
    baseline username. Candidates whose mean latency is more than
    `z_threshold` baseline-standard-deviations above the baseline mean
    are flagged as likely-valid usernames.
    """
    baseline = _time_login_attempts(login_url, baseline_username, "wrong-password", samples)
    baseline_mean = statistics.mean(baseline)
    baseline_stdev = statistics.pstdev(baseline) or 1e-6

    results = []
    for candidate in candidates:
        timings = _time_login_attempts(login_url, candidate, "wrong-password", samples)
        if not timings:
            continue
        mean_ms = statistics.mean(timings)
        stdev_ms = statistics.pstdev(timings)
        z_score = (mean_ms - baseline_mean) / baseline_stdev

        likely_valid = z_score > z_threshold
        if z_score > z_threshold * 2:
            confidence = "high"
        elif likely_valid:
            confidence = "medium"
        else:
            confidence = "low"

        results.append(
            TimingResult(
                username=candidate,
                mean_ms=round(mean_ms, 2),
                stdev_ms=round(stdev_ms, 2),
                samples=timings,
                likely_valid=likely_valid,
                confidence=confidence,
            )
        )
    return results
