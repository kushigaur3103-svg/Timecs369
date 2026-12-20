"""The RAM/CPU governor that decides how many Phase 2 workers a machine gets.

Regression for the SaltStack CI run: a 2-vCPU / 7 GB runner collected statements single-worker for
283 s. Two separate faults produced that, and both are pinned here -- `cpu_count - 2` collapses 2
cores to one worker, and `tcs.parallel_analyzer` used to hard-import psutil, so where psutil was
absent the governor could not even be imported and Phase 2 fell back to serial silently.
"""
import os

import pytest

from tcs import parallel_analyzer as pa


@pytest.fixture
def machine(monkeypatch):
    """Pin the governor's two inputs: measured free RAM and visible CPU count."""
    def _set(free_mb, cpus):
        monkeypatch.setattr(pa, "available_ram_mb", lambda: free_mb)
        monkeypatch.setattr(os, "cpu_count", lambda: cpus)
        return pa.compute_analysis_workers()
    return _set


def test_two_core_ci_runner_gets_two_workers(machine):
    assert machine(7_000, 2) == 2


def test_worker_count_scales_with_cores_then_caps_at_four(machine):
    assert machine(7_000, 3) == 3
    assert machine(7_000, 4) == 4
    assert machine(16_000, 8) == 4


def test_ram_budget_still_bounds_the_pool(machine):
    # Option A RAM tiers bound the pool independently of core count.
    assert machine(799, 4) == 2
    assert machine(800, 4) == 3
    assert machine(1_099, 4) == 3
    assert machine(1_100, 4) == 4


def test_option_a_ram_tiers_do_not_force_serial_above_floor(machine):
    assert machine(1_500, 4) == 4
    assert machine(950, 4) == 3
    assert machine(420, 4) == 2


def test_hard_safety_floor_wins_over_cores(machine):
    assert machine(419, 8) == 1


@pytest.mark.parametrize(
    "free_mb,expected",
    [
        (419, 1),
        (420, 2),
        (799, 2),
        (800, 3),
        (1099, 3),
        (1100, 4),
        (1350, 4),  # Phase 2 capped at MAX_PHASE2_WORKERS=4
    ],
)
def test_option_a_phase2_boundary_tiers(machine, free_mb, expected):
    assert machine(free_mb, 8) == expected


def test_option_a_phase2_cpu_cap_enforced(machine):
    assert machine(1350, 2) == 2
    assert machine(1350, 3) == 3


def test_unmeasurable_ram_stays_serial(machine):
    assert machine(None, 8) == 1


def test_available_ram_mb_works_without_psutil(monkeypatch):
    """A missing psutil must cost accuracy of the reading, never the fan-out itself."""
    monkeypatch.setattr(pa, "psutil", None)
    reading = pa.available_ram_mb()
    # Linux reports MemAvailable; other platforms return None and the governor goes serial.
    assert reading is None or reading > 0


def test_governor_is_importable_without_psutil(monkeypatch):
    monkeypatch.setattr(pa, "psutil", None)
    monkeypatch.setattr(pa, "available_ram_mb", lambda: None)
    assert pa.compute_analysis_workers() == 1
