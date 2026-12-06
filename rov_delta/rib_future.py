"""Evaluate a fixed policy pair on reference and later observation panels."""
from .triage_projection import mixed_panel, run_check


def project_future(old, new, width, reference_paths, future_paths, origin_mode='strict'):
    reference = mixed_panel(reference_paths, origin_mode)[width]
    future = mixed_panel(future_paths, origin_mode)[width]
    return run_check(old, new, width, reference, future)
