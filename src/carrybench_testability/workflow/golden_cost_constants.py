"""Dependency-free constants shared by the golden-cost workflow."""

PROTOCOL_MODE = "golden_correctness_cost"
FIXED_LAUNCHER = "#!/bin/sh\nexec python3 /workspace/stage2_tests/observer.py\n"
