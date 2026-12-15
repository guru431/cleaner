"""Wait outside benchmark timings without discarding any measured samples."""
import time

import psutil


def wait_for_capacity(budget: float) -> float:
    if budget <= 0 or psutil.cpu_percent() < 60:
        return budget
    start = time.perf_counter()
    while time.perf_counter() - start < budget and psutil.cpu_percent(interval=0.25) >= 60:
        pass
    waited = time.perf_counter() - start
    print(f"waited {waited:.2f}s for idle CPU")
    return budget - waited
