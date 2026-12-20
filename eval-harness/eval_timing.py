"""Observe scheduling gaps independently of benchmark output and wall-time budgets."""
import os
import threading
import time


def execution_state(flags):
    """Request system availability on the calling thread only, without holding the display."""
    import ctypes
    fn = ctypes.WinDLL("kernel32", use_last_error=True).SetThreadExecutionState
    fn.argtypes = [ctypes.c_uint32]
    fn.restype = ctypes.c_uint32
    return bool(fn(flags))


class TimingWindow:
    interval = 0.25
    threshold = 2.0

    def __init__(self, request=None):
        self.request = request
        if request is None and os.name == "nt" and os.getenv("ELFIN_EVAL_KEEP_AWAKE", "1") != "0":
            self.request = execution_state
        self.ready = threading.Event()
        self.stop = threading.Event()
        self.worker = threading.Thread(target=self._watch, name="eval-clock", daemon=True)
        self.state = "not_requested"
        self.peak = 0
        self.gaps = 0
        self.skew = 0
        self.finished = False
        self.first_gap = None

    def sample(self, elapsed, wall, now=None):
        # An output silence (model thinking, compilation) is not a scheduling gap.
        self.peak = max(self.peak, elapsed)
        self.skew = max(self.skew, abs(wall - elapsed))
        if elapsed >= self.threshold or abs(wall - elapsed) >= self.threshold:
            self.gaps += 1
            if self.first_gap is None and now is not None:
                self.first_gap = [round((now - wall) * 1000), round(now * 1000)]

    def _watch(self):
        held = False
        try:
            if self.request:
                try:
                    held = self.request(0x80000001)  # ES_CONTINUOUS | ES_SYSTEM_REQUIRED
                except (OSError, AttributeError):
                    held = False
                self.state = "held" if held else "unavailable"
            last, utc = time.perf_counter(), time.time()
            self.ready.set()
            while True:
                done = self.stop.wait(self.interval)
                now, wall = time.perf_counter(), time.time()
                self.sample(now - last, wall - utc, wall)
                last, utc = now, wall
                if done:
                    self.finished = True
                    break
        finally:
            self.ready.set()
            if held:
                self.state = "release_failed"
                try:
                    if self.request(0x80000000):
                        self.state = "released"
                except (OSError, AttributeError):
                    pass

    def __enter__(self):
        self.worker.start()
        try:
            self.ready.wait()
        except BaseException:
            self.stop.set()
            self.worker.join()
            raise
        return self

    def __exit__(self, *_):
        self.stop.set()
        self.worker.join()

    def report(self):
        return {
            "timing_eligible": self.finished and self.gaps == 0
            and self.state in ("released", "not_requested"),
            "system_request": self.state,
            "gaps": self.gaps,
            "first_gap_epoch_ms": self.first_gap,
            "max_sample_ms": round(self.peak * 1000, 2),
            "max_clock_skew_ms": round(self.skew * 1000, 2),
        }
