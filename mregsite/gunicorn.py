"""The master owns the metrics directory for the lifetime of this instance."""
import os
from tempfile import TemporaryDirectory


def on_starting(server):
    server.metrics_dir = TemporaryDirectory(prefix="mreg-metrics-")
    os.environ["PROMETHEUS_MULTIPROC_DIR"] = server.metrics_dir.name


def child_exit(server, worker):
    from prometheus_client import multiprocess

    multiprocess.mark_process_dead(worker.pid)


def on_exit(server):
    server.metrics_dir.cleanup()
