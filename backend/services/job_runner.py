"""
In-process background job runner (ThreadPoolExecutor).

Each job gets a threading.Event for cancellation; the job callable
checks it between stages. The scan ID context variable is set inside
the worker thread so every log line the job writes carries
[scan=<id>].

This is a single-process runner: jobs do not survive a restart (the
job store marks them failed on the next startup) and are not shared
between several backend processes.
"""

import logging
import threading
from concurrent.futures import ThreadPoolExecutor


logger = logging.getLogger("supplyguard.jobs")


class JobRunner:

    def __init__(self, max_workers, scan_id_var=None):
        """
        scan_id_var: the logging context variable (backend.main's
        current_scan_id) to set for the duration of each job.
        """

        self._executor = ThreadPoolExecutor(
            max_workers=max_workers,
            thread_name_prefix="supplyguard-scan",
        )
        self._scan_id_var = scan_id_var
        self._lock = threading.Lock()
        self._jobs = {}

    def submit(self, scan_id, job):
        """
        Run job(cancel_event) in a worker thread. Returns the future.
        """

        cancel_event = threading.Event()

        def run():

            token = (
                self._scan_id_var.set(scan_id)
                if self._scan_id_var is not None
                else None
            )

            try:
                return job(cancel_event)
            finally:
                if token is not None:
                    self._scan_id_var.reset(token)

                with self._lock:
                    self._jobs.pop(scan_id, None)

        with self._lock:
            future = self._executor.submit(run)
            self._jobs[scan_id] = (future, cancel_event)

        return future

    def cancel(self, scan_id):
        """
        Request cancellation. Returns "not_started" if the job was
        still queued and will never run, "requested" if it is running
        and will stop at the next stage boundary, or None if the
        runner does not know the job.
        """

        with self._lock:
            entry = self._jobs.get(scan_id)

        if entry is None:
            return None

        future, cancel_event = entry
        cancel_event.set()

        if future.cancel():

            with self._lock:
                self._jobs.pop(scan_id, None)

            return "not_started"

        return "requested"

    def is_active(self, scan_id):

        with self._lock:
            return scan_id in self._jobs

    def shutdown(self, wait=False):
        """
        Stop accepting jobs and drop queued ones. Running jobs are
        not interrupted; with wait=False the process may exit before
        they finish, and the next startup marks them failed.
        """

        self._executor.shutdown(wait=wait, cancel_futures=True)
