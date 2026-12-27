"""Sample TCP connections of this tool and Ollama with read-only Windows commands."""
import csv, os, subprocess, sys, threading

def run(*command):
    return subprocess.run(command, capture_output=True, text=True, errors="replace", timeout=20, check=True).stdout

def parse_tasks(output):
    """PIDs of processes whose name starts with ollama or llama."""
    return {int(r[1]): r[0] for r in csv.reader(output.splitlines())
            if len(r) > 1 and r[0].lower().startswith(("ollama", "llama")) and r[1].isdigit()}

def parse_netstat(output, pids):
    found = set()
    for line in output.splitlines():
        p = line.split()
        if len(p) == 5 and p[0] == "TCP" and p[4].isdigit() and int(p[4]) in pids:
            found.add((pids[int(p[4])], p[1], p[2], p[3]))
    return found

def is_local(remote):
    return remote.startswith(("127.", "[::1]", "0.0.0.0:0", "[::]:0", "[::ffff:127."))

class Sampler:
    def __init__(self, interval=0.3):
        self.interval, self.samples, self.errors = interval, 0, 0
        self.seen, self.stop = set(), threading.Event()
        self.supported = sys.platform == "win32"

    def once(self):
        try:
            pids = parse_tasks(run("tasklist", "/FO", "CSV", "/NH"))
            pids[os.getpid()] = "this tool"
            for family in ("tcp", "tcpv6"):
                self.seen |= parse_netstat(run("netstat", "-ano", "-p", family), pids)
            self.samples += 1
        except (OSError, subprocess.SubprocessError):
            self.errors += 1

    def loop(self):
        while not self.stop.is_set():
            self.once()
            self.stop.wait(self.interval)

    def __enter__(self):
        if self.supported:
            self.once()
            self.thread = threading.Thread(target=self.loop, daemon=True)
            self.thread.start()
        return self

    def __exit__(self, *unused):
        if self.supported:
            self.stop.set()
            self.thread.join()
            self.once()

    def report(self):
        rows = sorted(self.seen)
        return {"supported": self.supported, "samples": self.samples, "failed_samples": self.errors,
                "connections": [list(r) for r in rows],
                "non_local": [list(r) for r in rows if not is_local(r[2])]}
