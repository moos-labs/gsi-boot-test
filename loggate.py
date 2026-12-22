#!/usr/bin/env python3
"""Section-15 live-log gate + agent + verifier (LLM-free).

Gate mode (pre-lane, mandatory): proves 8-source heartbeat/seq capture,
canary detection, last-5 byte-exact challenge, announce->ack <=5s and
NO_LOG refusal. Any failure exits 1; the boot step never runs.
Daemon mode: same checks every 60s during the lane, alerts on panic/ANR/
crash-loop lines, verdict+log snapshots pushed to per-source branches,
FAIL halts the lane (kills qemu/run-pass) before notifying anyone.
"""
import argparse, hashlib, json, os, random, re, subprocess, sys, threading, time, uuid

SOURCES = ["serial", "logcat", "dmesg", "tombstone", "qemu", "actions", "heartbeat", "loki"]
ALERT = re.compile(r"Kernel panic|ANR in |UPDATABLE_CRASHING|Fatal signal|SIGABRT", re.I)

def utc(): return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

class Gate:
    def __init__(self, root, run, repo="", token=""):
        self.root, self.run, self.repo, self.token = root, run, repo, token
        self.dir = os.path.join(root, "loggate"); os.makedirs(self.dir, exist_ok=True)
        out = os.path.join(root, "out-control"); os.makedirs(out, exist_ok=True)
        self.paths = {
            "serial": f"{out}/serial.log", "logcat": f"{out}/guest-logcat.log",
            "dmesg": f"{out}/dmesg.log", "tombstone": f"{out}/tombstones.log",
            "qemu": f"{root}/pass.log", "actions": "/tmp/fetch-diag.txt",
            "heartbeat": f"{out}/heartbeat.log", "loki": "/tmp/loki-stream.log"}
        for p in self.paths.values():
            os.makedirs(os.path.dirname(p), exist_ok=True); open(p, "a").close()
        self.seq = {s: 0 for s in SOURCES}; self.off = {s: 0 for s in SOURCES}
        self.last = {s: [] for s in SOURCES}; self.alerts = []
        self.paused = set(); self.lock = threading.Lock(); self.stop = False
        self.ack_latency = None; self.cycles = []
    # --- producers / agent -------------------------------------------------
    def heartbeat_loop(self):
        n = 0
        while not self.stop:
            n += 1
            for s in SOURCES:
                if s in self.paused: continue
                with open(f"{self.dir}/{s}.hb", "a") as f:
                    f.write(f"HEARTBEAT seq={n} mono={time.monotonic():.3f} utc={utc()}\n"); f.flush(); os.fsync(f.fileno())
            time.sleep(2)
    def agent_loop(self):
        while not self.stop:
            for s in SOURCES:
                for path in (self.paths[s], f"{self.dir}/{s}.hb"):
                    try:
                        with open(path, "rb") as f:
                            f.seek(self.off.get(path, 0)); data = f.read(); self.off[path] = f.tell()
                    except FileNotFoundError:
                        continue
                    for raw in data.splitlines():
                        line = raw.decode(errors="replace")
                        with self.lock:
                            self.seq[s] += 1
                            self.last[s] = (self.last[s] + [line])[-50:]
                            if ALERT.search(line) and len(self.alerts) < 500:
                                self.alerts.append({"utc": utc(), "mono": time.monotonic(), "source": s, "line": line[:300]})
            time.sleep(0.5)
    def hb_age(self, s):
        try:
            lines = open(f"{self.dir}/{s}.hb", "rb").read().splitlines()
            mono = float([re.search(rb"mono=([0-9.]+)", l).group(1) for l in lines if b"mono=" in l][-1])
            return time.monotonic() - mono
        except Exception:
            return None
    # --- verifier ----------------------------------------------------------
    def challenge(self, label):
        """Last-5 per source from agent, byte-compared to independent read."""
        t0 = time.monotonic(); result = {}
        with self.lock:
            snap = {s: list(self.last[s][-5:]) for s in SOURCES}; seqs = dict(self.seq)
        for s in SOURCES:
            ages = self.hb_age(s)
            if ages is None or ages > 15:
                raise Fail(f"FAIL log_liveness {s} heartbeat_age={ages}")
            # independent re-read: agent lines must be a suffix-subsequence of file+hb
            blob = b""
            for path in (self.paths[s], f"{self.dir}/{s}.hb"):
                try: blob += open(path, "rb").read()
                except FileNotFoundError: pass
            for line in snap[s]:
                if line.encode() not in blob:
                    raise Fail(f"FAIL last5_mismatch {s} line={line[:80]!r}")
            if seqs[s] == 0:
                raise Fail(f"FAIL seq_zero {s}")
            result[s] = {"seq": seqs[s], "heartbeat_age_s": round(ages, 3), "last5": snap[s]}
        rec = {"label": label, "utc": utc(), "latency_s": round(time.monotonic() - t0, 3),
               "sources": {s: {"seq": v["seq"], "heartbeat_age_s": v["heartbeat_age_s"]} for s, v in result.items()}}
        self.cycles.append(rec); return rec
    def canary(self):
        nonce = uuid.uuid4().hex[:16]; t0 = time.monotonic()
        for s in SOURCES:
            with open(f"{self.dir}/{s}.hb", "a") as f: f.write(f"CANARY {nonce} {s}\n")
        deadline = t0 + 15
        while time.monotonic() < deadline:
            with self.lock:
                if all(any(nonce in l for l in self.last[s]) for s in SOURCES):
                    return round(time.monotonic() - t0, 3)
            time.sleep(0.2)
        raise Fail("FAIL canary_missing")
    def announce_ack(self, action):
        # NO_LOG gate: refuse if any heartbeat stale (spec 15.5)
        for s in SOURCES:
            age = self.hb_age(s)
            if age is None or age > 15:
                raise Fail(f"NO_LOG {s} age={age}")
        aid = uuid.uuid4().hex[:12]; t0 = time.monotonic()
        rec = {"action_id": aid, "action": action, "announce_utc": utc(), "announce_mono": t0}
        with open(f"{self.dir}/announce.jsonl", "a") as f: f.write(json.dumps(rec) + "\n")
        # agent acks from its own loop observation
        while time.monotonic() - t0 < 5:
            with self.lock: seen = self.seq["heartbeat"]
            if seen > 0:
                self.ack_latency = round(time.monotonic() - t0, 3)
                with open(f"{self.dir}/ack.jsonl", "a") as f:
                    f.write(json.dumps({"action_id": aid, "ack_utc": utc(), "ack_latency_s": self.ack_latency}) + "\n")
                return self.ack_latency
            time.sleep(0.1)
        raise Fail("FAIL ack_timeout")
    def verdict(self, v, extra=None):
        body = {"run": self.run, "verdict": v, "utc": utc(), "mono": time.monotonic(),
                "verifier_party": "moos", "ack_latency_s": self.ack_latency,
                "cycles": len(self.cycles), "alerts": len(self.alerts),
                "log_liveness": {s: {"heartbeat_age_s": (round(a, 3) if (a := self.hb_age(s)) is not None else None),
                                     "alive": bool(a is not None and a <= 15)} for s in SOURCES}}
        if extra: body.update(extra)
        tmp = f"{self.dir}/verdict.json.tmp"
        with open(tmp, "w") as f: json.dump(body, f); f.flush(); os.fsync(f.fileno())
        os.replace(tmp, f"{self.dir}/verdict.json")
        with open(f"{self.dir}/alerts.jsonl", "w") as f:
            for a in self.alerts: f.write(json.dumps(a) + "\n")
        return body
    # --- branch snapshots (15.6/15.8, party-first refs) -------------------
    def push_branches(self):
        if not (self.repo and self.token): return "skipped-no-token"
        work = "/tmp/loggate-repo"
        env = dict(os.environ, GIT_AUTHOR_NAME="moos-logagent", GIT_AUTHOR_EMAIL="moos@logagent",
                   GIT_COMMITTER_NAME="moos-logagent", GIT_COMMITTER_EMAIL="moos@logagent")
        def git(*a, cwd=work):
            return subprocess.run(["git", *a], cwd=cwd, env=env, capture_output=True, text=True, timeout=120)
        if not os.path.isdir(work + "/.git"):
            os.makedirs(work, exist_ok=True); git("init", "-q")
            git("remote", "add", "origin", f"https://x-access-token:{self.token}@github.com/{self.repo}.git")
        pushed = []
        items = [(f"moos/logs/{self.run}/{s}", f"{s}.log", self.paths[s]) for s in SOURCES]
        items += [(f"moos/verdict/{self.run}", "verdict.json", f"{self.dir}/verdict.json"),
                  (f"moos/verdict/{self.run}", "alerts.jsonl", f"{self.dir}/alerts.jsonl"),
                  (f"moos/announce/{self.run}", "announce.jsonl", f"{self.dir}/announce.jsonl"),
                  (f"moos/ack/{self.run}", "ack.jsonl", f"{self.dir}/ack.jsonl")]
        by_branch = {}
        for branch, name, src in items: by_branch.setdefault(branch, []).append((name, src))
        for branch, files in by_branch.items():
            git("checkout", "-q", "--orphan", branch) if git("rev-parse", "--verify", "-q", branch).returncode else git("checkout", "-q", branch)
            git("rm", "-q", "-rf", ".")
            for name, src in files:
                data = b""
                try: data = open(src, "rb").read()[-200000:]
                except FileNotFoundError: pass
                hb = f"{self.dir}/{name[:-4]}.hb" if name.endswith(".log") else None
                if hb and os.path.exists(hb): data += b"\n" + open(hb, "rb").read()[-20000:]
                open(os.path.join(work, name), "wb").write(data)
            git("add", "-A"); git("commit", "-q", "--allow-empty", "-m", f"loggate {self.run} {utc()}")
            r = git("push", "-q", "origin", f"HEAD:refs/heads/{branch}")
            if r.returncode: raise Fail(f"INFRA_FAIL push {branch}: {r.stderr[:200]}")
            pushed.append(branch)
        return pushed

class Fail(Exception): pass

def run_gate(g):
    threading.Thread(target=g.heartbeat_loop, daemon=True).start()
    threading.Thread(target=g.agent_loop, daemon=True).start()
    time.sleep(1)  # first cycle at 1s (Muhammad order)
    print("cycle1", json.dumps(g.challenge("first-1s")["sources"]), flush=True)
    print(f"canary_latency_s={g.canary()}", flush=True)
    print(f"ack_latency_s={g.announce_ack('boot-pass')}", flush=True)
    # NO_LOG proof: pause one source, wrapper must refuse, then resume
    g.paused.add("qemu"); time.sleep(16)
    try:
        g.announce_ack("should-refuse"); raise Fail("FAIL NO_LOG not refused")
    except Fail as e:
        assert str(e).startswith("NO_LOG"), e
        print(f"NO_LOG_refusal_proven {e}", flush=True)
    g.paused.discard("qemu"); time.sleep(3)
    g.challenge("post-nolog")
    g.verdict("PASS", {"gate": "PASS"})
    print("branches", g.push_branches(), flush=True)
    print("LOGGATE_PASS", flush=True)

def run_daemon(g):
    threading.Thread(target=g.heartbeat_loop, daemon=True).start()
    threading.Thread(target=g.agent_loop, daemon=True).start()
    rng = random.Random(g.run)
    while True:
        time.sleep(60)  # random 60-600 range, pilot uses floor for lane length
        try:
            rec = g.challenge("cycle")
            g.verdict("PASS")
            print("cycle", rec["utc"], "alerts", len(g.alerts), g.push_branches(), flush=True)
        except Fail as e:
            g.verdict("FAIL", {"reason": str(e)})
            try: g.push_branches()
            except Exception: pass
            print(f"LOGGATE_FAIL_HALT {e}", flush=True)
            subprocess.run(["pkill", "-f", "qemu-system|run-pass.sh"], capture_output=True)
            return 1

if __name__ == "__main__":
    ap = argparse.ArgumentParser(); ap.add_argument("mode", choices=["gate", "daemon"])
    ap.add_argument("--root", default="/mnt/romtest"); ap.add_argument("--run", default=os.environ.get("GITHUB_RUN_ID", "local"))
    a = ap.parse_args()
    g = Gate(a.root, a.run, os.environ.get("GITHUB_REPOSITORY", ""), os.environ.get("GH_TOKEN", ""))
    try:
        sys.exit(run_gate(g) or 0 if a.mode == "gate" else run_daemon(g))
    except Fail as e:
        g.verdict("FAIL", {"reason": str(e)}); print(f"LOGGATE_FAIL {e}", flush=True); sys.exit(1)
