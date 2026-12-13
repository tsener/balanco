#!/usr/bin/env python3
"""Shadow capacity recommendations for one dedicated Balanco listener."""

import argparse
import csv
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import math
import os
from pathlib import Path
import ssl
import statistics
import subprocess
import tempfile
import threading
import time
from urllib.parse import urlencode
from urllib.request import urlopen


METRIC = "balanco_pilot_active_connections"
LIMIT = 2 * 1024 * 1024


def get_json(url, context=None):
    with urlopen(url, context=context, timeout=4) as response:
        body = response.read(LIMIT + 1)
    if len(body) > LIMIT:
        raise ValueError("telemetry response exceeds 2 MiB")
    return json.loads(body)


def prometheus_history(url, first, last, step):
    query = f"{METRIC} and (time() - timestamp({METRIC}) < {step})"
    params = urlencode(dict(query=query, start=first, end=last, step=step))
    response = get_json(f"{url.rstrip('/')}/api/v1/query_range?{params}")
    if response["status"] != "success":
        raise ValueError("Prometheus query failed")
    series = response["data"]["result"]
    if len(series) > 1:
        raise ValueError("expected one pilot series; give the pilot its own Prometheus job")
    return {
        int(t): float(v) for t, v in (series[0]["values"] if series else [])
        if math.isfinite(float(v)) and float(v) >= 0
    }


def rrd(*args):
    return subprocess.run(
        ["rrdtool", *map(str, args)], check=True, text=True, capture_output=True, timeout=4
    ).stdout


def rrd_history(path, slot, step, rows, value):
    if not path.exists():
        rrd(
            "create", path, "--no-overwrite", "--start", slot - step, "--step", step,
            f"DS:active:GAUGE:{step}:0:U", f"RRA:AVERAGE:0:1:{rows}",
        )
    previous = int(rrd("last", path))
    if slot > previous:
        rrd("update", path, f"{slot}:{value if value is not None else 'U'}")
    return fetch_rrd(path, slot, step, rows)


def fetch_rrd(path, slot, step, rows):
    history = {}
    for line in rrd("fetch", path, "AVERAGE", "--resolution", step,
                    "--start", slot - rows * step, "--end", slot).splitlines():
        stamp, separator, raw = line.partition(":")
        if separator:
            value = float(raw)
            if int(stamp) <= slot and math.isfinite(value):
                history[int(stamp)] = value
    return history


def trend(values, horizon):
    if len(values) < 6:
        return None
    recent = values[-6:]
    previous, current = statistics.mean(recent[:3]), statistics.mean(recent[3:])
    return max(0, current + (current - previous) / 3 * (horizon + 1))


def holt_winters(values, horizon, period):
    """Additive level, trend and seasonal smoothing on a contiguous window."""
    if len(values) < 2 * period:
        return None
    first = statistics.mean(values[:period])
    second = statistics.mean(values[period:2 * period])
    level, slope = second, (second - first) / period
    seasonal = [
        (values[i] - first + values[period + i] - second) / 2 for i in range(period)
    ]
    for i, value in enumerate(values[2 * period:], start=2 * period):
        old = level
        index = i % period
        level = 0.3 * (value - seasonal[index]) + 0.7 * (old + slope)
        slope = 0.1 * (level - old) + 0.9 * slope
        seasonal[index] = 0.2 * (value - level) + 0.8 * seasonal[index]
    return max(0, level + horizon * slope + seasonal[(len(values) + horizon - 1) % period])


def evaluate(history, args, model):
    """Score paired decisions at the same future slot without using future samples."""
    run = []
    pending = {}
    totals = {"pairs": 0, "reactive_shortfall": 0, "forecast_shortfall": 0,
              "reactive_surplus": 0, "forecast_surplus": 0}
    latest = None

    def replicas(demand):
        return min(args.max_replicas, max(1, math.ceil(demand / args.capacity)))

    previous = None
    for stamp, actual in sorted(history.items()):
        if previous is not None and stamp - previous != args.step:
            run.clear()
            pending.clear()
        previous = stamp
        if stamp in pending:
            reactive, forecast = pending.pop(stamp)
            totals["pairs"] += 1
            for name, count in (("reactive", reactive), ("forecast", forecast)):
                delta = actual - count * args.capacity
                totals[f"{name}_shortfall"] += max(0, delta) * args.step
                totals[f"{name}_surplus"] += max(0, -delta) * args.step
        run.append(actual)
        prediction = model(run, args.horizon)
        if prediction is None:
            continue
        target = stamp + args.step * args.horizon
        reactive, forecast = replicas(actual), replicas(prediction)
        pending[target] = (reactive, forecast)
        latest = {
            "observed_at": stamp, "valid_until": stamp + 2 * args.step, "target_at": target,
            "active_connections": actual, "forecast_active_connections": round(prediction, 2),
            "reactive_replicas": reactive, "forecast_replicas": forecast,
        }
    return latest, totals


def compare_sources(args, observed, archived, first, readiness):
    durations = []
    with readiness.open(newline="") as stream:
        for row in csv.DictReader(stream):
            requested = float(row["requested_at"])
            ready = float(row["ready_at"])
            if not (math.isfinite(requested) and math.isfinite(ready) and requested < ready):
                raise ValueError("readiness rows require finite Unix times with requested_at < ready_at")
            if ready <= first:
                durations.append(ready - requested)
    if not durations:
        raise ValueError("no measured readiness observations before the comparison start")
    durations.sort()
    p90 = durations[math.ceil(0.9 * len(durations)) - 1]
    horizon = math.ceil(p90 / args.step)
    names = ("reactive", "prometheus_trend", "local_holt_winters")
    scores = {name: {"shortfall": 0.0, "surplus": 0.0} for name in names}
    pairs = []
    prom_run, rrd_run = [], []
    for stamp in range(min(observed, default=first), args.replay_end + 1, args.step):
        if stamp not in observed or stamp not in archived:
            prom_run.clear()
            rrd_run.clear()
            continue
        prom_run.append(observed[stamp])
        rrd_run.append(archived[stamp])
        if stamp < first:
            continue
        target = stamp + horizon * args.step
        if target > args.replay_end or any(
            timepoint not in observed for timepoint in range(stamp + args.step, target + 1, args.step)
        ):
            continue
        predicted = trend(prom_run, horizon)
        seasonal = holt_winters(rrd_run, horizon, args.period)
        if predicted is None or seasonal is None:
            continue
        pairs.append(stamp)
        for name, demand in zip(names, (prom_run[-1], predicted, seasonal)):
            replicas = min(args.max_replicas, max(1, math.ceil(demand / args.capacity)))
            difference = observed[target] - replicas * args.capacity
            scores[name]["shortfall"] += max(0, difference) * args.step
            scores[name]["surplus"] += max(0, -difference) * args.step
    return {
        "workload": args.workload, "mode": "shadow", "scored_windows": len(pairs),
        "first_scored_origin": pairs[0] if pairs else None,
        "last_scored_origin": pairs[-1] if pairs else None,
        "readiness_sample_count": len(durations), "readiness_p90_seconds": p90,
        "horizon_seconds": horizon * args.step, "connection_seconds": scores if pairs else None,
    }


def report(args, history, now):
    model = trend
    if args.source == "rrd":
        def model(values, horizon):
            return holt_winters(values, horizon, args.period)
    latest, comparison = evaluate(history, args, model)
    fresh = latest and now < min(latest["valid_until"], latest["target_at"])
    return {
        "workload": args.workload, "mode": "shadow", "source": args.source,
        "status": "ready" if fresh else "warming_or_stale",
        "forecast": latest if fresh else None,
        "comparison_connection_seconds": comparison,
    }


def write_snapshot(payload):
    with tempfile.NamedTemporaryFile(dir=".", delete=False) as output:
        temporary = Path(output.name)
        try:
            output.write(payload)
            output.close()
            os.replace(temporary, "forecast.json")
        finally:
            temporary.unlink(missing_ok=True)


def serve(args):
    context = ssl.create_default_context(cafile=args.ca)
    context.load_cert_chain(args.cert, args.key)
    state = {"measurement": None, "forecast": {"status": "warming_or_stale", "forecast": None}}

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/metrics":
                sample = state["measurement"]
                payload = b""
                if sample and time.time() - sample[0] < args.step:
                    payload = (f"# TYPE {METRIC} gauge\n{METRIC} {sample[1]}\n").encode()
                content_type = "text/plain; version=0.0.4"
            elif self.path == "/v1/forecast":
                result = state["forecast"]
                forecast = result["forecast"]
                if forecast and time.time() >= min(forecast["valid_until"], forecast["target_at"]):
                    result = {**result, "status": "warming_or_stale", "forecast": None}
                payload = json.dumps(result, allow_nan=False).encode()
                content_type = "application/json"
            else:
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    with ThreadingHTTPServer(("127.0.0.1", args.port), Handler) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            time.sleep(args.step - time.time() % args.step)
            while True:
                slot = math.floor(time.time() / args.step) * args.step
                value = None
                try:
                    status = get_json(f"{args.management.rstrip('/')}/v1/status", context)
                    channels = status["data"]["channels"]
                    if not isinstance(channels, list) or not channels or not all(
                        isinstance(c, dict) and type(c.get("active")) is int and c["active"] >= 0
                        for c in channels
                    ):
                        raise ValueError("missing or invalid backend occupancy")
                    value = sum(c["active"] for c in channels)
                    state["measurement"] = (time.time(), value)
                except (OSError, ValueError, KeyError) as error:
                    state["measurement"] = None
                    print(f"sample unavailable: {error}", flush=True)
                history = {}
                try:
                    if args.source == "rrd":
                        history = rrd_history(args.rrd, slot, args.step, args.rows, value)
                    else:
                        # Evaluate after two opportunities to scrape the current sample.
                        end = slot + 10
                        time.sleep(max(0, end - time.time()))
                        history = prometheus_history(
                            args.prometheus, end - (args.rows - 1) * args.step, end, args.step
                        )
                except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
                    print(f"forecast input unavailable: {error}", flush=True)
                result = report(args, history, time.time())
                state["forecast"] = result
                if args.snapshot:
                    write_snapshot(json.dumps(result, allow_nan=False).encode())
                time.sleep(max(0, slot + args.step - time.time()))
        finally:
            server.shutdown()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", choices=("prometheus", "rrd"), default="prometheus")
    parser.add_argument("--workload", default="pilot")
    parser.add_argument("--prometheus", default="http://127.0.0.1:9090")
    parser.add_argument("--management", default="https://localhost:9443")
    parser.add_argument("--ca")
    parser.add_argument("--cert")
    parser.add_argument("--key")
    parser.add_argument("--port", type=int, default=9810)
    parser.add_argument("--snapshot", action="store_true", help="publish forecast.json in the working directory")
    parser.add_argument("--rrd", type=Path, default=Path("forecast.rrd"))
    parser.add_argument("--step", type=int, default=30)
    parser.add_argument("--horizon", type=int, default=3, help="steps until replicas would be ready")
    parser.add_argument("--period", type=int, default=120, help="season length in steps for RRD mode")
    parser.add_argument("--rows", type=int, default=1440)
    parser.add_argument("--capacity", type=int, required=True, help="connections per replica")
    parser.add_argument("--max-replicas", type=int, default=10)
    parser.add_argument("--replay-end", type=int, help="replay Prometheus history ending at Unix time")
    parser.add_argument("--compare-start", type=int, help="first eligible comparison origin in Unix seconds")
    parser.add_argument("--readiness-csv", type=Path, help="measured requested_at,ready_at Unix seconds")
    parser.add_argument("--scrape-offset", type=int, default=10, help="comparison delay from RRD slot to Prometheus evaluation")
    args = parser.parse_args()
    if not (5 <= args.step <= 3600 and 1 <= args.horizon <= 120 and
            6 + args.horizon <= args.rows <= 3000 and args.capacity > 0 and args.max_replicas > 0):
        parser.error("invalid cadence, history, horizon, or capacity")
    if args.source == "rrd" and not (2 <= args.period and 2 * args.period + args.horizon < args.rows):
        parser.error("RRD history must fit two seasons plus the forecast horizon")
    if args.compare_start is not None or args.readiness_csv is not None:
        if (args.compare_start is None or args.readiness_csv is None or args.replay_end is None
                or not args.rrd.is_file() or args.source != "prometheus"):
            parser.error("comparison requires Prometheus, --compare-start, --replay-end, --readiness-csv and an existing --rrd")
        if not (0 < args.compare_start < args.replay_end and args.replay_end % args.step == 0):
            parser.error("comparison requires an ordered time range and a step-aligned --replay-end")
        if args.period < 2 or 2 * args.period >= args.rows:
            parser.error("comparison history must fit two seasons")
        if not 0 <= args.scrape_offset < args.step:
            parser.error("scrape offset must be within one sample interval")
        start = args.replay_end - (args.rows - 1) * args.step
        if start > args.compare_start:
            parser.error("comparison start falls outside the configured history window")
        offset = args.scrape_offset
        observed = {
            stamp - offset: value for stamp, value in prometheus_history(
                args.prometheus, start + offset, args.replay_end + offset, args.step
            ).items()
        }
        archived = fetch_rrd(args.rrd, args.replay_end, args.step, args.rows)
        result = compare_sources(args, observed, archived, args.compare_start, args.readiness_csv)
        print(json.dumps(result, indent=2))
        if not result["scored_windows"]:
            parser.exit(1, "no common scored windows; check coverage, season warm-up and readiness horizon\n")
    elif args.replay_end is not None:
        if args.source != "prometheus":
            parser.error("--replay-end requires Prometheus")
        end = args.replay_end
        history = prometheus_history(
            args.prometheus, end - (args.rows - 1) * args.step, end, args.step
        )
        print(json.dumps(report(args, history, end), indent=2))
    else:
        if args.source == "prometheus" and args.step < 15:
            parser.error("live Prometheus mode requires a step of at least 15 seconds")
        if not (args.ca and args.cert and args.key and args.management.startswith("https://")):
            parser.error("live mode requires an HTTPS management URL and --ca, --cert, --key")
        serve(args)


if __name__ == "__main__":
    main()
