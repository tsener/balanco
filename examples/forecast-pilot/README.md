# Shadow scaling for one Balanco workload

Use one dedicated Balanco listener and backend pool for a long-lived connection
workload. The collector reads mTLS `GET /v1/status` using a read-only certificate.
It sums active backend leases and exports `balanco_pilot_active_connections`.
Rejected connections and traffic served by other Balanco instances are outside
this measurement.

## Prometheus pilot

Start a dedicated instance using the [management example](../management.json).
Configure its pilot listener and backends, management TLS, and the registered
read-only client certificate. Run these commands from the repository root in
separate terminals with a dedicated Prometheus data directory.

```sh
prometheus --config.file=examples/forecast-pilot/prometheus.yml \
  --storage.tsdb.path=/path/to/private/pilot-tsdb --web.listen-address=127.0.0.1:9090

python3 examples/forecast-pilot/forecast.py --workload device-pilot \
  --ca ca.pem --cert monitor.pem --key monitor.key \
  --capacity 100 --step 30 --horizon 3

curl -fsS http://127.0.0.1:9810/v1/forecast
```

Set `--capacity` to measured safe concurrent connections per replica.
Set the horizon to cover provisioning through readiness. Three 30-second
samples give a 90-second horizon. Prometheus scrapes every five seconds.
The first trend forecast requires six consecutive samples.

Both shadow recommendations use the same replica bounds and capacity
target. The reactive baseline uses current occupancy. The trend forecaster
projects the change between two three-sample averages. At the target time,
both are scored against the same observed occupancy. Shortfall and surplus
are connection-seconds over paired observations. These are modeled capacity
estimates. Measure production autoscaler behavior, latency and rejected
demand independently.

Use `--replay-end UNIX_SECONDS` to compare a stored Prometheus window.
Missing intervals break continuity and drop comparisons spanning the gap.
The results roll with the configured history window. Both modes are
read-only and leave replica counts under the existing deployment controller.

## Local RRD option

Install `rrdtool` on the Balanco host. Add
`--source rrd --rrd /path/to/private/pilot.rrd --period 120 --rows 1440`
to the Python command. This mode reads Balanco directly and can run without
Prometheus.

The fixed-size RRD holds 12 hours of 30-second samples at the defaults.
It measured 12,104 bytes on the test host. The sidecar fits additive
Holt–Winters on consecutive archived samples. Choose a season present
in the workload. The default 120-step season needs two hours to warm up.
For a daily cycle, use `--step 120 --period 720 --rows 2160` and adjust
the forecast horizon. Use a new file when changing the step, archive size
or workload. Run one collector per file.

## Jev/Laya routing and API

The same local `GET /v1/forecast` serves both sources. To give Jev/Laya
the forecast, run the collector from a private working directory with
`--snapshot`. It writes `forecast.json` in that directory. Set
`"forecast_snapshot"` in the [controller config](../controller.json) to
that file's absolute path. Run the controller under the snapshot owner's account.
The controller adds fresh numeric fields to `state.shadow_forecast` in
the existing typed routing request. Stale, missing or malformed snapshots
are omitted. Jev and Laya still choose among the configured routing
policies. Leave the field unset for a measurement-only trial with the
existing routing inputs.

## Compare three methods on the same real windows

Run the collector in RRD mode with Prometheus scraping its `/metrics`
endpoint. This keeps both histories on the same workload and sample cadence.
For completed scale-ups before the evaluation starts, export
`requested_at,ready_at` as Unix seconds. Measure from the request for
additional capacity until the new replica can serve traffic. Pod creation
on its own misses any earlier scheduling or capacity-provisioning delay.
Use the same rollout and readiness definition for all calibration events.

```sh
python3 examples/forecast-pilot/forecast.py --workload device-pilot \
  --capacity 100 --step 30 --period 120 --rows 1440 \
  --rrd /path/to/private/pilot.rrd --readiness-csv /path/to/readiness.csv \
  --compare-start "$PILOT_START" --replay-end "$PILOT_END"
```

Set `PILOT_END` to a completed RRD sample timestamp divisible by the step.
The comparison evaluates Prometheus ten seconds after each RRD slot by
default, allowing the collector sample to be scraped. Set `--scrape-offset`
to match the deployed scrape timing. The replay uses the measured readiness
p90 rounded up to the sample interval, with only readiness observations that
completed before the comparison start. All three methods use the same
origins, target times, replica bounds and realized occupancy from Prometheus.
It reports the common window count, modeled shortfall and modeled surplus.
If any method lacks contiguous history or the outcome is missing, that
window is excluded for all three. The comparison makes no routing or
scaling writes.
