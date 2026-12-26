# Aegis passive telemetry freshness adapter — release review

C++20 reference component for the saturation monitor, with a real compiled fixture test. Maintainer Riely-James Glen Dionne / Aegis Forge / JIMNET. Additive research work, not deployed or published.

The source identity and its sample time, rather than HTTP scrape receipt time or numeric value changes, establish fresh evidence. A new scrape of cached telemetry does not advance a healthy-sample counter. Unknown, stale, invalid, or missing source data opens a visibility gap; a fresh observation closes the gap and preserves observed gap duration and cumulative duration. Trusted collector restart resets scrape continuity, preserves prior device watermark, marks the gap, and does not retroactively certify unavailable data. An independent device identity/epoch-reset procedure is required if the underlying device sample counter itself resets. Source timestamps must already be normalized to a common monotonic reference by a trusted adapter; the reference code does not authenticate sources.

No vendor interface implemented here. Installed model telemetry inspected separately proves only observed GPU memory/use readings, not independently timestamped source freshness. A successful cached scrape may not be a new device sample. Read the [NVIDIA DCGM exporter reference](https://docs.nvidia.com/datacenter/dcgm/latest/installation/install-dcgm-exporter.html) when qualifying a DCGM adapter, and do not assume it is installed. Each physical GPU requires a separate validated source. Missing sample identity/time yields unknown rather than a claimed healthy result.

Build (Linux C++20):
```
g++ -std=c++20 -O2 -Wall -Wextra -Wconversion -Wshadow -Werror -Iinclude src/freshness_test.cpp -o bin/freshness-test
./bin/freshness-test
```

17/17 compiled fixture controls passed: unchanged-value freshness, cached/expired samples, missing timestamp/identity, unexpected sample changes, collector epoch, normal restart, retained gap duration, rollback, timestamps, scrape sequence, tick, and malformed readings. These are local fixtures; do not claim GPU vendor validation, physical resource pressure, deployed enforcement, or attack detection. The original saturation-watch code is unchanged. Integration must use the freshness outcome to gate healthy counters and maintain independent trusted, durable gap evidence.
