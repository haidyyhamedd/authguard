# AuthGuard

A small Python security-testing toolkit that detects two common web
authentication vulnerabilities, built directly out of coursework from
**CSCI482 – Information and Cyber Security** at Nile University:

1. **Username enumeration via response timing** — flags login endpoints
   that respond measurably faster for unknown usernames than for real
   ones (a timing side-channel), by sampling response latency and
   comparing each candidate against a known-invalid baseline with a
   z-score threshold.
2. **IDOR / broken URL-based access control** — walks a numeric-ID
   resource endpoint and flags records an authenticated (or
   unauthenticated) session can read that it should not be able to.

A deliberately vulnerable demo Flask app (`vulnerable_demo/app.py`) is
included so the scanners can be exercised safely, end-to-end, without
needing a real target.

> ⚠️ **Authorized testing only.** Only point AuthGuard at systems you
> own or have explicit permission to test. Scanning systems without
> authorization may be illegal.

## Project structure

```
authguard/
  timing_scanner.py   # username enumeration via timing analysis
  idor_scanner.py      # IDOR / access-control scanner
  cli.py                # command-line entry point
vulnerable_demo/
  app.py                # intentionally vulnerable Flask target for demos/tests
tests/
  test_scanners.py      # pytest suite that runs both scanners against the demo app
```

## Setup

```bash
pip install -r requirements.txt
```

## Try it against the included demo app

```bash
# terminal 1
python vulnerable_demo/app.py

# terminal 2
python -m authguard.cli timing \
  --login-url http://localhost:5000/api/login \
  --usernames haidy,admin,ghost1,ghost2

python -m authguard.cli idor \
  --url-template "http://localhost:5000/api/orders/{id}" \
  --start 1 --end 5
```

Sample output:

```
== Username Enumeration (Timing) Scan: http://localhost:5000/api/login ==
  haidy                mean=  54.67ms  stdev=  3.53ms   LIKELY VALID (high)
  admin                mean=  53.58ms  stdev=  1.84ms   LIKELY VALID (high)
  ghost1               mean=   2.11ms  stdev=  0.36ms   no signal
  ghost2               mean=   1.94ms  stdev=  0.21ms   no signal

== IDOR / Access Control Scan: http://localhost:5000/api/orders/{id} ==
  probed IDs 1-5: 3 accessible / 5 total
  [FLAGGED] id=1  status=200
  [FLAGGED] id=2  status=200
  [FLAGGED] id=3  status=200
```

## Tests

```bash
pip install pytest
python -m pytest tests/ -v
```

## Why these two checks

Both vulnerability classes came directly out of CSCI482 coursework:
demonstrating a username-enumeration timing side-channel, and
exploiting a broken URL-based access-control flaw (IDOR) to reach
another user's resource. AuthGuard turns that classroom analysis into
a reusable, automatable check.

## Tech

Python, Flask (demo target), `requests`, `statistics`, `pytest`.
