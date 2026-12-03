# Stable release readiness

The 0.1.0-alpha.36 candidate keeps the active session during replacement key
negotiation and checks continuity across reconnection. Alpha.35 introduced
segmentation of large encrypted records between compatible
neighbors after session confirmation. In alpha.34 a 230-byte application
message exhausted its retries when a controlled link dropped UDP payloads
above 1,472 bytes. On the same link, 16-byte and 128-byte messages arrived in
both directions. The Windows packaging test now enforces this size limit.
It remains a prerelease until the existing physical network acceptance
matrix has been completed and reviewed. A passing local suite or build does not
establish that two unrelated NATs can communicate.

## Automated acceptance

CI runs formatting, Clippy with all features, all targets' tests and SDK-only
checks on Windows and Linux with the committed dependency lockfile. The Windows
packaging job runs the test suite before building its static-CRT executables.
The Android workflow separately checks JNI, builds the AAR and runs its emulator
transport tests. Require all applicable checks for the exact candidate commit.

After a Windows tester is published, a fresh Windows runner downloads the release
ZIP, checks its SHA-256 hashes and matches its build identity to the release tag.
It runs the packaged probe against signed synthetic loopback reports and tests
concurrent pair and matrix writes. Two processes running the packaged SDK host
exchange data and delivery receipts on loopback. The checks restart one host and
temporarily drop UDP traffic to test recovery. To repeat these checks for an existing tester,
run **Verify published Windows tester** in GitHub Actions and enter its package
version, for example `0.1.0-alpha.36`.

Regression coverage includes concurrent identity initialization, preservation of
invalid existing keys, concurrent routing-cache replacement, invalid timer
configuration, tester command recovery and socket release after shutdown. The
existing runtime suites cover authenticated delivery, receipts, IPv6, relay paths,
backpressure and mesh churn.

## Physical network acceptance still required

| Scenario | Required evidence | Current status |
| --- | --- | --- |
| Same LAN | Reciprocal reports, direct LAN path, public endpoint observations and physical host/run notes | Not supplied for this candidate |
| Two home networks | Reciprocal reports, ISP/router setup | Not supplied |
| Home to mobile | Reciprocal reports, carrier/setup | Not supplied |
| Two mobile/CGNAT networks | Reciprocal reports, reachable mesh entry and selected path | Not supplied |
| Public IPv6 | Both reports show direct native IPv6 and public endpoint evidence | Not supplied |
| Direct interruption | Captured disruption, observed recovery and reciprocal reports | Not supplied |
| Restart/reconnect | Persistent NodeIDs, observed reconnection and reciprocal reports | Not supplied |

Use [TESTING.md](TESTING.md) and the packaged `Verify-KonoNexusEvidence.ps1` to
verify the reports, pair them and create the seven-scenario manifest. Preserve
the exact executable build identity, an operator run ID, UTC interval, network
setup and capture hashes. Review the physical evidence even when the verifier
prints `MANUAL_REVIEW_READY=1`.

Two fresh nodes behind unrelated NATs still require an initial mutually reachable
mesh contact. Supply it with `--peer`; do not interpret an unreachable bootstrap
or a local-only run as proof of universal connectivity.

After the exact candidate passes the automated and physical checks, record the
evidence and supported network limitations, choose the stable version, and build
and validate that exact release commit before publishing it as stable.
