# test_runner

Unattended runtime test runner for the deviceio build of ahwir. It uses the
existing `\\.\Noumen` device commands; it does not load or unload the driver.

## Usage

```powershell
# Show available cases
.\test_runner.exe --list

# Run the default suite (all cases selected)
.\test_runner.exe --report test_runner_report.json

# Run selected cases, single-core mode
.\test_runner.exe --single-core --tests r01,r03,r05 --iterations 32

# Attach to an already running hypervisor without start/stop
.\test_runner.exe --attach --tests r03
```

Options:

- `--list` — list case IDs and priorities.
- `--test <id>` / `--tests <ids>` — select cases; IDs are `r01`–`r05`.
- `--single-core` — start the hypervisor in single-core mode.
- `--attach` — require an already running hypervisor; do not start or stop it.
- `--image <path>` — pass `SetImagePath` before `Start`.
- `--log <path>` — pass `SetLogPath` before `Start`.
- `--iterations <n>` — R02/R03 loop count (capped at 10000).
- `--timeout-ms <n>` — in-process watchdog for the whole run.
- `--report <path>` — JSON report path.

Exit codes: `0` PASS, `1` FAIL, `2` TIMEOUT, `3` BLOCKED, `4` INFRA_ERROR,
`5` SKIP.

## Cases

- `r01` — start, hypercall ping, and stop lifecycle.
- `r02` — driver EPT hook self-test (Intel VMX/EPT only; skipped on AMD).
- `r03` — repeated `HypercallPing` and KernelArgs/Info ABI consistency.
- `r04` — per-CPU `HypercallPing` (sequential, not a race test).
- `r05` — `HideSelf`: captures `RuntimeState` before/after, checks page-pool
  usage and free headroom, verifies hidden page count, and reads the whole
  hypervisor image from the guest view (must be all zero).

## Runtime state

R05 uses the `GET_RUNTIME_STATE` VMCALL (`0x2A`) through the
`NoumenCommandRuntimeState` command. The returned 128-byte snapshot contains:

- backend and feature mask;
- current CPU and configured CPU count;
- page-pool total/used/free pages;
- kernel image page count;
- HideSelf generation and hidden page count;
- hook generation and active hook count;
- VMM table page count and mode (1 GiB/2 MiB).

## Limitations

- The runner can execute one start/stop cycle per driver load. A second `Start`
  requires reloading the driver, so repeated cycles need an external controller.
- The in-process watchdog cannot recover a whole-system deadlock; keep an
  external recovery path for risky tests.
- There is no driver NPT self-test yet, so `r02` is skipped on AMD.
- `r04` pins and tests each processor in turn; it is not a concurrent
  multi-core stress test.
