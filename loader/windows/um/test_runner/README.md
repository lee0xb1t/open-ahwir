# test_runner

Unattended runtime test runner for the deviceio build of ahwir. It uses the
existing `\\.\Noumen` device commands; it does not load or unload the driver.

## Usage

```powershell
# Show available cases
.\test_runner.exe --list

# Interactive terminal menu (default when no test is selected)
.\test_runner.exe

# Non-interactive: run all cases
.\test_runner.exe --all --report test_runner_report.json

# Run selected cases, single-core mode
.\test_runner.exe --single-core --tests r01,r03,r05 --iterations 32

# Attach to an already running hypervisor without start/stop
.\test_runner.exe --attach --tests r03

# Use explicit driver/image paths
.\test_runner.exe --driver C:\path\noumen_loader.sys --image C:\path\noumen
```

Options:

- `--list` — list case IDs and priorities.
- Without `--all`, `--test` or `--tests`, the runner opens a terminal menu.
  Enter `1`–`5` for one case, comma-separated numbers/IDs for several, `a`
  for all, or `q` to quit.
- `--all` — run all cases without a menu (for automation).
- `--test <id>` / `--tests <ids>` — select cases; IDs are `r01`–`r06`.
- `--single-core` — start the hypervisor in single-core mode.
- `--attach` — require an already running hypervisor; do not start or stop it.
- `--driver <path>` — driver `.sys` path (default: `noumen_loader.sys` next to
  the runner, falling back to the current directory).
- `--service <name>` — driver service name (default: driver file stem,
  usually `noumen_loader`).
- `--no-load-driver` — do not attempt automatic driver load when the device
  is absent.
- `--keep-driver` — leave a driver loaded by this run loaded at exit.
- `--image <path>` — pass `SetImagePath` before `Start`.
- `--log <path>` — pass `SetLogPath` before `Start`.
- `--iterations <n>` — R02/R03 loop count (capped at 10000).
- `--timeout-ms <n>` — in-process watchdog for the whole run.
- `--report <path>` — JSON report path.

Exit codes: `0` PASS, `1` FAIL, `2` TIMEOUT, `3` BLOCKED, `4` INFRA_ERROR,
`5` SKIP.

## Driver and image resolution

The runner is self-contained when placed next to the deviceio artifacts
(`target\deviceio`):

1. It first tries `\\.\Noumen`; if present, it reuses the existing driver.
2. If absent, it loads `noumen_loader.sys` through a temporary service key
   (`NtLoadDriver`) and retries the device open.
3. It automatically sets the image path to the adjacent `noumen` file.
4. After tests, it stops the hypervisor and unloads a driver that it loaded
   itself (unless `--keep-driver`).

Therefore running from `target\deviceio` needs no separate uapp driver load.
Copy the whole `target\deviceio` directory (not just `test_runner.exe`) to
another machine. The executable has a `requireAdministrator` manifest because
driver load and the device ACL require elevation.

If the hypervisor was already in `Running` state, the default invocation reports
`BLOCKED` and asks for `--attach` instead of interfering with it. A `Start` after
`Stop` within the same driver instance is intentionally unsupported by the
driver; the runner's automatic unload makes repeated process invocations
start from a clean driver.

## Cases

- `r01` — start, hypercall ping, and stop lifecycle.
- `r02` — driver EPT hook self-test (Intel VMX/EPT only; skipped on AMD).
  Covers single-page detour/hide, cross-page detour, and raw
  `HOOK_REMOVE_PAGE`/`HOOK_RETIRED` side effects, plus Hide on real compiled
  driver functions in a separate executable section.
- `r03` — repeated `HypercallPing` and KernelArgs/Info ABI consistency.
- `r04` — per-CPU `HypercallPing` (sequential, not a race test).
- `r05` — `HideSelf`: captures `RuntimeState` before/after, checks page-pool
  usage and free headroom, verifies hidden page count, and reads the whole
  hypervisor image from the guest view (must be all zero).
- `r06` — VMCALL ABI/behavior sweep: `FLUSH_LOGS`, `LOGGER_INFO`,
  `GET/SET_EXTRA_DATA`, `GET/SET_SYSTEM_CR3`, `READ_SELF`/`READ_SELF_EPT`,
  `MEM_QUERY`/`MEM_MAP`/`MEM_STATS`/`MEM_BATCH`/`MEM_SCAN`,
  `SET_PHYS_MEMORY_RANGE`, `SET_WIN_OFFSETS`, and removed/SVM-only command
  status responses. Native user-breakpoint commands are intentionally not
  covered yet.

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
