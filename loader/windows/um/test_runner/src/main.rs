//! Headless runtime test runner for ahwir.
//!
//! It uses the existing deviceio commands, starts/stops the hypervisor, runs
//! the available runtime checks, and writes a structured JSON report.

mod device;
mod driver;
mod report;

use std::path::PathBuf;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use std::io::{self, Write};

use device::{Device, Info, RuntimeState, PONG_MAGIC, PROCESSOR_ANY};
use report::{Report, Status, TestRecord};

const TESTS: &[(&str, &str, &str)] = &[
    ("r01", "P0", "Lifecycle: start, hypercall ping, stop"),
    ("r02", "P0", "EPT hook self-test (Intel VMX only)"),
    ("r03", "P0", "Repeated VM exits and ABI consistency"),
    ("r04", "P1", "Per-processor hypercall ping (sequential)"),
    ("r05", "P0", "HideSelf split, allocator headroom, and guest image reads"),
    ("r06", "P0", "VMCALL ABI and side-effect sweep (logs/extra/CR3/read-self/mem)"),
];

const DEFAULT_REPORT: &str = "test_runner_report.json";
const DEFAULT_TIMEOUT_MS: u64 = 120_000;
const DEFAULT_ITERATIONS: u32 = device::EPT_TEST_DEFAULT_ITERATIONS;
const READ_CHUNK: u32 = 256 * 1024;

#[derive(Clone, Debug)]
struct Options {
    tests: Vec<&'static str>,
    list: bool,
    interactive: bool,
    single_core: bool,
    attach: bool,
    driver_path: String,
    service_name: String,
    load_driver: bool,
    keep_driver: bool,
    image: String,
    log_path: String,
    report_path: PathBuf,
    timeout_ms: u64,
    iterations: u32,
}

impl Options {
    fn parse() -> Result<Self, String> {
        let mut options = Self {
            tests: Vec::new(),
            list: false,
            interactive: false,
            single_core: false,
            attach: false,
            driver_path: driver::default_driver_path().to_string_lossy().into_owned(),
            service_name: String::new(),
            load_driver: true,
            keep_driver: false,
            image: driver::default_image_path().to_string_lossy().into_owned(),
            log_path: driver::default_log_path().to_string_lossy().into_owned(),
            report_path: PathBuf::from(DEFAULT_REPORT),
            timeout_ms: DEFAULT_TIMEOUT_MS,
            iterations: DEFAULT_ITERATIONS,
        };
        let mut selected = Vec::new();
        let mut args = std::env::args().skip(1);

        while let Some(arg) = args.next() {
            match arg.as_str() {
                "--help" | "-h" => {
                    print_help();
                    std::process::exit(0);
                }
                "--list" => options.list = true,
                "--interactive" => options.interactive = true,
                "--all" => {
                    selected.extend(TESTS.iter().map(|entry| entry.0));
                }
                "--single-core" => options.single_core = true,
                "--attach" => options.attach = true,
                "--driver" => {
                    options.driver_path = args.next().ok_or("--driver requires a path")?;
                }
                "--service" => {
                    options.service_name = args.next().ok_or("--service requires a name")?;
                }
                "--no-load-driver" => options.load_driver = false,
                "--keep-driver" => options.keep_driver = true,
                "--test" => {
                    let value = args.next().ok_or("--test requires an id")?;
                    selected.extend(parse_test_ids(&value)?);
                }
                "--tests" => {
                    let value = args.next().ok_or("--tests requires a comma-separated list")?;
                    selected.extend(parse_test_ids(&value)?);
                }
                "--image" => {
                    options.image = args.next().ok_or("--image requires a path")?;
                }
                "--log" => {
                    options.log_path = args.next().ok_or("--log requires a path")?;
                }
                "--report" => {
                    options.report_path = PathBuf::from(
                        args.next().ok_or("--report requires a path")?,
                    );
                }
                "--iterations" => {
                    let value = args.next().ok_or("--iterations requires a number")?;
                    options.iterations = value
                        .parse()
                        .map_err(|_| format!("invalid --iterations value: {value}"))?;
                    options.iterations = options
                        .iterations
                        .min(device::EPT_TEST_MAX_ITERATIONS);
                }
                "--timeout-ms" => {
                    let value = args.next().ok_or("--timeout-ms requires a number")?;
                    options.timeout_ms = value
                        .parse()
                        .map_err(|_| format!("invalid --timeout-ms value: {value}"))?;
                }
                other => return Err(format!("unknown argument: {other}")),
            }
        }

        if !selected.is_empty() {
            options.tests = selected;
            options.interactive = false;
        } else if !options.list {
            options.interactive = true;
        }
        if options.iterations == 0 {
            options.iterations = DEFAULT_ITERATIONS;
        }
        if options.timeout_ms == 0 {
            options.timeout_ms = DEFAULT_TIMEOUT_MS;
        }

        Ok(options)
    }
}

fn parse_test_ids(value: &str) -> Result<Vec<&'static str>, String> {
    let mut ids = Vec::new();

    for raw in value.split(',') {
        let id = raw.trim().to_ascii_lowercase();
        if id.is_empty() {
            continue;
        }

        let entry = TESTS
            .iter()
            .find(|entry| entry.0 == id)
            .ok_or_else(|| format!("unknown test: {id}"))?;
        if !ids.contains(&entry.0) {
            ids.push(entry.0);
        }
    }

    if ids.is_empty() {
        return Err(String::from("empty test id"));
    }

    Ok(ids)
}

fn print_help() {
    println!("test_runner for ahwir");
    println!();
    println!("Usage: test_runner.exe [options]");
    println!("       test_runner.exe              (interactive terminal menu)");
    println!("       test_runner.exe --all         (batch: run every case)");
    println!();
    println!("Options:");
    println!("  --list                 list test ids and exit");
    println!("  --all                  run all tests without the interactive menu");
    println!("  --test <id>            run one test; may repeat or use commas");
    println!("  --tests <ids>          comma-separated test ids");
    println!("  --interactive          force the terminal menu");
    println!("  --single-core          start the hypervisor in single-core mode");
    println!("  --attach               do not start/stop; require an already running hypervisor");
    println!("  --driver <path>        driver .sys path (default: adjacent noumen_loader.sys)");
    println!("  --service <name>       driver service name (default: derived from driver stem)");
    println!("  --no-load-driver       do not try to load the driver when the device is absent");
    println!("  --keep-driver          leave a driver loaded by this run loaded at exit");
    println!("  --image <path>         image path passed to SetImagePath before Start");
    println!("  --log <path>           log path passed to SetLogPath before Start");
    println!("  --iterations <n>       loop count for R02/R03 (default {DEFAULT_ITERATIONS})");
    println!("  --timeout-ms <n>       whole-run watchdog (default {DEFAULT_TIMEOUT_MS})");
    println!("  --report <path>        JSON report path (default {DEFAULT_REPORT})");
    println!("  --help                 show this help");
    println!();
    println!("Tests:");
    for (id, priority, name) in TESTS {
        println!("  {id}  [{priority}] {name}");
    }
    println!();
    println!("Exit codes: 0=PASS, 1=FAIL, 2=TIMEOUT, 3=BLOCKED, 4=INFRA_ERROR, 5=SKIP");
}

fn test_entry(id: &str) -> Option<(&'static str, &'static str, &'static str)> {
    TESTS.iter().copied().find(|entry| entry.0 == id)
}

fn add_tests(report: &Arc<Mutex<Report>>, ids: &[&'static str]) {
    let mut report = report.lock().expect("report mutex poisoned");
    for id in ids {
        let (id, priority, name) = test_entry(id).expect("validated test id");
        report.tests.push(TestRecord::new(id, priority, name));
    }
}

fn update_test(
    report: &Arc<Mutex<Report>>,
    id: &str,
    status: Status,
    detail: impl Into<String>,
    evidence: impl Into<String>,
    elapsed: Duration,
) {
    let mut report = report.lock().expect("report mutex poisoned");
    if let Some(record) = report.tests.iter_mut().find(|record| record.id == id) {
        record.finish(status, detail, evidence);
        record.duration_ms = elapsed.as_millis();
    }
}

fn start_test(report: &Arc<Mutex<Report>>, id: &str) {
    let mut report = report.lock().expect("report mutex poisoned");
    if let Some(record) = report.tests.iter_mut().find(|record| record.id == id) {
        record.status = Status::Running;
    }
}

fn push_phase(report: &Arc<Mutex<Report>>, phase: impl Into<String>) {
    let mut report = report.lock().expect("report mutex poisoned");
    report.phases.push(phase.into());
}

fn write_report(report: &Arc<Mutex<Report>>, path: &PathBuf) {
    let mut report = report.lock().expect("report mutex poisoned");
    if report.finished_unix_ms == 0 {
        report.finish();
    }
    let json = report.to_json();
    drop(report);

    if let Err(error) = std::fs::write(path, json) {
        eprintln!("failed to write report {}: {error}", path.display());
    }
}

fn unix_ms() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| duration.as_millis())
}

fn is_intel_vendor() -> bool {
    let cpuid = core::arch::x86_64::__cpuid(0);
    let mut vendor = [0u8; 12];
    vendor[0..4].copy_from_slice(&cpuid.ebx.to_le_bytes());
    vendor[4..8].copy_from_slice(&cpuid.edx.to_le_bytes());
    vendor[8..12].copy_from_slice(&cpuid.ecx.to_le_bytes());

    &vendor == b"GenuineIntel"
}

fn status_exit(status: Status) -> i32 {
    match status {
        Status::Pass => 0,
        Status::Fail => 1,
        Status::Timeout => 2,
        Status::Blocked => 3,
        Status::InfraError => 4,
        Status::Skip => 5,
        Status::Inconclusive | Status::Running | Status::Pending => 4,
    }
}

fn main() {
    let options = match Options::parse() {
        Ok(options) => options,
        Err(error) => {
            eprintln!("error: {error}");
            eprintln!("use --help for usage");
            std::process::exit(4);
        }
    };

    if options.list {
        for (id, priority, name) in TESTS {
            println!("{id}  [{priority}] {name}");
        }
        return;
    }

    if options.interactive {
        let status = run_interactive(options);
        std::process::exit(status_exit(status));
    }

    let status = run_session(options);
    std::process::exit(status_exit(status));
}

fn run_session(options: Options) -> Status {
    let report = Arc::new(Mutex::new(Report::new(
        unix_ms(),
        options.image.clone(),
        options.log_path.clone(),
        options.iterations,
    )));
    let (sender, receiver) = mpsc::channel();
    let worker_report = Arc::clone(&report);
    let worker_options = options.clone();

    let handle = thread::spawn(move || {
        let status = run_worker(worker_options, Arc::clone(&worker_report));
        let _ = sender.send(status);
    });

    match receiver.recv_timeout(Duration::from_millis(options.timeout_ms)) {
        Ok(status) => {
            let _ = handle.join();
            write_report(&report, &options.report_path);
            print_summary(&report, &options.report_path);
            status
        }
        Err(RecvTimeoutError::Timeout) => {
            {
                let mut report = report.lock().expect("report mutex poisoned");
                report.mark_overall(
                    Status::Timeout,
                    format!(
                        "watchdog expired after {} ms; the process is exiting without forcing Stop",
                        options.timeout_ms
                    ),
                );
                report.finish();
            }
            write_report(&report, &options.report_path);
            let report = report.lock().expect("report mutex poisoned");
            eprintln!(
                "TIMEOUT: watchdog expired after {} ms; report written to {}",
                options.timeout_ms,
                options.report_path.display()
            );
            for test in &report.tests {
                eprintln!("  {}: {}", test.id, test.status.as_str());
            }
            Status::Timeout
        }
        Err(RecvTimeoutError::Disconnected) => {
            {
                let mut report = report.lock().expect("report mutex poisoned");
                report.mark_overall(Status::InfraError, "test worker terminated unexpectedly");
                report.finish();
            }
            write_report(&report, &options.report_path);
            eprintln!("INFRA_ERROR: test worker terminated unexpectedly");
            Status::InfraError
        }
    }
}

enum MenuChoice {
    Run(Vec<&'static str>),
    Quit,
    Empty,
}

fn run_interactive(base: Options) -> Status {
    println!("ahwir test_runner");
    println!("driver: {}", base.driver_path);
    println!("image : {}", base.image);
    println!("report: {}", base.report_path.display());
    println!();

    loop {
        print_menu();
        print!("选择: ");
        let _ = io::stdout().flush();

        let mut line = String::new();
        if io::stdin().read_line(&mut line).unwrap_or(0) == 0 {
            println!();
            return Status::Pass;
        }

        match parse_menu_choice(&line) {
            Ok(MenuChoice::Quit) => return Status::Pass,
            Ok(MenuChoice::Empty) => continue,
            Ok(MenuChoice::Run(ids)) => {
                let mut run_options = base.clone();
                run_options.tests = ids;
                run_options.interactive = false;
                let status = run_session(run_options);
                if status == Status::Timeout {
                    return status;
                }
                println!("\nresult: {}\n", status.as_str());
            }
            Err(message) => {
                println!("无效选择: {message}\n");
            }
        }
    }
}

fn print_menu() {
    println!("用例:");
    for (index, (id, priority, name)) in TESTS.iter().enumerate() {
        println!("  {} ) {} [{}] {}", index + 1, id, priority, name);
    }
    println!("  a ) 运行全部");
    println!("  q ) 退出");
    println!("也可以输入多个编号（如 1,3）或测试 ID（如 r05）。");
}

fn parse_menu_choice(input: &str) -> Result<MenuChoice, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Ok(MenuChoice::Empty);
    }

    let lower = trimmed.to_ascii_lowercase();
    if matches!(lower.as_str(), "q" | "quit" | "exit" | "0") {
        return Ok(MenuChoice::Quit);
    }
    if matches!(lower.as_str(), "a" | "all" | "*") {
        return Ok(MenuChoice::Run(
            TESTS.iter().map(|entry| entry.0).collect(),
        ));
    }

    let mut ids = Vec::new();
    for token in lower.split(|character: char| {
        character == ',' || character == ';' || character.is_whitespace()
    }) {
        if token.is_empty() {
            continue;
        }

        let id = if let Ok(index) = token.parse::<usize>() {
            if index == 0 || index > TESTS.len() {
                return Err(format!("编号 {index} 超出范围 1..={}", TESTS.len()));
            }
            TESTS[index - 1].0
        } else {
            TESTS
                .iter()
                .find(|entry| entry.0 == token)
                .map(|entry| entry.0)
                .ok_or_else(|| format!("未知测试: {token}"))?
        };

        if !ids.contains(&id) {
            ids.push(id);
        }
    }

    if ids.is_empty() {
        return Ok(MenuChoice::Empty);
    }

    Ok(MenuChoice::Run(ids))
}

fn print_summary(report: &Arc<Mutex<Report>>, path: &PathBuf) {
    let report = report.lock().expect("report mutex poisoned");
    println!("overall: {}", report.overall.as_str());
    if !report.error.is_empty() {
        println!("error: {}", report.error);
    }
    for test in &report.tests {
        println!(
            "{} [{}] {} :: {}",
            test.id,
            test.priority,
            test.status.as_str(),
            test.name
        );
        if !test.detail.is_empty() {
            println!("    {}", test.detail);
        }
    }
    println!("report: {}", path.display());
}

struct DriverSession {
    device: Option<Device>,
    loaded: bool,
    service: String,
    keep: bool,
    report: Arc<Mutex<Report>>,
}

impl DriverSession {
    fn new(options: &Options, report: Arc<Mutex<Report>>) -> Self {
        let driver_path = PathBuf::from(&options.driver_path);
        Self {
            device: None,
            loaded: false,
            service: driver::service_name_from_path(&driver_path, &options.service_name),
            keep: options.keep_driver,
            report,
        }
    }

    fn open(&mut self, options: &Options) -> Result<(), Status> {
        if let Ok(device) = Device::open() {
            push_phase(&self.report, "device opened (existing driver)");
            self.device = Some(device);
            return Ok(());
        }

        if !options.load_driver {
            return self.block(
                String::from("device \\\\.\\Noumen not found and --no-load-driver was specified"),
            );
        }

        let path = PathBuf::from(&options.driver_path);
        if !path.is_file() {
            return self.block(format!(
                "driver not found at {}; run from target\\deviceio or pass --driver <path>",
                path.display()
            ));
        }

        push_phase(
            &self.report,
            format!("loading driver {} as service {}", path.display(), self.service),
        );
        if let Err(error) = driver::nt_load_driver(&self.service, &path) {
            return self.block(format!(
                "failed to load driver {}: {error}",
                path.display()
            ));
        }
        self.loaded = true;

        let mut last_error = String::new();
        for _ in 0..20 {
            match Device::open() {
                Ok(device) => {
                    push_phase(&self.report, "device opened after driver load");
                    self.device = Some(device);
                    return Ok(());
                }
                Err(error) => {
                    last_error = error.to_string();
                    thread::sleep(Duration::from_millis(50));
                }
            }
        }

        self.block(format!(
            "driver loaded but device \\\\.\\Noumen is still unavailable: {last_error}"
        ))
    }

    fn block(&mut self, message: String) -> Result<(), Status> {
        push_phase(&self.report, message.clone());
        let mut report = self.report.lock().expect("report mutex poisoned");
        report.mark_overall(Status::Blocked, message);
        report.finish();
        Err(Status::Blocked)
    }
}

impl Drop for DriverSession {
    fn drop(&mut self) {
        if !self.loaded || self.keep {
            return;
        }

        let state = self
            .device
            .as_ref()
            .and_then(|device| device.get_info().ok())
            .map(|info| info.state);

        if state.is_some() && state != Some(device::STATE_UNLOADED) {
            push_phase(
                &self.report,
                format!(
                    "driver left loaded because hypervisor state is {}",
                    self.device
                        .as_ref()
                        .and_then(|device| device.get_info().ok())
                        .map_or("unknown", |info| info.state_name())
                ),
            );
            return;
        }

        self.device.take();

        match driver::nt_unload_driver(&self.service) {
            Ok(()) => push_phase(&self.report, format!("driver unloaded ({})", self.service)),
            Err(error) => {
                push_phase(
                    &self.report,
                    format!("driver unload failed ({}): {error}", self.service),
                );
                let mut report = self.report.lock().expect("report mutex poisoned");
                if report.overall == Status::Pass || report.overall == Status::Skip {
                    report.mark_overall(
                        Status::InfraError,
                        format!("driver unload failed ({}): {error}", self.service),
                    );
                    report.finish();
                }
            }
        }
    }
}

fn run_worker(options: Options, report: Arc<Mutex<Report>>) -> Status {
    add_tests(&report, &options.tests);

    let mut session = DriverSession::new(&options, Arc::clone(&report));
    if let Err(status) = session.open(&options) {
        return status;
    }
    let device = session.device.as_ref().expect("device opened");

    if let Err(error) = device.ping(0x1234_5678) {
        push_phase(&report, format!("driver ping failed: {error}"));
        let mut report = report.lock().expect("report mutex poisoned");
        report.mark_overall(Status::InfraError, format!("driver ping failed: {error}"));
        report.finish();
        return Status::InfraError;
    }
    push_phase(&report, "driver ping ok");

    let info = match initialize_hypervisor(&device, &options, &report) {
        Ok(info) => info,
        Err(status) => return status,
    };

    let started = !options.attach;
    let mut lifecycle_ping_ok = false;
    let mut lifecycle_error = String::new();
    record_state_phase(&device, &report, info.start_processor, "state after start");

    for id in &options.tests {
        match *id {
            "r01" => {
                // Evaluated after the stop path so it covers the complete lifecycle.
            }
            "r02" => run_r02(&device, &info, &options, &report),
            "r03" => run_r03(&device, &info, &options, &report),
            "r04" => run_r04(&device, &info, &options, &report),
            "r05" => run_r05(&device, &info, &options, &report),
            "r06" => run_r06(&device, &info, &report),
            other => {
                update_test(
                    &report,
                    other,
                    Status::InfraError,
                    String::from("unknown test id"),
                    String::new(),
                    Duration::ZERO,
                );
            }
        }
        record_state_phase(
            &device,
            &report,
            info.start_processor,
            &format!("state after {id}"),
        );
    }

    if started {
        match device.hypercall_ping(0xCAFE, PROCESSOR_ANY) {
            Ok(response) if response.reply == (PONG_MAGIC ^ 0xCAFE) => {
                lifecycle_ping_ok = true;
            }
            Ok(response) => {
                lifecycle_error = format!(
                    "final hypercall ping reply 0x{:016x}, expected 0x{:016x}",
                    response.reply,
                    PONG_MAGIC ^ 0xCAFE
                );
            }
            Err(error) => {
                lifecycle_error = format!("final hypercall ping failed: {error}");
            }
        }

        let stop_result = device.stop_hypervisor();
        let stop_state = device.get_info().ok();
        let stopped = matches!(&stop_state, Some(info) if info.state == device::STATE_UNLOADED);

        let stop_ok = stop_result.is_ok();

        if let Err(ref error) = stop_result {
            lifecycle_error = format!("{lifecycle_error}; stop failed: {error}");
        } else if !stopped {
            lifecycle_error = format!(
                "{lifecycle_error}; after stop state is {}",
                stop_state.map_or("unknown", |info| info.state_name())
            );
        }

        let lifecycle_ok = lifecycle_ping_ok && stopped && stop_ok;
        if options.tests.contains(&"r01") {
            update_test(
                &report,
                "r01",
                if lifecycle_ok {
                    Status::Pass
                } else {
                    Status::Fail
                },
                if lifecycle_ok {
                    String::from("start, ping, and stop completed")
                } else {
                    lifecycle_error.clone()
                },
                format!(
                    "started=true final_ping={} stopped={}",
                    lifecycle_ping_ok, stopped
                ),
                Duration::ZERO,
            );
        }
        if !lifecycle_ok {
            let mut report = report.lock().expect("report mutex poisoned");
            report.mark_overall(Status::Fail, lifecycle_error);
            report.finish();
            return Status::Fail;
        }
    } else if options.tests.contains(&"r01") {
        update_test(
            &report,
            "r01",
            Status::Skip,
            String::from("attach mode does not start or stop the hypervisor"),
            String::from("attach=true"),
            Duration::ZERO,
        );
    }

    let overall = evaluate_overall(&report);
    let mut report = report.lock().expect("report mutex poisoned");
    report.mark_overall(overall, String::new());
    report.finish();
    overall
}

fn initialize_hypervisor(
    device: &Device,
    options: &Options,
    report: &Arc<Mutex<Report>>,
) -> Result<Info, Status> {
    let info = match device.get_info() {
        Ok(info) => info,
        Err(error) => {
            let mut report = report.lock().expect("report mutex poisoned");
            report.mark_overall(Status::InfraError, format!("GetInfo failed: {error}"));
            report.finish();
            return Err(Status::InfraError);
        }
    };

    {
        let mut report = report.lock().expect("report mutex poisoned");
        report.environment = format!(
            "protocol={} state={} cpu_count={} start_processor={} single_core={} attach={}",
            info.protocol_version,
            info.state_name(),
            info.cpu_count,
            info.start_processor,
            info.single_core,
            options.attach
        );
        report.backend = if is_intel_vendor() {
            String::from("VMX")
        } else {
            String::from("SVM")
        };
    }

    if options.attach {
        if !info.is_running() {
            push_phase(report, format!("attach refused: state={}", info.state_name()));
            let mut report = report.lock().expect("report mutex poisoned");
            report.mark_overall(
                Status::Blocked,
                format!("--attach requires Running, got {}", info.state_name()),
            );
            report.finish();
            return Err(Status::Blocked);
        }
        push_phase(report, "attach to running hypervisor");
        return Ok(info);
    }

    match info.state {
        device::STATE_UNLOADED => {}
        device::STATE_RUNNING => {
            push_phase(report, "start refused: already Running");
            let mut report = report.lock().expect("report mutex poisoned");
            report.mark_overall(
                Status::Blocked,
                "hypervisor is already Running; use --attach",
            );
            report.finish();
            return Err(Status::Blocked);
        }
        state => {
            push_phase(report, format!("start refused: state={state}"));
            let mut report = report.lock().expect("report mutex poisoned");
            report.mark_overall(
                Status::Blocked,
                format!(
                    "hypervisor state is {}; a failed/partial start needs a driver reload",
                    info.state_name()
                ),
            );
            report.finish();
            return Err(Status::Blocked);
        }
    }

    if !options.image.is_empty() {
        let image = PathBuf::from(&options.image);
        if !image.is_file() {
            let message = format!(
                "hypervisor image not found at {}; run from target\\deviceio or pass --image <path>",
                image.display()
            );
            push_phase(report, message.clone());
            let mut report = report.lock().expect("report mutex poisoned");
            report.mark_overall(Status::Blocked, message);
            report.finish();
            return Err(Status::Blocked);
        }
        if let Err(error) = device.set_image_path(&image) {
            push_phase(report, format!("SetImagePath failed: {error}"));
            let mut report = report.lock().expect("report mutex poisoned");
            report.mark_overall(Status::InfraError, format!("SetImagePath failed: {error}"));
            report.finish();
            return Err(Status::InfraError);
        }
    }
    if !options.log_path.is_empty() {
        if let Err(error) = device.set_log_path(&PathBuf::from(&options.log_path)) {
            push_phase(report, format!("SetLogPath failed: {error}"));
            let mut report = report.lock().expect("report mutex poisoned");
            report.mark_overall(Status::InfraError, format!("SetLogPath failed: {error}"));
            report.finish();
            return Err(Status::InfraError);
        }
    }

    push_phase(report, "starting hypervisor");
    if let Err(error) = device.start_hypervisor(options.single_core, false) {
        push_phase(report, format!("StartHypervisor failed: {error}"));
        let mut report = report.lock().expect("report mutex poisoned");
        report.mark_overall(Status::Fail, format!("StartHypervisor failed: {error}"));
        report.finish();
        return Err(Status::Fail);
    }

    let running = match device.get_info() {
        Ok(info) if info.is_running() => info,
        Ok(info) => {
            push_phase(report, format!("start did not reach Running: {}", info.state_name()));
            let mut report = report.lock().expect("report mutex poisoned");
            report.mark_overall(
                Status::Fail,
                format!("start did not reach Running: {}", info.state_name()),
            );
            report.finish();
            return Err(Status::Fail);
        }
        Err(error) => {
            push_phase(report, format!("GetInfo after start failed: {error}"));
            let mut report = report.lock().expect("report mutex poisoned");
            report.mark_overall(
                Status::InfraError,
                format!("GetInfo after start failed: {error}"),
            );
            report.finish();
            return Err(Status::InfraError);
        }
    };
    push_phase(report, format!(
        "hypervisor Running: cpu_count={} start_processor={}",
        running.cpu_count, running.start_processor
    ));
    Ok(running)
}

fn run_r02(
    device: &Device,
    info: &Info,
    options: &Options,
    report: &Arc<Mutex<Report>>,
) {
    let start = Instant::now();
    start_test(report, "r02");

    if !is_intel_vendor() {
        update_test(
            report,
            "r02",
            Status::Skip,
            String::from("EPT self-test is only available on Intel VMX/EPT"),
            String::new(),
            start.elapsed(),
        );
        return;
    }

    let result = device.ept_test(device::EPT_TEST_ALL, options.iterations);
    match result {
        Ok(response) => {
            let valid = response.version == device::EPT_TEST_VERSION
                && response.tests & device::EPT_TEST_ALL == device::EPT_TEST_ALL
                && response.passed & device::EPT_TEST_ALL == device::EPT_TEST_ALL
                && response.failed == 0
                && response.failures == 0
                && response.status >= 0
                && response.processors > 0;

            update_test(
                report,
                "r02",
                if valid { Status::Pass } else { Status::Fail },
                format!(
                    "passed=0x{:x} failed=0x{:x} failures={} checks={} processors={}",
                    response.passed,
                    response.failed,
                    response.failures,
                    response.checks,
                    response.processors
                ),
                format!(
                    "version={} tests=0x{:x} status=0x{:08x} hook_reply={} iterations={}",
                    response.version,
                    response.tests,
                    response.status as u32,
                    response.hook_reply,
                    response.iterations
                ),
                start.elapsed(),
            );
        }
        Err(error) => update_test(
            report,
            "r02",
            Status::Fail,
            format!("EptTest failed: {error}"),
            format!("cpu_count={} start_processor={}", info.cpu_count, info.start_processor),
            start.elapsed(),
        ),
    }
}

fn run_r03(
    device: &Device,
    info: &Info,
    options: &Options,
    report: &Arc<Mutex<Report>>,
) {
    let start = Instant::now();
    start_test(report, "r03");
    let count = options.iterations.max(1);

    if !info.is_running() || info.protocol_version != device::PROTOCOL_VERSION {
        update_test(
            report,
            "r03",
            Status::Fail,
            format!(
                "invalid state/protocol: state={} protocol={}",
                info.state_name(),
                info.protocol_version
            ),
            String::new(),
            start.elapsed(),
        );
        return;
    }

    let args = match device.get_kernel_args() {
        Ok(args) => args,
        Err(error) => {
            update_test(
                report,
                "r03",
                Status::Fail,
                format!("GetKernelArgs failed: {error}"),
                String::new(),
                start.elapsed(),
            );
            return;
        }
    };
    let version = u32::from_le_bytes([args[0], args[1], args[2], args[3]]);

    let mut completed = 0u32;
    for index in 0..count {
        let nonce = 0x1000_0000u64 + index as u64;
        match device.hypercall_ping(nonce, PROCESSOR_ANY) {
            Ok(response) if response.reply == (PONG_MAGIC ^ nonce) => completed += 1,
            Ok(response) => {
                update_test(
                    report,
                    "r03",
                    Status::Fail,
                    format!(
                        "ping {index}: reply=0x{:016x}, expected=0x{:016x}",
                        response.reply,
                        PONG_MAGIC ^ nonce
                    ),
                    format!("completed={completed}"),
                    start.elapsed(),
                );
                return;
            }
            Err(error) => {
                update_test(
                    report,
                    "r03",
                    Status::Fail,
                    format!("ping {index} failed: {error}"),
                    format!("completed={completed}"),
                    start.elapsed(),
                );
                return;
            }
        }
    }

    let pass = version == 4 && completed == count && info.hypercall_key != 0;
    update_test(
        report,
        "r03",
        if pass { Status::Pass } else { Status::Fail },
        format!(
            "pings={completed}/{count} kernel_args_version={version} hypercall_key={:#x}",
            info.hypercall_key
        ),
        format!("protocol={} cpu_count={}", info.protocol_version, info.cpu_count),
        start.elapsed(),
    );
}

fn run_r04(
    device: &Device,
    info: &Info,
    _options: &Options,
    report: &Arc<Mutex<Report>>,
) {
    let start = Instant::now();
    start_test(report, "r04");

    if info.single_core != 0 || info.cpu_count <= 1 {
        update_test(
            report,
            "r04",
            Status::Skip,
            format!(
                "requires multi-core mode: single_core={} cpu_count={}",
                info.single_core, info.cpu_count
            ),
            String::new(),
            start.elapsed(),
        );
        return;
    }

    let limit = info.cpu_count.min(64);
    let mut processed = 0u32;
    for cpu in 0..limit {
        let nonce = 0x2000_0000u64 + cpu as u64;
        match device.hypercall_ping(nonce, cpu) {
            Ok(response) if response.reply == (PONG_MAGIC ^ nonce) => processed += 1,
            Ok(response) => {
                update_test(
                    report,
                    "r04",
                    Status::Fail,
                    format!(
                        "cpu {cpu}: reply=0x{:016x}, expected=0x{:016x}",
                        response.reply,
                        PONG_MAGIC ^ nonce
                    ),
                    format!("processed={processed}"),
                    start.elapsed(),
                );
                return;
            }
            Err(error) => {
                update_test(
                    report,
                    "r04",
                    Status::Fail,
                    format!("cpu {cpu} ping failed: {error}"),
                    format!("processed={processed}"),
                    start.elapsed(),
                );
                return;
            }
        }
    }

    update_test(
        report,
        "r04",
        if processed == limit {
            Status::Pass
        } else {
            Status::Fail
        },
        format!("per-CPU hypercall ping completed sequentially on {processed}/{limit} CPUs"),
        String::from("not a concurrent race test; each processor is pinned in turn"),
        start.elapsed(),
    );
}

fn run_r05(
    device: &Device,
    info: &Info,
    _options: &Options,
    report: &Arc<Mutex<Report>>,
) {
    let start = Instant::now();
    start_test(report, "r05");

    if info.start_processor >= 64 {
        update_test(
            report,
            "r05",
            Status::Fail,
            format!("invalid start processor {}", info.start_processor),
            String::new(),
            start.elapsed(),
        );
        return;
    }

    let before = match device.runtime_state(info.start_processor) {
        Ok(state) => state,
        Err(error) => {
            update_test(
                report,
                "r05",
                Status::Fail,
                format!("RuntimeState before HideSelf failed: {error}"),
                String::new(),
                start.elapsed(),
            );
            return;
        }
    };

    let processors: Vec<u32> = if info.single_core != 0 || info.cpu_count <= 1 {
        vec![info.start_processor]
    } else {
        let mut value: Vec<u32> = (0..info.cpu_count.min(64)).collect();
        if !value.contains(&info.start_processor) {
            value.push(info.start_processor);
        }
        value
    };

    let mut start_hide_reply = 0u64;
    let mut hidden_total = 0u64;
    let mut hidden_processors = 0u32;

    for processor in &processors {
        let hide = match device.hide_self(*processor) {
            Ok(hide) => hide,
            Err(error) => {
                update_test(
                    report,
                    "r05",
                    Status::Fail,
                    format!("HideSelf command failed on CPU {processor}: {error}"),
                    describe_state(&before),
                    start.elapsed(),
                );
                return;
            }
        };

        if hide.reply == u32::MAX as u64 || hide.reply == 0 {
            update_test(
                report,
                "r05",
                Status::Fail,
                format!(
                    "HideSelf on CPU {processor} returned failure/zero (reply={})",
                    hide.reply
                ),
                describe_state(&before),
                start.elapsed(),
            );
            return;
        }

        hidden_total = hidden_total.saturating_add(hide.reply);
        hidden_processors += 1;
        if *processor == info.start_processor {
            start_hide_reply = hide.reply;
        }
    }

    let after = match device.runtime_state(info.start_processor) {
        Ok(state) => state,
        Err(error) => {
            update_test(
                report,
                "r05",
                Status::Fail,
                format!("RuntimeState after HideSelf failed: {error}"),
                describe_state(&before),
                start.elapsed(),
            );
            return;
        }
    };

    let image_size = info.kernel_size.min(u32::MAX as u64) as u32;
    if image_size == 0 {
        update_test(
            report,
            "r05",
            Status::Fail,
            String::from("GetInfo returned kernel_size=0"),
            describe_state(&before),
            start.elapsed(),
        );
        return;
    }

    let mut offset = 0u32;
    let mut nonzero_pages = 0u64;
    while offset < image_size {
        let length = (image_size - offset).min(READ_CHUNK);
        match device.read_kernel_image(offset, length) {
            Ok(bytes) => {
                if bytes.iter().any(|byte| *byte != 0) {
                    nonzero_pages += 1;
                }
                offset += length;
            }
            Err(error) => {
                update_test(
                    report,
                    "r05",
                    Status::Fail,
                    format!("ReadKernelImage at offset {offset} failed: {error}"),
                    describe_state(&after),
                    start.elapsed(),
                );
                return;
            }
        }
    }

    let allocator_ok = after.page_pool_used >= before.page_pool_used
        && after.page_pool_used <= after.page_pool_total
        && after.page_pool_free > 0
        && after.version == device::RUNTIME_STATE_VERSION
        && after.size == std::mem::size_of::<RuntimeState>() as u32;
    let hidden_ok = after.hide_self_generation > before.hide_self_generation
        && start_hide_reply > 0
        && start_hide_reply <= after.kernel_image_pages as u64
        && u64::from(after.hide_self_pages) == start_hide_reply;
    let image_hidden = nonzero_pages == 0;

    let pass = allocator_ok && hidden_ok && image_hidden;
    let detail = if pass {
        format!(
            "hidden={} pages on {} CPUs; image_size={} bytes; allocator used {} -> {} pages, free {}",
            hidden_total,
            hidden_processors,
            image_size,
            before.page_pool_used,
            after.page_pool_used,
            after.page_pool_free
        )
    } else {
        format!(
            "hidden_ok={hidden_ok} allocator_ok={allocator_ok} image_hidden={image_hidden} \
             nonzero_chunks={nonzero_pages} start_reply={} hidden_total={} used={}->{} free={} gen={}->{} hidden_pages={}",
            start_hide_reply,
            hidden_total,
            before.page_pool_used,
            after.page_pool_used,
            after.page_pool_free,
            before.hide_self_generation,
            after.hide_self_generation,
            after.hide_self_pages
        )
    };

    update_test(
        report,
        "r05",
        if pass { Status::Pass } else { Status::Fail },
        detail,
        format!(
            "processor={} before=[{}] after=[{}] image_size={} bytes",
            info.start_processor,
            describe_state(&before),
            describe_state(&after),
            image_size
        ),
        start.elapsed(),
    );
}

fn run_r06(
    device: &Device,
    info: &Info,
    report: &Arc<Mutex<Report>>,
) {
    let start = Instant::now();
    start_test(report, "r06");

    if info.start_processor >= 64 {
        update_test(
            report,
            "r06",
            Status::Fail,
            format!("invalid start processor {}", info.start_processor),
            String::new(),
            start.elapsed(),
        );
        return;
    }

    match device.vmcall_test(device::VMCALL_TEST_ALL, info.start_processor) {
        Ok(response) => {
            let valid = response.version == device::VMCALL_TEST_VERSION
                && response.tests == device::VMCALL_TEST_ALL
                && response.passed == device::VMCALL_TEST_ALL
                && response.failed == 0
                && response.failures == 0
                && response.checks > 0
                && response.status >= 0;

            update_test(
                report,
                "r06",
                if valid { Status::Pass } else { Status::Fail },
                format!(
                    "passed=0x{:x} failed=0x{:x} failures={} checks={} backend={}",
                    response.passed,
                    response.failed,
                    response.failures,
                    response.checks,
                    response.backend
                ),
                format!(
                    "status=0x{:08x} last_reply=0x{:x} last_value=0x{:x}",
                    response.status, response.last_reply, response.last_value
                ),
                start.elapsed(),
            );
        }
        Err(error) => {
            update_test(
                report,
                "r06",
                Status::Fail,
                format!("VmcallTest command failed: {error}"),
                String::new(),
                start.elapsed(),
            );
        }
    }
}

fn describe_state(state: &RuntimeState) -> String {
    format!(
        "version={} size={} backend={} cpu={} cpu_count={} pool_total={} used={} free={} image_pages={} hide_gen={} hide_pages={} hook_gen={} hook_active={} vmm_pages={} vmm_mode={}",
        state.version,
        state.size,
        state.backend_name(),
        state.cpu_id,
        state.cpu_count,
        state.page_pool_total,
        state.page_pool_used,
        state.page_pool_free,
        state.kernel_image_pages,
        state.hide_self_generation,
        state.hide_self_pages,
        state.hook_generation,
        state.hook_active,
        state.vmm_table_pages,
        state.vmm_mode_name()
    )
}

fn record_state_phase(
    device: &Device,
    report: &Arc<Mutex<Report>>,
    processor: u32,
    label: &str,
) {
    match device.runtime_state(processor) {
        Ok(state) => push_phase(report, format!("{label}: {}", describe_state(&state))),
        Err(error) => push_phase(report, format!("{label}: RuntimeState failed: {error}")),
    }
}

fn evaluate_overall(report: &Arc<Mutex<Report>>) -> Status {
    let report = report.lock().expect("report mutex poisoned");
    let mut any_pass = false;
    let mut any_fail = false;
    let mut any_infra = false;
    let mut any_blocked = false;
    let mut any_skip = false;

    for test in &report.tests {
        match test.status {
            Status::Pass => any_pass = true,
            Status::Fail => any_fail = true,
            Status::InfraError => any_infra = true,
            Status::Blocked => any_blocked = true,
            Status::Skip => any_skip = true,
            _ => {}
        }
    }

    if any_fail {
        Status::Fail
    } else if any_infra {
        Status::InfraError
    } else if any_blocked {
        Status::Blocked
    } else if any_pass {
        Status::Pass
    } else if any_skip {
        Status::Skip
    } else {
        Status::Inconclusive
    }
}
