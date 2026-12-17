//! Structured report for the headless runtime test runner.

use std::fmt::Write as _;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Pending,
    Pass,
    Fail,
    Blocked,
    Skip,
    InfraError,
    Timeout,
    Inconclusive,
    Running,
}

impl Status {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "PENDING",
            Self::Pass => "PASS",
            Self::Fail => "FAIL",
            Self::Blocked => "BLOCKED",
            Self::Skip => "SKIP",
            Self::InfraError => "INFRA_ERROR",
            Self::Timeout => "TIMEOUT",
            Self::Inconclusive => "INCONCLUSIVE",
            Self::Running => "RUNNING",
        }
    }
}

#[derive(Clone, Debug)]
pub struct TestRecord {
    pub id: &'static str,
    pub priority: &'static str,
    pub name: &'static str,
    pub status: Status,
    pub detail: String,
    pub duration_ms: u128,
    pub evidence: String,
}

impl TestRecord {
    pub fn new(id: &'static str, priority: &'static str, name: &'static str) -> Self {
        Self {
            id,
            priority,
            name,
            status: Status::Pending,
            detail: String::new(),
            duration_ms: 0,
            evidence: String::new(),
        }
    }

    pub fn finish(&mut self, status: Status, detail: impl Into<String>, evidence: impl Into<String>) {
        self.status = status;
        self.detail = detail.into();
        self.evidence = evidence.into();
    }
}

#[derive(Clone, Debug)]
pub struct Report {
    pub runner: &'static str,
    pub version: u32,
    pub started_unix_ms: u128,
    pub finished_unix_ms: u128,
    pub overall: Status,
    pub environment: String,
    pub backend: String,
    pub image: String,
    pub log_path: String,
    pub iterations: u32,
    pub tests: Vec<TestRecord>,
    pub phases: Vec<String>,
    pub limitations: Vec<String>,
    pub error: String,
}

impl Report {
    pub fn new(
        started_unix_ms: u128,
        image: String,
        log_path: String,
        iterations: u32,
    ) -> Self {
        Self {
            runner: "test_runner",
            version: 1,
            started_unix_ms,
            finished_unix_ms: 0,
            overall: Status::Running,
            environment: String::new(),
            backend: String::new(),
            image,
            log_path,
            iterations,
            tests: Vec::new(),
            phases: Vec::new(),
            limitations: vec![
                String::from(
                    "Runtime tests require the Noumen device and a working virtualization environment.",
                ),
                String::from(
                    "R02 EPT self-test is Intel/VMX only; AMD NPT has no equivalent driver self-test yet.",
                ),
                String::from(
                    "R04 exercises each virtualized processor sequentially; it is not a multi-core race test.",
                ),
                String::from(
                    "One Start/Stop cycle per driver load: a later Start needs a driver reload.",
                ),
                String::from(
                    "The watchdog is in-process; a complete kernel deadlock still requires external recovery.",
                ),
            ],
            error: String::new(),
        }
    }

    pub fn mark_overall(&mut self, status: Status, error: impl Into<String>) {
        self.overall = status;
        self.error = error.into();
    }

    pub fn finish(&mut self) {
        self.finished_unix_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |duration| duration.as_millis());
    }

    pub fn to_json(&self) -> String {
        let mut out = String::new();
        out.push_str("{\n");
        let _ = writeln!(out, "  \"runner\": {},", json_string(self.runner));
        let _ = writeln!(out, "  \"version\": {},", self.version);
        let _ = writeln!(out, "  \"started_unix_ms\": {},", self.started_unix_ms);
        let _ = writeln!(out, "  \"finished_unix_ms\": {},", self.finished_unix_ms);
        let _ = writeln!(out, "  \"overall_status\": {},", json_string(self.overall.as_str()));
        let _ = writeln!(out, "  \"environment\": {},", json_string(&self.environment));
        let _ = writeln!(out, "  \"backend\": {},", json_string(&self.backend));
        let _ = writeln!(out, "  \"image\": {},", json_string(&self.image));
        let _ = writeln!(out, "  \"log_path\": {},", json_string(&self.log_path));
        let _ = writeln!(out, "  \"iterations\": {},", self.iterations);
        let _ = writeln!(out, "  \"error\": {},", json_string(&self.error));

        out.push_str("  \"phases\": [\n");
        for (index, phase) in self.phases.iter().enumerate() {
            let comma = if index + 1 == self.phases.len() { "" } else { "," };
            let _ = writeln!(out, "    {}{}", json_string(phase), comma);
        }
        out.push_str("  ],\n");

        out.push_str("  \"tests\": [\n");
        for (index, test) in self.tests.iter().enumerate() {
            let comma = if index + 1 == self.tests.len() { "" } else { "," };
            let _ = writeln!(out, "    {{");
            let _ = writeln!(out, "      \"id\": {},", json_string(test.id));
            let _ = writeln!(out, "      \"priority\": {},", json_string(test.priority));
            let _ = writeln!(out, "      \"name\": {},", json_string(test.name));
            let _ = writeln!(
                out,
                "      \"status\": {},",
                json_string(test.status.as_str())
            );
            let _ = writeln!(out, "      \"detail\": {},", json_string(&test.detail));
            let _ = writeln!(out, "      \"duration_ms\": {},", test.duration_ms);
            let _ = writeln!(out, "      \"evidence\": {}", json_string(&test.evidence));
            let _ = writeln!(out, "    }}{}", comma);
        }
        out.push_str("  ],\n");

        out.push_str("  \"limitations\": [\n");
        for (index, limitation) in self.limitations.iter().enumerate() {
            let comma = if index + 1 == self.limitations.len() { "" } else { "," };
            let _ = writeln!(out, "    {}{}", json_string(limitation), comma);
        }
        out.push_str("  ]\n");
        out.push_str("}\n");
        out
    }
}

fn json_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for character in value.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}
