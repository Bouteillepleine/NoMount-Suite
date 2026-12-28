
use anyhow::Result;

use crate::json::J;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Section {
    Plan,
    Device,
}

impl Section {
    pub fn slug(self) -> &'static str {
        match self {
            Section::Plan => "plan",
            Section::Device => "device",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Verdict {
    Fail,
    Reboot,
    Unmeasured,
    Warn,
    Pass,
    NotApplicable,
    Note,
}

impl Verdict {
    pub fn slug(self) -> &'static str {
        match self {
            Verdict::Fail => "fail",
            Verdict::Reboot => "reboot",
            Verdict::Unmeasured => "unmeasured",
            Verdict::Warn => "warn",
            Verdict::Pass => "pass",
            Verdict::NotApplicable => "n/a",
            Verdict::Note => "note",
        }
    }
    pub fn tag(self) -> &'static str {
        match self {
            Verdict::Fail => "FAIL",
            Verdict::Reboot => "REBOOT",
            Verdict::Unmeasured => "UNMEASURED",
            Verdict::Warn => "WARN",
            Verdict::Pass => "PASS",
            Verdict::NotApplicable => "N/A",
            Verdict::Note => "NOTE",
        }
    }
    pub fn severity(self) -> &'static str {
        match self {
            Verdict::Fail | Verdict::Reboot | Verdict::Warn => "attention",
            Verdict::Unmeasured => "unmeasured",
            Verdict::Pass => "ok",
            Verdict::NotApplicable | Verdict::Note => "info",
        }
    }
}

pub struct Check {
    pub id: String,
    pub name: String,
    pub section: Section,
    pub verdict: Verdict,
    pub evidence: String,
    pub meaning: String,
    pub oracle: Option<String>,
    pub owner: Option<String>,
    pub fixes: Vec<Fix>,
}

/// A `nomount` command that settles a row, which the WebUI offers as a button.
pub struct Fix {
    pub label: &'static str,
    pub args: Vec<String>,
    /// Asked before it runs; empty runs it straight away.
    pub confirm: String,
    /// Reload after it, for a change that only a pass applies.
    pub reload: bool,
}

impl Fix {
    fn json(&self) -> J {
        J::Obj(vec![
            ("label", J::s(self.label)),
            ("args", J::Arr(self.args.iter().map(J::s).collect())),
            ("confirm", J::s(&self.confirm)),
            ("reload", J::Bool(self.reload)),
        ])
    }
}

impl Check {
    pub fn new(
        section: Section,
        id: impl Into<String>,
        name: impl Into<String>,
        verdict: Verdict,
        evidence: impl Into<String>,
    ) -> Check {
        Check {
            id: id.into(),
            name: name.into(),
            section,
            verdict,
            evidence: evidence.into(),
            meaning: String::new(),
            oracle: None,
            owner: None,
            fixes: Vec::new(),
        }
    }
    pub fn meaning(mut self, m: impl Into<String>) -> Check {
        self.meaning = m.into();
        self
    }
    pub fn oracle(mut self, o: impl Into<String>) -> Check {
        self.oracle = Some(o.into());
        self
    }
    pub fn owner(mut self, o: impl Into<String>) -> Check {
        self.owner = Some(o.into());
        self
    }
    /// Tells apart two problems one check reports, so accepting one leaves the other.
    pub fn kind(mut self, k: &str) -> Check {
        self.id = format!("{}-{k}", self.id);
        self
    }
    pub(crate) fn json(&self) -> J {
        let mut o = vec![
            ("id", J::s(&self.id)),
            ("name", J::s(&self.name)),
            ("section", J::s(self.section.slug())),
            ("verdict", J::s(self.verdict.slug())),
            ("severity", J::s(self.verdict.severity())),
            ("evidence", J::s(&self.evidence)),
            ("meaning", J::s(&self.meaning)),
            ("oracle", J::os(self.oracle.clone())),
            ("owner", J::os(self.owner.clone())),
        ];
        if !self.fixes.is_empty() {
            o.push(("fixes", J::Arr(self.fixes.iter().map(Fix::json).collect())));
        }
        J::Obj(o)
    }
}

pub fn slug(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut hyphen = false;
    for c in name.chars() {
        if c.is_ascii_alphanumeric() {
            out.extend(c.to_lowercase());
            hyphen = false;
        } else if !hyphen && !out.is_empty() {
            out.push('-');
            hyphen = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    if out.is_empty() {
        "unnamed-check".to_string()
    } else {
        out
    }
}

pub struct Tally {
    pub fail: usize,
    pub reboot: usize,
    pub unmeasured: usize,
    pub warn: usize,
    pub pass: usize,
    pub na: usize,
    pub note: usize,
    /// Measured rows the owner accepted in accepted.list: kept out of the findings, not clean.
    pub accepted: usize,
}

impl Tally {
    pub fn of(checks: &[Check]) -> Tally {
        let mut t =
            Tally { fail: 0, reboot: 0, unmeasured: 0, warn: 0, pass: 0, na: 0, note: 0, accepted: 0 };
        for c in checks {
            if c.name == crate::audit::N_ACCEPTED {
                t.accepted += c.evidence.split(' ').next().and_then(|n| n.parse().ok()).unwrap_or(1);
            }
            match c.verdict {
                Verdict::Fail => t.fail += 1,
                Verdict::Reboot => t.reboot += 1,
                Verdict::Unmeasured => t.unmeasured += 1,
                Verdict::Warn => t.warn += 1,
                Verdict::Pass => t.pass += 1,
                Verdict::NotApplicable => t.na += 1,
                Verdict::Note => t.note += 1,
            }
        }
        t
    }
    pub fn open_failures(&self) -> usize {
        self.fail + self.reboot
    }
    pub fn complete(&self) -> bool {
        self.unmeasured == 0
    }
    fn json(&self) -> J {
        J::Obj(vec![
            ("fail", J::Num(self.fail as i64)),
            ("reboot", J::Num(self.reboot as i64)),
            ("unmeasured", J::Num(self.unmeasured as i64)),
            ("warn", J::Num(self.warn as i64)),
            ("pass", J::Num(self.pass as i64)),
            ("not_applicable", J::Num(self.na as i64)),
            ("note", J::Num(self.note as i64)),
            ("accepted", J::Num(self.accepted as i64)),
            ("open_failures", J::Num(self.open_failures() as i64)),
            ("complete", J::Bool(self.complete())),
        ])
    }
}

pub type Fact = (String, String);

fn num_or_null(n: Option<usize>) -> J {
    match n {
        Some(v) => J::Num(v as i64),
        None => J::Null,
    }
}

#[derive(Default)]
pub struct Report {
    pub ts: i64,
    /// When the check started, in ms: tells a request and a check start in one second apart.
    pub started_ms: i64,
    pub sections: Vec<Section>,
    pub engine: Option<u32>,
    pub rules: Option<usize>,
    pub directories: Option<usize>,
    pub facts: Vec<Fact>,
    pub checks: Vec<Check>,
    /// Warnings accepted.list took out of `checks`.
    pub accepted: Vec<Check>,
    /// The lines of accepted.list this run went by.
    pub accepted_list: Vec<String>,
    /// `ts` of the cached report `--write` kept instead of overwriting it with this one.
    pub cache_kept: Option<i64>,
}

pub const CACHE: &str = "/data/adb/nomount/audit.json";
pub const HEALTH: &str = "/data/adb/nomount/health.txt";
/// `check --write` ran but could not save its report, so audit.json / health.txt are stale.
pub const SAVE_FAILED_EXIT: i32 = 4;

impl Report {
    pub fn tally(&self) -> Tally {
        Tally::of(&self.checks)
    }

    pub fn sort(&mut self) {
        self.checks.sort_by(|a, b| {
            let key = |c: &Check| {
                (
                    !(c.id == "engine-responding" && c.verdict == Verdict::Fail),
                    c.verdict,
                    c.section.slug(),
                    c.name.clone(),
                )
            };
            key(a).cmp(&key(b))
        });
    }

    pub fn verdict(&self) -> String {
        let t = self.tally();
        let n = |n: usize| if n == 1 { "finding" } else { "findings" };
        let open = t.open_failures() + t.warn;
        let unmeasured = if t.complete() {
            String::new()
        } else {
            format!(", and {} check(s) had nothing to look at", t.unmeasured)
        };
        if t.fail > 0 || t.reboot > 0 {
            let reboot = if t.reboot > 0 {
                format!(" ({} need a reboot to finish)", t.reboot)
            } else {
                String::new()
            };
            format!("{} {} worth reading{reboot}{unmeasured}", open, n(open))
        } else if !t.complete() {
            format!(
                "not fully measured ({} check(s) had nothing to look at{})",
                t.unmeasured,
                if t.warn > 0 {
                    format!(", plus {} {}", t.warn, n(t.warn))
                } else {
                    String::new()
                }
            )
        } else if t.warn > 0 {
            format!("{} {} worth reading", t.warn, n(t.warn))
        } else if t.accepted > 0 {
            format!("clean, {} accepted", t.accepted)
        } else {
            "clean".to_string()
        }
    }

    pub fn fingerprint_text(&self) -> String {
        let mut s = String::new();
        for (k, v) in &self.facts {
            s.push_str(k);
            s.push('=');
            s.push_str(v);
            s.push('\n');
        }
        s
    }

    pub fn json(&self) -> String {
        J::Obj(vec![
            ("kind", J::s("check")),
            ("ts", J::Num(self.ts)),
            ("started_ms", J::Num(self.started_ms)),
            ("suite", J::s(env!("CARGO_PKG_VERSION"))),
            (
                "engine",
                match self.engine {
                    Some(v) => J::Num(v as i64),
                    None => J::Null,
                },
            ),
            (
                "engine_source",
                match self.engine {
                    Some(_) if crate::mount::engine_module_loaded() => J::s("module"),
                    Some(_) => J::s("builtin"),
                    None => J::Null,
                },
            ),
            ("rules", num_or_null(self.rules)),
            ("directories", num_or_null(self.directories)),
            (
                "sections",
                J::Arr(self.sections.iter().map(|x| J::s(x.slug())).collect()),
            ),
            ("verdict", J::s(self.verdict())),
            // The WebUI compares this with the running boot before painting from a cache.
            ("boot", J::s(crate::absorb::boot_id().unwrap_or_default())),
            (
                "cache_kept_ts",
                match self.cache_kept {
                    Some(ts) => J::Num(ts),
                    None => J::Null,
                },
            ),
            ("summary", self.tally().json()),
            (
                "facts",
                J::Arr(
                    self.facts
                        .iter()
                        .map(|(k, v)| J::Obj(vec![("key", J::s(k)), ("value", J::s(v))]))
                        .collect(),
                ),
            ),
            ("checks", J::Arr(self.checks.iter().map(Check::json).collect())),
            ("accepted_rows", J::Arr(self.accepted.iter().map(Check::json).collect())),
        ])
        .render()
    }

    pub fn ran(&self, section: Section) -> bool {
        self.sections.contains(&section)
    }

    pub fn text(&self) -> String {
        use std::fmt::Write as _;
        let mut s = String::new();
        if self.ran(Section::Device) {
            let engine = match self.engine {
                Some(v) => format!("v{v}"),
                None => "not responding".to_string(),
            };
            let _ = match (self.rules, self.directories) {
                (Some(r), Some(d)) => writeln!(
                    s,
                    "nomount check: {r} live rule(s) across {d} directory(ies) | engine {engine}\n"
                ),
                _ => writeln!(s, "nomount check: rule list unreadable | engine {engine}\n"),
            };
        } else {
            let _ = writeln!(
                s,
                "nomount check: plan section only; the device's own checks were not run\n"
            );
        }
        for c in &self.checks {
            let _ = writeln!(s, "[{}] {} ({})", c.verdict.tag(), c.name, c.section.slug());
            if !c.meaning.is_empty() {
                let _ = writeln!(s, "       {}", c.meaning);
            }
            if c.evidence != c.meaning {
                let _ = writeln!(s, "       measured: {}", c.evidence);
            }
            if let Some(o) = c.owner.as_deref() {
                let _ = writeln!(s, "       from: {o}");
            }
            if let Some(o) = c.oracle.as_deref() {
                let _ = writeln!(s, "       oracle: {o}");
            }
            for f in &c.fixes {
                let _ = writeln!(s, "       fix: nomount {}", f.args.join(" "));
            }
            if c.verdict == Verdict::Warn {
                let _ = writeln!(s, "       fine for you: nomount accept {}", c.id);
            }
        }
        let t = self.tally();
        let _ = writeln!(
            s,
            "\nsummary: {} failed, {} pending reboot, {} unmeasured, {} warnings, {} passed, \
             {} not applicable, {} notes{}",
            t.fail,
            t.reboot,
            t.unmeasured,
            t.warn,
            t.pass,
            t.na,
            t.note,
            if t.complete() {
                String::new()
            } else {
                format!(
                    "; incomplete: {} check(s) were not measured, so this is not a clean result",
                    t.unmeasured
                )
            }
        );
        let _ = writeln!(s, "verdict: {}", self.verdict());
        if t.reboot > 0 {
            let _ = writeln!(s, "note: a pending-reboot check is still detectable until you reboot.");
        }
        if t.unmeasured > 0 {
            let _ = writeln!(s, "note: an unmeasured check was not verified. It is not a pass.");
        }
        if let Some(ts) = self.cache_kept {
            let _ = writeln!(
                s,
                "note: the cached report was NOT replaced - the one on disk (ts={ts}) measured \
                 everything this run could not, and is the better record of this boot."
            );
        }
        s
    }
}

fn now_secs() -> i64 {
    now_ms() / 1000
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

pub fn build(plan: bool, device: bool) -> Result<Report> {
    // The report says what held when it started: a change made while it ran may be missing
    // from it, so callers asking "made after my request?" compare against this.
    let started_ms = now_ms();
    let (plan, device) = if !plan && !device { (true, true) } else { (plan, device) };
    let mut checks: Vec<Check> = Vec::new();
    let mut facts: Vec<(String, String)> = Vec::new();
    let (mut rules, mut directories) = (None, None);
    let mut engine = None;

    if device {
        let (device_checks, n_rules, n_dirs) = crate::audit::device_checks();
        rules = n_rules;
        directories = n_dirs;
        engine = crate::nm::Nm::new().version().ok();
        checks.extend(device_checks);
        let fp = crate::health::gather();
        checks.extend(fp.checks());
        facts = fp.facts();
        if !plan && rules == Some(0) {
            checks.extend(planned_but_idle());
        }
    }
    if plan {
        // Degrade, do not abandon. `plan_checks` propagates collect_plan()'s error, which
        // fires when /data/adb/modules cannot be enumerated - and the `?` here threw away
        // every device check already built above, including the mount-table ones that need
        // no plan at all, so `nomount check` printed nothing and exited non-zero at the
        // moment the user most needed to see what WAS measurable. An unmeasured row is how
        // the rest of this report says "could not look".
        match crate::doctor::plan_checks() {
            Ok((plan_checks, counts)) => {
                checks.extend(plan_checks);
                for (k, v) in counts {
                    facts.push((k, v));
                }
            }
            Err(e) => checks.push(
                Check::new(
                    Section::Plan,
                    "plan-unreadable",
                    "module set could not be read",
                    Verdict::Unmeasured,
                    format!("{e:#}"),
                )
                .meaning(
                    "The static half of this report needs to walk the installed modules, and \
                     that walk failed, so nothing about the module set was checked. What the \
                     device section measured is still below.",
                ),
            ),
        }
    }

    let list = std::fs::read_to_string(crate::audit::ACCEPTED_PATH).ok();
    let list = crate::audit::accepted_rows(list.as_deref());
    let accepted = crate::audit::apply_accepted(&mut checks, &list, plan && device);

    let mut sections = Vec::new();
    if plan {
        sections.push(Section::Plan);
    }
    if device {
        sections.push(Section::Device);
    }
    let mut r =
        Report { ts: started_ms / 1000, started_ms, sections, engine, rules, directories, facts, checks, accepted, accepted_list: list, cache_kept: None };
    r.sort();
    Ok(r)
}

/// A device-only run reads zero live rules as "nothing to serve", and every rule-dependent
/// row goes N/A. Only the module set can tell that from an engine that was cleared, or a
/// boot pass that died after clearing it, so ask it.
fn planned_but_idle() -> Option<Check> {
    let row = |evidence: String| {
        Check::new(Section::Device, "planned-rules-live", "planned rules are live", Verdict::Unmeasured, evidence)
            .meaning(
                "No rule is live, so the rows that need one had nothing to test. The modules \
                 plan rules, so that is not \"nothing to serve\": the engine was cleared, or \
                 the boot pass stopped after clearing it. Run the full `nomount check`.",
            )
    };
    match crate::mount::collect_plan() {
        Ok((plan, _, _)) => {
            let planned = plan.iter().filter(|e| e.kind == crate::mount::PlanKind::Inject).count();
            (planned > 0).then(|| row(format!("0 injections live, {planned} planned")))
        }
        Err(e) => Some(row(format!("0 injections live, and the module set could not be read: {e:#}"))),
    }
}

/// `now - uptime`, or `None` when either is unreadable. Mirrors service.sh's
/// `_bootepoch`, including its sanity floor: a bogus clock must read as "do not know"
/// rather than as "everything is from this boot".
fn boot_epoch() -> Option<i64> {
    let up = std::fs::read_to_string("/proc/uptime").ok()?;
    let secs: f64 = up.split_whitespace().next()?.parse().ok()?;
    let epoch = now_secs() - secs as i64;
    (epoch >= 1_000_000_000).then_some(epoch)
}

/// Whether `--write` should keep the cached report rather than replace it with `r`.
///
/// A run that could not measure must not overwrite one that did: the manager's WebUI
/// execs from an app-spawned root shell whose inherited seccomp filter denies setgroups,
/// so four device checks cannot run there at all, and a tap used to replace a clean
/// report with "not fully measured (4 checks)". Only kept while the cached report still
/// describes this boot and this live state - a stale "clean" is worse than an honest
/// "not measured".
/// A not-measured row that this run's own context explains: the app seccomp filter the
/// WebUI's shell carries. Any other one is news, and keeping an older report would bury it.
fn is_context_row(c: &Check) -> bool {
    c.evidence.starts_with("not run: seccomp mode")
        || c.evidence.contains("killed by SIGSYS")
        || c.evidence == "unchecked:seccomp-filtered"
        || (c.name == "ghost cloak not verified"
            && crate::audit::probe_blocked_reason().is_some())
}

fn cached_report_to_keep(r: &Report) -> Option<i64> {
    let cached = std::fs::read_to_string(HEALTH).unwrap_or_default();
    let t = r.tally();
    let mut facts = r.facts.clone();
    facts.extend(accepted_fact(r));
    let unexplained = r
        .checks
        .iter()
        .any(|c| c.verdict == Verdict::Unmeasured && !is_context_row(c));
    let saved = std::fs::read_to_string(CACHE).unwrap_or_default();
    keep_cached(
        !t.complete(),
        crate::audit::probe_blocked_reason().is_some(),
        t.fail > 0 || t.reboot > 0 || t.warn > 0 || unexplained || accepted_is_news(r, &saved),
        &cached,
        boot_epoch(),
        crate::absorb::boot_id().as_deref(),
        &facts,
    )
}

/// An accepted warning the saved report does not have: a name line also takes out new rows.
fn accepted_is_news(r: &Report, saved: &str) -> bool {
    r.accepted.iter().any(|c| !crate::accept::is_saved_warning(saved, &c.id))
}

/// accepted.list, as the health.txt line that tells a kept report from one made after an accept
/// or an undo. Its lines, not the rows they took out: a filtered run cannot measure all of those.
fn accepted_fact(r: &Report) -> Option<Fact> {
    let mut lines = r.accepted_list.clone();
    lines.sort();
    lines.dedup();
    (!lines.is_empty()).then(|| ("accepted".to_string(), lines.join(",")))
}

/// The decision on its own, so the staleness rules can be tested rather than trusted.
///
/// Every fact is compared EXCEPT the ones named here. `consistency` is the field the two
/// runs disagree about, and it is why one of them is incomplete.
///
/// This was an allow-list of five - version, engine, rules, blocked, modules - and not one
/// of those moves when another module lays a bind or a tmpfs over a ROM path. `mounts` and
/// `mounts_foreign` do, and they were written into the cached health.txt and then never
/// compared, so a filtered run kept a "clean" report taken before a foreign mount appeared
/// and told the user the ROM was unmounted when an app could see otherwise. An allow-list
/// also rots in silence: a fact the fingerprint learns to emit goes uncompared until
/// somebody remembers this array. `consistency` is the only fact whose value depends on
/// whether the run could drop uid - `served_matches_rule` and the rest are measured as
/// root in both runs - so the deny-list is the short one.
const KEEP_IGNORES: [&str; 1] = ["consistency"];

/// Lines health.txt carries that are not fingerprint facts, so comparing them would
/// compare a report against itself rather than against the live state.
const KEEP_META: [&str; 4] = ["complete", "verdict", "boot", "ts"];

fn keep_cached(
    incomplete: bool,
    probe_blocked: bool,
    live_found_fault: bool,
    cached: &str,
    boot_epoch: Option<i64>,
    boot: Option<&str>,
    facts: &[Fact],
) -> Option<i64> {
    // A run that measured everything always wins, and a run that fell short for any
    // reason other than its own context has nothing to defer to.
    if !incomplete || !probe_blocked {
        return None;
    }
    // Whatever this run COULD measure still counts. Keeping the cached report discards the
    // live one wholesale, so a filtered run that found a real failure in a check it was
    // able to run would have that failure thrown away in favour of an older "clean".
    if live_found_fault {
        return None;
    }
    let kv: std::collections::HashMap<&str, &str> = cached
        .lines()
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| (k.trim(), v.trim()))
        .collect();
    if kv.get("complete").copied() != Some("yes") {
        return None;
    }
    let ts: i64 = kv.get("ts")?.parse().ok()?;
    // boot_id holds when the clock was behind at boot; ts covers reports written before it.
    // An unknown boot epoch reads as "do not know", never as "from this boot".
    match (kv.get("boot").copied(), boot) {
        (Some(c), Some(b)) if c != b => return None,
        (Some(_), Some(_)) => {}
        _ if ts < boot_epoch? => return None,
        _ => {}
    }
    // Compared over the UNION of both sides' keys, so a fact present on only one of them
    // is a mismatch: a cached report from a build that did not measure something cannot
    // vouch for it, and a live run that failed to produce a fact it normally does (the
    // engine not answering, say) knows less than the cached one and cannot confirm it.
    let live: std::collections::HashMap<&str, &str> =
        facts.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    for key in live.keys().copied().chain(kv.keys().copied()) {
        if KEEP_IGNORES.contains(&key) || KEEP_META.contains(&key) {
            continue;
        }
        if live.get(key).copied() != kv.get(key).copied() {
            return None;
        }
    }
    Some(ts)
}

pub fn run_check(plan: bool, device: bool, json: bool, write: bool, strict: bool) -> Result<()> {
    let want_device = device || !plan;
    // Serialise against the passes that change what we are about to measure. The boot script's
    // settle canary can run for ~450s while the detached T+45s reload/absorb pass is still
    // going, and a check sampling the engine mid-reload reports an inconsistency that is really
    // just a half-applied pass. pass_lock waits 25s and then proceeds anyway, so a stuck pass
    // delays the diagnosis rather than blocking it.
    let _pass = crate::mount::pass_lock();
    let mut r = build(plan, device)?;

    // Persist before printing. SIGPIPE is SIG_DFL, so a reader that closes early kills
    // the process mid-print and --write never runs, silently leaving service.sh's
    // health.txt stale while the check itself succeeded.
    let mut save_failed = false;
    let mut save = |path: &str, body: String| {
        if let Err(e) = crate::statefile::write_atomic(path, body) {
            eprintln!("nomount check: could not save {path}: {e} - the saved report is stale");
            save_failed = true;
        }
    };
    if write {
        r.cache_kept = cached_report_to_keep(&r);
        // (cached_report_to_keep reads r.tally() itself; see keep_cached's live_found_fault)
        if r.cache_kept.is_none() {
            save(CACHE, r.json());
            if want_device {
                let mut body = r.fingerprint_text();
                if let Some((k, v)) = accepted_fact(&r) {
                    body.push_str(&format!("{k}={v}\n"));
                }
                body.push_str(&format!(
                    "complete={}\n",
                    if r.tally().complete() { "yes" } else { "no" }
                ));
                body.push_str(&format!("verdict={}\n", r.verdict()));
                if let Some(b) = crate::absorb::boot_id() {
                    body.push_str(&format!("boot={b}\n"));
                }
                body.push_str(&format!("ts={}\n", r.ts));
                save(HEALTH, body);
            }
        }
    }

    if json {
        println!("{}", r.json());
    } else {
        print!("{}", r.text());
    }

    // Ahead of the verdict codes: the boot scripts read 1 as "findings are open, see the
    // card", and the card is the stale one.
    if save_failed {
        std::process::exit(SAVE_FAILED_EXIT);
    }
    let t = r.tally();
    if t.open_failures() > 0 {
        std::process::exit(1);
    }
    if strict && (t.warn > 0 || !t.complete() || t.accepted > 0) {
        std::process::exit(2);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c(id: &str, v: Verdict) -> Check {
        Check::new(Section::Device, id, id, v, "evidence")
    }

    fn facts5() -> Vec<Fact> {
        [("version", "1.3.207"), ("engine", "v34"), ("rules", "287"), ("blocked", "21"), ("modules", "5")]
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }
    const CACHED_OK: &str = "version=1.3.207\nengine=v34\nrules=287\nblocked=21\nmodules=5\n\
                             consistency=ok\ncomplete=yes\nverdict=clean\nts=2000\n";

    #[test]
    fn a_run_that_could_not_measure_keeps_the_better_cached_report() {
        let f = facts5();
        // The case this exists for: filtered run, cached report complete and from this boot.
        assert_eq!(keep_cached(true, true, false, CACHED_OK, Some(1000), None, &f), Some(2000));
        // A complete run always writes, and so does an incomplete one whose gap is the
        // device rather than this process.
        assert_eq!(keep_cached(false, true, false, CACHED_OK, Some(1000), None, &f), None);
        assert_eq!(keep_cached(true, false, false, CACHED_OK, Some(1000), None, &f), None);
    }

    #[test]
    fn a_cached_report_is_kept_only_while_it_still_describes_this_boot_and_this_state() {
        let f = facts5();
        // Stale "clean" is worse than honest "not measured": a report from before this
        // boot describes uids and rules that no longer exist.
        assert_eq!(keep_cached(true, true, false, CACHED_OK, Some(3000), None, &f), None);
        // An unreadable clock must not be read as "everything is from this boot".
        assert_eq!(keep_cached(true, true, false, CACHED_OK, None, None, &f), None);
        // Itself incomplete, or saying nothing about it: nothing to defer to.
        let no = CACHED_OK.replace("complete=yes", "complete=no");
        assert_eq!(keep_cached(true, true, false, &no, Some(1000), None, &f), None);
        let absent = CACHED_OK.replace("complete=yes\n", "");
        assert_eq!(keep_cached(true, true, false, &absent, Some(1000), None, &f), None);
        assert_eq!(keep_cached(true, true, false, "", Some(1000), None, &f), None);
        // Any fact that moved means the measurement no longer describes what is live.
        for (k, v) in [("rules", "288"), ("blocked", "22"), ("modules", "4"), ("engine", "v35"), ("version", "1.3.208")] {
            let drifted: Vec<Fact> = f
                .iter()
                .map(|(fk, fv)| (fk.clone(), if fk == k { v.to_string() } else { fv.clone() }))
                .collect();
            assert_eq!(keep_cached(true, true, false, CACHED_OK, Some(1000), None, &drifted), None, "{k}");
        }
        // A fact the live run could not produce at all is not a match either.
        let short: Vec<Fact> = f.iter().filter(|(k, _)| k != "rules").cloned().collect();
        assert_eq!(keep_cached(true, true, false, CACHED_OK, Some(1000), None, &short), None);
    }

    /// What health.txt keeps after a run that found `rows` with this accepted.list, and whether
    /// a filtered run that finds `later` with `now` keeps it.
    fn kept_after(was: &str, rows: Vec<Check>, now: &str, later: Vec<Check>) -> Option<i64> {
        let run = |raw: &str, mut checks: Vec<Check>| {
            let list = crate::audit::accepted_rows(Some(raw));
            let accepted = crate::audit::apply_accepted(&mut checks, &list, true);
            Report { accepted, accepted_list: list, checks, ..Report::default() }
        };
        let mut cached = CACHED_OK.to_string();
        if let Some((k, v)) = accepted_fact(&run(was, rows)) {
            cached.push_str(&format!("{k}={v}\n"));
        }
        let facts: Vec<Fact> = facts5().into_iter().chain(accepted_fact(&run(now, later))).collect();
        keep_cached(true, true, false, &cached, Some(1000), None, &facts)
    }

    #[test]
    fn a_report_from_before_an_accept_or_an_undo_is_not_kept() {
        let rows = || vec![c("isolated-process-pools-neither", Verdict::Warn)];
        let id = "isolated-process-pools-neither\n";
        assert_eq!(kept_after("", rows(), id, rows()), None, "accepted since");
        assert_eq!(kept_after(id, rows(), id, rows()), Some(2000));
        assert_eq!(kept_after(id, rows(), "", rows()), None, "undone since");
    }

    #[test]
    fn an_accepted_warning_the_saved_report_lacks_is_news() {
        let run = |id: &str| Report { accepted: vec![c(id, Verdict::Warn)], ..Report::default() };
        let saved = run("needs-magisk-s-mirror-a").json();
        assert!(!accepted_is_news(&run("needs-magisk-s-mirror-a"), &saved));
        assert!(accepted_is_news(&run("needs-magisk-s-mirror-b"), &saved), "another module, same line");
        assert!(!accepted_is_news(&Report::default(), &saved), "not measured now");
    }

    #[test]
    fn an_accepted_warning_a_filtered_run_cannot_measure_does_not_drop_the_report() {
        let id = "xattr-agrees-with-open-for-a-hidden-app";
        let full = || vec![c(id, Verdict::Warn).kind("added-file")];
        let filtered = || vec![c(id, Verdict::Unmeasured)];
        let list = format!("{id}-added-file\nb\n");
        assert_eq!(kept_after(&list, full(), &list, filtered()), Some(2000));
        assert_eq!(kept_after(&list, full(), &format!("# mine\nb\n\n{list}"), filtered()), Some(2000), "the same lines");
        assert_eq!(kept_after(&list, full(), "b\n", filtered()), None, "undone since");
    }

    #[test]
    fn accepted_rows_are_in_the_json_as_whole_rows() {
        let r = |accepted| Report {
            cache_kept: None,
            ts: 0,
            started_ms: 0,
            sections: vec![Section::Plan, Section::Device],
            engine: None,
            rules: None,
            directories: None,
            facts: Vec::new(),
            checks: Vec::new(),
            accepted,
            accepted_list: Vec::new(),
        };
        let row = Check::new(Section::Plan, "a-m", "a", Verdict::Warn, "e").meaning("why").owner("m");
        let j = r(vec![row]).json();
        assert!(
            j.contains(r#""accepted_rows":[{"id":"a-m","name":"a","section":"plan","verdict":"warn""#),
            "{j}"
        );
        assert!(j.contains(r#""meaning":"why","oracle":null,"owner":"m"}]"#), "{j}");
        assert!(r(Vec::new()).json().contains(r#""accepted_rows":[]"#));
    }

    #[test]
    fn only_the_seccomp_context_lets_a_filtered_run_defer_to_the_cache() {
        let filtered = Check::new(
            Section::Device,
            "a",
            "a",
            Verdict::Unmeasured,
            "not run: seccomp mode 2 here, so this process cannot drop uid",
        );
        assert!(is_context_row(&filtered));
        let other =
            Check::new(Section::Device, "b", "b", Verdict::Unmeasured, "3 parent directory(ies) could not be read");
        assert!(!is_context_row(&other), "news the live run measured must not be buried");
    }

    #[test]
    fn boot_id_decides_freshness_when_both_sides_have_it() {
        let f = facts5();
        let this = CACHED_OK.replace("ts=2000", "boot=b1\nts=500");
        // A clock that was behind at boot: ts predates the epoch, the boot is the same.
        assert_eq!(keep_cached(true, true, false, &this, Some(1000), Some("b1"), &f), Some(500));
        // The previous boot's report, ts inside this boot's wall-clock window.
        let prev = CACHED_OK.replace("ts=2000", "boot=b0\nts=2000");
        assert_eq!(keep_cached(true, true, false, &prev, Some(1000), Some("b1"), &f), None);
        // No live boot_id: ts decides, as before.
        assert_eq!(keep_cached(true, true, false, &prev, Some(1000), None, &f), Some(2000));
        assert_eq!(keep_cached(true, true, false, &this, Some(1000), None, &f), None);
    }

    #[test]
    fn a_foreign_mount_appearing_since_the_cached_run_stops_the_keep() {
        // The defect this replaced: the comparison was an allow-list of five facts, and NONE
        // of them moves when another module lays a bind or a tmpfs over a ROM path. The two
        // that do - mounts and mounts_foreign - were written into health.txt and then never
        // compared, so a filtered run kept a "clean" report taken before the mount appeared.
        let mut f = facts5();
        f.push(("mounts".to_string(), "1".to_string()));
        f.push(("mounts_foreign".to_string(), "0".to_string()));
        let cached = format!("{CACHED_OK}mounts=1\nmounts_foreign=0\n");
        assert_eq!(keep_cached(true, true, false, &cached, Some(1000), None, &f), Some(2000));

        for (k, v) in [("mounts", "2"), ("mounts_foreign", "1")] {
            let drifted: Vec<Fact> = f
                .iter()
                .map(|(fk, fv)| (fk.clone(), if fk == k { v.to_string() } else { fv.clone() }))
                .collect();
            assert_eq!(keep_cached(true, true, false, &cached, Some(1000), None, &drifted), None, "{k}");
        }
    }

    #[test]
    fn a_filtered_run_that_found_a_fault_itself_is_not_discarded() {
        // Keeping the cached report throws the live one away whole, so a failure in a check
        // this run WAS able to make has to win over an older clean report.
        let f = facts5();
        assert_eq!(keep_cached(true, true, false, CACHED_OK, Some(1000), None, &f), Some(2000));
        assert_eq!(keep_cached(true, true, true, CACHED_OK, Some(1000), None, &f), None);
    }

    #[test]
    fn the_verdict_line_ranks_and_names_what_it_counts() {
        let r = |v: Vec<Check>| Report {
            cache_kept: None,
            accepted: Vec::new(),
            accepted_list: Vec::new(),
            ts: 0,
            started_ms: 0,
            sections: vec![Section::Device],
            engine: None,
            rules: None,
            directories: None,
            facts: Vec::new(),
            checks: v,
        };

        let v = r(vec![c("a", Verdict::Warn), c("b", Verdict::Unmeasured)]).verdict();
        assert!(v.starts_with("not fully measured"), "unmeasured must outrank warn: {v}");
        assert!(v.contains("1 finding"), "and must not hide the finding: {v}");

        let v = r(vec![c("a", Verdict::Warn), c("b", Verdict::Pass)]).verdict();
        assert_eq!(v, "1 finding worth reading");
        assert!(!v.contains("plan"), "a device tell is not a plan warning");

        let v = r(vec![c("a", Verdict::Fail), c("b", Verdict::Unmeasured)]).verdict();
        assert!(v.contains("finding"), "{v}");
        assert!(
            v.contains("nothing to look at"),
            "a fail must not hide the unmeasured checks from the line service.sh logs: {v}"
        );

        let v = r(vec![c("a", Verdict::Reboot), c("b", Verdict::Warn)]).verdict();
        assert!(
            v.starts_with("2 findings worth reading"),
            "the headline counts fail + reboot + warn; the exit code only fail + reboot: {v}"
        );
        assert!(v.contains("need a reboot to finish"), "{v}");

        assert_eq!(r(vec![c("a", Verdict::Pass)]).verdict(), "clean");
    }

    #[test]
    fn unmeasured_is_neither_a_failure_nor_a_clean_result() {
        let t = Tally::of(&[c("a", Verdict::Pass), c("b", Verdict::Unmeasured)]);
        assert_eq!(t.open_failures(), 0);
        assert!(!t.complete());
        assert!(Tally::of(&[c("a", Verdict::NotApplicable)]).complete());
        let w = Tally::of(&[c("a", Verdict::Warn)]);
        assert_eq!(w.open_failures(), 0);
        assert!(w.complete());
    }

    #[test]
    fn a_dead_engine_sorts_above_every_other_failure() {
        let mut r = Report {
            cache_kept: None,
            accepted: Vec::new(),
            accepted_list: Vec::new(),
            ts: 0,
            started_ms: 0,
            sections: vec![Section::Device],
            engine: None,
            rules: None,
            directories: None,
            facts: Vec::new(),
            checks: vec![
                c("zero-mount-posture", Verdict::Pass),
                c("some-other-check", Verdict::Fail),
                c("engine-responding", Verdict::Fail),
                c("a-note", Verdict::Note),
            ],
        };
        r.sort();
        let order: Vec<&str> = r.checks.iter().map(|x| x.id.as_str()).collect();
        assert_eq!(order[0], "engine-responding");
        assert_eq!(order[1], "some-other-check");
        assert_eq!(order[3], "a-note");
        assert_eq!(r.verdict(), "2 findings worth reading");
    }

    #[test]
    fn a_run_with_nothing_open_but_something_unmeasured_is_not_clean() {
        let r = Report {
            cache_kept: None,
            accepted: Vec::new(),
            accepted_list: Vec::new(),
            ts: 0,
            started_ms: 0,
            sections: vec![Section::Device],
            engine: Some(18),
            rules: Some(3),
            directories: Some(1),
            facts: Vec::new(),
            checks: vec![c("a", Verdict::Pass), c("b", Verdict::Unmeasured)],
        };
        assert_eq!(r.verdict(), "not fully measured (1 check(s) had nothing to look at)");
        assert!(r.json().contains("\"complete\":false"));
    }

    #[test]
    fn a_note_is_information_and_a_warning_is_attention() {
        assert_eq!(Verdict::Note.severity(), "info");
        assert_eq!(Verdict::Warn.severity(), "attention");
        let r = |v: Vec<Check>| Report {
            cache_kept: None,
            accepted: Vec::new(),
            accepted_list: Vec::new(),
            ts: 0,
            started_ms: 0,
            sections: vec![Section::Device],
            engine: None,
            rules: None,
            directories: None,
            facts: Vec::new(),
            checks: v,
        };
        assert_eq!(r(vec![c("a", Verdict::Note), c("b", Verdict::Pass)]).verdict(), "clean");
        assert_eq!(r(vec![c("a", Verdict::Warn), c("b", Verdict::Pass)]).verdict(), "1 finding worth reading");
        assert!(Tally::of(&[c("a", Verdict::Note)]).complete());
        assert_eq!(Tally::of(&[c("a", Verdict::Note)]).open_failures(), 0);
    }

    #[test]
    fn an_unread_rule_list_prints_as_unread_not_as_zero() {
        let r = Report {
            cache_kept: None,
            accepted: Vec::new(),
            accepted_list: Vec::new(),
            ts: 0,
            started_ms: 0,
            sections: vec![Section::Device],
            engine: Some(30),
            rules: None,
            directories: None,
            facts: Vec::new(),
            checks: vec![c("engine-rule-dump", Verdict::Fail)],
        };
        let t = r.text();
        assert!(t.contains("rule list unreadable | engine v30"), "{t}");
        assert!(!t.contains("0 live rule(s)"), "{t}");
        assert!(r.json().contains("\"rules\":null"), "{}", r.json());
        assert!(r.json().contains("\"directories\":null"), "{}", r.json());

        let ok = Report {
            cache_kept: None,
            accepted: Vec::new(),
            accepted_list: Vec::new(),
            ts: 0,
            started_ms: 0,
            sections: vec![Section::Device],
            engine: Some(30),
            rules: Some(3),
            directories: Some(1),
            facts: Vec::new(),
            checks: vec![c("a", Verdict::Pass)],
        };
        assert!(ok.text().contains("3 live rule(s) across 1 directory(ies)"), "{}", ok.text());
        assert!(ok.json().contains("\"rules\":3"), "{}", ok.json());
    }

    #[test]
    fn slugs_are_stable_and_never_empty() {
        assert_eq!(slug("PM-published files open for a hidden app"), "pm-published-files-open-for-a-hidden-app");
        assert_eq!(slug("readdir ino vs stat ino"), "readdir-ino-vs-stat-ino");
        assert_eq!(slug("  spaces  everywhere  "), "spaces-everywhere");
        assert_eq!(slug("///"), "unnamed-check");
    }

    #[test]
    fn a_section_that_found_nothing_still_reports_as_having_run() {
        let clean_plan = Report {
            cache_kept: None,
            accepted: Vec::new(),
            accepted_list: Vec::new(),
            ts: 0,
            started_ms: 0,
            sections: vec![Section::Plan, Section::Device],
            engine: Some(32),
            rules: Some(3),
            directories: Some(1),
            facts: Vec::new(),
            checks: vec![c("a", Verdict::Pass)],
        };
        assert!(clean_plan.ran(Section::Plan), "it ran; it just had nothing to say");
        assert!(clean_plan.ran(Section::Device));
        assert!(clean_plan.json().contains(r#""sections":["plan","device"]"#), "{}", clean_plan.json());

        let device_only = Report {
            cache_kept: None,
            accepted: Vec::new(),
            accepted_list: Vec::new(),
            ts: 0,
            started_ms: 0,
            sections: vec![Section::Device],
            engine: Some(32),
            rules: Some(3),
            directories: Some(1),
            facts: Vec::new(),
            checks: vec![c("a", Verdict::Pass)],
        };
        assert!(!device_only.ran(Section::Plan), "this one really was skipped");
        assert!(device_only.json().contains(r#""sections":["device"]"#), "{}", device_only.json());
    }

    #[test]
    fn a_report_is_stamped_when_its_check_starts() {
        let before = now_ms();
        let r = build(true, false).unwrap();
        assert!(r.started_ms >= before && r.started_ms <= now_ms(), "{}", r.started_ms);
        assert_eq!(r.ts, r.started_ms / 1000);
        assert!(r.json().contains(&format!("\"started_ms\":{}", r.started_ms)), "{}", r.json());
    }

    #[test]
    fn the_fingerprint_renders_as_key_equals_value() {
        let r = Report {
            cache_kept: None,
            accepted: Vec::new(),
            accepted_list: Vec::new(),
            ts: 7,
            started_ms: 7000,
            sections: vec![Section::Device],
            engine: Some(18),
            rules: None,
            directories: None,
            facts: vec![("engine".into(), "v18".into()), ("consistency".into(), "ok".into())],
            checks: Vec::new(),
        };
        assert_eq!(r.fingerprint_text(), "engine=v18\nconsistency=ok\n");
        assert!(r.json().contains("\"key\":\"consistency\",\"value\":\"ok\""));
    }

    #[test]
    fn a_fix_is_in_the_json_only_where_there_is_one() {
        let mut c = Check::new(Section::Plan, "a", "a", Verdict::Warn, "e");
        assert!(!c.json().render().contains("fixes"));
        c.fixes.push(Fix {
            label: "Go",
            args: vec!["module".into(), "serve".into(), "m".into()],
            confirm: String::new(),
            reload: true,
        });
        let j = c.json().render();
        assert!(
            j.contains(r#""fixes":[{"label":"Go","args":["module","serve","m"],"confirm":"","reload":true}]"#),
            "{j}"
        );
    }
}
