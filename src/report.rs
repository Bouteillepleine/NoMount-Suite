//! `nomount export --report`: one zip for a public bug report. Every file goes through one
//! filter for app names, hidden uids and device identifiers; the finished text is then
//! searched again another way, and a file that still names something is left out.
use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};

use crate::blocklist::{Pattern, FIRST_APP_APPID, PER_USER_RANGE};

const NMDIR: &str = "/data/adb/nomount";
const DOWNLOAD: &str = "/sdcard/Download";
const APP: &str = "<app>";
const LOG_LINES: usize = 400;
const MAX_FILE: usize = 1 << 20;
const SDK_SANDBOX: u32 = 10_000;
const SDK_SANDBOX_END: u32 = 30_000;

#[derive(Default)]
struct Filter {
    /// Lowercase package names.
    names: HashSet<String>,
    patterns: Vec<Pattern>,
    /// System packages nobody hides from.
    keep: HashSet<String>,
    appids: HashSet<u32>,
    /// The lists could not be read, so any app's uid may be a hidden one.
    every_uid: bool,
    /// Serial, IMEI, android_id, account names: lowercase, longest first.
    secrets: Vec<String>,
}

fn word(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// `s` with every maximal run of `inside` characters passed through `f`; None keeps the run.
fn map_runs(s: &str, inside: impl Fn(char) -> bool, mut f: impl FnMut(&str, &str) -> Option<String>) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find(&inside) {
        out.push_str(&rest[..i]);
        rest = &rest[i..];
        let end = rest.find(|c| !inside(c)).unwrap_or(rest.len());
        match f(&rest[..end], &rest[end..]) {
            Some(r) => out.push_str(&r),
            None => out.push_str(&rest[..end]),
        }
        rest = &rest[end..];
    }
    out.push_str(rest);
    out
}

fn is_mac(t: &str) -> bool {
    t.len() == 17
        && t.bytes().enumerate().all(|(i, b)| if i % 3 == 2 { b == b':' || b == b'-' } else { b.is_ascii_hexdigit() })
}

fn is_email(t: &str) -> bool {
    t.split_once('@').is_some_and(|(user, host)| {
        !user.is_empty()
            && host.rsplit_once('.').is_some_and(|(d, tld)| {
                !d.is_empty() && tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_alphabetic())
            })
    })
}

/// 1.2.3.4, leading zeros and all.
fn is_ipv4(t: &str) -> bool {
    t.split('.').count() == 4 && t.split('.').all(|p| p.len() <= 3 && p.parse::<u8>().is_ok())
}

/// The longest IPv6 address in a run of letters, digits, `:` and `.`, as a byte range.
fn ipv6_in(t: &str) -> Option<(usize, usize)> {
    let starts = std::iter::once(0).chain(t.match_indices(':').map(|(i, _)| i + 1));
    for a in starts {
        let ends = t[a..].match_indices(':').map(|(i, _)| a + i).chain([t.len(), t.trim_end_matches('.').len()]);
        let found = ends
            .filter(|b| *b > a && (4..=45).contains(&(b - a)))
            .filter(|b| t[a..*b].parse::<std::net::Ipv6Addr>().is_ok())
            .max();
        if let Some(b) = found {
            return Some((a, b));
        }
    }
    None
}

/// An android_id: 16 hex digits, fewer when it starts with zeros.
fn is_android_id(t: &str) -> bool {
    (13..=16).contains(&t.len())
        && t.bytes().all(|b| b.is_ascii_hexdigit())
        && t.bytes().any(|b| b.is_ascii_digit())
        && t.bytes().any(|b| b.is_ascii_alphabetic())
}

/// Each place `needle` stands in `hay` without an ASCII letter or digit right beside it. Text
/// in other scripts may run on without a space, so a needle that ends in one matches anywhere.
fn standalone(hay: &str, needle: &str) -> Vec<usize> {
    let open = |c: Option<char>| c.is_some_and(|c| !c.is_ascii());
    let (first, last) = (open(needle.chars().next()), open(needle.chars().next_back()));
    let edge = |c: Option<char>| !c.is_some_and(|c| c.is_ascii_alphanumeric());
    hay.match_indices(needle)
        .filter(|(i, m)| {
            (first || edge(hay[..*i].chars().next_back())) && (last || edge(hay[i + m.len()..].chars().next()))
        })
        .map(|(i, _)| i)
        .collect()
}

impl Filter {
    fn new(packages: &str, hide: &[String]) -> Self {
        let mut f = Self::default();
        let mut system = Vec::new();
        for line in packages.lines() {
            let cols: Vec<&str> = line.split(' ').collect();
            let (Some(pkg), Some(uid)) = (cols.first(), cols.get(1).and_then(|u| u.parse::<u32>().ok())) else {
                continue;
            };
            let pkg = pkg.to_ascii_lowercase();
            // Last column: @system and its partitions, @null or the installer.
            let own = cols.last().is_some_and(|c| c.starts_with('@') && *c != "@null");
            system.push((pkg.clone(), uid % PER_USER_RANGE, own));
            if !own {
                f.names.insert(pkg);
            }
        }
        for e in hide {
            let e = e.trim().to_ascii_lowercase();
            if let Ok(n) = e.parse::<u32>() {
                f.appids.insert(crate::blocklist::appid(n));
            } else if let Some(p) = Pattern::parse(&e) {
                f.patterns.extend(p.ok());
            } else if !e.is_empty() {
                f.names.insert(e);
            }
        }
        let listed: HashSet<String> = hide.iter().map(|e| e.trim().to_ascii_lowercase()).collect();
        // Every hidden appid first: packages that share one are hidden together.
        let named: Vec<bool> = system
            .iter()
            .map(|(pkg, _, _)| listed.contains(pkg) || f.patterns.iter().any(|p| p.matches(pkg)))
            .collect();
        f.appids.extend(system.iter().zip(&named).filter(|(_, n)| **n).map(|((_, appid, _), _)| *appid));
        f.appids.retain(|a| *a >= FIRST_APP_APPID);
        for ((pkg, appid, own), named) in system.into_iter().zip(named) {
            if named || f.appids.contains(&appid) {
                f.names.insert(pkg);
            } else if own {
                f.keep.insert(pkg);
            }
        }
        f
    }

    fn add_secrets(&mut self, found: impl IntoIterator<Item = String>) {
        self.add_names(found.into_iter().filter(|s| {
            let s = s.trim().to_lowercase();
            s.chars().count() >= 4 && !matches!(s.as_str(), "unknown" | "null" | "none") && !s.chars().all(|c| "0:.".contains(c))
        }));
    }

    /// Account names: these go however short they are.
    fn add_names(&mut self, found: impl IntoIterator<Item = String>) {
        for s in found {
            // Only ASCII is lowered in the line that is searched.
            self.secrets.extend([s.trim().to_lowercase(), s.trim().to_ascii_lowercase()]);
        }
        self.secrets.retain(|s| !s.is_empty());
        self.secrets.sort_by(|a, b| b.len().cmp(&a.len()).then(a.cmp(b)));
        self.secrets.dedup();
    }

    /// Does this run of name characters hold an app's name: whole, with a class after it, or
    /// with something glued on by a dot or an underscore?
    fn names_app(&self, run: &str) -> bool {
        let t = run.to_ascii_lowercase();
        if self.keep.contains(t.trim_matches('.')) {
            return false;
        }
        let bytes = t.as_bytes();
        let edge = |i: usize| i == 0 || i == t.len() || !bytes[i - 1].is_ascii_alphanumeric() || !bytes[i].is_ascii_alphanumeric();
        let cuts: Vec<usize> = (0..=t.len()).filter(|i| edge(*i)).collect();
        // Too many parts to try them all, so it goes.
        if cuts.len() > 128 {
            return true;
        }
        cuts.iter().enumerate().any(|(n, a)| {
            cuts[n + 1..].iter().any(|b| {
                let part = &t[*a..*b];
                self.names.contains(part) || self.patterns.iter().any(|p| p.matches(part))
            })
        })
    }

    fn hidden_uid(&self, run: &str) -> bool {
        // 10123, 1010123, u0_a123, u0a123, and the SDK sandbox beside each app.
        let n = match run.strip_prefix('u').and_then(|r| r.split_once('a')) {
            Some((user, a)) if user.trim_end_matches('_').parse::<u32>().is_ok() => {
                a.parse::<u32>().ok().and_then(|a| a.checked_add(FIRST_APP_APPID))
            }
            _ => run.parse::<u32>().ok(),
        };
        n.map(|n| n % PER_USER_RANGE)
            .is_some_and(|a| (self.every_uid && (FIRST_APP_APPID..SDK_SANDBOX_END).contains(&a)) || self.appids.contains(&a) || a.checked_sub(SDK_SANDBOX).is_some_and(|b| self.appids.contains(&b)))
    }

    fn secrets_out(&self, line: &str) -> String {
        let mut line = line.to_string();
        for s in &self.secrets {
            // Same length in bytes, so a place found in it is the place in the line.
            let low = line.to_ascii_lowercase();
            for i in standalone(&low, s).into_iter().rev() {
                line.replace_range(i..i + s.len(), "<private>");
            }
        }
        let line = map_runs(&line, |c| word(c) || ".%+-@".contains(c), |t, _| {
            is_email(t.trim_matches('.')).then(|| "<private>".into())
        });
        let line = map_runs(&line, |c| c.is_ascii_hexdigit() || c == ':' || c == '-', |t, _| {
            is_mac(t.trim_matches([':', '-'])).then(|| "<private>".into())
        });
        let line = map_runs(&line, |c| c.is_ascii_alphanumeric() || c == ':' || c == '.', |t, _| {
            let mut out = String::new();
            let mut rest = t;
            while let Some((a, b)) = ipv6_in(rest) {
                out.push_str(&rest[..a]);
                out.push_str("<private>");
                rest = &rest[b..];
            }
            (!out.is_empty()).then(|| out + rest)
        });
        let line = map_runs(&line, |c| c.is_ascii_digit() || c == '.', |t, _| {
            let ip = t.trim_matches('.');
            is_ipv4(ip).then(|| t.replace(ip, "<private>"))
        });
        let line = map_runs(&line, |c| c.is_ascii_digit(), |t, _| (t.len() == 15).then(|| "<private>".into()));
        let line = map_runs(&line, word, |t, _| is_android_id(t).then(|| "<private>".into()));
        // serialno=X, in a kernel command line or a property dump.
        let mut out = String::with_capacity(line.len());
        let mut rest = line.as_str();
        while let Some(i) = rest.find("serialno") {
            let (head, tail) = rest.split_at(i + "serialno".len());
            out.push_str(head);
            let v = tail.trim_start_matches([']', ':', '=', ' ', '[', '"']);
            if v.len() == tail.len() {
                rest = tail;
                continue;
            }
            out.push_str(&tail[..tail.len() - v.len()]);
            out.push_str("<private>");
            rest = &v[v.find(|c: char| !word(c) && !".-<>".contains(c)).unwrap_or(v.len())..];
        }
        out.push_str(rest);
        out
    }

    fn clean_line(&self, line: &str) -> String {
        let line = self.secrets_out(line);
        let line = map_runs(&line, |c| word(c) || c == '.', |t, _| self.names_app(t).then(|| APP.into()));
        // The process part of com.app:part can say which app it was.
        let line = map_runs(&line.replace("<app>:", "\u{1}"), |c| c == '\u{1}' || word(c) || c == '.', |t, _| {
            t.contains('\u{1}').then(|| {
                let tail = t.rsplit('\u{1}').next().unwrap_or_default();
                format!("<app>:{}", if tail.starts_with(|c: char| c.is_ascii_alphabetic()) { "" } else { tail })
            })
        });
        map_runs(&line, word, |t, _| self.hidden_uid(t).then(|| "<uid>".into()))
    }

    fn clean(&self, body: &str) -> String {
        let mut s = body.lines().map(|l| self.clean_line(l)).collect::<Vec<_>>().join("\n");
        if body.ends_with('\n') {
            s.push('\n');
        }
        s
    }

    /// The second look, by plain search. It says nothing about what it found.
    fn still_names(&self, body: &str) -> bool {
        let low = body.to_lowercase();
        let run_at = |i: usize, len: usize| {
            let name = |c: char| word(c) || c == '.';
            let a = low[..i].rfind(|c| !name(c)).map_or(0, |p| p + low[p..].chars().next().map_or(1, char::len_utf8));
            let b = low[i + len..].find(|c| !name(c)).map_or(low.len(), |p| i + len + p);
            low[a..b].trim_matches('.').to_string()
        };
        self.names.iter().any(|n| {
            standalone(&low, n).into_iter().any(|i| !self.keep.contains(&run_at(i, n.len())))
        }) || self.patterns.iter().any(|p| {
            let (lit, start, end) = match p {
                Pattern::Prefix(l) => (l, true, false),
                Pattern::Suffix(l) => (l, false, true),
                Pattern::Contains(l) => (l, false, false),
            };
            let edge = |c: Option<char>| !c.is_some_and(char::is_alphanumeric);
            low.match_indices(lit.as_str()).any(|(i, m)| {
                !(start && !edge(low[..i].chars().next_back()))
                    && !(end && !edge(low[i + m.len()..].chars().next()))
                    && !self.keep.contains(&run_at(i, m.len()))
            })
        }) || low
            .split(|c: char| !(c.is_ascii_hexdigit() || c == '.' || c == ':'))
            .any(|t| t.len() >= 4 && t.trim_matches('.').parse::<std::net::IpAddr>().is_ok())
            || self.secrets.iter().any(|s| !standalone(&low, s).is_empty())
            || self.appids.iter().any(|a| {
                let user = a - FIRST_APP_APPID;
                !standalone(&low, &a.to_string()).is_empty() || !standalone(&low, &format!("a{user}")).is_empty()
            })
    }
}

/// The logs can name an app that is uninstalled by now, so there every dotted name goes unless
/// it is the platform's. `strict`, for when the lists cannot be read, takes no name's word.
fn dotted_names_out(f: &Filter, body: &str, strict: bool) -> String {
    const PLATFORM: [&str; 10] =
        ["com.android.", "android.", "ro.", "sys.", "persist.", "vendor.", "init.", "module.", "java.", "kotlin."];
    const FILES: [&str; 20] = [
        ".log", ".prop", ".sh", ".ko", ".list", ".json", ".conf", ".txt", ".xml", ".so", ".apk", ".zip", ".ts",
        ".cache", ".rc", ".img", ".bak", ".prev",
        ".cold", ".cfi_jt",
    ];
    map_runs(body, |c| word(c) || c == '.' || c == '*', |t, _| {
        let n = t.trim_matches('.');
        let dotted = (n.contains('*') && n.contains(|c: char| c.is_ascii_alphabetic())) || n.contains('.')
            && n.split('.').all(|p| p.starts_with(|c: char| c.is_ascii_alphabetic()));
        let fine = !strict
            && (f.keep.contains(&n.to_ascii_lowercase())
                || PLATFORM.iter().any(|p| n.starts_with(p))
                || (n.split('.').count() == 2 && FILES.iter().any(|x| n.ends_with(x))));
        // The OnePlus partitions, not an app pattern.
        (dotted && !fine && n != "my_*").then(|| t.replace(n, APP))
    })
}

/// The last lines of a log, within the size limit, and whether anything was cut.
fn last_lines(body: &str, lines: usize, bytes: usize) -> (String, bool) {
    let all: Vec<&str> = body.lines().collect();
    let mut from = all.len();
    let mut size = 0;
    while from > 0 && all.len() - from < lines && size + all[from - 1].len() < bytes {
        from -= 1;
        size += all[from].len() + 1;
    }
    let mut s = all[from..].join("\n");
    if !s.is_empty() {
        s.push('\n');
    }
    (s, from > 0)
}

fn first_lines(body: &str, bytes: usize) -> (String, bool) {
    if body.len() <= bytes {
        return (body.to_string(), false);
    }
    let mut end = bytes;
    while !body.is_char_boundary(end) {
        end -= 1;
    }
    (body[..body[..end].rfind('\n').map_or(0, |i| i + 1)].to_string(), true)
}

/// The entries of one of the lists that name apps. A missing list is empty.
fn listed(name: &str) -> Result<Vec<String>> {
    match fs::read_to_string(Path::new(NMDIR).join(name)) {
        Ok(s) => Ok(crate::statefile::list_entries(&s).into_iter().map(str::to_string).collect()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e).with_context(|| format!("read {name}")),
    }
}

/// Every entry the readable lists hold, and whether all of them could be read.
fn hidden_entries(installed: &[(String, u32)]) -> (Vec<String>, bool) {
    let cache = crate::blocklist::cache_read_checked().map(|c| c.into_iter().collect::<Vec<_>>());
    let deny = if crate::ksu::available() { crate::blocklist::ksu_denylist(installed) } else { Some(Vec::new()) };
    // Without uidhide the old list counts, and its read error comes back as an empty list.
    let hide = crate::blocklist::read_for_report().ok();
    let lists = [
        hide.filter(|_| Path::new(NMDIR).join("uidhide").exists() || listed("blocklist").is_ok()),
        listed("uidconceal").ok(),
        listed(crate::blocklist::APKSCOPE_PATH).ok(),
    ];
    let complete = cache.is_some() && deny.is_some() && lists.iter().all(Option::is_some);
    let mut all: Vec<String> = lists.into_iter().flatten().flatten().collect();
    for (key, uid) in cache.into_iter().chain(deny).flatten() {
        all.push(crate::blocklist::ksu_pkg(&key).unwrap_or(&key).to_string());
        all.push(uid.to_string());
    }
    (all, complete)
}

/// What a command printed, or None when it gave no answer.
fn ask(prog: &str, args: &[&str]) -> Option<String> {
    let mut cmd = std::process::Command::new(prog);
    cmd.args(args);
    let o = crate::nm::Nm::run_within(cmd, std::time::Duration::from_secs(15), prog).ok()?;
    let s = String::from_utf8_lossy(&o.stdout).trim().to_string();
    (o.status.success() && !s.is_empty() && !s.contains("DUMP TIMEOUT")).then_some(s)
}

/// Property values that belong to this phone.
fn device_secrets(getprop: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for l in getprop.lines() {
        let Some((k, v)) = l.trim().strip_prefix('[').and_then(|l| l.split_once("]: [")) else { continue };
        let k = k.to_ascii_lowercase();
        let last = k.rsplit('.').next().unwrap_or(&k);
        let private = ["serialno", "imei", "meid", "iccid", "imsi", "android_id", "macaddr", "bdaddr", "btaddr", "btmac"]
            .iter()
            .any(|w| k.contains(w))
            || matches!(last, "serial" | "mac" | "msisdn");
        if private {
            out.extend(v.trim_end_matches(']').split(',').map(str::to_string));
        }
    }
    out
}

fn account_names(dump: &str) -> Vec<String> {
    dump.lines()
        .filter_map(|l| l.split_once("Account {name=")?.1.rsplit_once(", type="))
        .map(|(name, _)| name.to_string())
        .collect()
}

/// What the issue form asks about the phone, so an attached report answers it.
fn device(getprop: &str) -> String {
    let get = |k: &str| {
        let head = format!("[{k}]: [");
        getprop.lines().find_map(|l| l.trim().strip_prefix(&head)?.strip_suffix(']')).unwrap_or("?")
    };
    let manager = [("/data/adb/ksud", "-V"), ("/data/adb/apd", "-V"), ("magisk", "-v")]
        .iter()
        .find_map(|(prog, arg)| ask(prog, &[*arg]))
        .unwrap_or_else(|| "?".into());
    format!(
        "model={} {}\nandroid={}\nrom={}\nroot_manager={}\n",
        get("ro.product.manufacturer"),
        get("ro.product.model"),
        get("ro.build.version.release"),
        get("ro.build.display.id"),
        manager.lines().next().unwrap_or("?"),
    )
}

fn module_list() -> String {
    let Ok(dir) = fs::read_dir(crate::mount::MODULES_DIR) else {
        return "(the module folder could not be read)\n".into();
    };
    let rows: BTreeSet<String> = dir
        .flatten()
        .filter(|e| e.path().is_dir())
        .map(|e| {
            let id = e.file_name().to_string_lossy().into_owned();
            let prop = fs::read(e.path().join("module.prop")).unwrap_or_default();
            let prop = String::from_utf8_lossy(&prop);
            let get = |k: &str| prop.lines().find_map(|l| l.strip_prefix(k)).unwrap_or("?").trim().to_string();
            let state = if e.path().join("remove").exists() {
                "being removed"
            } else if e.path().join("disable").exists() {
                "off"
            } else {
                "on"
            };
            format!("{id} | {} ({}) | {state}\n", get("version="), get("versionCode="))
        })
        .collect();
    rows.into_iter().collect()
}

fn text(name: &str) -> Option<String> {
    let b = fs::read(Path::new(NMDIR).join(name)).ok()?;
    Some(String::from_utf8_lossy(&b).into_owned())
}

pub fn run() -> Result<()> {
    let dir = crate::health::open_report_dir(Path::new(DOWNLOAD))?;
    // Read once: the filter and the "could it be read" answer must come from the same text.
    let packages = fs::read_to_string(crate::blocklist::PACKAGES_LIST).unwrap_or_default();
    let installed = crate::blocklist::installed_from(&packages);
    let (hide, all_read) = hidden_entries(installed.as_deref().unwrap_or_default());
    let rows = packages.lines().filter(|l| !l.trim().is_empty()).count();
    let props = ask("getprop", &[]);
    let accounts = ask("dumpsys", &["account"]);
    // Without all of them nobody can say which names have to go.
    let complete = installed.as_ref().is_some_and(|i| i.len() == rows)
        && all_read
        && props.is_some()
        && accounts.is_some();
    let accounts_read = accounts.is_some();
    let mut filter = Filter::new(&packages, &hide);
    if !complete {
        filter.every_uid = true;
        filter.keep.clear();
    }
    let ids: String = crate::ghost::device_user_ids()
        .iter()
        .map(|u| crate::health::read_cmd("settings", &["--user", &u.to_string(), "get", "secure", "android_id"]) + "\n")
        .collect();
    let props = props.unwrap_or_default();
    filter.add_secrets(device_secrets(&props));
    // One that cannot be asked for still goes, by its shape.
    filter.add_secrets(ids.lines().map(str::to_string));
    filter.add_names(account_names(&accounts.unwrap_or_default()));

    let (mut files, mut left_out) = crate::health::collect(&crate::nm::Nm::new(), true);
    // The kernel log and the lists themselves stay out, and boot.log comes in below.
    left_out.retain(|f| *f != "boot.log" || !complete);
    let mut left_out: Vec<String> = left_out.into_iter().map(str::to_string).collect();
    let mut cut: Vec<String> = Vec::new();
    if complete {
        if let Some(b) = text("boot.log") {
            let (b, c) = last_lines(&b, LOG_LINES, MAX_FILE);
            if c {
                cut.push(format!("boot.log: the last {LOG_LINES} lines"));
            }
            files.push(("boot.log".into(), crate::health::redact_for_shared("incident.log", &b)));
        }
    }
    for f in ["incident.prev", "guard.history"] {
        if let Some(b) = text(f) {
            files.push((f.into(), crate::health::redact_for_shared("incident.log", &b)));
        }
    }
    files.push(("modules.txt".into(), module_list()));
    files.push(("device.txt".into(), device(&props)));

    let mut kept: Vec<(String, Vec<u8>)> = Vec::new();
    for (name, body) in files {
        let (body, c) = first_lines(&body, MAX_FILE);
        let mut body = filter.clean(&body);
        if matches!(name.as_str(), "boot.log" | "incident.log" | "incident.prev") || !complete {
            body = dotted_names_out(&filter, &body, !complete);
        }
        // The replacements can be longer than what they replace.
        let (body, c2) = first_lines(&body, MAX_FILE);
        if c || c2 {
            cut.push(format!("{name}: the first {MAX_FILE} bytes"));
        }
        // A crash message is free text, and nobody can say which word in it is an account name.
        let crash = matches!(name.as_str(), "incident.log" | "incident.prev" | "guard.history");
        if filter.still_names(&body) || (crash && !accounts_read) {
            left_out.push(name);
        } else {
            kept.push((name, body.into_bytes()));
        }
    }
    if kept.is_empty() {
        bail!("nothing could be collected");
    }
    left_out.sort();
    left_out.dedup();
    let lines = |head: &str, v: &[String]| match v {
        [] => String::new(),
        v => format!("{head}\n{}\n", v.iter().map(|f| format!("  {f}\n")).collect::<String>()),
    };
    let readme = format!(
        "NoMount Suite problem report\n\n\
         App names are replaced by <app>, the uids of hidden apps by <uid>, and serial numbers,\n\
         addresses and account names by <private>. System apps you do not hide from can still be\n\
         named, and it shows which modules are installed. Read it before you post it.\n\n{}{}{}",
        if complete { "" } else { "The app list, a hide list or the account names could not be read, so boot.log was\n\
         left out and every name that looks like an app was replaced.\n\n" },
        lines("Left out, because they can name the apps you hide from:", &left_out),
        lines("Shortened:", &cut),
    );
    kept.push(("README.txt".into(), readme.into_bytes()));

    let stamp = crate::health::export_stamp();
    let name = crate::health::write_report_zip(&dir, &format!("nm-report-{stamp}"), &kept)
        .with_context(|| format!("write the report to {DOWNLOAD}"))?;
    println!("report: {}", PathBuf::from(DOWNLOAD).join(name).display());
    if !left_out.is_empty() {
        println!("left out: {}", left_out.join(", "));
    }
    if !cut.is_empty() {
        println!("shortened: {}", cut.join("; "));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const PACKAGES: &str = "\
com.foo 10123 0 /data/user/0/com.foo default none 0 1 1 com.android.vending
com.foo.bar 10124 0 /data/user/0/com.foo.bar default none 0 1 1 @null
org.game 10200 0 /data/user/0/org.game default none 0 1 1 com.android.vending
com.google.android.gms 10050 0 /data/user/0/com.google.android.gms privapp none 0 1 1 @system
com.foo.system 10051 0 /data/user/0/com.foo.system privapp none 0 1 1 @system
com.maker.pay 10052 0 /data/user/0/com.maker.pay privapp none 0 1 1 @product
android.old 10060 0 /data/user/0/android.old default none
";

    fn filter() -> Filter {
        let hide: Vec<String> =
            ["com.foo", "gone.app", "*.duckdetector", "com.maker.pay", "10200", "bad*mid*"].map(String::from).into();
        let mut f = Filter::new(PACKAGES, &hide);
        f.add_secrets(["3B99XYZ".into(), "Jean Tremblay".into(), "jean".into(), "0000000".into(), "ab".into()]);
        f.add_names(["Bob".into(), "王小明".into(), "Élodie".into(), " ".into()]);
        f
    }

    #[test]
    fn app_names_go_and_system_names_stay() {
        let f = filter();
        for (from, to) in [
            ("uid com.foo ok", "uid <app> ok"),
            ("com.foo.bar and com.foo", "<app> and <app>"),
            ("COM.Foo", "<app>"),
            ("com.foo.MainActivity", "<app>"),
            ("com.foo:remote died", "<app>: died"),
            ("com.foo: died", "<app>: died"),
            ("/data/app/~~x==/com.foo.bar-y==/base.apk", "/data/app/~~x==/<app>-y==/base.apk"),
            ("lib_com.foo.so", "<app>"),
            ("gone.app was hidden", "<app> was hidden"),
            ("a.b.duckdetector.Main", "<app>"),
            ("entry *.duckdetector", "entry *<app>"),
            ("com.maker.pay", "<app>"),
            ("android.old", "<app>"),
            ("com.google.android.gms com.foo.system", "com.google.android.gms com.foo.system"),
            ("com.food /system/fonts/A.ttf v1.3.222", "com.food /system/fonts/A.ttf v1.3.222"),
        ] {
            assert_eq!(f.clean_line(from), to, "{from}");
            assert!(!f.still_names(&f.clean_line(from)), "{from}");
        }
    }

    #[test]
    fn uids_of_hidden_apps_go_for_every_user() {
        let f = filter();
        for uid in ["10123", "1010123", "99910123", "u0_a123", "u10a123", "20123", "10200", "10052"] {
            assert_eq!(f.clean_line(&format!("uid {uid},")), "uid <uid>,", "{uid}");
        }
        for other in ["10124", "10050", "110123x", "0", "1000", "u0_a124"] {
            assert_eq!(f.clean_line(other), other);
        }
    }

    #[test]
    fn device_identifiers_go() {
        let f = filter();
        for (from, to) in [
            ("serial 3b99xyz.", "serial <private>."),
            ("androidboot.serialno=A1B2C3 androidboot.x=1", "androidboot.serialno=<private> androidboot.x=1"),
            ("[ro.serialno]: [ZZTOP9]", "[ro.serialno]: [<private>]"),
            ("wlan0 02:00:5e:AB:cd:01 up", "wlan0 <private> up"),
            ("imei 356938035643809", "imei <private>"),
            ("for Jean Tremblay and jean", "for <private> and <private>"),
            ("a.b+c@mail.example.org, x", "<private>, x"),
            ("android.hardware.power@1.2-service", "android.hardware.power@1.2-service"),
            ("0000000 12:30:45 jeans", "0000000 12:30:45 jeans"),
            ("BOB's phone, bobcat, 用户Bob的", "<private>'s phone, bobcat, 用户<private>的"),
            ("用户王小明的手机, Élodie", "用户<private>的手机, <private>"),
            ("//192.0.2.10/share 10.0.0.1:80.", "//<private>/share <private>:80."),
            ("[fe80::1]:80 src:2001:db8::a:1, ::ffff:192.0.2.1", "[<private>]:80 src:<private>, <private>"),
            ("id 0a1d2c3b4e5f607 x", "id <private> x"),
            ("nm::add v1.3.222 254:78 0:28 6.12.69 12:30:45.123", "nm::add v1.3.222 254:78 0:28 6.12.69 12:30:45.123"),
        ] {
            assert_eq!(f.clean_line(from), to, "{from}");
        }
        let got = device_secrets(
            "[ro.serialno]: [S1]\n[ro.build.id]: [B]\n[persist.radio.imei]: [1,2]\n[ro.boot.serialconsole]: [0]\n",
        );
        assert_eq!(got, ["S1", "1", "2"]);
        assert_eq!(account_names("  Account {name=a, b, type=com.x}\n  Accounts: 1\n"), ["a, b"]);
    }

    #[test]
    fn the_second_look_finds_what_the_first_missed() {
        let f = filter();
        assert!(f.still_names("x\ncom.foo\n"));
        assert!(f.still_names("é com.foo é"));
        assert!(f.still_names("uid=10123"));
        assert!(f.still_names("u0_a123"));
        assert!(f.still_names("x.y.duckdetector:z"));
        assert!(f.still_names("3B99XYZ"));
        assert!(f.still_names("at 192.0.2.10,") && f.still_names("[fe80::1]") && f.still_names("Élodie"));
        assert!(!f.still_names("com.foo.system com.food 101234"));
    }

    #[test]
    fn everything_that_shares_a_hidden_appid_is_hidden() {
        let list = "com.first 10070 0 /d default none 0 1 1 @system\ncom.second 10070 0 /d default none 0 1 1 @system\n";
        let f = Filter::new(list, &["com.second".into()]);
        assert_eq!(f.clean_line("com.first com.second 10070"), "<app> <app> <uid>");
        // An SDK sandbox uid in the list means its app.
        let f = Filter::new(list, &["20070".into()]);
        assert_eq!(f.clean_line("com.first 10070 20070"), "<app> <uid> <uid>");
    }

    #[test]
    fn a_long_run_of_dots_is_replaced_at_once() {
        let at = std::time::Instant::now();
        assert_eq!(filter().clean_line(&"a.".repeat(40_000)), APP);
        assert!(at.elapsed() < std::time::Duration::from_secs(5));
    }

    #[test]
    fn boot_log_loses_every_dotted_name_that_is_not_the_platform_s() {
        let f = filter();
        assert_eq!(
            dotted_names_out(&f, "never.listed *.seen a* hid; 0 my_* * module.x new; boot.log 6.12.69 com.google.android.gms ro.a.b end.", false),
            "<app> <app> <app> hid; 0 my_* * module.x new; boot.log 6.12.69 com.google.android.gms ro.a.b end."
        );
        assert_eq!(dotted_names_out(&f, "net.bank.so nm_x.cold", false), "<app> nm_x.cold");
        assert_eq!(
            dotted_names_out(&f, "com.android.bank net.bank.so com.google.android.gms v1.3.222", true),
            "<app> <app> <app> v1.3.222"
        );
    }

    #[test]
    fn long_files_are_cut_at_a_line() {
        assert_eq!(last_lines("a\nb\nc\n", 2, 100), ("b\nc\n".into(), true));
        assert_eq!(last_lines("a\nb\n", 2, 100), ("a\nb\n".into(), false));
        assert_eq!(last_lines("aaaa\nbb\n", 9, 4), ("bb\n".into(), true));
        assert_eq!(first_lines("ab\ncdé\n", 6), ("ab\n".into(), true));
        assert_eq!(first_lines("com.foo", 5), (String::new(), true));
        assert_eq!(first_lines("ab\n", 3), ("ab\n".into(), false));
    }
}
