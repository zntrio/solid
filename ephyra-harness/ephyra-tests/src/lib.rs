//! JSON-lines client for the solid ephyra driver binary.
//!
//! One driver process per test binary; requests are strictly
//! request/response, matched by id. A driver-side panic is surfaced as
//! `panic` in the response and fails the property.

use serde_json::{json, Map, Value};
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

pub struct Driver {
    child: Child,
}

static DRIVER: Mutex<Option<Driver>> = Mutex::new(None);
static NEXT_ID: AtomicU64 = AtomicU64::new(1);

fn driver_path() -> String {
    if let Ok(p) = std::env::var("SOLID_EPHYRA_DRIVER") {
        return p;
    }
    // cwd is target/{debug,release} or the crate dir; the driver lives at
    // ephyra-harness/bin/driver. Search a few parents.
    let mut d = std::env::current_dir().unwrap();
    for _ in 0..5 {
        let cand = d.join("bin/driver");
        if cand.exists() {
            return cand.to_string_lossy().into_owned();
        }
        if !d.pop() {
            break;
        }
    }
    "../bin/driver".to_string()
}

/// Sends one request: `op` plus the fields of `args` (a JSON object of
/// request fields, e.g. {"arg": "...", "args": [...]}). Returns the driver's
/// response object.
pub fn call(op: &str, args: Value) -> Value {
    let mut guard = DRIVER.lock().unwrap();
    let d = guard.get_or_insert_with(|| Driver {
        child: Command::new(driver_path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("driver binary not found; run: (cd ephyra-harness && go build -o bin/driver ./driver)"),
    });

    let id = NEXT_ID.fetch_add(1, Ordering::SeqCst);
    let mut flat = Map::new();
    flat.insert("id".into(), json!(id));
    flat.insert("op".into(), json!(op));
    if let Some(extra) = args.as_object() {
        for (k, v) in extra {
            flat.insert(k.clone(), v.clone());
        }
    }

    let body = serde_json::to_string(&Value::Object(flat)).unwrap();
    let stdin = d.child.stdin.as_mut().expect("driver stdin");
    stdin.write_all(body.as_bytes()).unwrap();
    stdin.write_all(b"\n").unwrap();
    stdin.flush().unwrap();

    // Strictly one response in flight; a fresh reader per call reads exactly
    // one line without over-buffering the next response.
    let stdout = d.child.stdout.as_mut().expect("driver stdout");
    let mut buf = String::new();
    let n = BufReader::new(stdout)
        .read_line(&mut buf)
        .unwrap_or_else(|e| panic!("driver read failed for {op}: {e}"));
    assert!(n > 0, "driver produced no response for op {op} with {body}");
    serde_json::from_str(&buf).unwrap_or_else(|e| panic!("driver response not JSON ({e}): {buf}"))
}

/// Fails the property when the driver recovered a panic in the SDK.
pub fn assert_no_panic(res: &Value, op: &str) {
    if let Some(p) = res.get("panic").and_then(|v| v.as_str()) {
        panic!("solid SDK panicked in {op}: {p}");
    }
}
