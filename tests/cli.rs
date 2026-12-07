//! Runs the real program. None of these commands uses the network.

use std::path::Path;
use std::process::{Command, Output};

fn run(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_websentinel"))
        .arg("--data-dir")
        .arg(dir)
        .args(args)
        .env("WEBSENTINEL_NVD_KEY", "top-secret-value")
        .output()
        .unwrap()
}

fn stdout(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).unwrap()
}

fn stderr(output: &Output) -> String {
    String::from_utf8(output.stderr.clone()).unwrap()
}

#[test]
fn init_is_repeatable_and_keeps_your_settings() {
    let dir = tempfile::tempdir().unwrap();
    let dir = &dir.path().join("new folder");
    assert_eq!(run(dir, &["init"]).status.code(), Some(0));
    let config = dir.join("websentinel.toml");
    let edited = "schema_version = 1\n[policy]\nminimum_cvss = 5.0\n";
    std::fs::write(&config, edited).unwrap();
    assert_eq!(run(dir, &["init"]).status.code(), Some(0));
    assert_eq!(std::fs::read_to_string(&config).unwrap(), edited);
}

#[test]
fn says_what_to_do_before_init() {
    let dir = tempfile::tempdir().unwrap();
    for args in [&["sync"][..], &["advisory", "list"], &["doctor"]] {
        let output = run(dir.path(), args);
        assert_eq!(output.status.code(), Some(1));
        assert!(stderr(&output).contains("websentinel init"));
    }
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
}

#[test]
fn invalid_configuration_exits_with_2() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("websentinel.toml"),
        "schema_version = 1\n[policy]\nminimum_cvss = 50.0\n",
    )
    .unwrap();
    let output = run(dir.path(), &["init"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr(&output).contains("between 0.0 and 10.0"));
}

#[test]
fn never_synced_is_not_presented_as_safe() {
    let dir = tempfile::tempdir().unwrap();
    run(dir.path(), &["init"]);
    let list = stdout(&run(dir.path(), &["advisory", "list"]));
    assert!(list.contains("does not prove you are safe"), "{list}");
    assert!(list.contains("WARNING nvd: never"), "{list}");

    let doctor = run(dir.path(), &["doctor"]);
    assert_eq!(doctor.status.code(), Some(1));
    let text = stdout(&doctor);
    assert!(text.contains("NVD API key    set"), "{text}");
    assert!(!text.contains("top-secret-value"));
}

#[test]
fn demo_follows_the_policy_and_saves_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let list = stdout(&run(dir.path(), &["--demo", "advisory", "list"]));
    assert!(list.contains("made up"), "{list}");
    for shown in ["CVE-1900-0001", "CVE-1900-0002", "CVE-1900-0003"] {
        assert!(list.contains(shown), "{list}");
    }
    assert!(!list.contains("CVE-1900-0004"), "below the threshold");
    assert!(list.contains("3 shown, 1 hidden"), "{list}");

    let output = run(
        dir.path(),
        &["--demo", "advisory", "list", "--all", "--json"],
    );
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["schema_version"], 1);
    assert_eq!(json["synthetic"], true);
    assert_eq!(json["advisories"].as_array().unwrap().len(), 4);
    assert_eq!(json["advisories"][0]["score"], serde_json::Value::Null);
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
}
