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
    assert!(
        list.contains("3 shown, 1 hidden by your policy, 2 older"),
        "{list}"
    );

    let output = run(
        dir.path(),
        &["--demo", "advisory", "list", "--all", "--json"],
    );
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["schema_version"], 1);
    assert_eq!(json["synthetic"], true);
    assert_eq!(json["advisories"].as_array().unwrap().len(), 6);
    assert_eq!(json["advisories"][0]["score"], serde_json::Value::Null);
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
}

#[test]
fn show_and_reports_work_and_never_overwrite() {
    let dir = tempfile::tempdir().unwrap();
    let show = stdout(&run(
        dir.path(),
        &["--demo", "advisory", "show", "cve-1900-0002"],
    ));
    assert!(show.contains("EXPLOITED"), "{show}");
    assert!(show.contains("nginx fixed in 1.30.7 and 1.31.9"), "{show}");
    let missing = run(dir.path(), &["--demo", "advisory", "show", "CVE-1900-7777"]);
    assert_eq!(missing.status.code(), Some(1));

    let file = dir.path().join("report.html");
    let name = file.to_str().unwrap();
    let args = [
        "--demo", "report", "daily", "--format", "html", "--output", name,
    ];
    assert_eq!(run(dir.path(), &args).status.code(), Some(0));
    assert!(std::fs::read_to_string(&file).unwrap().contains("DEMO"));
    std::fs::write(&file, "mine").unwrap();
    assert_eq!(run(dir.path(), &args).status.code(), Some(1));
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "mine");
    let mut forced = args.to_vec();
    forced.push("--force");
    assert_eq!(run(dir.path(), &forced).status.code(), Some(0));
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);

    let export = stdout(&run(dir.path(), &["--demo", "report", "export"]));
    let first = export.lines().find(|l| l.starts_with("## CVE")).unwrap();
    assert!(
        first.contains("CVE-1900-0002"),
        "exploited comes first: {first}"
    );
}

#[test]
fn check_exits_with_4_when_something_is_found() {
    let dir = tempfile::tempdir().unwrap();
    let output = run(dir.path(), &["--demo", "check"]);
    let text = stdout(&output);
    assert_eq!(output.status.code(), Some(4), "{text}");
    assert!(
        text.contains("UPDATE to 8.2.36, which fixes all 2"),
        "{text}"
    );
    assert!(text.contains("24 more days"), "{text}");
    assert!(text.contains("ext-session (1)"), "{text}");

    let clean = run(dir.path(), &["--demo", "check", "php=8.3.37"]);
    assert_eq!(clean.status.code(), Some(0), "{}", stdout(&clean));
    assert!(stdout(&clean).contains("No known flaw affects it"));

    let args = [
        "--demo",
        "check",
        "php=8.2.34",
        "--unused",
        "ext-session",
        "--json",
    ];
    let output = run(dir.path(), &args);
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let affected = &json["sites"][0]["results"][0]["affected"];
    assert_eq!(affected.as_array().unwrap().len(), 1);
    assert_eq!(affected[0]["id"], "CVE-1900-0004");

    let wrong = run(dir.path(), &["--demo", "check", "php=8"]);
    assert!(
        stderr(&wrong).contains("full version"),
        "{}",
        stderr(&wrong)
    );
}

#[test]
fn site_mistakes_are_found_when_reading_the_configuration() {
    let dir = tempfile::tempdir().unwrap();
    let text = "schema_version = 1\n[[sites]]\nname = \"shop\"\nphp = \"8.4.11-1\"\n";
    std::fs::write(dir.path().join("websentinel.toml"), text).unwrap();
    let output = run(dir.path(), &["init"]);
    assert_eq!(output.status.code(), Some(2));
    let error = stderr(&output);
    assert!(
        error.contains("site \"shop\"") && error.contains("distribution"),
        "{error}"
    );
}
