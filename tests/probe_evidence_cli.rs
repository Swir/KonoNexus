use std::{fs, path::Path, process::Command};

fn copied_reports() -> tempfile::TempDir {
    let directory = tempfile::tempdir().unwrap();
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join(".github/fixtures");
    for name in ["loopback-a.json", "loopback-b.json"] {
        fs::copy(fixtures.join(name), directory.path().join(name)).unwrap();
    }
    directory
}

#[test]
fn evidence_creation_checks_the_expected_build_before_replacing_outputs() {
    let directory = copied_reports();
    let report_a = "loopback-a.json";
    let report_b = "loopback-b.json";
    let tester_build =
        kononexus::SignedWanTestReport::read_verified(&directory.path().join(report_a))
            .unwrap()
            .evidence
            .tester_version;
    let create_pair = [
        "--pair-report",
        report_a,
        report_b,
        "--scenario",
        "same_lan",
        "--network-label",
        "synthetic loopback fixture",
        "--pair-output",
        "pair.json",
    ];
    let create_matrix = [
        "--matrix-pair",
        "pair.json",
        "--matrix-output",
        "matrix.json",
    ];

    for (args, filename) in [
        (create_pair.as_slice(), "pair.json"),
        (create_matrix.as_slice(), "matrix.json"),
    ] {
        let create = |build: Option<&str>| {
            let mut command = Command::new(env!("CARGO_BIN_EXE_kononexus_probe"));
            command.current_dir(directory.path()).args(args);
            if let Some(build) = build {
                command.args(["--expected-tester-build", build]);
            }
            command.output().unwrap()
        };

        let path = directory.path().join(filename);
        fs::write(&path, b"preserved evidence").unwrap();
        let rejected = create(Some("different-tester-build"));
        assert!(!rejected.status.success());
        assert!(String::from_utf8_lossy(&rejected.stderr).contains("tester build mismatch"));
        assert_eq!(fs::read(&path).unwrap(), b"preserved evidence");

        for guard in [None, Some(tester_build.as_str())] {
            fs::remove_file(&path).unwrap();
            let created = create(guard);
            assert!(
                created.status.success(),
                "{}",
                String::from_utf8_lossy(&created.stderr)
            );
            assert!(path.is_file());
        }
    }
}

#[test]
fn evidence_creation_preserves_its_inputs_even_under_another_name() {
    let directory = copied_reports();
    let root = directory.path();
    let pair = [
        "--pair-report",
        "loopback-a.json",
        "loopback-b.json",
        "--scenario",
        "same_lan",
        "--network-label",
        "synthetic loopback",
        "--pair-output",
    ];
    let matrix = ["--matrix-pair", "output/pair.json", "--matrix-output"];
    let create = |args: &[&str], destination: &str| {
        Command::new(env!("CARGO_BIN_EXE_kononexus_probe"))
            .current_dir(root)
            .args(args)
            .arg(destination)
            .output()
            .unwrap()
    };
    let assert_rejected = |args: &[&str], destination: &str, source: &str| {
        let original = fs::read(root.join(source)).unwrap();
        let result = create(args, destination);
        let stderr = String::from_utf8_lossy(&result.stderr);
        assert!(
            !result.status.success() && stderr.contains("would replace input"),
            "{stderr}"
        );
        assert_eq!(fs::read(root.join(destination)).unwrap(), original);
        assert_eq!(fs::read(root.join(source)).unwrap(), original);
    };
    assert_rejected(&pair, "new/../loopback-a.json", "loopback-a.json");
    fs::hard_link(root.join("loopback-b.json"), root.join("alias.json")).unwrap();
    assert_rejected(&pair, "alias.json", "loopback-b.json");

    // Both a new nested output and replacement of a separate existing output must work.
    for _ in 0..2 {
        let result = create(&pair, "output/pair.json");
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
    }
    assert_rejected(&matrix, "output/pair.json", "output/pair.json");
    fs::hard_link(root.join("output/pair.json"), root.join("pair-alias.json")).unwrap();
    assert_rejected(&matrix, "pair-alias.json", "output/pair.json");
}
