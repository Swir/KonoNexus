use std::{fs, process::Command};

#[test]
fn evidence_creation_checks_the_expected_build_before_replacing_outputs() {
    let directory = tempfile::tempdir().unwrap();
    let report_a = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/.github/fixtures/loopback-a.json"
    );
    let report_b = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/.github/fixtures/loopback-b.json"
    );
    let tester_build =
        kononexus::SignedWanTestReport::read_verified(std::path::Path::new(report_a))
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
