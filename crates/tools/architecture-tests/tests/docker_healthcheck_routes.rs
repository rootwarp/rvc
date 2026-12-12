//! The image and compose health checks run the same probe of the same route.
//!
//! The `health` tests of each binary serve the real router and probe the route
//! of the image `HEALTHCHECK`.
//!
//! The rvc `HEALTHCHECK` ran `curl -f http://localhost:8080/healthz`. rvc does
//! not serve `/healthz`, so the probe got a 404 and the container was always
//! unhealthy. The probes now run the `health` subcommand of each binary, and
//! the runtime images do not install `curl`.
//!
//! The `ethswarm-bn` image has no `health` subcommand. Its probe runs the
//! BusyBox `wget` of the Alpine base against the health route of cl-api.

use rvc_architecture_tests::workspace_root;

struct Probe {
    stage: &'static str,
    binary: &'static str,
    url: &'static str,
    /// Source file of the `health` subcommand default, and its definition.
    default_source: &'static str,
    default_text: &'static str,
}

/// Grace time before a failed probe counts. Both binaries serve the probed
/// route only after the keystores are decrypted (rvc also connects to the
/// beacon node first), and that can take minutes.
const START_PERIOD: &str = "300s";

const PROBES: [Probe; 2] = [
    Probe {
        stage: "rvc",
        binary: "rvc",
        url: "http://127.0.0.1:8080/livez",
        default_source: "bin/rvc/src/commands/health.rs",
        default_text: "pub const DEFAULT_URL: &str = \"http://127.0.0.1:8080/livez\";",
    },
    Probe {
        stage: "rvc-signer",
        binary: "rvc-signer",
        url: "http://127.0.0.1:9101/metrics",
        default_source: "bin/rvc-signer/src/main.rs",
        default_text: "const DEFAULT_HEALTH_URL: &str = \"http://127.0.0.1:9101/metrics\";",
    },
];

const BN_STAGE: &str = "ethswarm-bn";

const RUNTIME_STAGES: [&str; 4] = ["rvc", "rvc-signer", "rvc-keygen", BN_STAGE];

/// The health route of cl-api on its default address. `syncing_status=200`
/// replaces the 206 of a node that syncs: BusyBox `wget` fails on a 206.
const BN_HEALTH_URL: &str = "http://127.0.0.1:5052/eth/v1/node/health?syncing_status=200";

fn read(rel: &str) -> String {
    let path = workspace_root().join(rel);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

/// Dockerfile instructions with `\` continuations joined, grouped by stage name.
fn dockerfile_stages(text: &str) -> Vec<(String, Vec<String>)> {
    let mut stages: Vec<(String, Vec<String>)> = Vec::new();
    let mut pending = String::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if pending.is_empty() && (trimmed.is_empty() || trimmed.starts_with('#')) {
            continue;
        }
        if let Some(head) = trimmed.strip_suffix('\\') {
            pending.push_str(head);
            pending.push(' ');
            continue;
        }
        pending.push_str(trimmed);
        let instruction = std::mem::take(&mut pending);
        let words: Vec<&str> = instruction.split_whitespace().collect();
        if words.first().is_some_and(|w| w.eq_ignore_ascii_case("FROM")) {
            let name = match words.as_slice() {
                [_, _, as_kw, name] if as_kw.eq_ignore_ascii_case("AS") => (*name).to_string(),
                _ => String::new(),
            };
            stages.push((name, Vec::new()));
        } else if let Some((_, instructions)) = stages.last_mut() {
            instructions.push(instruction);
        }
    }
    stages
}

fn stage<'a>(stages: &'a [(String, Vec<String>)], name: &str) -> &'a [String] {
    stages
        .iter()
        .find(|(stage, _)| stage == name)
        .map(|(_, instructions)| instructions.as_slice())
        .unwrap_or_else(|| panic!("Dockerfile has no stage `{name}`"))
}

fn exec_form(json: &str, context: &str) -> Vec<String> {
    serde_json::from_str(json.trim())
        .unwrap_or_else(|e| panic!("{context}: not an exec-form JSON array ({e}): {json}"))
}

/// The options and the exec-form command of the one HEALTHCHECK in a stage.
fn healthcheck(instructions: &[String], stage_name: &str) -> (Vec<String>, Vec<String>) {
    let checks: Vec<&String> =
        instructions.iter().filter(|i| i.starts_with("HEALTHCHECK ")).collect();
    assert_eq!(checks.len(), 1, "stage `{stage_name}` must have one HEALTHCHECK: {checks:?}");
    let (options, cmd) = checks[0]
        .split_once(" CMD ")
        .unwrap_or_else(|| panic!("stage `{stage_name}` HEALTHCHECK has no CMD: {}", checks[0]));
    let options = options.split_whitespace().skip(1).map(String::from).collect();
    (options, exec_form(cmd, stage_name))
}

fn healthcheck_argv(instructions: &[String], stage_name: &str) -> Vec<String> {
    healthcheck(instructions, stage_name).1
}

/// The value of `key:` inside one top-level service of `docker-compose.yml`.
fn compose_service_value(text: &str, service: &str, key: &str) -> String {
    let header = format!("  {service}:");
    let prefix = format!("{key}:");
    let mut in_service = false;
    for line in text.lines() {
        if line.starts_with("  ") && !line.starts_with("   ") && !line.trim().is_empty() {
            in_service = line.trim_end() == header;
            continue;
        }
        if in_service {
            if let Some(value) = line.trim().strip_prefix(&prefix) {
                return value.trim().to_string();
            }
        }
        if !line.starts_with(' ') && !line.trim().is_empty() && !line.starts_with('#') {
            in_service = false;
        }
    }
    panic!("docker-compose.yml service `{service}` has no `{key}`")
}

/// The `test:` array of one top-level service in `docker-compose.yml`.
fn compose_healthcheck_argv(text: &str, service: &str) -> Vec<String> {
    exec_form(&compose_service_value(text, service, "test"), service)
}

fn expected_argv(probe: &Probe) -> Vec<String> {
    [probe.binary, "health", "--url", probe.url].map(String::from).to_vec()
}

#[test]
fn test_image_healthchecks_run_the_health_subcommand() {
    let stages = dockerfile_stages(&read("Dockerfile"));
    for probe in &PROBES {
        assert_eq!(
            healthcheck_argv(stage(&stages, probe.stage), probe.stage),
            expected_argv(probe),
            "Dockerfile stage `{}` HEALTHCHECK",
            probe.stage
        );
        assert!(
            read(probe.default_source).contains(probe.default_text),
            "the `{} health` default must stay {}",
            probe.binary,
            probe.url
        );
    }
}

#[test]
fn test_compose_healthchecks_match_the_image_healthchecks() {
    let compose = read("docker-compose.yml");
    for probe in &PROBES {
        let mut expected = vec!["CMD".to_string()];
        expected.extend(expected_argv(probe));
        assert_eq!(
            compose_healthcheck_argv(&compose, probe.stage),
            expected,
            "docker-compose.yml service `{}` healthcheck",
            probe.stage
        );
    }
}

#[test]
fn test_healthchecks_give_a_slow_start_enough_grace() {
    let stages = dockerfile_stages(&read("Dockerfile"));
    let compose = read("docker-compose.yml");
    for probe in &PROBES {
        let (options, _) = healthcheck(stage(&stages, probe.stage), probe.stage);
        let expected = format!("--start-period={START_PERIOD}");
        assert!(
            options.contains(&expected),
            "Dockerfile stage `{}` HEALTHCHECK needs {expected}: {options:?}",
            probe.stage
        );
        assert_eq!(
            compose_service_value(&compose, probe.stage, "start_period"),
            START_PERIOD,
            "docker-compose.yml service `{}` start_period",
            probe.stage
        );
    }
}

#[test]
fn test_beacon_node_healthcheck_probes_the_cl_api_health_route() {
    let stages = dockerfile_stages(&read("Dockerfile"));
    let (options, argv) = healthcheck(stage(&stages, BN_STAGE), BN_STAGE);
    assert_eq!(
        argv,
        ["wget", "-q", "-Y", "off", "-T", "3", "-O", "/dev/null", BN_HEALTH_URL],
        "Dockerfile stage `{BN_STAGE}` HEALTHCHECK"
    );
    let expected = format!("--start-period={START_PERIOD}");
    assert!(options.contains(&expected), "{BN_STAGE} needs {expected}: {options:?}");

    let (address, path_and_query) =
        BN_HEALTH_URL.strip_prefix("http://").and_then(|rest| rest.split_once('/')).expect("URL");
    let (path, query) = path_and_query.split_once('?').expect("query");
    assert_eq!(query, "syncing_status=200");

    let routes = read("crates/bn/cl-api/src/routes/node.rs");
    assert!(
        routes.contains(&format!(".route(\"/{path}\", get(health))")),
        "cl-api must serve /{path}"
    );
    assert!(routes.contains("key == \"syncing_status\""), "cl-api must read syncing_status");

    let port = address.strip_prefix("127.0.0.1:").expect("loopback address");
    let default = format!("SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, {port}))");
    let server = read("crates/bn/cl-api/src/server.rs");
    let (_, definition) =
        server.split_once("pub const DEFAULT_HTTP_ADDR: SocketAddr =").expect("DEFAULT_HTTP_ADDR");
    assert!(
        definition.trim_start().starts_with(&default),
        "cl-api must listen on {address} by default"
    );
}

#[test]
fn test_runtime_images_do_not_install_curl() {
    let stages = dockerfile_stages(&read("Dockerfile"));
    for name in RUNTIME_STAGES {
        let hits: Vec<&String> = stage(&stages, name)
            .iter()
            .filter(|i| i.split_whitespace().any(|w| w == "curl" || w.starts_with("libcurl")))
            .collect();
        assert!(hits.is_empty(), "runtime stage `{name}` must not use curl: {hits:?}");
    }
}

#[test]
fn test_parsers_see_continuations_and_service_blocks() {
    let dockerfile = "FROM a AS one\nHEALTHCHECK --interval=1s \\\n    CMD [\"x\", \"health\"]\n\
                      FROM b AS two\nRUN apt-get install -y \\\n    curl \\\n    && true\n";
    let stages = dockerfile_stages(dockerfile);
    assert_eq!(healthcheck_argv(stage(&stages, "one"), "one"), ["x", "health"]);
    assert_eq!(healthcheck(stage(&stages, "one"), "one").0, ["--interval=1s"]);
    assert!(stage(&stages, "two")[0].split_whitespace().any(|w| w == "curl"));

    let compose = "services:\n  a:\n    healthcheck:\n      test: [\"CMD\", \"a\"]\n  \
                   b:\n    healthcheck:\n      test: [\"CMD\", \"b\"]\nvolumes:\n  c:\n";
    assert_eq!(compose_healthcheck_argv(compose, "a"), ["CMD", "a"]);
    assert_eq!(compose_healthcheck_argv(compose, "b"), ["CMD", "b"]);
}
