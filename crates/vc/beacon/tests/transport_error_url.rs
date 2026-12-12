//! #1209: reqwest adds the request URL to the text of a transport error. That
//! URL has the path of the configured endpoint and the query of the request.
//! No log field, no span field and no returned `BeaconError` may contain the
//! userinfo, the path, the query or the fragment of that URL (#1045).

use std::fmt::Debug;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use beacon::{BeaconClient, BeaconClientConfig, BeaconError, BeaconMetrics};
use common_metrics::Registry;
use eth_types::ForkName;
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing_subscriber::layer::{Context, Layer, SubscriberExt};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

const PATH_MARKER: &str = "path-marker-1209";
const QUERY_MARKER: &str = "query-marker-1209";
const USER_MARKER: &str = "user-marker-1209";
const FRAGMENT_MARKER: &str = "fragment-marker-1045";
const VALIDATORS_QUERY: &str = "id=0x";
const AGGREGATE_QUERY: &str = "attestation_data_root=";

type Fields = Vec<(String, String)>;

#[derive(Default)]
struct Recorded {
    events: Vec<Fields>,
    spans: Vec<Fields>,
}

/// Keeps the fields of each event and each span.
struct Recorder(Arc<Mutex<Recorded>>);

fn fields_of(record: impl FnOnce(&mut dyn Visit)) -> Fields {
    let mut fields = Vec::new();
    let mut visit = |field: &Field, value: &dyn Debug| {
        fields.push((field.name().to_string(), format!("{value:?}")));
    };
    record(&mut visit);
    fields
}

impl<S: tracing::Subscriber> Layer<S> for Recorder {
    fn on_new_span(&self, attrs: &Attributes<'_>, _id: &Id, _ctx: Context<'_, S>) {
        let fields = fields_of(|visit| attrs.record(visit));
        self.0.lock().expect("The lock must not be poisoned.").spans.push(fields);
    }

    fn on_record(&self, _id: &Id, values: &Record<'_>, _ctx: Context<'_, S>) {
        let fields = fields_of(|visit| values.record(visit));
        self.0.lock().expect("The lock must not be poisoned.").spans.push(fields);
    }

    fn on_event(&self, event: &tracing::Event<'_>, _ctx: Context<'_, S>) {
        let fields = fields_of(|visit| event.record(visit));
        self.0.lock().expect("The lock must not be poisoned.").events.push(fields);
    }
}

/// Answers each request with a redirect to the same URL. reqwest stops after
/// 10 redirects with a redirect error. That error is not a connect, request or
/// timeout error, so the client returns it at once.
struct RedirectLoop;

impl Respond for RedirectLoop {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let url = &request.url;
        let location = format!("{}?{}", url.path(), url.query().unwrap_or_default());
        ResponseTemplate::new(302).insert_header("Location", location)
    }
}

fn client(endpoint: String) -> BeaconClient {
    let config = BeaconClientConfig::new(endpoint)
        .with_max_retries(1)
        .with_initial_backoff(Duration::from_millis(1));
    new_client(config).expect("The client must start.")
}

fn new_client(config: BeaconClientConfig) -> Result<BeaconClient, BeaconError> {
    let metrics = BeaconMetrics::register(&Registry::new()).expect("new registry");
    BeaconClient::new(config, metrics)
}

/// A refused port, and a node that answers with a redirect loop. The
/// endpoints have no query: `resolve_url` replaces the query of the endpoint
/// with the query of the request, so `QUERY_MARKER` goes in the request query.
async fn endpoints() -> (String, String, MockServer) {
    let server = MockServer::start().await;
    Mock::given(wiremock::matchers::any()).respond_with(RedirectLoop).mount(&server).await;
    let address = server.address();
    let refused = format!("http://user:{USER_MARKER}@127.0.0.1:9/{PATH_MARKER}/");
    let redirect = format!("http://user:{USER_MARKER}@{address}/{PATH_MARKER}/");
    (refused, redirect, server)
}

fn has_message(recorded: &Recorded, message: &str) -> bool {
    recorded
        .events
        .iter()
        .any(|fields| fields.iter().any(|(name, value)| name == "message" && value == message))
}

/// No error text, no log field and no span field contains a marker or the
/// request query.
fn assert_no_url(case: &str, recorded: &Recorded, err: &BeaconError, request_query: &str) {
    let all = [PATH_MARKER, QUERY_MARKER, USER_MARKER, request_query];
    let text = format!("{err} {err:?}");
    for marker in all {
        assert!(!text.contains(marker), "{case}: the error contains {marker}: {text}");
    }
    for fields in recorded.events.iter().chain(&recorded.spans) {
        for (name, value) in fields {
            for marker in all {
                assert!(
                    !value.contains(marker),
                    "{case}: the field {name} contains {marker}: {fields:?}"
                );
            }
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn get_validators_transport_errors_have_no_request_url() {
    let (refused, redirect, _server) = endpoints().await;
    let pubkeys = vec![format!("0x{}", "aa".repeat(48)), format!("0x{QUERY_MARKER}")];

    for (case, endpoint) in [("refused", refused), ("redirect", redirect)] {
        let recorded = Arc::new(Mutex::new(Recorded::default()));
        let layer = Recorder(Arc::clone(&recorded));
        let _log = tracing::subscriber::set_default(tracing_subscriber::registry().with(layer));

        let result = client(endpoint).get_validators(&pubkeys).await;

        let err = result.expect_err("The call must fail.");
        let class =
            if case == "refused" { "error sending request" } else { "error following redirect" };
        assert!(matches!(&err, BeaconError::HttpError(text) if text == class), "{case}: {err:?}");
        let recorded = recorded.lock().expect("The lock must not be poisoned.");
        if case == "refused" {
            assert!(has_message(&recorded, "Connection error, will retry"), "{case}: no WARN");
            assert!(
                has_message(&recorded, "Request failed after all retries exhausted"),
                "{case}: no ERROR"
            );
        }
        assert_no_url(case, &recorded, &err, VALIDATORS_QUERY);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn aggregate_attestation_v2_transport_errors_have_no_request_url() {
    let (refused, redirect, _server) = endpoints().await;
    let root = format!("0x{QUERY_MARKER}");

    for (case, endpoint) in [("refused", refused), ("redirect", redirect)] {
        let recorded = Arc::new(Mutex::new(Recorded::default()));
        let layer = Recorder(Arc::clone(&recorded));
        let _log = tracing::subscriber::set_default(tracing_subscriber::registry().with(layer));

        let result =
            client(endpoint).get_aggregate_attestation(1, &root, Some(0), ForkName::Electra).await;

        let err = result.expect_err("The call must fail.");
        let class =
            if case == "refused" { "error sending request" } else { "error following redirect" };
        assert!(matches!(&err, BeaconError::HttpError(text) if text == class), "{case}: {err:?}");
        let recorded = recorded.lock().expect("The lock must not be poisoned.");
        if case == "refused" {
            assert!(
                has_message(&recorded, "Aggregate attestation v2 connect failed, will retry"),
                "{case}: no WARN"
            );
        }
        assert_no_url(case, &recorded, &err, AGGREGATE_QUERY);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn transport_error_text_keeps_only_the_error_class() {
    let url = format!("http://127.0.0.1:9/{PATH_MARKER}?{QUERY_MARKER}");
    let err = reqwest::get(url).await.expect_err("The port must refuse the connection.");
    assert!(err.to_string().contains(PATH_MARKER), "reqwest must add the URL: {err}");

    assert_eq!(beacon::transport_error_text(err), "error sending request");
}

/// #1045: an endpoint with a secret in each part. The call retries and then
/// fails. No event and no span shows a secret, and the host stays visible.
#[tokio::test(flavor = "current_thread")]
async fn failed_retries_show_no_secret_part_of_the_endpoint() {
    let server = MockServer::start().await;
    let unavailable = ResponseTemplate::new(503);
    let slow = ResponseTemplate::new(200).set_delay(Duration::from_secs(30));

    for (case, answer) in [("503", unavailable), ("timeout", slow)] {
        server.reset().await;
        Mock::given(wiremock::matchers::any()).respond_with(answer).mount(&server).await;
        let address = server.address();
        let endpoint = format!(
            "http://user:{USER_MARKER}@{address}/{PATH_MARKER}/?token={QUERY_MARKER}#{FRAGMENT_MARKER}"
        );
        let config = BeaconClientConfig::new(endpoint)
            .with_timeout(Duration::from_millis(200))
            .with_max_retries(1)
            .with_initial_backoff(Duration::from_millis(1));
        let client = new_client(config).expect("The client must start.");
        let recorded = Arc::new(Mutex::new(Recorded::default()));
        let layer = Recorder(Arc::clone(&recorded));
        let _log = tracing::subscriber::set_default(tracing_subscriber::registry().with(layer));

        let err = client.get_node_syncing().await.expect_err("The call must fail.");

        let requests = server.received_requests().await.expect("The server must record.");
        assert_eq!(requests.len(), 2, "{case}: the client must retry one time");
        assert!(
            requests.iter().all(|request| request.url.path().contains(PATH_MARKER)),
            "{case}: the request must keep the endpoint path"
        );
        let recorded = recorded.lock().expect("The lock must not be poisoned.");
        assert!(has_message(&recorded, "Retrying HTTP request"), "{case}: no DEBUG");
        assert!(
            has_message(&recorded, "Request failed after all retries exhausted"),
            "{case}: no ERROR"
        );
        let shown = format!("http://{address}/");
        for (fields, name) in [
            (&recorded.spans, "http.url"),
            (&recorded.events, "bn_url"),
            (&recorded.events, "endpoint"),
        ] {
            assert!(
                fields.iter().flatten().any(|(key, value)| key == name && *value == shown),
                "{case}: {name} must show {shown}"
            );
        }
        assert_no_url(case, &recorded, &err, FRAGMENT_MARKER);
    }
}

/// An endpoint that does not parse can hold a password. The client does not
/// quote it in the error, at construction or at the first request.
#[tokio::test]
async fn an_invalid_endpoint_error_does_not_quote_the_endpoint() {
    let no_scheme = format!("bn.example/{PATH_MARKER}?{QUERY_MARKER}");
    let built = new_client(BeaconClientConfig::new(no_scheme));
    let at_construction = built.err().expect("The scheme must be refused.");
    let unparsable = client(format!("http://user:{USER_MARKER}@[::1/{PATH_MARKER}"));
    let at_request = unparsable.get_node_syncing().await.expect_err("The URL must be refused.");

    for err in [at_construction, at_request] {
        assert!(matches!(err, BeaconError::InvalidUrl(_)), "{err:?}");
        assert_no_url("invalid", &Recorded::default(), &err, FRAGMENT_MARKER);
    }
}
