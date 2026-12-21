//! Runs every generated command against a local mock server and compares the
//! request that goes on the wire with the request the site's TS client builds.
//!
//! The mock answers any request with `200 {}`, so nothing here touches the
//! Hourglass site: the base URL is a loopback port chosen by the test.

#![expect(
    clippy::expect_used,
    clippy::panic,
    reason = "integration tests fail fast on unexpected mock responses"
)]

use hourglass::{api, client::Client, conform};
use wiremock::{Mock, MockServer, ResponseTemplate, matchers::any};

async fn mock() -> (MockServer, Client) {
    let server = MockServer::start().await;
    Mock::given(any())
        .respond_with(ResponseTemplate::new(200).set_body_string("{}"))
        .mount(&server)
        .await;
    let client = Client::new(&server.uri()).expect("client");
    (server, client)
}

fn case(id: &str) -> (conform::Case, usize) {
    let cases = conform::cases().expect("cases");
    let index = cases
        .iter()
        .position(|case| case.id == id)
        .unwrap_or_else(|| panic!("{id} not in the catalog"));
    (cases[index].clone(), index)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_command_sends_exactly_the_contract_request() {
    let (server, client) = mock().await;
    let cases = conform::cases().expect("cases");
    assert_eq!(cases.len(), 343);

    for (index, case) in cases.iter().enumerate() {
        let spec =
            api::by_id(&case.id).unwrap_or_else(|| panic!("no command generated for {}", case.id));
        client
            .execute(spec, &conform::call(spec, index), true)
            .await
            .unwrap_or_else(|err| panic!("{} {}: {err}", case.method, case.path));
    }

    let requests = server.received_requests().await.expect("requests");
    assert_eq!(requests.len(), cases.len());
    for (index, (case, request)) in cases.iter().zip(&requests).enumerate() {
        let expected = conform::expected(case, index).expect("expectation");
        let observed =
            conform::from_wire(request.method.as_str(), request.url.as_str(), &request.body)
                .expect("wire request");
        assert_eq!(
            conform::compare(&expected, &observed),
            None,
            "{} {} {}",
            case.id,
            case.method,
            case.path
        );
    }
}

#[tokio::test]
async fn one_character_path_mutation_is_caught_on_the_wire() {
    let (server, client) = mock().await;
    let (case, index) = case("hg-017");
    let spec = api::by_id(&case.id).expect("spec");

    client
        .execute(spec, &conform::call(spec, index), true)
        .await
        .expect("honest request");
    let honest = server.received_requests().await.expect("requests");
    let honest = conform::from_wire(
        honest[0].method.as_str(),
        honest[0].url.as_str(),
        &honest[0].body,
    )
    .expect("wire");
    assert_eq!(
        conform::compare(&conform::expected(&case, index).expect("expected"), &honest),
        None
    );

    let mut mutated = *spec;
    mutated.path = "/api/v0.2/auth/webauthn/passkeyz";
    client
        .execute(&mutated, &conform::call(&mutated, index), true)
        .await
        .expect("mutated request");

    let captured = server.received_requests().await.expect("requests");
    let captured = conform::from_wire(
        captured[1].method.as_str(),
        captured[1].url.as_str(),
        &captured[1].body,
    )
    .expect("wire");
    let reason = conform::compare(
        &conform::expected(&case, index).expect("expected"),
        &captured,
    )
    .expect("a one-character path mutation must be caught");
    assert!(reason.contains("path"), "{reason}");
    assert!(reason.contains("passkeys"), "{reason}");
    assert!(reason.contains("passkeyz"), "{reason}");
}
