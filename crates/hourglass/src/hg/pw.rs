use reqwest::Method;

use crate::hg::client::Client;
use crate::models::{PWLocation, PWSlot, PWSlotDraft};
use crate::{Error, Result};

#[expect(
    clippy::multiple_inherent_impl,
    reason = "public witnessing client methods live in their own domain module"
)]
impl Client {
    /// Lists the public witnessing locations, including disabled ones.
    pub async fn get_pw_locations(&self) -> Result<Vec<PWLocation>> {
        self.get_json(&format!(
            "{}/scheduling/pw/locations?disabled=true",
            self.base_url()
        ))
        .await
    }

    /// Lists public witnessing slots between two ISO dates.
    pub async fn get_pw_schedule(&self, start: &str, end: &str) -> Result<Vec<PWSlot>> {
        self.get_json(&format!(
            "{}/scheduling/pw/schedule/{start}_{end}",
            self.base_url()
        ))
        .await
    }

    /// Writes one slot for a location; ID 0 creates a new slot.
    pub async fn upsert_pw_slot(&self, slot: PWSlotDraft) -> Result<PWSlot> {
        let raw = serde_json::to_vec(&slot).unwrap_or_default();
        let response = self
            .do_authenticated(
                Method::PUT,
                &format!(
                    "{}/scheduling/pw/schedule?locID={}",
                    self.base_url(),
                    slot.location_id
                ),
                Some(&raw),
            )
            .await?;
        let status = response.status();
        if status.as_u16() != 200 && status.as_u16() != 201 {
            let body = response.bytes().await.unwrap_or_default();
            let detail = String::from_utf8_lossy(&body[..body.len().min(200)]);
            return Err(Error::Message(format!(
                "unexpected status code: {}: {detail}",
                status.as_u16()
            )));
        }
        response
            .json::<PWSlot>()
            .await
            .map_err(|err| Error::Message(format!("failed to decode response: {err}")))
    }

    /// Removes one public witnessing slot by id.
    pub async fn delete_pw_slot(&self, id: i64) -> Result<()> {
        let response = self
            .do_authenticated(
                Method::DELETE,
                &format!("{}/scheduling/pw/schedule/{id}", self.base_url()),
                None,
            )
            .await?;
        let status = response.status();
        if status.as_u16() != 200 && status.as_u16() != 204 {
            let body = response.bytes().await.unwrap_or_default();
            let detail = String::from_utf8_lossy(&body[..body.len().min(120)]);
            return Err(Error::Message(format!(
                "unexpected status code: {}: {detail}",
                status.as_u16()
            )));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use wiremock::matchers::{method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;
    use crate::hg::blocklist::BlocklistPolicy;

    fn cart_client(server: &MockServer) -> Client {
        let mut client = Client::with_base(&server.uri()).expect("client");
        client.set_blocklist(BlocklistPolicy {
            allow_cart: true,
            ..BlocklistPolicy::default()
        });
        client
    }

    fn slot_json(id: i64, location_id: i64) -> serde_json::Value {
        serde_json::json!({
            "id": id,
            "location_id": location_id,
            "datetime": "2026-03-01T09:00:00Z",
            "duration": "1h",
            "assignee_id": 7,
            "notes": "note",
            "status": "ok"
        })
    }

    fn draft(location_id: i64) -> PWSlotDraft {
        PWSlotDraft {
            id: 0,
            location_id,
            datetime: "2026-03-01T09:00:00Z".into(),
            duration: "1h".into(),
            assignee_id: Some(7),
            notes: "note".into(),
        }
    }

    #[tokio::test]
    async fn lists_locations_and_schedule() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v0.2/scheduling/pw/locations"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
                {"id": 1, "name": "Square", "disabled": true, "notes": "n"}
            ])))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(
                "/api/v0.2/scheduling/pw/schedule/2026-03-01_2026-03-07",
            ))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!([slot_json(2, 1)])),
            )
            .mount(&server)
            .await;
        let client = cart_client(&server);
        let locations = client.get_pw_locations().await.expect("locations");
        assert_eq!(locations.len(), 1);
        assert!(locations[0].disabled);
        let slots = client
            .get_pw_schedule("2026-03-01", "2026-03-07")
            .await
            .expect("schedule");
        assert_eq!(slots.len(), 1);
        assert_eq!(slots[0].id, 2);
    }

    #[tokio::test]
    async fn upserts_with_created_and_ok_statuses() {
        let server = MockServer::start().await;
        Mock::given(method("PUT"))
            .and(path("/api/v0.2/scheduling/pw/schedule"))
            .and(query_param("locID", "3"))
            .respond_with(ResponseTemplate::new(200).set_body_json(slot_json(5, 3)))
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/api/v0.2/scheduling/pw/schedule"))
            .and(query_param("locID", "4"))
            .respond_with(ResponseTemplate::new(201).set_body_json(slot_json(6, 4)))
            .mount(&server)
            .await;
        let client = cart_client(&server);
        let ok = client.upsert_pw_slot(draft(3)).await.expect("ok");
        assert_eq!(ok.id, 5);
        let created = client.upsert_pw_slot(draft(4)).await.expect("created");
        assert_eq!(created.id, 6);
    }

    #[tokio::test]
    async fn upsert_reports_status_and_decode_errors() {
        let server = MockServer::start().await;
        Mock::given(method("PUT"))
            .and(path("/api/v0.2/scheduling/pw/schedule"))
            .and(query_param("locID", "7"))
            .respond_with(ResponseTemplate::new(500).set_body_string("x".repeat(300)))
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/api/v0.2/scheduling/pw/schedule"))
            .and(query_param("locID", "8"))
            .respond_with(ResponseTemplate::new(200).set_body_string("not-json"))
            .mount(&server)
            .await;
        let client = cart_client(&server);
        let err = client.upsert_pw_slot(draft(7)).await.expect_err("status");
        assert!(err.to_string().contains("500"), "{err}");
        let err = client.upsert_pw_slot(draft(8)).await.expect_err("decode");
        assert!(err.to_string().contains("failed to decode"), "{err}");
    }

    #[tokio::test]
    async fn upsert_propagates_blocked_requests() {
        let server = MockServer::start().await;
        let client = Client::with_base(&server.uri()).expect("client");
        let err = client.upsert_pw_slot(draft(1)).await.expect_err("blocked");
        assert!(err.to_string().contains("blocked"), "{err}");
    }

    #[tokio::test]
    async fn deletes_with_ok_and_no_content_statuses() {
        let server = MockServer::start().await;
        Mock::given(method("DELETE"))
            .and(path("/api/v0.2/scheduling/pw/schedule/1"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;
        Mock::given(method("DELETE"))
            .and(path("/api/v0.2/scheduling/pw/schedule/2"))
            .respond_with(ResponseTemplate::new(204))
            .mount(&server)
            .await;
        let client = cart_client(&server);
        client.delete_pw_slot(1).await.expect("200");
        client.delete_pw_slot(2).await.expect("204");
    }

    #[tokio::test]
    async fn delete_reports_status_errors_and_blocked_requests() {
        let server = MockServer::start().await;
        Mock::given(method("DELETE"))
            .and(path("/api/v0.2/scheduling/pw/schedule/9"))
            .respond_with(ResponseTemplate::new(500).set_body_string("y".repeat(200)))
            .mount(&server)
            .await;
        let client = cart_client(&server);
        let err = client.delete_pw_slot(9).await.expect_err("status");
        assert!(err.to_string().contains("500"), "{err}");
        let blocked = Client::with_base(&server.uri()).expect("client");
        let err = blocked.delete_pw_slot(9).await.expect_err("blocked");
        assert!(err.to_string().contains("blocked"), "{err}");
    }
}
