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
        let raw = serde_json::to_vec(&slot)
            .map_err(|err| Error::Message(format!("failed to encode slot: {err}")))?;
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
