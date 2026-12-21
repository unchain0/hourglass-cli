use std::sync::Arc;

use chrono::Utc;

use crate::Result;
use crate::preferences::store::{PreferenceStore, UserPreference};

pub struct PreferenceManager {
    store: Arc<dyn PreferenceStore>,
}

impl PreferenceManager {
    pub fn new(store: Arc<dyn PreferenceStore>) -> Self {
        Self { store }
    }

    pub async fn get(&self, chat_id: i64) -> Result<Option<UserPreference>> {
        self.store.get(chat_id).await
    }

    pub async fn get_or_create(&self, chat_id: i64, username: &str) -> Result<UserPreference> {
        if let Some(pref) = self.store.get(chat_id).await? {
            return Ok(pref);
        }
        let now = Utc::now();
        let mut pref = UserPreference {
            chat_id,
            username: username.to_string(),
            enabled: true,
            created_at: now,
            updated_at: now,
            ..UserPreference::default()
        };
        pref.set_sections(&[]);
        self.store.save(&mut pref).await?;
        Ok(pref)
    }

    pub async fn update_sections(&self, chat_id: i64, sections: &[String]) -> Result<()> {
        let Some(mut pref) = self.store.get(chat_id).await? else {
            return Ok(());
        };
        pref.set_sections(sections);
        pref.updated_at = Utc::now();
        self.store.save(&mut pref).await
    }

    pub async fn toggle_enabled(&self, chat_id: i64, enabled: bool) -> Result<()> {
        let Some(mut pref) = self.store.get(chat_id).await? else {
            return Ok(());
        };
        pref.enabled = enabled;
        pref.updated_at = Utc::now();
        self.store.save(&mut pref).await
    }

    pub async fn list(&self) -> Result<Vec<UserPreference>> {
        self.store.list().await
    }

    pub async fn set_authorized(
        &self,
        chat_id: i64,
        username: &str,
        authorized: bool,
    ) -> Result<()> {
        let mut pref = self.get_or_create(chat_id, username).await?;
        pref.authorized = authorized;
        pref.updated_at = Utc::now();
        self.store.save(&mut pref).await
    }

    pub async fn is_authorized(&self, chat_id: i64) -> Result<bool> {
        Ok(self
            .store
            .get(chat_id)
            .await?
            .is_some_and(|pref| pref.authorized))
    }

    pub async fn record_discovered_chat(&self, chat_id: i64, username: &str) -> Result<()> {
        self.store.record_discovered_chat(chat_id, username).await
    }

    pub async fn get_language(&self, chat_id: i64) -> String {
        match self.store.get(chat_id).await {
            Ok(Some(pref)) if !pref.language.is_empty() => pref.language,
            _ => "en".into(),
        }
    }

    pub async fn update_language(&self, chat_id: i64, language: &str) -> Result<()> {
        let Some(mut pref) = self.store.get(chat_id).await? else {
            return Ok(());
        };
        pref.language = language.to_string();
        pref.updated_at = Utc::now();
        self.store.save(&mut pref).await
    }
}
