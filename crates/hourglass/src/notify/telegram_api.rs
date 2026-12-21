use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{Error, Result};

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct TelegramUser {
    #[serde(default)]
    pub id: i64,
    #[serde(default)]
    pub username: String,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct TelegramChat {
    #[serde(default)]
    pub id: i64,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct TelegramMessage {
    #[serde(default)]
    pub message_id: i64,
    #[serde(default)]
    pub from: Option<TelegramUser>,
    #[serde(default)]
    pub chat: TelegramChat,
    #[serde(default)]
    pub text: String,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct TelegramCallbackQuery {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub from: TelegramUser,
    #[serde(default)]
    pub data: String,
    #[serde(default)]
    pub message: Option<TelegramMessage>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct TelegramUpdate {
    #[serde(default)]
    pub update_id: i64,
    #[serde(default)]
    pub message: Option<TelegramMessage>,
    #[serde(default)]
    pub callback_query: Option<TelegramCallbackQuery>,
}

#[async_trait]
pub trait TelegramApi: Send + Sync {
    async fn send_message(
        &self,
        chat_id: i64,
        text: &str,
        parse_mode: Option<&str>,
        reply_markup: Option<Value>,
    ) -> Result<TelegramMessage>;
    async fn edit_message_text(
        &self,
        chat_id: i64,
        message_id: i64,
        text: &str,
        parse_mode: Option<&str>,
    ) -> Result<()>;
    async fn edit_message_reply_markup(
        &self,
        chat_id: i64,
        message_id: i64,
        reply_markup: Value,
    ) -> Result<()>;
    async fn answer_callback_query(
        &self,
        callback_query_id: &str,
        text: Option<&str>,
        show_alert: bool,
    ) -> Result<()>;
    async fn delete_message(&self, chat_id: i64, message_id: i64) -> Result<()>;
    async fn set_my_commands(
        &self,
        commands: &[(String, String)],
        language_code: Option<&str>,
        chat_id: Option<i64>,
    ) -> Result<()>;
    async fn get_updates(
        &self,
        offset: Option<i64>,
        timeout_seconds: u32,
    ) -> Result<Vec<TelegramUpdate>>;
}

/// Telegram Bot API client over HTTPS.
pub struct HttpTelegramApi {
    token: String,
    base_url: String,
    client: reqwest::Client,
}

impl HttpTelegramApi {
    pub fn new(token: &str) -> Result<Self> {
        if token.is_empty() {
            return Err(Error::Message("telegram bot token is required".into()));
        }
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(45))
            .build()?;
        Ok(Self {
            token: token.to_string(),
            base_url: "https://api.telegram.org".into(),
            client,
        })
    }

    pub fn with_server_url(token: &str, server_url: &str) -> Result<Self> {
        let mut api = Self::new(token)?;
        api.base_url = server_url.trim_end_matches('/').to_string();
        Ok(api)
    }

    async fn call(&self, method: &str, payload: Value) -> Result<Value> {
        let url = format!("{}/bot{}/{method}", self.base_url, self.token);
        let response = self
            .client
            .post(&url)
            .json(&payload)
            .send()
            .await
            .map_err(|err| Error::Message(format!("telegram {method}: {err}")))?;
        let status = response.status();
        let body: Value = response
            .json()
            .await
            .map_err(|err| Error::Message(format!("telegram {method}: {err}")))?;
        if body.get("ok").and_then(Value::as_bool) != Some(true) {
            let description = body
                .get("description")
                .and_then(Value::as_str)
                .unwrap_or("request failed");
            return Err(Error::Message(format!(
                "telegram {method} failed ({status}): {description}"
            )));
        }
        Ok(body.get("result").cloned().unwrap_or(Value::Null))
    }
}

#[async_trait]
impl TelegramApi for HttpTelegramApi {
    async fn send_message(
        &self,
        chat_id: i64,
        text: &str,
        parse_mode: Option<&str>,
        reply_markup: Option<Value>,
    ) -> Result<TelegramMessage> {
        let mut payload = json!({
            "chat_id": chat_id,
            "text": text,
        });
        if let Some(parse_mode) = parse_mode {
            payload["parse_mode"] = Value::String(parse_mode.to_string());
        }
        if let Some(reply_markup) = reply_markup {
            payload["reply_markup"] = reply_markup;
        }
        let result = self.call("sendMessage", payload).await?;
        Ok(serde_json::from_value(result).unwrap_or_default())
    }

    async fn edit_message_text(
        &self,
        chat_id: i64,
        message_id: i64,
        text: &str,
        parse_mode: Option<&str>,
    ) -> Result<()> {
        let mut payload = json!({
            "chat_id": chat_id,
            "message_id": message_id,
            "text": text,
        });
        if let Some(parse_mode) = parse_mode {
            payload["parse_mode"] = Value::String(parse_mode.to_string());
        }
        self.call("editMessageText", payload).await?;
        Ok(())
    }

    async fn edit_message_reply_markup(
        &self,
        chat_id: i64,
        message_id: i64,
        reply_markup: Value,
    ) -> Result<()> {
        self.call(
            "editMessageReplyMarkup",
            json!({
                "chat_id": chat_id,
                "message_id": message_id,
                "reply_markup": reply_markup,
            }),
        )
        .await?;
        Ok(())
    }

    async fn answer_callback_query(
        &self,
        callback_query_id: &str,
        text: Option<&str>,
        show_alert: bool,
    ) -> Result<()> {
        let mut payload = json!({
            "callback_query_id": callback_query_id,
            "show_alert": show_alert,
        });
        if let Some(text) = text {
            payload["text"] = Value::String(text.to_string());
        }
        self.call("answerCallbackQuery", payload).await?;
        Ok(())
    }

    async fn delete_message(&self, chat_id: i64, message_id: i64) -> Result<()> {
        self.call(
            "deleteMessage",
            json!({"chat_id": chat_id, "message_id": message_id}),
        )
        .await?;
        Ok(())
    }

    async fn set_my_commands(
        &self,
        commands: &[(String, String)],
        language_code: Option<&str>,
        chat_id: Option<i64>,
    ) -> Result<()> {
        let commands: Vec<Value> = commands
            .iter()
            .map(|(command, description)| json!({"command": command, "description": description}))
            .collect();
        let mut payload = json!({"commands": commands});
        if let Some(language_code) = language_code {
            payload["language_code"] = Value::String(language_code.to_string());
        }
        if let Some(chat_id) = chat_id {
            payload["scope"] = json!({"type": "chat", "chat_id": chat_id});
        }
        self.call("setMyCommands", payload).await?;
        Ok(())
    }

    async fn get_updates(
        &self,
        offset: Option<i64>,
        timeout_seconds: u32,
    ) -> Result<Vec<TelegramUpdate>> {
        let mut payload = json!({"timeout": timeout_seconds});
        if let Some(offset) = offset {
            payload["offset"] = json!(offset);
        }
        let result = self.call("getUpdates", payload).await?;
        Ok(serde_json::from_value(result).unwrap_or_default())
    }
}
