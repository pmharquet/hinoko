//! The hub's client of an OpenAI-compatible chat API: one `POST` to
//! `<base URL>/chat/completions`, with a system and a user message, read
//! back with a size limit.
//!
//! "OpenAI-compatible" servers differ. A provider that refuses the output
//! cap as `max_tokens` (OpenAI's reasoning models) gets it again as
//! `max_completion_tokens`, and one that refuses JSON mode gets the request
//! again without it: the answer is read leniently anyway (`json`). A
//! provider that counts no tokens has them estimated.

use std::time::Duration;

use serde_json::{Value, json};
use url::Url;

/// Connecting to the provider.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// The whole answer: a local model on a CPU writes slowly.
pub const ANSWER_TIMEOUT: Duration = Duration::from_secs(180);
/// Largest answer read, envelope included.
const MAX_ANSWER_BYTES: usize = 2 * 1024 * 1024;
/// Longest error of the provider kept.
const MAX_ERROR_CHARS: usize = 300;
/// Tokens a message costs besides its text (its role, separators).
const MESSAGE_TOKENS: u64 = 4;

/// Where the hub sends, and as what.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Provider {
    /// `<base URL>/chat/completions`.
    pub endpoint: Url,
    pub api_key: Option<String>,
    pub model: String,
}

impl Provider {
    /// The endpoint of a base URL (`https://api.openai.com/v1`), its query
    /// kept.
    pub fn endpoint(base_url: &str) -> Option<Url> {
        let mut url = Url::parse(base_url).ok()?;
        let path = format!("{}/chat/completions", url.path().trim_end_matches('/'));
        url.set_path(&path);
        Some(url)
    }
}

/// What to ask.
#[derive(Debug, Clone)]
pub struct Ask<'a> {
    pub system: &'a str,
    pub user: &'a str,
    /// Most tokens sent: a larger request is not sent.
    pub max_input_tokens: u32,
    /// Most tokens asked back.
    pub max_output_tokens: u32,
}

/// What the model answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    pub content: String,
    /// The model that answered, as the provider names it.
    pub model: Option<String>,
    pub input_tokens: u64,
    pub output_tokens: u64,
}

/// Why there is no answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Failure {
    /// The request is over the input cap: nothing was sent.
    TooLarge { estimated: u64, cap: u32 },
    /// No answer within `ANSWER_TIMEOUT`.
    Timeout,
    /// The provider could not be reached, or broke off.
    Unreachable(String),
    /// The provider answered with an error status.
    Refused { status: u16, message: String },
    /// The answer is not one of a chat API.
    Unreadable(String),
    /// The provider answered without text, a reasoning model's whole output
    /// cap spent thinking for one: its tokens still count.
    Empty {
        input_tokens: u64,
        output_tokens: u64,
    },
}

impl Failure {
    /// The tokens the provider spent on a call that failed, to count.
    pub fn spent(&self) -> Option<(u64, u64)> {
        match self {
            Self::Empty {
                input_tokens,
                output_tokens,
            } => Some((*input_tokens, *output_tokens)),
            _ => None,
        }
    }
}

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooLarge { estimated, cap } => write!(
                f,
                "the request needs about {estimated} tokens, over the cap of {cap}"
            ),
            Self::Timeout => write!(f, "no answer within {} s", ANSWER_TIMEOUT.as_secs()),
            Self::Unreachable(error) => write!(f, "cannot reach the provider: {error}"),
            Self::Refused { status, message } if message.is_empty() => {
                write!(f, "the provider answered {status}")
            }
            Self::Refused { status, message } => {
                write!(f, "the provider answered {status}: {message}")
            }
            Self::Unreadable(error) => write!(f, "unreadable answer: {error}"),
            Self::Empty { output_tokens, .. } => {
                write!(f, "no text in the answer after {output_tokens} tokens")
            }
        }
    }
}

/// Tokens `text` costs, estimated on the high side: a token per 4 ASCII
/// characters, one per other character (accented, CJK).
pub fn estimate_tokens(text: &str) -> u64 {
    let ascii = text.bytes().filter(u8::is_ascii).count() as u64;
    let other = text.chars().filter(|c| !c.is_ascii()).count() as u64;
    ascii.div_ceil(4) + other
}

/// How the request is written: what the provider took.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Dialect {
    /// The output cap's name: `max_tokens`, or `max_completion_tokens`.
    cap: &'static str,
    /// Ask for a JSON object (`response_format`).
    json_mode: bool,
}

impl Dialect {
    const FIRST: Self = Self {
        cap: "max_tokens",
        json_mode: true,
    };

    /// The dialect to try after the provider refused this one with `error`,
    /// when it names a parameter that can change.
    fn after(self, error: &str) -> Option<Self> {
        let error = error.to_ascii_lowercase();
        if self.cap == "max_tokens" && error.contains("max_completion_tokens") {
            return Some(Self {
                cap: "max_completion_tokens",
                ..self
            });
        }
        if self.json_mode && (error.contains("response_format") || error.contains("json_object")) {
            return Some(Self {
                json_mode: false,
                ..self
            });
        }
        None
    }
}

fn request_body(provider: &Provider, ask: &Ask<'_>, dialect: Dialect) -> Vec<u8> {
    let mut body = json!({
        "model": provider.model,
        "messages": [
            { "role": "system", "content": ask.system },
            { "role": "user", "content": ask.user },
        ],
        "temperature": 0.2,
        "stream": false,
    });
    body[dialect.cap] = json!(ask.max_output_tokens);
    if dialect.json_mode {
        body["response_format"] = json!({ "type": "json_object" });
    }
    body.to_string().into_bytes()
}

/// Asks the provider, within `ANSWER_TIMEOUT` for the whole exchange.
pub async fn complete(provider: &Provider, ask: &Ask<'_>) -> Result<Answer, Failure> {
    let estimated = estimate_tokens(ask.system) + estimate_tokens(ask.user) + 2 * MESSAGE_TOKENS;
    if estimated > u64::from(ask.max_input_tokens) {
        return Err(Failure::TooLarge {
            estimated,
            cap: ask.max_input_tokens,
        });
    }
    tokio::time::timeout(ANSWER_TIMEOUT, exchange(provider, ask, estimated))
        .await
        .unwrap_or(Err(Failure::Timeout))
}

async fn exchange(provider: &Provider, ask: &Ask<'_>, estimated: u64) -> Result<Answer, Failure> {
    let authorization = provider.api_key.as_ref().map(|key| format!("Bearer {key}"));
    let headers: Vec<(&str, &str)> = authorization
        .iter()
        .map(|value| ("Authorization", value.as_str()))
        .collect();
    let mut dialect = Dialect::FIRST;
    loop {
        let reply = crate::http::outbound::post_reading(
            &provider.endpoint,
            "application/json",
            &headers,
            request_body(provider, ask, dialect),
            MAX_ANSWER_BYTES,
            CONNECT_TIMEOUT,
        )
        .await
        .map_err(|err| Failure::Unreachable(hide_key(&format!("{err:#}"), provider)))?;
        if (200..300).contains(&reply.status) {
            return read_answer(&reply.body, estimated);
        }
        let message = hide_key(&error_message(&reply.body), provider);
        match dialect.after(&message) {
            Some(next) if matches!(reply.status, 400 | 422) => dialect = next,
            _ => {
                return Err(Failure::Refused {
                    status: reply.status,
                    message,
                });
            }
        }
    }
}

/// The answer's text and tokens; tokens the provider did not count are
/// estimated.
fn read_answer(body: &[u8], estimated: u64) -> Result<Answer, Failure> {
    let unreadable = |what: &str| Failure::Unreadable(what.to_owned());
    let value: Value = serde_json::from_slice(body).map_err(|_| unreadable("not JSON"))?;
    let message = &value["choices"][0]["message"];
    let content = match &message["content"] {
        Value::String(text) => text.clone(),
        // Parts of text, as some servers send.
        Value::Array(parts) => parts
            .iter()
            .filter_map(|part| part["text"].as_str())
            .collect::<Vec<_>>()
            .join(""),
        _ => String::new(),
    };
    let usage = &value["usage"];
    let input_tokens = usage["prompt_tokens"].as_u64().unwrap_or(estimated);
    let output_tokens = usage["completion_tokens"]
        .as_u64()
        .unwrap_or_else(|| estimate_tokens(&content));
    if content.trim().is_empty() {
        return Err(Failure::Empty {
            input_tokens,
            output_tokens,
        });
    }
    Ok(Answer {
        model: value["model"].as_str().map(str::to_owned),
        content,
        input_tokens,
        output_tokens,
    })
}

/// What an error answer says: OpenAI's `{"error": {"message"}}`, Ollama's
/// `{"error": "…"}`, a `message` or `detail`, else the start of the body.
fn error_message(body: &[u8]) -> String {
    let text = match serde_json::from_slice::<Value>(body) {
        Ok(value) => [
            &value["error"]["message"],
            &value["error"],
            &value["message"],
            &value["detail"],
        ]
        .into_iter()
        .find_map(Value::as_str)
        .map(str::to_owned)
        .unwrap_or_default(),
        Err(_) => String::from_utf8_lossy(body).into_owned(),
    };
    let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
    match text.char_indices().nth(MAX_ERROR_CHARS) {
        Some((end, _)) => format!("{}…", &text[..end]),
        None => text,
    }
}

/// `text` without the API key, should a provider or a proxy repeat it.
fn hide_key(text: &str, provider: &Provider) -> String {
    match provider.api_key.as_deref() {
        Some(key) if key.len() >= 4 => text.replace(key, "[key]"),
        _ => text.to_owned(),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::{Arc, Mutex};

    use axum::{Json, Router, http::HeaderMap, http::StatusCode, routing::post};

    use super::*;

    /// A request an OpenAI-compatible mock received.
    #[derive(Debug, Clone)]
    pub(crate) struct Received {
        pub path: String,
        pub authorization: Option<String>,
        pub body: Value,
    }

    /// A local OpenAI-compatible API: it answers each request with the next
    /// of `answers` (the last one again once they run out), and keeps what
    /// it received.
    pub(crate) struct MockProvider {
        pub base_url: String,
        pub received: Arc<Mutex<Vec<Received>>>,
    }

    impl MockProvider {
        pub(crate) async fn start(answers: Vec<(u16, Value)>) -> Self {
            let received: Arc<Mutex<Vec<Received>>> = Arc::default();
            let log = received.clone();
            let answers = Arc::new(answers);
            let app = Router::new().route(
                "/v1/chat/completions",
                post(
                    move |uri: axum::http::Uri, headers: HeaderMap, Json(body): Json<Value>| {
                        let (log, answers) = (log.clone(), answers.clone());
                        async move {
                            let mut log = log.lock().unwrap();
                            log.push(Received {
                                path: uri.path().to_owned(),
                                authorization: headers
                                    .get("authorization")
                                    .and_then(|v| v.to_str().ok())
                                    .map(str::to_owned),
                                body,
                            });
                            let (status, answer) = answers
                                .get(log.len() - 1)
                                .or(answers.last())
                                .cloned()
                                .unwrap();
                            (StatusCode::from_u16(status).unwrap(), Json(answer))
                        }
                    },
                ),
            );
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let base_url = format!("http://{}/v1", listener.local_addr().unwrap());
            tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
            Self { base_url, received }
        }

        pub(crate) fn received(&self) -> Vec<Received> {
            self.received.lock().unwrap().clone()
        }
    }

    /// A chat completion saying `content`, with its usage when given.
    pub(crate) fn completion(content: &str, usage: Option<(u64, u64)>) -> Value {
        let mut answer = json!({
            "id": "chatcmpl-1",
            "object": "chat.completion",
            "model": "mock-1",
            "choices": [{
                "index": 0,
                "message": { "role": "assistant", "content": content },
                "finish_reason": "stop",
            }],
        });
        if let Some((prompt, completion)) = usage {
            answer["usage"] = json!({
                "prompt_tokens": prompt,
                "completion_tokens": completion,
                "total_tokens": prompt + completion,
            });
        }
        answer
    }

    fn provider(base_url: &str, key: Option<&str>) -> Provider {
        Provider {
            endpoint: Provider::endpoint(base_url).unwrap(),
            api_key: key.map(str::to_owned),
            model: "mock-1".into(),
        }
    }

    const ASK: Ask<'static> = Ask {
        system: "Answer with a JSON object.",
        user: "Why?",
        max_input_tokens: 1000,
        max_output_tokens: 200,
    };

    #[test]
    fn builds_the_endpoint_from_the_base_url() {
        let endpoint = |base: &str| Provider::endpoint(base).unwrap().to_string();
        assert_eq!(
            endpoint("https://api.openai.com/v1"),
            "https://api.openai.com/v1/chat/completions"
        );
        assert_eq!(
            endpoint("http://10.0.0.2:11434/v1/"),
            "http://10.0.0.2:11434/v1/chat/completions"
        );
        assert_eq!(
            endpoint("https://llm.example.com/openai/v1?api-version=2025-01-01"),
            "https://llm.example.com/openai/v1/chat/completions?api-version=2025-01-01"
        );
        assert!(Provider::endpoint("not a url").is_none());
    }

    #[test]
    fn estimates_tokens_on_the_high_side() {
        assert_eq!(estimate_tokens(""), 0);
        assert_eq!(estimate_tokens("abcd"), 1);
        assert_eq!(estimate_tokens("abcde"), 2);
        assert_eq!(estimate_tokens("déjà"), 3);
        assert_eq!(estimate_tokens("ディスク"), 4);
    }

    #[tokio::test]
    async fn sends_one_chat_request_and_counts_its_tokens() {
        let mock =
            MockProvider::start(vec![(200, completion("{\"ok\":true}", Some((42, 7))))]).await;
        let answer = complete(&provider(&mock.base_url, Some("sk-test-1234")), &ASK)
            .await
            .unwrap();
        assert_eq!(answer.content, "{\"ok\":true}");
        assert_eq!(answer.model.as_deref(), Some("mock-1"));
        assert_eq!((answer.input_tokens, answer.output_tokens), (42, 7));
        let received = mock.received();
        assert_eq!(received.len(), 1);
        assert_eq!(received[0].path, "/v1/chat/completions");
        assert_eq!(
            received[0].authorization.as_deref(),
            Some("Bearer sk-test-1234")
        );
        let body = &received[0].body;
        assert_eq!(body["model"], "mock-1");
        assert_eq!(body["messages"][0]["role"], "system");
        assert_eq!(body["messages"][1]["content"], "Why?");
        assert_eq!(body["max_tokens"], 200);
        assert_eq!(body["response_format"]["type"], "json_object");
        assert_eq!(body["stream"], false);
    }

    #[tokio::test]
    async fn estimates_the_tokens_a_provider_does_not_count() {
        let mock = MockProvider::start(vec![(200, completion("{\"a\":1}", None))]).await;
        let answer = complete(&provider(&mock.base_url, None), &ASK)
            .await
            .unwrap();
        // The two messages and their overhead; the answer's 7 characters.
        assert_eq!(answer.input_tokens, 7 + 1 + 8);
        assert_eq!(answer.output_tokens, 2);
        assert_eq!(mock.received()[0].authorization, None);
    }

    #[tokio::test]
    async fn sends_nothing_over_the_input_cap() {
        let mock = MockProvider::start(vec![(200, completion("{}", None))]).await;
        let long = "word ".repeat(1000);
        let ask = Ask { user: &long, ..ASK };
        let err = complete(&provider(&mock.base_url, None), &ask)
            .await
            .unwrap_err();
        assert!(matches!(err, Failure::TooLarge { cap: 1000, .. }), "{err}");
        assert!(mock.received().is_empty());
    }

    #[tokio::test]
    async fn speaks_the_dialect_the_provider_takes() {
        let refusal = |message: &str| (400, json!({ "error": { "message": message } }));
        let mock = MockProvider::start(vec![
            refusal("Unsupported parameter: 'max_tokens'. Use 'max_completion_tokens' instead."),
            refusal("response_format is not supported by this model"),
            (200, completion("{}", Some((1, 1)))),
        ])
        .await;
        complete(&provider(&mock.base_url, None), &ASK)
            .await
            .unwrap();
        let bodies: Vec<Value> = mock.received().into_iter().map(|r| r.body).collect();
        assert_eq!(bodies.len(), 3);
        assert_eq!(bodies[1]["max_completion_tokens"], 200);
        assert!(bodies[1].get("max_tokens").is_none());
        assert!(bodies[1].get("response_format").is_some());
        assert!(bodies[2].get("response_format").is_none());
        assert_eq!(bodies[2]["max_completion_tokens"], 200);
    }

    #[tokio::test]
    async fn reports_a_refusal_without_the_key() {
        let mock = MockProvider::start(vec![(
            401,
            json!({ "error": { "message": "Incorrect API key provided: sk-secret-9876." } }),
        )])
        .await;
        let err = complete(&provider(&mock.base_url, Some("sk-secret-9876")), &ASK)
            .await
            .unwrap_err();
        assert_eq!(
            err,
            Failure::Refused {
                status: 401,
                message: "Incorrect API key provided: [key].".into()
            }
        );
        // Not retried: nothing in it can change.
        assert_eq!(mock.received().len(), 1);
        let ollama =
            MockProvider::start(vec![(404, json!({ "error": "model \"x\" not found" }))]).await;
        let err = complete(&provider(&ollama.base_url, None), &ASK)
            .await
            .unwrap_err();
        assert_eq!(
            err.to_string(),
            "the provider answered 404: model \"x\" not found"
        );
    }

    #[tokio::test]
    async fn refuses_an_answer_without_text_and_counts_its_tokens() {
        let mock = MockProvider::start(vec![
            (200, json!({ "choices": [] })),
            (200, completion("", Some((40, 200)))),
        ])
        .await;
        let ask = |mock: &MockProvider| {
            let provider = provider(&mock.base_url, None);
            async move { complete(&provider, &ASK).await.unwrap_err() }
        };
        // Estimated when the provider counts none.
        let err = ask(&mock).await;
        assert_eq!(err.spent(), Some((7 + 1 + 8, 0)));
        // A reasoning model that spent its output cap thinking.
        let err = ask(&mock).await;
        assert_eq!(err.spent(), Some((40, 200)));
        assert!(err.to_string().contains("200 tokens"), "{err}");
        // Not JSON, a proxy's page: nothing to count.
        let err = read_answer(b"<html>Bad Gateway</html>", 5).unwrap_err();
        assert_eq!(err, Failure::Unreadable("not JSON".into()));
        assert_eq!(err.spent(), None);
    }

    #[tokio::test]
    async fn reports_an_unreachable_provider() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}/v1", listener.local_addr().unwrap());
        drop(listener);
        let err = complete(&provider(&base, None), &ASK).await.unwrap_err();
        assert!(matches!(err, Failure::Unreachable(_)), "{err}");
    }

    #[test]
    fn reads_text_sent_in_parts() {
        let body = json!({
            "choices": [{ "message": { "content": [
                { "type": "text", "text": "{\"a\":" },
                { "type": "text", "text": "1}" },
            ] } }],
        });
        let answer = read_answer(body.to_string().as_bytes(), 5).unwrap();
        assert_eq!(answer.content, "{\"a\":1}");
        assert_eq!(answer.input_tokens, 5);
    }

    #[test]
    fn keeps_an_error_short() {
        let long = json!({ "detail": "x ".repeat(400) });
        let message = error_message(long.to_string().as_bytes());
        assert_eq!(message.chars().count(), MAX_ERROR_CHARS + 1);
        assert!(message.ends_with('…'));
        assert_eq!(
            error_message(b"<html>Bad Gateway</html>"),
            "<html>Bad Gateway</html>"
        );
    }
}
