//! One connection over an in-memory stream: what it serves, each limit, and
//! the goodbye.

#![forbid(unsafe_code)]

use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::Request;
use axum::response::Response;
use axum::routing::{get, post};
use tabellarius_content::SentWithin;
use tabellarius_http::{ConnectionError, ConnectionLimits, serve_connection};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};
use tokio_util::sync::CancellationToken;

/// Longer than anything here takes: a test that reaches it is stuck.
const STUCK: Duration = Duration::from_secs(20);
const LONG: Duration = Duration::from_secs(60);
const SHORT: Duration = Duration::from_millis(200);

const LIMITS: ConnectionLimits = ConnectionLimits {
    header_bytes: 8 * 1024,
    headers: 16,
    body_bytes: 1024,
    header_timeout: LONG,
    request_timeout: LONG,
    write_stall: LONG,
};

/// Reads the body frame by frame, past every extractor.
async fn stream_length(request: Request) -> Result<String, String> {
    let body = axum::body::to_bytes(request.into_body(), usize::MAX).await;
    body.map(|bytes| bytes.len().to_string())
        .map_err(|error| error.to_string())
}

fn router() -> Router {
    Router::new()
        .route("/", get(|| async { "hello" }))
        .route("/length", post(stream_length))
        .route(
            "/slow",
            get(|| async {
                sleep(SHORT).await;
                "done"
            }),
        )
        .route("/large", get(|| async { Body::from(vec![b'x'; 1 << 20]) }))
        .route("/timed", get(|| async { timed(vec![b'x'; 1 << 20]) }))
        .route("/timed-short", get(|| async { timed(b"short".to_vec()) }))
}

/// An answer that has [`SHORT`] to be read.
fn timed(body: Vec<u8>) -> Response {
    let mut response = Response::new(Body::from(body));
    response.extensions_mut().insert(SentWithin(SHORT));
    response
}

struct Connection {
    client: DuplexStream,
    served: JoinHandle<Result<(), ConnectionError>>,
    goodbye: CancellationToken,
}

impl Connection {
    fn open(limits: ConnectionLimits) -> Self {
        let (client, server) = duplex(16 * 1024);
        let goodbye = CancellationToken::new();
        let served = tokio::spawn(serve_connection(server, router(), limits, goodbye.clone()));
        Self {
            client,
            served,
            goodbye,
        }
    }

    async fn send(&mut self, request: &str) {
        self.client
            .write_all(request.as_bytes())
            .await
            .expect("sent");
    }

    /// Everything until the server closes.
    async fn rest(&mut self) -> String {
        let mut received = Vec::new();
        let read = timeout(STUCK, self.client.read_to_end(&mut received)).await;
        read.expect("the server closes").expect("read");
        String::from_utf8(received).expect("text")
    }

    async fn ended(self) -> Result<(), ConnectionError> {
        timeout(STUCK, self.served)
            .await
            .expect("the connection ends")
            .expect("no panic")
    }
}

#[tokio::test]
async fn requests_are_served_one_after_the_other() {
    let mut connection = Connection::open(LIMITS);
    connection
        .send("GET / HTTP/1.1\r\nHost: a\r\n\r\nGET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")
        .await;
    let received = connection.rest().await;
    assert_eq!(received.matches("hello").count(), 2, "{received}");
    connection.ended().await.expect("a clean end");
}

#[tokio::test]
async fn a_goodbye_closes_an_idle_connection_at_once() {
    let mut connection = Connection::open(LIMITS);
    // Accepted and polled before the goodbye.
    connection.send("GET / HTTP/1.1\r\nHost: a\r\n\r\n").await;
    let mut first = [0; 12];
    connection
        .client
        .read_exact(&mut first)
        .await
        .expect("read");
    connection.goodbye.cancel();
    connection.rest().await;
    connection.ended().await.expect("a clean end");
}

#[tokio::test(start_paused = true)]
async fn a_goodbye_lets_the_request_under_way_finish() {
    let mut connection = Connection::open(LIMITS);
    connection
        .send("GET /slow HTTP/1.1\r\nHost: a\r\n\r\n")
        .await;
    sleep(SHORT / 4).await;
    connection.goodbye.cancel();
    let received = connection.rest().await.to_ascii_lowercase();
    assert!(received.contains("connection: close"), "{received}");
    assert!(received.ends_with("done"), "{received}");
    connection.ended().await.expect("a clean end");
}

#[tokio::test]
async fn a_body_past_its_limit_never_reaches_the_handler_whole() {
    let request = |length: usize| {
        format!(
            "POST /length HTTP/1.1\r\nHost: a\r\nConnection: close\r\nContent-Length: {length}\r\n\r\n{}",
            "x".repeat(length)
        )
    };
    let mut connection = Connection::open(LIMITS);
    connection.send(&request(LIMITS.body_bytes)).await;
    let received = connection.rest().await;
    assert!(
        received.ends_with(&LIMITS.body_bytes.to_string()),
        "{received}"
    );

    let mut connection = Connection::open(LIMITS);
    connection.send(&request(LIMITS.body_bytes + 1)).await;
    let received = connection.rest().await;
    assert!(received.ends_with("length limit exceeded"), "{received}");
}

#[tokio::test]
async fn headers_past_their_limits_are_refused() {
    let many: String = (0..=LIMITS.headers)
        .map(|index| format!("x-{index}: a\r\n"))
        .collect();
    let large = format!("x-large: {}\r\n", "a".repeat(LIMITS.header_bytes));
    for headers in [many, large] {
        let mut connection = Connection::open(LIMITS);
        connection
            .send(&format!("GET / HTTP/1.1\r\nHost: a\r\n{headers}\r\n"))
            .await;
        let received = connection.rest().await;
        assert!(received.starts_with("HTTP/1.1 431"), "{received}");
        assert!(!received.contains("hello"), "{received}");
        connection.ended().await.expect_err("refused");
    }
}

#[tokio::test]
async fn a_peer_that_never_finishes_its_headers_is_closed() {
    let limits = ConnectionLimits {
        header_timeout: SHORT,
        ..LIMITS
    };
    for sent in ["", "GET / HTTP/1.1\r\nHost:"] {
        let mut connection = Connection::open(limits);
        connection.send(sent).await;
        assert!(!connection.rest().await.contains("hello"));
        connection.ended().await.expect_err("timed out");
    }
}

#[tokio::test(start_paused = true)]
async fn an_idle_connection_is_closed_after_the_header_timeout() {
    let mut connection = Connection::open(ConnectionLimits {
        header_timeout: SHORT,
        ..LIMITS
    });
    connection.send("GET / HTTP/1.1\r\nHost: a\r\n\r\n").await;
    let received = connection.rest().await;
    assert!(received.ends_with("hello"), "{received}");
}

#[tokio::test(start_paused = true)]
async fn a_request_past_its_time_is_answered_with_a_problem() {
    let limits = ConnectionLimits {
        request_timeout: SHORT / 4,
        ..LIMITS
    };
    // A slow handler, and a body that never comes. A safe method has no
    // effect to be unsure of.
    for (request, may_have_effect) in [
        (
            "GET /slow HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n",
            false,
        ),
        (
            "POST /length HTTP/1.1\r\nHost: a\r\nConnection: close\r\nContent-Length: 5\r\n\r\n",
            true,
        ),
    ] {
        let mut connection = Connection::open(limits);
        connection.send(request).await;
        let received = connection.rest().await;
        assert!(received.starts_with("HTTP/1.1 503"), "{received}");
        assert!(received.contains("took too long"), "{received}");
        assert_eq!(received.contains("effect"), may_have_effect, "{received}");
        assert!(received.contains("application/problem+json"), "{received}");
    }
}

#[tokio::test]
async fn a_peer_that_stops_reading_is_closed() {
    let mut connection = Connection::open(ConnectionLimits {
        write_stall: SHORT,
        ..LIMITS
    });
    connection
        .send("GET /large HTTP/1.1\r\nHost: a\r\n\r\n")
        .await;
    connection.ended().await.expect_err("stalled");
}

/// An answer with a time is cut by its rate: neither a peer that reads now and
/// then, which never stalls, nor one that reads nothing keeps what it holds.
#[tokio::test(start_paused = true)]
async fn an_answer_that_is_read_too_slowly_is_cut() {
    for reads in [true, false] {
        for says_goodbye in [true, false] {
            let mut connection = Connection::open(LIMITS);
            connection
                .send("GET /timed HTTP/1.1\r\nhost: a\r\n\r\n")
                .await;
            if says_goodbye {
                sleep(SHORT / 4).await;
                connection.goodbye.cancel();
            }
            let Connection {
                mut client, served, ..
            } = connection;
            let reader = tokio::spawn(async move {
                let mut piece = [0; 512];
                while reads && client.read(&mut piece).await.is_ok_and(|read| read > 0) {
                    sleep(SHORT / 20).await;
                }
                sleep(LONG).await;
            });
            // Long before the stall is one.
            let ended = timeout(SHORT * 2, served).await.expect("it is cut");
            let ended = ended.expect("no panic");
            assert!(matches!(ended, Err(ConnectionError::TooSlow)), "{ended:?}");
            reader.abort();
        }
    }
}

/// A handler that takes long is not cut by the time of the answer before.
#[tokio::test(start_paused = true)]
async fn the_time_of_an_answer_ends_at_the_next_request() {
    let mut connection = Connection::open(LIMITS);
    let mut received = [0; 16 * 1024];
    for (path, answer) in [("/timed-short", &b"short"[..]), ("/slow", b"done")] {
        sleep(SHORT / 2).await;
        let request = format!("GET {path} HTTP/1.1\r\nhost: a\r\n\r\n");
        connection.send(&request).await;
        let read = connection.client.read(&mut received).await.expect("read");
        assert!(received[..read].ends_with(answer), "{path}");
    }
}

/// The time is that of its answer: the next one on the connection has its own,
/// or none.
#[tokio::test(start_paused = true)]
async fn the_time_of_an_answer_ends_with_it() {
    let mut connection = Connection::open(LIMITS);
    connection
        .send("GET /timed-short HTTP/1.1\r\nhost: a\r\n\r\n")
        .await;
    let mut received = [0; 16 * 1024];
    let read = connection.client.read(&mut received).await.expect("read");
    assert!(received[..read].ends_with(b"short"));
    connection
        .send("GET /large HTTP/1.1\r\nhost: a\r\nconnection: close\r\n\r\n")
        .await;
    let mut length = 0;
    loop {
        let read = connection.client.read(&mut received).await.expect("read");
        if read == 0 {
            break;
        }
        length += read;
        sleep(SHORT / 4).await;
    }
    assert!(length > 1 << 20, "it was cut");
    connection.ended().await.expect("it ends by itself");
}
