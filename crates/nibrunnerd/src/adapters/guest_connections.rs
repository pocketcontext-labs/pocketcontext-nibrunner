use std::io;
use std::os::unix::fs::DirBuilderExt;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::Bytes;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Empty};
use hyper::body::{Body, Frame, Incoming, SizeHint};
use hyper::header::{HeaderName, HeaderValue};
use hyper::{header, Method, Request, Response, StatusCode, Uri};
use protocol::{AppId, DeploymentId};

use crate::adapters::vm::hooks::LaunchHooks;
use crate::domain::guest_connections::{connect, GuestConnectionError};
use crate::host::Host;
use crate::state::GuestActivity;

type ResponseBody = BoxBody<Bytes, hyper::Error>;

struct Requested {
    app_id: AppId,
    deployment_id: DeploymentId,
    port: u32,
}

struct ControlTarget {
    app_id: AppId,
    deployment_id: DeploymentId,
    uri: Uri,
}

struct HeldBody {
    inner: Incoming,
    _activity: GuestActivity,
    host: Arc<Host>,
    app_id: AppId,
}

impl Body for HeldBody {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        Pin::new(&mut self.inner).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

impl Drop for HeldBody {
    fn drop(&mut self) {
        let host = self.host.clone();
        let app_id = self.app_id.clone();
        tokio::spawn(async move {
            host.state.mark_active(&app_id, crate::clock::now_ms()).await;
        });
    }
}

fn requested<B>(request: &Request<B>) -> Result<Requested, StatusCode> {
    if request.method() != Method::CONNECT {
        return Err(StatusCode::METHOD_NOT_ALLOWED);
    }
    if request.uri().scheme().is_some() || request.uri().path_and_query().is_some() {
        return Err(StatusCode::BAD_REQUEST);
    }
    let authority = request.uri().authority().ok_or(StatusCode::BAD_REQUEST)?;
    let app_id = AppId::parse(authority.host()).map_err(|_| StatusCode::BAD_REQUEST)?;
    let port = authority
        .port()
        .and_then(|port| port.as_str().parse::<u32>().ok())
        .ok_or(StatusCode::BAD_REQUEST)?;
    let matched = request
        .headers()
        .get(header::IF_MATCH)
        .ok_or(StatusCode::PRECONDITION_REQUIRED)?;
    let named = matched
        .to_str()
        .ok()
        .and_then(|value| value.strip_prefix('"'))
        .and_then(|value| value.strip_suffix('"'))
        .ok_or(StatusCode::BAD_REQUEST)?;
    let deployment_id = DeploymentId::parse(named).map_err(|_| StatusCode::BAD_REQUEST)?;
    Ok(Requested {
        app_id,
        deployment_id,
        port,
    })
}

fn safe_segment(segment: &str) -> bool {
    !segment.is_empty()
        && segment != "."
        && segment != ".."
        && segment
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

fn control_target<B>(request: &Request<B>) -> Result<ControlTarget, StatusCode> {
    if !matches!(*request.method(), Method::GET | Method::POST) {
        return Err(StatusCode::METHOD_NOT_ALLOWED);
    }
    if request.uri().scheme().is_some() || request.uri().authority().is_some() {
        return Err(StatusCode::BAD_REQUEST);
    }
    let path = request.uri().path();
    let rest = path.strip_prefix("/v1/apps/").ok_or(StatusCode::NOT_FOUND)?;
    let (app, rest) = rest.split_once("/deployments/").ok_or(StatusCode::NOT_FOUND)?;
    let (deployment, subpath) = rest.split_once('/').ok_or(StatusCode::NOT_FOUND)?;
    let app_id = AppId::parse(app).map_err(|_| StatusCode::BAD_REQUEST)?;
    let deployment_id = DeploymentId::parse(deployment).map_err(|_| StatusCode::BAD_REQUEST)?;
    let Some(tail) = subpath.strip_prefix("control/") else {
        return Err(StatusCode::FORBIDDEN);
    };
    if tail.is_empty() || !tail.split('/').all(safe_segment) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let mut target = format!("/control/{tail}");
    if let Some(query) = request.uri().query() {
        if query.bytes().any(|byte| byte < 0x21 || byte == 0x7f) {
            return Err(StatusCode::BAD_REQUEST);
        }
        target.push('?');
        target.push_str(query);
    }
    let uri = target.parse::<Uri>().map_err(|_| StatusCode::BAD_REQUEST)?;
    Ok(ControlTarget {
        app_id,
        deployment_id,
        uri,
    })
}

fn is_hop_by_hop(name: &HeaderName) -> bool {
    matches!(
        name.as_str(),
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailers"
            | "upgrade"
    )
}

fn response(status: StatusCode) -> Response<ResponseBody> {
    Response::builder()
        .status(status)
        .body(Empty::<Bytes>::new().map_err(|never| match never {}).boxed())
        .expect("a status with an empty body is a response")
}

fn refused(error: &GuestConnectionError) -> StatusCode {
    match error {
        GuestConnectionError::DeploymentChanged => StatusCode::PRECONDITION_FAILED,
        GuestConnectionError::Unavailable => StatusCode::CONFLICT,
        GuestConnectionError::WakeFailed | GuestConnectionError::Unreachable => {
            StatusCode::SERVICE_UNAVAILABLE
        }
        GuestConnectionError::TimedOut => StatusCode::GATEWAY_TIMEOUT,
    }
}

async fn forward_control(host: Arc<Host>, request: Request<Incoming>) -> Response<ResponseBody> {
    let target = match control_target(&request) {
        Ok(target) => target,
        Err(status) => return response(status),
    };
    let hooks = match LaunchHooks::read(&host.config.vm_dir().join(target.app_id.as_str())) {
        Ok(Some(hooks)) if hooks.deployment == target.deployment_id => hooks,
        Ok(_) => return response(StatusCode::PRECONDITION_FAILED),
        Err(error) => {
            tracing::warn!(app_id = %target.app_id, %error, "could not read guest hook credentials");
            return response(StatusCode::SERVICE_UNAVAILABLE);
        }
    };
    let guest = match connect(
        &host,
        &target.app_id,
        &target.deployment_id,
        guest_contract::vsock::GUEST_CONTROL_HTTP_PORT,
    )
    .await
    {
        Ok(connection) => connection,
        Err(error) => {
            tracing::debug!(app_id = %target.app_id, %error, "guest control connection refused");
            return response(refused(&error));
        }
    };
    let (wire, activity) = guest.into_parts();
    let (mut sender, connection) =
        match hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(wire)).await {
            Ok(parts) => parts,
            Err(_) => return response(StatusCode::BAD_GATEWAY),
        };
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let (parts, body) = request.into_parts();
    let mut builder = Request::builder().method(parts.method).uri(target.uri);
    let Ok(bearer) = HeaderValue::from_str(&format!("Bearer {}", hooks.token.expose())) else {
        return response(StatusCode::INTERNAL_SERVER_ERROR);
    };
    builder = builder
        .header(header::HOST, HeaderValue::from_static("127.0.0.1"))
        .header(header::AUTHORIZATION, bearer);
    for (name, value) in &parts.headers {
        if *name == header::HOST || *name == header::AUTHORIZATION || is_hop_by_hop(name) {
            continue;
        }
        builder = builder.header(name, value);
    }
    let Ok(upstream_request) = builder.body(body) else {
        return response(StatusCode::BAD_REQUEST);
    };
    let upstream_response = match sender.send_request(upstream_request).await {
        Ok(reply) => reply,
        Err(_) => return response(StatusCode::BAD_GATEWAY),
    };
    let (mut resp_parts, resp_body) = upstream_response.into_parts();
    let stripped: Vec<HeaderName> = resp_parts
        .headers
        .keys()
        .filter(|name| is_hop_by_hop(name))
        .cloned()
        .collect();
    for name in stripped {
        resp_parts.headers.remove(name);
    }
    let held = HeldBody {
        inner: resp_body,
        _activity: activity,
        host,
        app_id: target.app_id,
    };
    Response::from_parts(resp_parts, held.boxed())
}

async fn answer(host: Arc<Host>, mut request: Request<Incoming>) -> Response<ResponseBody> {
    if request.method() != Method::CONNECT {
        if request.uri().path().starts_with("/v1/apps/") {
            return forward_control(host, request).await;
        }
        return response(StatusCode::METHOD_NOT_ALLOWED);
    }
    let wanted = match requested(&request) {
        Ok(wanted) => wanted,
        Err(status) => return response(status),
    };
    let mut guest = match connect(&host, &wanted.app_id, &wanted.deployment_id, wanted.port).await {
        Ok(connection) => connection,
        Err(error) => {
            tracing::debug!(app_id = %wanted.app_id, %error, "guest service connection refused");
            return response(refused(&error));
        }
    };
    let upgraded = hyper::upgrade::on(&mut request);
    tokio::spawn(async move {
        if let Ok(upgraded) = upgraded.await {
            let mut client = hyper_util::rt::TokioIo::new(upgraded);
            let _ = tokio::io::copy_bidirectional(&mut client, guest.stream()).await;
        }
        host.state
            .mark_active(&wanted.app_id, crate::clock::now_ms())
            .await;
    });
    response(StatusCode::OK)
}

pub async fn serve(host: &Arc<Host>, path: &Path) -> io::Result<tokio::task::JoinHandle<()>> {
    if let Some(parent) = path.parent() {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)?;
    }
    let listener = crate::unix_socket::bind_private(path).await?;
    let host = host.clone();
    Ok(tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                continue;
            };
            let host = host.clone();
            tokio::spawn(async move {
                let service = hyper::service::service_fn(move |request| {
                    let host = host.clone();
                    async move { Ok::<_, std::convert::Infallible>(answer(host, request).await) }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
                    .with_upgrades()
                    .await;
            });
        }
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::*;
    use hyper::Uri;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixStream;

    const PORT: u32 = 51099;

    fn request() -> Request<()> {
        Request::builder()
            .method(Method::CONNECT)
            .uri(
                Uri::builder()
                    .authority(format!("{}:{PORT}", app_id()))
                    .build()
                    .unwrap(),
            )
            .header(header::IF_MATCH, format!("\"{}\"", deployment_id()))
            .body(())
            .unwrap()
    }

    #[test]
    fn a_tunnel_names_one_app_port_and_exact_deployment() {
        let asked = requested(&request()).unwrap();
        assert_eq!(asked.app_id, app_id());
        assert_eq!(asked.deployment_id, deployment_id());
        assert_eq!(asked.port, PORT);
        let mut missing = request();
        missing.headers_mut().remove(header::IF_MATCH);
        assert!(matches!(
            requested(&missing),
            Err(StatusCode::PRECONDITION_REQUIRED)
        ));
        let mut wildcard = request();
        wildcard
            .headers_mut()
            .insert(header::IF_MATCH, "*".parse().unwrap());
        assert!(matches!(requested(&wildcard), Err(StatusCode::BAD_REQUEST)));
        let mut wrong_method = request();
        *wrong_method.method_mut() = Method::POST;
        assert!(matches!(
            requested(&wrong_method),
            Err(StatusCode::METHOD_NOT_ALLOWED)
        ));
    }

    #[test]
    fn control_requests_allow_only_safe_control_subpaths() {
        let ok = Request::builder()
            .method(Method::POST)
            .uri(format!(
                "/v1/apps/{}/deployments/{}/control/cron",
                app_id(),
                deployment_id()
            ))
            .body(())
            .unwrap();
        let target = control_target(&ok).unwrap();
        assert_eq!(target.app_id, app_id());
        assert_eq!(target.deployment_id, deployment_id());
        assert_eq!(target.uri, "/control/cron");

        for (uri, want) in [
            (
                format!(
                    "/v1/apps/{}/deployments/{}/hooks/suspend",
                    app_id(),
                    deployment_id()
                ),
                StatusCode::FORBIDDEN,
            ),
            (
                format!(
                    "/v1/apps/{}/deployments/{}/control/../hooks/terminate",
                    app_id(),
                    deployment_id()
                ),
                StatusCode::BAD_REQUEST,
            ),
            (
                format!("/v1/apps/{}/deployments/{}/control/", app_id(), deployment_id()),
                StatusCode::BAD_REQUEST,
            ),
        ] {
            let req = Request::builder().method(Method::POST).uri(uri).body(()).unwrap();
            assert_eq!(control_target(&req).err(), Some(want));
        }
    }

    #[tokio::test]
    async fn a_local_tunnel_forwards_bytes_and_releases_activity_after_disconnect() {
        let (host, directory, listener) = crate::test_support::guest_connections::host().await;
        let path = directory.path().join("connections.sock");
        let server = serve(host.arc(), &path).await.unwrap();
        let guest = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut wire = BufReader::new(stream);
            wire.read_line(&mut String::new()).await.unwrap();
            wire.write_all(b"OK 1234\nwelcome").await.unwrap();
            let mut message = [0; 5];
            wire.read_exact(&mut message).await.unwrap();
            assert_eq!(&message, b"hello");
            wire.write_all(b"reply").await.unwrap();
        });
        let mut client = UnixStream::connect(&path).await.unwrap();
        client
            .write_all(
                format!(
                    "CONNECT {}:{PORT} HTTP/1.1\r\nHost: localhost\r\nIf-Match: \"{}\"\r\n\r\n",
                    app_id(),
                    deployment_id()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut wire = BufReader::new(client);
        let mut status = String::new();
        wire.read_line(&mut status).await.unwrap();
        assert!(status.contains(" 200 "), "{status}");
        loop {
            let mut line = String::new();
            wire.read_line(&mut line).await.unwrap();
            if line == "\r\n" {
                break;
            }
            assert!(!line.to_lowercase().starts_with("content-length:"));
            assert!(!line.to_lowercase().starts_with("transfer-encoding:"));
        }
        let mut welcome = [0; 7];
        wire.read_exact(&mut welcome).await.unwrap();
        assert_eq!(&welcome, b"welcome");
        assert!(host.state.has_guest_activity(&app_id()));
        wire.write_all(b"hello").await.unwrap();
        let mut reply = [0; 5];
        wire.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"reply");
        drop(wire);
        guest.await.unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while host.state.has_guest_activity(&app_id()) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        server.abort();
    }

    #[tokio::test]
    async fn control_http_injects_the_hook_bearer_and_holds_activity_over_vsock() {
        let (host, directory, listener) = crate::test_support::guest_connections::host().await;
        let vm_app_dir = host.config.vm_dir().join(app_id().as_str());
        std::fs::create_dir_all(&vm_app_dir).unwrap();
        let token = "0123456789abcdef0123456789abcdef";
        std::fs::write(
            vm_app_dir.join("lifecycle-hooks.json"),
            format!(
                "{{\"port\":8081,\"token\":\"{token}\",\"deployment\":\"{}\"}}",
                deployment_id()
            ),
        )
        .unwrap();
        let path = directory.path().join("connections.sock");
        let server = serve(host.arc(), &path).await.unwrap();

        let guest = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut wire = BufReader::new(stream);
            let mut connect_line = String::new();
            wire.read_line(&mut connect_line).await.unwrap();
            assert_eq!(
                connect_line,
                guest_contract::vsock::connect_request(guest_contract::vsock::GUEST_CONTROL_HTTP_PORT)
            );
            wire.write_all(b"OK 51008\n").await.unwrap();
            let mut request_line = String::new();
            wire.read_line(&mut request_line).await.unwrap();
            assert_eq!(request_line, "POST /control/cron HTTP/1.1\r\n");
            let mut auth = String::new();
            let mut job_header = String::new();
            let mut content_len = 0usize;
            loop {
                let mut line = String::new();
                wire.read_line(&mut line).await.unwrap();
                if line == "\r\n" {
                    break;
                }
                if let Some((k, v)) = line.split_once(':') {
                    if k.eq_ignore_ascii_case("authorization") {
                        auth = v.trim().to_string();
                    } else if k.eq_ignore_ascii_case("x-drop-delivery-id") {
                        job_header = v.trim().to_string();
                    } else if k.eq_ignore_ascii_case("content-length") {
                        content_len = v.trim().parse().unwrap();
                    }
                }
            }
            assert_eq!(auth, format!("Bearer {token}"));
            assert_eq!(job_header, "run123456789012");
            let mut body = vec![0u8; content_len];
            wire.read_exact(&mut body).await.unwrap();
            assert_eq!(body, b"{\"job\":\"cleanup\"}");
            wire.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\n\r\n{\"ok\":true}",
            )
            .await
            .unwrap();
        });

        let mut client = UnixStream::connect(&path).await.unwrap();
        let req_body = b"{\"job\":\"cleanup\"}";
        client
            .write_all(
                format!(
                    "POST /v1/apps/{}/deployments/{}/control/cron HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer spoofed\r\nX-Drop-Delivery-Id: run123456789012\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    app_id(),
                    deployment_id(),
                    req_body.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        client.write_all(req_body).await.unwrap();
        let mut raw = Vec::new();
        client.read_to_end(&mut raw).await.unwrap();
        let text = String::from_utf8(raw).unwrap();
        assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "{text}");
        assert!(text.ends_with("{\"ok\":true}"), "{text}");
        guest.await.unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while host.state.has_guest_activity(&app_id()) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        server.abort();
    }
}
