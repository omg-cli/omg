use super::*;

pub(super) fn s72_rpc_json(rows: &[(&str, &str)]) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({"type": "multiinfo", "results":
        rows.iter().map(|(name, version)| serde_json::json!({
            "Name": name, "Version": version, "Description": null,
            "Maintainer": null, "NumVotes": 0, "Popularity": 0.0,
            "OutOfDate": null, "LastModified": 1
        })).collect::<Vec<_>>()
    }))
    .unwrap()
}

pub(super) async fn s72_info_reply(
    rows: &[(&str, &str)],
    requested: &[&str],
) -> Result<AurResponse> {
    let (endpoint, server) = rpc_body_server(s72_rpc_json(rows), false).await?;
    let names = requested
        .iter()
        .map(|name| (*name).to_owned())
        .collect::<Vec<_>>();
    let result = tokio::time::timeout(
        Duration::from_secs(5),
        AurClient::rpc_info_chunk_at(&endpoint, &names),
    )
    .await?;
    tokio::time::timeout(Duration::from_secs(5), server).await???;
    result
}

pub(super) async fn rpc_body_server(
    body: Vec<u8>,
    chunked: bool,
) -> Result<(String, tokio::task::JoinHandle<Result<()>>)> {
    rpc_body_server_with_path(body, chunked, None).await
}

async fn rpc_body_server_with_path(
    body: Vec<u8>,
    chunked: bool,
    expected_path: Option<&'static str>,
) -> Result<(String, tokio::task::JoinHandle<Result<()>>)> {
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let endpoint = format!("http://{}/rpc", listener.local_addr()?);
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await?;
        if let Some(expected_path) = expected_path {
            let mut request = String::new();
            BufReader::new(&mut stream).read_line(&mut request).await?;
            assert_eq!(request.trim_end(), format!("GET {expected_path} HTTP/1.1"));
        } else {
            let mut request = [0_u8; 4096];
            anyhow::ensure!(stream.read(&mut request).await? > 0, "empty request");
        }
        let mut wire = if chunked {
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_vec()
        } else {
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            )
            .into_bytes()
        };
        if chunked {
            for chunk in body.chunks(8192) {
                wire.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
                wire.extend_from_slice(chunk);
                wire.extend_from_slice(b"\r\n");
            }
            wire.extend_from_slice(b"0\r\n\r\n");
        } else {
            wire.extend_from_slice(&body);
        }
        // Size rejection may close the connection before the fixture is sent.
        if let Err(error) = stream.write_all(&wire).await {
            anyhow::ensure!(
                matches!(
                    error.kind(),
                    std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionReset
                ),
                "fixture write failed: {error}"
            );
        }
        anyhow::Ok(())
    });
    Ok((endpoint, server))
}

pub(super) fn rpc_json_of_size(size: usize) -> Vec<u8> {
    let mut body = br#"{"type":"info","results":[],"padding":""#.to_vec();
    body.resize(size - 2, b'x');
    body.extend_from_slice(b"\"}");
    body
}

#[tokio::test]
async fn exact_aur_info_accepts_one_character_and_rejects_unrelated_rows() -> Result<()> {
    let row = |name| {
        serde_json::json!({
            "Name": name, "Version": "2.0-1", "Description": "Fixture package",
            "Maintainer": "fixture", "NumVotes": 2, "Popularity": 0.1,
            "OutOfDate": null, "FirstSubmitted": 1, "LastModified": 2
        })
    };
    for (rows, expected) in [
        (vec![row("x")], None),
        (vec![], None),
        (vec![row("xx")], Some("unrequested package")),
        (vec![row("x"), row("x")], Some("duplicate package")),
    ] {
        let has_rows = !rows.is_empty();
        let body = serde_json::to_vec(&serde_json::json!({"type": "multiinfo", "results": rows}))?;
        let (endpoint, server) =
            rpc_body_server_with_path(body, false, Some("/rpc?v=5&type=info&arg[]=x")).await?;
        let result =
            tokio::time::timeout(Duration::from_secs(5), info_detailed_at(&endpoint, "x")).await?;
        match expected {
            Some(message) => assert!(result.expect_err(message).to_string().contains(message)),
            None if has_rows => {
                let info = result?.expect("exact one-character package");
                assert_eq!(info.name, "x");
                assert_eq!(info.version, "2.0-1");
                assert_eq!(info.maintainer.as_deref(), Some("fixture"));
            }
            None => assert!(result?.is_none()),
        }
        tokio::time::timeout(Duration::from_secs(5), server).await???;
    }
    Ok(())
}

#[tokio::test]
async fn detailed_search_rejects_a_short_query_before_rpc() {
    let error = search_detailed("x")
        .await
        .expect_err("a short AUR query must fail before an RPC request");
    assert_eq!(
        error.to_string(),
        "AUR search requires at least 2 non-whitespace bytes"
    );
}

pub(super) async fn change_installed_version_on_request(
    db: &Path,
) -> Result<(String, tokio::task::JoinHandle<Result<()>>)> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let endpoint = format!("http://{}/rpc", listener.local_addr()?);
    let desc = db.join("local/aur-demo-1.0-1/desc");
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await?;
        let mut request = [0; 4096];
        anyhow::ensure!(stream.read(&mut request).await? > 0, "empty request");
        let updated = std::fs::read_to_string(&desc)?.replace("1.0-1", "9.0-1");
        std::fs::write(desc, updated)?;
        let body = s72_rpc_json(&[("aur-demo", "2.0-1")]);
        stream
            .write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len(),
                )
                .as_bytes(),
            )
            .await?;
        stream.write_all(&body).await?;
        anyhow::Ok(())
    });
    Ok((endpoint, server))
}
