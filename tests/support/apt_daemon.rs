//! CLI contracts against a private, framed socket on a native APT host.
use anyhow::{Context, Result};
use futures::{SinkExt, StreamExt};
use omg_lib::daemon::protocol::{
    ExplicitResult, Request, Response, ResponseResult, SearchResult, encode_frame, split_frame,
};
use std::os::unix::fs::PermissionsExt as _;
use std::time::Duration;
use tokio_util::codec::{Framed, LengthDelimitedCodec};

// The CLI deliberately ignores socket path overrides when elevated.
fn private_socket_available() -> bool {
    if omg_lib::core::is_root() {
        eprintln!("skipping private daemon fixture as root, run as an ordinary user");
        return false;
    }
    true
}

async fn invoke(
    args: &[&str],
    reply: fn(&Request) -> ResponseResult,
) -> Result<(String, Vec<Request>)> {
    let dir = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")?;
    let socket = dir.path().join("daemon.sock");
    let listener = tokio::net::UnixListener::bind(&socket)?;
    let mut command = tokio::process::Command::new(super::apt_integration::native_cli());
    command
        .args(args)
        .kill_on_drop(true)
        .env_remove("OMG_TEST_MODE")
        .env_remove("OMG_TEST_DISTRO")
        .env_remove("OMG_DISABLE_DAEMON")
        .env("OMG_SOCKET_PATH", &socket)
        .env("OMG_DISABLE_TELEMETRY", "1")
        .env("OMG_NO_UPDATE_CHECK", "1")
        .env("NO_COLOR", "1");
    let output = command.output();
    tokio::pin!(output);
    let mut requests = Vec::new();
    let result = tokio::time::timeout(Duration::from_secs(25), async {
        loop {
            tokio::select! {
                result = &mut output => break Ok::<_, anyhow::Error>(result?),
                connection = listener.accept() => {
                    let mut frames = Framed::new(connection?.0, LengthDelimitedCodec::new());
                    let frame = frames.next().await.context("missing request")??;
                    let (_, payload) = split_frame(&frame)?;
                    let request: Request = bitcode::deserialize(payload)?;
                    let response = Response::Success { id: request.id(), result: reply(&request) };
                    frames.send(encode_frame(&response)?.into()).await?;
                    requests.push(request);
                }
            }
        }
    })
    .await??;
    anyhow::ensure!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    Ok((String::from_utf8(result.stdout)?, requests))
}

#[tokio::test]
async fn explicit_rejects_a_count_in_place_of_a_list() -> Result<()> {
    if !private_socket_available() {
        return Ok(());
    }
    let args = ["explicit", "--json"];
    let (output, requests) = invoke(&args, |_| ResponseResult::ExplicitCount(usize::MAX)).await?;
    assert!(matches!(requests.as_slice(), [Request::Explicit { .. }]));
    assert_eq!(
        output,
        String::from_utf8(super::apt_integration::native_info(&args).stdout)?
    );
    Ok(())
}

#[tokio::test]
async fn explicit_count_rejects_a_list_in_place_of_a_count() -> Result<()> {
    if !private_socket_available() {
        return Ok(());
    }
    let args = ["explicit", "--count", "--json"];
    let (output, requests) = invoke(&args, |_| {
        ResponseResult::Explicit(ExplicitResult {
            packages: vec!["wrong-shape".into()],
        })
    })
    .await?;
    assert!(matches!(
        requests.as_slice(),
        [Request::ExplicitCount { .. }]
    ));
    assert_eq!(
        output,
        String::from_utf8(super::apt_integration::native_info(&args).stdout)?
    );
    Ok(())
}

#[tokio::test]
async fn failed_fast_search_goes_directly_to_the_package_manager() -> Result<()> {
    if !private_socket_available() {
        return Ok(());
    }
    let args = ["search", "apt", "--no-aur", "--limit", "1"];
    let (output, requests) = invoke(&args, |_| ResponseResult::ExplicitCount(0)).await?;
    assert_eq!(requests.len(), 1, "{requests:?}");
    assert!(
        matches!(&requests[0], Request::Search { query, limit: Some(1), .. } if query == "apt")
    );
    assert_eq!(
        output,
        String::from_utf8(super::apt_integration::native_info(&args).stdout)?
    );
    Ok(())
}

#[tokio::test]
async fn json_search_still_contacts_the_daemon_once() -> Result<()> {
    if !private_socket_available() {
        return Ok(());
    }
    let (output, requests) = invoke(&["search", "apt", "--json"], |_| {
        ResponseResult::Search(SearchResult {
            packages: vec![],
            total: 0,
        })
    })
    .await?;
    assert!(matches!(requests.as_slice(), [Request::Search { query, .. }] if query == "apt"));
    assert_eq!(output.trim(), "[]");
    Ok(())
}

#[tokio::test]
async fn qualified_search_does_not_depend_on_a_bare_name_catalog() -> Result<()> {
    if !private_socket_available() {
        return Ok(());
    }
    let query = super::apt_integration::native_apt_selector();
    for mode in ["--json", "--no-aur"] {
        let (output, requests) = invoke(&["search", &query, mode], |_| {
            ResponseResult::Search(SearchResult {
                packages: vec![],
                total: 0,
            })
        })
        .await?;
        assert!(requests.is_empty(), "{requests:?}");
        if mode == "--json" {
            let rows: Vec<serde_json::Value> = serde_json::from_str(&output)?;
            assert_eq!(rows.len(), 1, "{rows:?}");
            assert_eq!(rows[0]["name"], "apt");
        } else {
            assert_eq!(
                output,
                String::from_utf8(
                    super::apt_integration::native_info(&["search", &query, mode]).stdout
                )?
            );
        }
    }
    let (output, requests) = invoke(&["info", &query, "--json"], |_| {
        ResponseResult::ExplicitCount(0)
    })
    .await?;
    assert!(requests.is_empty(), "{requests:?}");
    let row: serde_json::Value = serde_json::from_str(&output)?;
    assert_eq!(row["installed"], true);
    assert_eq!(row["name"], "apt");
    Ok(())
}
