use crate::model::{Asset, ConnectRequest};
use russh::{
    Channel, ChannelMsg, client,
    keys::{HashAlg, PrivateKeyWithHashAlg, PublicKeyOrCertificate},
};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;

/// Observe a host key without accepting it or sending any authentication.
/// A subsequent connection must independently enforce the observed fingerprint.
struct ObserveHost {
    fingerprint: Arc<std::sync::Mutex<Option<String>>>,
}
impl client::Handler for ObserveHost {
    type Error = russh::Error;
    async fn check_server_key(
        &mut self,
        key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        if let PublicKeyOrCertificate::PublicKey { key, .. } = key {
            *self.fingerprint.lock().expect("host key mutex") =
                Some(key.fingerprint(HashAlg::Sha256).to_string());
        }
        // Refuse this handshake unconditionally. The probe never authenticates.
        Ok(false)
    }
}

pub async fn observe_fingerprint(host: &str, port: u16) -> Result<String, &'static str> {
    observe_with_timeout(host,port,Duration::from_secs(10)).await
}
pub async fn observe_with_timeout(host:&str,port:u16,timeout:Duration)->Result<String,&'static str>{
    let fingerprint = Arc::new(std::sync::Mutex::new(None));
    let capture = fingerprint.clone();
    let result = tokio::time::timeout(timeout, async {
        let stream = tokio::net::TcpStream::connect((host, port))
            .await
            .map_err(|_| "HOST_UNREACHABLE")?;
        let stream = stream.into_std().map_err(|_| "HOST_UNREACHABLE")?;
        let _guard = SocketGuard(stream.try_clone().map_err(|_| "HOST_UNREACHABLE")?);
        let stream = tokio::net::TcpStream::from_std(stream).map_err(|_| "HOST_UNREACHABLE")?;
        let config = Arc::new(client::Config::default());
        let _ = client::connect_stream(
            config,
            stream,
            ObserveHost {
                fingerprint: capture,
            },
        )
        .await;
        Ok::<(), &'static str>(())
    })
    .await
    .map_err(|_| "CONNECT_TIMEOUT")?;
    result?;
    let result = fingerprint.lock().expect("host key mutex").clone();
    result.ok_or("HOST_UNREACHABLE")
}

pub struct PinnedHost {
    expected: String,
    mismatch: Arc<AtomicBool>,
}
impl client::Handler for PinnedHost {
    type Error = russh::Error;
    async fn check_server_key(
        &mut self,
        key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        // Host certificates require CA, principal and validity checks, which are not implemented.
        let accepted = match key {
            PublicKeyOrCertificate::PublicKey { key, .. } => {
                key.fingerprint(HashAlg::Sha256).to_string() == self.expected
            }
            PublicKeyOrCertificate::Certificate(_) => false,
        };
        self.mismatch.store(!accepted, Ordering::Relaxed);
        Ok(accepted)
    }
}
struct SocketGuard(std::net::TcpStream);
impl Drop for SocketGuard {
    fn drop(&mut self) {
        let _ = self.0.shutdown(std::net::Shutdown::Both);
    }
}
pub struct Connection {
    pub handle: client::Handle<PinnedHost>,
    pub channel: Channel<client::Msg>,
    _socket: SocketGuard,
}
impl Connection {
    pub async fn close(&mut self) {
        let _ = tokio::time::timeout(Duration::from_secs(2), async {
            let _ = self.channel.eof().await;
            let _ = self.channel.close().await;
            let _ = self
                .handle
                .disconnect(russh::Disconnect::ByApplication, "Session ended", "en")
                .await;
        })
        .await;
        // SocketGuard shuts down the transport even if russh or the peer stops reading.
    }
}
pub async fn connect(
    asset: &Asset,
    request: &ConnectRequest,
    fingerprint: String,
) -> Result<Connection, &'static str> {
    tokio::time::timeout(
        Duration::from_secs(10),
        connect_inner(asset, request, fingerprint),
    )
    .await
    .map_err(|_| "CONNECT_TIMEOUT")?
}
async fn connect_inner(
    asset: &Asset,
    request: &ConnectRequest,
    fingerprint: String,
) -> Result<Connection, &'static str> {
    let handshake = handshake(asset, fingerprint).await?;
    authenticate(handshake, asset, request).await
}
pub struct Handshake {
    handle: client::Handle<PinnedHost>,
    socket: SocketGuard,
}

// Only switch startup mode when the remote account's command shell positively
// identifies itself as non-restricted Bash. An unsupported exec request, banner,
// timeout or forced command leaves the normal SSH shell request untouched.
async fn supports_bash_integration(handle: &client::Handle<PinnedHost>) -> bool {
    let probe = async {
        let mut channel = handle.channel_open_session().await.ok()?;
        channel.exec(true, "if [ -n \"${BASH_VERSION-}\" ] && [[ $- != *r* ]]; then printf 'assetterm-bash-v1'; fi").await.ok()?;
        let mut output = Vec::new();
        let mut success = false;
        while let Some(message) = channel.wait().await {
            match message {
                ChannelMsg::Data { data } => {
                    if output.len() + data.len() > 128 {
                        return None;
                    }
                    output.extend_from_slice(&data);
                }
                ChannelMsg::ExitStatus { exit_status } => success = exit_status == 0,
                ChannelMsg::Failure => return None,
                ChannelMsg::Close => break,
                _ => {}
            }
        }
        Some(success && output == b"assetterm-bash-v1")
    };
    tokio::time::timeout(Duration::from_millis(1500), probe)
        .await
        .ok()
        .flatten()
        .unwrap_or(false)
}

async fn request_terminal_channel(
    handle: &client::Handle<PinnedHost>,
    request: &ConnectRequest,
) -> Result<Channel<client::Msg>, &'static str> {
    let mut channel = handle
        .channel_open_session()
        .await
        .map_err(|_| "SSH_CHANNEL_FAILED")?;
    channel
        .request_pty(
            true,
            "xterm-256color",
            request.cols,
            request.rows,
            0,
            0,
            &[],
        )
        .await
        .map_err(|_| "PTY_FAILED")?;
    expect_success(&mut channel).await?;
    Ok(channel)
}
pub async fn handshake(asset: &Asset, fingerprint: String) -> Result<Handshake, &'static str> {
    handshake_with_keepalive(asset,fingerprint,20).await
}
pub async fn handshake_with_keepalive(asset:&Asset,fingerprint:String,keepalive:u64)->Result<Handshake,&'static str>{
    let mismatch = Arc::new(AtomicBool::new(false));
    let config = Arc::new(client::Config {
        inactivity_timeout: Some(Duration::from_secs(90.max(keepalive*4))),
        keepalive_interval: Some(Duration::from_secs(keepalive)),
        keepalive_max: 3,
        channel_buffer_size: 32,
        ..Default::default()
    });
    let stream = tokio::net::TcpStream::connect((asset.host.as_str(), asset.port))
        .await
        .map_err(|_| "HOST_UNREACHABLE")?;
    let stream = stream.into_std().map_err(|_| "HOST_UNREACHABLE")?;
    let socket = SocketGuard(stream.try_clone().map_err(|_| "HOST_UNREACHABLE")?);
    let stream = tokio::net::TcpStream::from_std(stream).map_err(|_| "HOST_UNREACHABLE")?;
    let handle = client::connect_stream(
        config,
        stream,
        PinnedHost {
            expected: fingerprint,
            mismatch: mismatch.clone(),
        },
    )
    .await
    .map_err(|_| {
        if mismatch.load(Ordering::Relaxed) {
            "HOST_KEY_MISMATCH"
        } else {
            "HOST_UNREACHABLE"
        }
    })?;
    Ok(Handshake { handle, socket })
}
pub async fn authenticate(
    handshake: Handshake,
    asset: &Asset,
    request: &ConnectRequest,
) -> Result<Connection, &'static str> {
    let Handshake { mut handle, socket } = handshake;
    let authenticated = match request.auth_type.as_str() {
        "password" => handle
            .authenticate_password(&asset.username, &request.password)
            .await
            .map_err(|_| "AUTH_FAILED")?
            .success(),
        "private_key" => {
            static KEY_WORKERS: std::sync::OnceLock<Arc<tokio::sync::Semaphore>> =
                std::sync::OnceLock::new();
            let permit = KEY_WORKERS
                .get_or_init(|| Arc::new(tokio::sync::Semaphore::new(2)))
                .clone()
                .try_acquire_owned()
                .map_err(|_| "KEY_DECODE_BUSY")?;
            let encoded = zeroize::Zeroizing::new(request.private_key.clone());
            let passphrase = zeroize::Zeroizing::new(request.passphrase.clone());
            let key = tokio::task::spawn_blocking(move || {
                let _permit = permit;
                decode_private_key(
                    &encoded,
                    if passphrase.is_empty() {
                        None
                    } else {
                        Some(&passphrase)
                    },
                )
            })
            .await
            .map_err(|_| "AUTH_FAILED")?
            .map_err(|_| "AUTH_FAILED")?;
            let hash = handle
                .best_supported_rsa_hash()
                .await
                .map_err(|_| "AUTH_FAILED")?
                .flatten();
            handle
                .authenticate_publickey(
                    &asset.username,
                    PrivateKeyWithHashAlg::new(Arc::new(key), hash),
                )
                .await
                .map_err(|_| "AUTH_FAILED")?
                .success()
        }
        _ => false,
    };
    if !authenticated {
        return Err("AUTH_FAILED");
    }
    let integrate = std::env::var("ASSETTERM_AUTO_DIRECTORY_SYNC").as_deref() != Ok("no")
        && supports_bash_integration(&handle).await;
    let mut channel = request_terminal_channel(&handle, request).await?;
    if integrate {
        let started = matches!(
            tokio::time::timeout(Duration::from_secs(2), async {
                channel
                    .exec(true, include_str!("bash_directory_bootstrap.sh"))
                    .await
                    .map_err(|_| "PTY_FAILED")?;
                expect_success(&mut channel).await
            })
            .await,
            Ok(Ok(()))
        );
        if !started {
            // An exec rejection can consume the channel; use a new PTY for the
            // standard shell request instead of injecting input into a prompt.
            let _ = tokio::time::timeout(Duration::from_millis(500), channel.close()).await;
            channel = request_terminal_channel(&handle, request).await?;
            channel
                .request_shell(true)
                .await
                .map_err(|_| "PTY_FAILED")?;
            expect_success(&mut channel).await?;
        }
    } else {
        channel
            .request_shell(true)
            .await
            .map_err(|_| "PTY_FAILED")?;
        expect_success(&mut channel).await?;
    }
    Ok(Connection {
        handle,
        channel,
        _socket: socket,
    })
}

// Legacy OpenSSL PEM uses EVP_BytesToKey(MD5, IV[0..8], count=1).
// Limit this compatibility path to RSA/AES-256-CBC; all other formats retain
// russh's parser. Never expose parser errors or key material to callers.
fn decode_private_key(
    encoded: &str,
    password: Option<&str>,
) -> Result<russh::keys::PrivateKey, ()> {
    use aes::cipher::{BlockDecryptMut, KeyIvInit, block_padding::Pkcs7};
    use base64::{Engine, engine::general_purpose::STANDARD};
    use md5::{Digest, Md5};
    use zeroize::Zeroizing;

    let mut lines = encoded.lines();
    if lines.next().map(str::trim) != Some("-----BEGIN RSA PRIVATE KEY-----") {
        return russh::keys::decode_secret_key(encoded, password).map_err(|_| ());
    }
    let rest: Vec<&str> = lines.collect();
    let dek = rest.iter().find_map(|line| line.strip_prefix("DEK-Info: "));
    let Some(dek) = dek else {
        // Do not interpret a malformed encrypted PEM as an unencrypted key.
        if rest.iter().any(|line| line.starts_with("Proc-Type:")) {
            return Err(());
        }
        return russh::keys::decode_secret_key(encoded, password).map_err(|_| ());
    };
    let Some(hex) = dek.strip_prefix("AES-256-CBC,") else {
        return russh::keys::decode_secret_key(encoded, password).map_err(|_| ());
    };
    if rest.first().map(|s| s.trim()) != Some("Proc-Type: 4,ENCRYPTED") || hex.len() != 32 {
        return Err(());
    }
    let mut iv = [0u8; 16];
    for (i, pair) in hex.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        iv[i] =
            u8::from_str_radix(std::str::from_utf8(pair).map_err(|_| ())?, 16).map_err(|_| ())?;
    }
    let pass = password.filter(|s| !s.is_empty()).ok_or(())?;
    let separator = rest.iter().position(|s| s.trim().is_empty()).ok_or(())?;
    if separator != 2 || rest.get(1).copied() != Some(format!("DEK-Info: {dek}").as_str()) {
        return Err(());
    }
    let end = rest
        .iter()
        .position(|s| s.trim() == "-----END RSA PRIVATE KEY-----")
        .ok_or(())?;
    if end <= separator + 1 || rest[end + 1..].iter().any(|s| !s.trim().is_empty()) {
        return Err(());
    }
    let payload = Zeroizing::new(rest[separator + 1..end].join(""));
    let mut encrypted = Zeroizing::new(STANDARD.decode(payload.as_bytes()).map_err(|_| ())?);
    let mut first = Md5::new();
    first.update(pass.as_bytes());
    first.update(&iv[..8]);
    let first = Zeroizing::new(first.finalize().to_vec());
    let mut second = Md5::new();
    second.update(&*first);
    second.update(pass.as_bytes());
    second.update(&iv[..8]);
    let second = Zeroizing::new(second.finalize().to_vec());
    let mut key = Zeroizing::new([0u8; 32]);
    key[..16].copy_from_slice(&first);
    key[16..].copy_from_slice(&second);
    let der = cbc::Decryptor::<aes::Aes256>::new_from_slices(&*key, &iv)
        .map_err(|_| ())?
        .decrypt_padded_mut::<Pkcs7>(&mut encrypted)
        .map_err(|_| ())?;
    let pem = Zeroizing::new(format!(
        "-----BEGIN RSA PRIVATE KEY-----\n{}\n-----END RSA PRIVATE KEY-----",
        STANDARD.encode(der)
    ));
    russh::keys::decode_secret_key(&pem, None).map_err(|_| ())
}
async fn expect_success(channel: &mut Channel<client::Msg>) -> Result<(), &'static str> {
    loop {
        match channel.wait().await {
            Some(ChannelMsg::Success) => return Ok(()),
            Some(ChannelMsg::WindowAdjusted { .. }) => {}
            _ => return Err("PTY_FAILED"),
        }
    }
}
