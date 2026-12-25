// SPDX-License-Identifier: MIT

//! `russh_kex server <kex>` prints a port, serves one connection (any
//! `publickey` user, `exec` answered with `russh:<command>`) and exits.
//! `russh_kex client <kex> <port>` logs in with a fresh Ed25519 key, runs
//! `exec hello` and prints what came back. Both sides offer `<kex>` alone, with
//! the extension and strict-KEX indicators.

use std::borrow::Cow;
use std::sync::Arc;

use russh::keys::{Algorithm, PrivateKey, PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh::server::{Msg, VerifiedPublicKey};
use russh::{client, kex, server, Channel, ChannelId, ChannelMsg, Preferred};

fn method(name: &str) -> kex::Name {
    match name {
        "mlkem768x25519-sha256" => kex::MLKEM768X25519_SHA256,
        "mlkem768nistp256-sha256" => kex::MLKEM768NISTP256_SHA256,
        "mlkem1024nistp384-sha384" => kex::MLKEM1024NISTP384_SHA384,
        other => panic!("unknown kex {other}"),
    }
}

fn preferred(names: Vec<kex::Name>) -> Preferred {
    Preferred { kex: Cow::Owned(names), ..Preferred::default() }
}

fn key() -> PrivateKey {
    PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("key")
}

struct Server;

impl server::Handler for Server {
    type Error = russh::Error;

    async fn auth_publickey(&mut self, _: &str, _: VerifiedPublicKey<'_>) -> Result<server::Auth, Self::Error> {
        Ok(server::Auth::Accept)
    }

    async fn channel_open_session(
        &mut self,
        _channel: Channel<Msg>,
        reply: server::ChannelOpenHandle,
        _session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        let mut out = b"russh:".to_vec();
        out.extend_from_slice(data);
        session.data(channel, out)?;
        session.exit_status_request(channel, 0)?;
        session.eof(channel)?;
        session.close(channel)
    }
}

struct Client;

impl client::Handler for Client {
    type Error = russh::Error;

    async fn check_server_key(&mut self, _: &PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        // A key generated a moment ago on loopback: nothing to pin.
        Ok(true)
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let name = method(&args[1]);
    if args[0] == "server" {
        let mut config = server::Config::default();
        config.keys = vec![key()];
        config.preferred = preferred(vec![
            name,
            kex::EXTENSION_SUPPORT_AS_SERVER,
            kex::EXTENSION_OPENSSH_STRICT_KEX_AS_SERVER,
        ]);
        config.inactivity_timeout = Some(std::time::Duration::from_secs(20));
        let config = Arc::new(config);
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await?;
        println!("{}", listener.local_addr()?.port());
        let (stream, _) = listener.accept().await?;
        server::run_stream(config, stream, Server).await?.await?;
    } else {
        let mut config = client::Config::default();
        config.preferred = preferred(vec![
            name,
            kex::EXTENSION_SUPPORT_AS_CLIENT,
            kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT,
        ]);
        config.inactivity_timeout = Some(std::time::Duration::from_secs(20));
        let config = Arc::new(config);
        let port: u16 = args[2].parse()?;
        let mut session = client::connect(config, ("127.0.0.1", port), Client).await?;
        let auth = session
            .authenticate_publickey("interop", PrivateKeyWithHashAlg::new(Arc::new(key()), None))
            .await?;
        assert!(auth.success(), "publickey refused");
        let mut channel = session.channel_open_session().await?;
        channel.exec(true, "hello").await?;
        let mut out = Vec::new();
        while let Some(msg) = channel.wait().await {
            if let ChannelMsg::Data { data } = msg {
                out.extend_from_slice(&data);
            }
        }
        println!("{}", String::from_utf8_lossy(&out));
    }
    Ok(())
}
