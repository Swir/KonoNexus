use super::{KonoNode, MessageBody, NodeIdentity, RelayAppHandle, WireEnvelope};
use crate::{
    respond_handshake, PendingHandshake, RelayAppFragment, SecurePayload, SecureSession,
    SessionSlot,
};
use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;
use tokio::time::timeout;

fn loopback() -> SocketAddr {
    (Ipv4Addr::LOCALHOST, 0).into()
}

#[tokio::test]
async fn a_confirmed_session_delivers_while_its_replacement_is_unconfirmed() {
    let mut server = KonoNode::bind(
        NodeIdentity::generate(),
        loopback(),
        vec![],
        Duration::from_secs(2),
    )
    .await
    .unwrap();
    let client = NodeIdentity::generate();
    let socket = UdpSocket::bind(loopback()).await.unwrap();
    let endpoint = socket.local_addr().unwrap();

    let initial = PendingHandshake::new(server.node_id());
    let (server_keys, response) = respond_handshake(
        &server.node_id(),
        &client.node_id(),
        initial.handshake_id(),
        &initial.public_key_hex(),
    )
    .unwrap();
    let mut client_keys = initial.complete(&client.node_id(), &response).unwrap();
    let admission = WireEnvelope::signed(&client, 1, MessageBody::Ping { token: 1 }).unwrap();
    server.record_peer(&admission, endpoint);
    server
        .sessions
        .insert(endpoint, SessionSlot::new(server_keys));
    server.confirmed_sessions.insert(endpoint);

    let replacement = PendingHandshake::new(server.node_id());
    let init = WireEnvelope::signed(
        &client,
        2,
        MessageBody::SessionInit {
            handshake_id: replacement.handshake_id(),
            ephemeral_public_key: replacement.public_key_hex(),
        },
    )
    .unwrap()
    .encode()
    .unwrap();
    server.handle_datagram(&init, endpoint).await.unwrap();
    assert_eq!(
        server.sessions[&endpoint].current_session_id(),
        client_keys.session_id()
    );

    let mut buffer = [0; crate::protocol::MAX_PACKET_SIZE];
    let (len, source) = timeout(Duration::from_secs(3), socket.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(source, server.local_addr().unwrap());
    let ack = WireEnvelope::decode(&buffer[..len]).unwrap();
    ack.verify().unwrap();
    assert_eq!(ack.sender_node_id, server.node_id());
    let MessageBody::SessionAck {
        handshake_id,
        ephemeral_public_key,
    } = ack.body
    else {
        panic!("expected an acknowledgement of the replacement handshake");
    };
    assert_eq!(handshake_id, replacement.handshake_id());
    let mut new_keys = replacement
        .complete(&client.node_id(), &ephemeral_public_key)
        .unwrap();
    assert_ne!(client_keys.session_id(), new_keys.session_id());

    deliver_with_keys(
        &mut server,
        endpoint,
        &client,
        &mut client_keys,
        7,
        b"message already in flight",
    )
    .await;
    assert_eq!(
        server.sessions[&endpoint].current_session_id(),
        client_keys.session_id()
    );
    deliver_with_keys(
        &mut server,
        endpoint,
        &client,
        &mut new_keys,
        8,
        b"first message on the new keys",
    )
    .await;
    assert_eq!(
        server.sessions[&endpoint].current_session_id(),
        new_keys.session_id()
    );
}

async fn deliver_with_keys(
    server: &mut KonoNode,
    endpoint: SocketAddr,
    client: &NodeIdentity,
    keys: &mut SecureSession,
    message_id: u64,
    data: &[u8],
) {
    let frame = keys
        .encrypt(&SecurePayload::RelayAppFragment {
            fragment: RelayAppFragment {
                message_id,
                fragment_index: 0,
                fragment_count: 1,
                total_len: data.len() as u32,
                data_hex: hex::encode(data),
            },
        })
        .unwrap();
    let message = WireEnvelope::signed(
        client,
        message_id,
        MessageBody::Encrypted {
            session_id: frame.session_id,
            sequence: frame.sequence,
            ciphertext: frame.ciphertext,
        },
    )
    .unwrap()
    .encode()
    .unwrap();
    server.handle_datagram(&message, endpoint).await.unwrap();
    let received = server.take_relay_app_messages();
    assert_eq!(received.len(), 1);
    assert_eq!(received[0].peer_node_id, client.node_id());
    assert_eq!(received[0].message_id, message_id);
    assert_eq!(received[0].data, data);
}

struct LocalPeer {
    id: String,
    endpoint: SocketAddr,
    app: RelayAppHandle,
    task: JoinHandle<anyhow::Result<()>>,
}

impl LocalPeer {
    async fn start(identity: NodeIdentity, bind: SocketAddr) -> Self {
        let mut node = KonoNode::bind(identity, bind, vec![], Duration::from_secs(2))
            .await
            .unwrap();
        Self {
            id: node.node_id(),
            endpoint: node.local_addr().unwrap(),
            app: node.configure_relay_app_handle(8).unwrap(),
            task: tokio::spawn(node.run()),
        }
    }

    async fn stop(self) {
        self.task.abort();
        assert!(self.task.await.unwrap_err().is_cancelled());
    }
}

async fn deliver(sender: &mut LocalPeer, receiver: &mut LocalPeer, data: &[u8]) {
    timeout(Duration::from_secs(15), async {
        let id = sender
            .app
            .send(receiver.id.clone(), data.to_vec())
            .await
            .unwrap();
        let message = receiver.app.recv().await.unwrap();
        assert_eq!(message.peer_node_id, sender.id);
        assert_eq!(message.message_id, id);
        assert_eq!(message.data, data);
        let receipt = sender.app.recv_receipt().await.unwrap();
        assert_eq!(receipt.peer_node_id, receiver.id);
        assert_eq!(receipt.message_id, id);
    })
    .await
    .expect("message and matching receipt on the local link");
}

#[tokio::test]
async fn restarting_at_the_same_endpoint_with_the_same_identity_restores_delivery() {
    let directory = tempfile::tempdir().unwrap();
    let identity = directory.path().join("client.key");
    let mut server = LocalPeer::start(NodeIdentity::generate(), loopback()).await;
    let mut client =
        LocalPeer::start(NodeIdentity::load_or_create(&identity).unwrap(), loopback()).await;
    let (outgoing, incoming) = tokio::join!(
        client.app.connect(server.id.clone(), vec![server.endpoint]),
        server.app.connect(client.id.clone(), vec![client.endpoint]),
    );
    outgoing.unwrap();
    incoming.unwrap();
    deliver(&mut client, &mut server, b"before restart").await;
    deliver(&mut server, &mut client, b"reply before restart").await;

    let endpoint = client.endpoint;
    let id = client.id.clone();
    client.stop().await;
    let mut restarted =
        LocalPeer::start(NodeIdentity::load_or_create(&identity).unwrap(), endpoint).await;
    assert_eq!(restarted.id, id);
    assert_eq!(restarted.endpoint, endpoint);
    restarted
        .app
        .connect(server.id.clone(), vec![server.endpoint])
        .await
        .unwrap();
    deliver(&mut restarted, &mut server, b"after restart").await;
    deliver(&mut server, &mut restarted, b"reply to restarted client").await;
    restarted.stop().await;
    server.stop().await;
}
