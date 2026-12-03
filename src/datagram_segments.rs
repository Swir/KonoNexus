use crate::protocol::{DatagramSegment, MAX_PACKET_SIZE};
use anyhow::{bail, ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

pub(crate) const FEATURE: &str = "datagram_segments_v1";
pub(crate) const MAX_SEGMENT_DATAGRAM_BYTES: usize = 1232;
const CHUNK_BYTES: usize = 480;
const ASSEMBLY_TTL: Duration = Duration::from_secs(10);
const MAX_PEER_RECORDS: usize = 32;
const MAX_PEER_BYTES: usize = 128 * 1024;
const MAX_RECORDS: usize = 256;
const MAX_BYTES: usize = 1024 * 1024;

// Each possible chunk has one bit in the received mask.
const _: () = assert!(MAX_PACKET_SIZE.div_ceil(CHUNK_BYTES) <= u64::BITS as usize);
const _: () = assert!(MAX_PACKET_SIZE <= u16::MAX as usize);

fn valid_record_length(len: usize) -> bool {
    (MAX_SEGMENT_DATAGRAM_BYTES + 1..=MAX_PACKET_SIZE).contains(&len)
}

pub(crate) fn split_datagram(
    datagram_id: u64,
    signed_bytes: &[u8],
) -> Result<Vec<DatagramSegment>> {
    let total_len = signed_bytes.len();
    ensure!(
        valid_record_length(total_len),
        "invalid segmented datagram length"
    );
    Ok(signed_bytes
        .chunks(CHUNK_BYTES)
        .enumerate()
        .map(|(i, bytes)| DatagramSegment {
            datagram_id,
            index: i as u8,
            total_len: total_len as u16,
            data_base64: STANDARD.encode(bytes),
        })
        .collect())
}

struct Assembly {
    bytes: Vec<u8>,
    received: u64,
    started: Instant,
}

#[derive(Default)]
pub(crate) struct DatagramReassembly {
    records: HashMap<(SocketAddr, String, u64), Assembly>,
}

impl DatagramReassembly {
    // The caller verifies the segment signature, endpoint identity, session and negotiated feature.
    pub(crate) fn accept(
        &mut self,
        endpoint: SocketAddr,
        authenticated_node_id: &str,
        segment: &DatagramSegment,
        now: Instant,
    ) -> Result<Option<Vec<u8>>> {
        let total_len = usize::from(segment.total_len);
        ensure!(
            valid_record_length(total_len),
            "invalid segmented datagram length"
        );
        let start = usize::from(segment.index) * CHUNK_BYTES;
        ensure!(start < total_len, "invalid datagram segment index");
        let len = (total_len - start).min(CHUNK_BYTES);
        ensure!(
            segment.data_base64.len() == len.div_ceil(3) * 4,
            "invalid datagram segment length"
        );
        let mut decoded = [0; CHUNK_BYTES];
        let decoded_len = STANDARD
            .decode_slice(&segment.data_base64, &mut decoded)
            .context("invalid datagram segment encoding")?;
        ensure!(
            decoded_len == len,
            "invalid decoded datagram segment length"
        );

        self.purge_expired(now);
        let key = (
            endpoint,
            authenticated_node_id.to_owned(),
            segment.datagram_id,
        );
        if !self.records.contains_key(&key) {
            ensure!(
                self.records.len() < MAX_RECORDS,
                "too many datagram assemblies"
            );
            let (mut peer_count, mut peer_bytes, mut global_bytes) = (0, 0, 0);
            for ((addr, id, _), assembly) in &self.records {
                let len = assembly.bytes.len();
                global_bytes += len;
                if *addr == endpoint && id == authenticated_node_id {
                    peer_count += 1;
                    peer_bytes += len;
                }
            }
            ensure!(
                peer_count < MAX_PEER_RECORDS && peer_bytes + total_len <= MAX_PEER_BYTES,
                "peer datagram assembly limit reached"
            );
            ensure!(
                global_bytes + total_len <= MAX_BYTES,
                "datagram assembly byte limit reached"
            );
            self.records.insert(
                key.clone(),
                Assembly {
                    bytes: vec![0; total_len],
                    received: 0,
                    started: now,
                },
            );
        }

        let assembly = self.records.get_mut(&key).expect("assembly exists");
        let bit = 1_u64 << segment.index;
        if assembly.bytes.len() != total_len
            || (assembly.received & bit != 0
                && assembly.bytes[start..start + len] != decoded[..len])
        {
            self.records.remove(&key);
            bail!("conflicting datagram segments");
        }
        if assembly.received & bit == 0 {
            assembly.bytes[start..start + len].copy_from_slice(&decoded[..len]);
            assembly.received |= bit;
        }
        if assembly.received.count_ones() as usize == total_len.div_ceil(CHUNK_BYTES) {
            return Ok(self.records.remove(&key).map(|record| record.bytes));
        }
        Ok(None)
    }

    pub(crate) fn purge_expired(&mut self, now: Instant) {
        self.records
            .retain(|_, assembly| now.saturating_duration_since(assembly.started) < ASSEMBLY_TTL);
    }

    pub(crate) fn remove_endpoint(&mut self, endpoint: SocketAddr) {
        self.records.retain(|(addr, _, _), _| *addr != endpoint);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{MessageBody, WireEnvelope};
    use crate::NodeIdentity;

    fn endpoint(port: u16) -> SocketAddr {
        ([127, 0, 0, 1], port).into()
    }

    fn segments(len: usize) -> Vec<DatagramSegment> {
        split_datagram(42, &vec![0xff; len]).unwrap()
    }

    #[test]
    fn worst_case_signed_segment_fits_udp_budget() {
        let segments = segments(MAX_PACKET_SIZE);
        let identity = NodeIdentity::generate();
        for mut segment in segments {
            segment.datagram_id = u64::MAX;
            let body = MessageBody::DatagramSegment(segment);
            let mut wire = WireEnvelope::signed(&identity, u64::MAX, body).unwrap();
            wire.verify().unwrap();
            // Every signature is fixed-width hex. Maximizing the timestamp gives a
            // time-independent serialization bound even for the last two-digit index.
            wire.timestamp_unix_ms = u64::MAX;
            assert!(wire.encode().unwrap().len() <= MAX_SEGMENT_DATAGRAM_BYTES);
        }
    }

    #[test]
    fn signed_encrypted_bytes_survive_reordering_and_identical_duplicates() {
        let now = Instant::now();
        let peer = NodeIdentity::generate();
        let wire = WireEnvelope::signed(
            &peer,
            42,
            MessageBody::Encrypted {
                session_id: "07".repeat(16),
                sequence: 7,
                ciphertext: "ff".repeat(1024),
            },
        )
        .unwrap();
        let bytes = wire.encode().unwrap();
        let chunks = split_datagram(wire.nonce, &bytes).unwrap();
        let mut state = DatagramReassembly::default();
        let peer_id = peer.node_id();
        let last = chunks.last().unwrap();
        for _ in 0..2 {
            assert!(state
                .accept(endpoint(1), &peer_id, last, now)
                .unwrap()
                .is_none());
        }
        for chunk in chunks[1..chunks.len() - 1].iter().rev() {
            assert!(state
                .accept(endpoint(1), &peer_id, chunk, now)
                .unwrap()
                .is_none());
        }
        let rebuilt = state
            .accept(endpoint(1), &peer_id, &chunks[0], now)
            .unwrap()
            .unwrap();
        assert_eq!(rebuilt, bytes);
        WireEnvelope::decode(&rebuilt).unwrap().verify().unwrap();
        assert!(state.records.is_empty());
    }

    #[test]
    fn geometry_and_conflicting_fragments_are_rejected() {
        let now = Instant::now();
        let mut state = DatagramReassembly::default();
        assert!(split_datagram(1, &vec![0; MAX_SEGMENT_DATAGRAM_BYTES]).is_err());
        assert!(split_datagram(1, &vec![0; MAX_PACKET_SIZE + 1]).is_err());
        let chunks = segments(MAX_SEGMENT_DATAGRAM_BYTES + 1);
        let mut invalid = chunks[0].clone();
        invalid.index = u8::MAX;
        assert!(state.accept(endpoint(1), "a", &invalid, now).is_err());
        let mut invalid = chunks[0].clone();
        invalid.total_len = u16::MAX;
        assert!(state.accept(endpoint(1), "a", &invalid, now).is_err());
        let mut invalid = chunks[0].clone();
        invalid.data_base64 = "!".repeat(invalid.data_base64.len());
        assert!(state.accept(endpoint(1), "a", &invalid, now).is_err());
        let mut invalid = chunks.last().unwrap().clone();
        invalid.data_base64 = STANDARD.encode(vec![0; CHUNK_BYTES]);
        assert!(state.accept(endpoint(1), "a", &invalid, now).is_err());
        assert!(state.records.is_empty());
        state.accept(endpoint(1), "a", &chunks[0], now).unwrap();
        let mut conflicting = chunks[0].clone();
        conflicting.data_base64 = STANDARD.encode([0; CHUNK_BYTES]);
        assert!(state.accept(endpoint(1), "a", &conflicting, now).is_err());
        assert!(state.records.is_empty());
        state.accept(endpoint(1), "a", &chunks[0], now).unwrap();
        let mut conflicting = chunks[0].clone();
        conflicting.total_len += 1;
        assert!(state.accept(endpoint(1), "a", &conflicting, now).is_err());
        assert!(state.records.is_empty());
    }

    #[test]
    fn partial_records_are_scoped_to_socket_and_identity_and_expire_from_first_chunk() {
        let now = Instant::now();
        let mut state = DatagramReassembly::default();
        let chunks = segments(1600);
        state.accept(endpoint(1), "a", &chunks[0], now).unwrap();
        state.accept(endpoint(1), "b", &chunks[1], now).unwrap();
        state.accept(endpoint(2), "a", &chunks[2], now).unwrap();
        assert_eq!(state.records.len(), 3);
        state.remove_endpoint(endpoint(1));
        assert_eq!(state.records.len(), 1);
        state
            .accept(endpoint(2), "a", &chunks[2], now + ASSEMBLY_TTL / 2)
            .unwrap();
        state.purge_expired(now + ASSEMBLY_TTL);
        assert!(state.records.is_empty());
    }

    #[test]
    fn reservations_limit_peer_and_global_counts_and_allocated_bytes() {
        let now = Instant::now();
        for (record_len, per_peer, total) in [
            (
                MAX_SEGMENT_DATAGRAM_BYTES + 1,
                MAX_PEER_RECORDS,
                MAX_RECORDS,
            ),
            (
                MAX_PACKET_SIZE,
                MAX_PEER_BYTES / MAX_PACKET_SIZE,
                MAX_BYTES / MAX_PACKET_SIZE,
            ),
        ] {
            let mut state = DatagramReassembly::default();
            let mut segment = segments(record_len).remove(0);
            for i in 0..total {
                segment.datagram_id = i as u64;
                state
                    .accept(endpoint(1 + (i / per_peer) as u16), "a", &segment, now)
                    .unwrap();
                if i + 1 == per_peer {
                    segment.datagram_id = u64::MAX;
                    assert!(state.accept(endpoint(1), "a", &segment, now).is_err());
                }
            }
            segment.datagram_id = u64::MAX;
            assert!(state.accept(endpoint(65000), "b", &segment, now).is_err());
            assert_eq!(state.records.len(), total);
            state.purge_expired(now + ASSEMBLY_TTL);
            assert!(state
                .accept(endpoint(65000), "b", &segment, now + ASSEMBLY_TTL)
                .is_ok());
        }
    }
}
