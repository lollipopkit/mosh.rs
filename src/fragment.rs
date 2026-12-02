use std::collections::BTreeMap;

use crate::error::{MoshError, Result};

/// Fragment header size in bytes: 8-byte `id` + 2-byte `(final << 15) | fragment_num`.
pub const FRAGMENT_HEADER_LEN: usize = 10;

/// Conservative default fragment payload size safe under IPv4/IPv6 minimum MTU (1280 bytes).
/// Leaves headroom for IPv6 (40) + UDP (8) + wire nonce (8) + timestamps (4) + tag (16) + frag hdr (10).
pub const DEFAULT_MAX_FRAGMENT_PAYLOAD: usize = 1180;

/// Safety cap on fragments per instruction to bound memory under malformed input.
pub const MAX_FRAGMENTS_PER_MESSAGE: usize = 4096;

/// Safety cap on total buffered/assembled compressed bytes per instruction (8 MiB).
pub const MAX_ASSEMBLED_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fragment {
    pub id: u64,
    pub fragment_num: u16,
    pub is_final: bool,
    pub contents: Vec<u8>,
}

impl Fragment {
    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.fragment_num > 0x7FFF {
            return Err(MoshError::InvalidFragment(
                "fragment number exceeds 15 bits",
            ));
        }
        let mut out = Vec::with_capacity(FRAGMENT_HEADER_LEN + self.contents.len());
        out.extend_from_slice(&self.id.to_be_bytes());
        let num_and_final = self.fragment_num | if self.is_final { 0x8000 } else { 0 };
        out.extend_from_slice(&num_and_final.to_be_bytes());
        out.extend_from_slice(&self.contents);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < FRAGMENT_HEADER_LEN {
            return Err(MoshError::InvalidFragment(
                "fragment shorter than 10-byte header",
            ));
        }
        let id = u64::from_be_bytes(bytes[0..8].try_into().unwrap());
        let num_and_final = u16::from_be_bytes([bytes[8], bytes[9]]);
        let is_final = (num_and_final & 0x8000) != 0;
        let fragment_num = num_and_final & 0x7FFF;
        Ok(Self {
            id,
            fragment_num,
            is_final,
            contents: bytes[FRAGMENT_HEADER_LEN..].to_vec(),
        })
    }
}

/// Splits compressed `TransportInstruction` payloads into MTU-safe fragments.
#[derive(Debug)]
pub struct Fragmenter {
    next_id: u64,
    max_payload: usize,
}

impl Fragmenter {
    pub fn new(max_payload: usize) -> Self {
        Self {
            next_id: 0,
            max_payload: max_payload.max(64),
        }
    }

    pub fn split(&mut self, payload: &[u8]) -> Result<Vec<Fragment>> {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);

        if payload.is_empty() {
            return Ok(vec![Fragment {
                id,
                fragment_num: 0,
                is_final: true,
                contents: Vec::new(),
            }]);
        }

        let chunks: Vec<&[u8]> = payload.chunks(self.max_payload).collect();
        if chunks.len() > 0x8000 {
            return Err(MoshError::InvalidFragment(
                "payload requires more than 32768 fragments",
            ));
        }
        let last = chunks.len() - 1;
        Ok(chunks
            .into_iter()
            .enumerate()
            .map(|(i, chunk)| Fragment {
                id,
                fragment_num: i as u16,
                is_final: i == last,
                contents: chunk.to_vec(),
            })
            .collect())
    }
}

impl Default for Fragmenter {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_FRAGMENT_PAYLOAD)
    }
}

/// Reassembles incoming fragments belonging to the latest instruction `id`.
#[derive(Debug, Default)]
pub struct FragmentAssembler {
    completed_max_id: Option<u64>,
    in_progress_id: Option<u64>,
    final_num: Option<u16>,
    parts: BTreeMap<u16, Vec<u8>>,
    buffered_bytes: usize,
}

impl FragmentAssembler {
    pub fn new() -> Self {
        Self::default()
    }

    /// Feeds one decoded fragment; returns the complete reassembled payload once all parts arrive.
    ///
    /// All validation occurs before mutating state so malformed fragments cannot corrupt an
    /// active reassembly.
    pub fn push(&mut self, fragment: Fragment) -> Result<Option<Vec<u8>>> {
        if self
            .completed_max_id
            .is_some_and(|done| fragment.id <= done)
        {
            return Ok(None);
        }
        if self.in_progress_id.is_some_and(|cur| fragment.id < cur) {
            return Ok(None);
        }

        if usize::from(fragment.fragment_num) >= MAX_FRAGMENTS_PER_MESSAGE {
            return Err(MoshError::InvalidFragment("fragment index exceeds cap"));
        }
        if fragment.contents.len() > MAX_ASSEMBLED_BYTES {
            return Err(MoshError::InvalidFragment("fragment exceeds byte limit"));
        }

        let same_message = self.in_progress_id == Some(fragment.id);
        if same_message {
            if let Some(existing_final) = self.final_num {
                if fragment.is_final && fragment.fragment_num != existing_final {
                    return Err(MoshError::InvalidFragment("conflicting final fragment"));
                }
                if fragment.fragment_num > existing_final {
                    return Err(MoshError::InvalidFragment(
                        "fragment index exceeds final fragment",
                    ));
                }
            }
            if fragment.is_final
                && self
                    .parts
                    .keys()
                    .next_back()
                    .is_some_and(|&max_idx| max_idx > fragment.fragment_num)
            {
                return Err(MoshError::InvalidFragment(
                    "existing fragment exceeds final fragment",
                ));
            }
            if self.parts.contains_key(&fragment.fragment_num) {
                return Ok(None);
            }
            let next_bytes = self
                .buffered_bytes
                .checked_add(fragment.contents.len())
                .ok_or(MoshError::InvalidFragment("assembled size overflow"))?;
            if next_bytes > MAX_ASSEMBLED_BYTES {
                return Err(MoshError::InvalidFragment(
                    "assembled payload exceeds byte limit",
                ));
            }
            self.buffered_bytes = next_bytes;
        } else {
            self.parts.clear();
            self.final_num = None;
            self.in_progress_id = Some(fragment.id);
            self.buffered_bytes = fragment.contents.len();
        }

        if fragment.is_final {
            self.final_num = Some(fragment.fragment_num);
        }
        self.parts.insert(fragment.fragment_num, fragment.contents);

        let Some(final_num) = self.final_num else {
            return Ok(None);
        };
        let expected_count = usize::from(final_num) + 1;
        if self.parts.len() != expected_count {
            return Ok(None);
        }

        let mut combined = Vec::with_capacity(self.buffered_bytes);
        for chunk in self.parts.values() {
            combined.extend_from_slice(chunk);
        }

        self.parts.clear();
        self.final_num = None;
        self.buffered_bytes = 0;
        self.in_progress_id = None;
        self.completed_max_id = Some(fragment.id);
        Ok(Some(combined))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_and_reassemble_out_of_order() {
        let mut fragmenter = Fragmenter::new(64);
        let original: Vec<u8> = (0..210u8).collect();
        let mut frags = fragmenter.split(&original).unwrap();
        assert_eq!(frags.len(), 4);

        frags.reverse();
        let dup = frags[1].clone();
        frags.insert(0, dup);

        let mut assembler = FragmentAssembler::new();
        let mut assembled = None;
        for f in frags {
            let wire = f.encode().unwrap();
            let decoded = Fragment::decode(&wire).unwrap();
            if let Some(done) = assembler.push(decoded).unwrap() {
                assembled = Some(done);
            }
        }
        assert_eq!(assembled.unwrap(), original);
    }

    #[test]
    fn newer_instruction_id_discards_incomplete_older_fragments() {
        let mut fragmenter = Fragmenter::new(64);
        let first = fragmenter.split(&[1u8; 150]).unwrap();
        let second = fragmenter.split(&[2u8; 90]).unwrap();

        let mut assembler = FragmentAssembler::new();
        assert!(assembler.push(first[0].clone()).unwrap().is_none());
        assert!(assembler.push(second[0].clone()).unwrap().is_none());
        let done = assembler.push(second[1].clone()).unwrap().unwrap();
        assert_eq!(done, vec![2u8; 90]);
        assert!(assembler.push(first[1].clone()).unwrap().is_none());
    }

    #[test]
    fn malformed_fragments_do_not_corrupt_in_progress_assembly() {
        let mut assembler = FragmentAssembler::new();
        let f0 = Fragment {
            id: 10,
            fragment_num: 0,
            is_final: false,
            contents: b"abc".to_vec(),
        };
        let f1 = Fragment {
            id: 10,
            fragment_num: 1,
            is_final: true,
            contents: b"def".to_vec(),
        };
        assert!(assembler.push(f0).unwrap().is_none());

        // Malformed fragment for a newer id must error without discarding id 10.
        let bad_newer = Fragment {
            id: 99,
            fragment_num: MAX_FRAGMENTS_PER_MESSAGE as u16,
            is_final: true,
            contents: b"bad".to_vec(),
        };
        assert!(assembler.push(bad_newer).is_err());

        // Completing id 10 must still succeed.
        assert_eq!(assembler.push(f1).unwrap().unwrap(), b"abcdef");
    }

    #[test]
    fn rejects_conflicting_final_and_handles_u64_max_without_duplicate() {
        let mut assembler = FragmentAssembler::new();
        assert!(
            assembler
                .push(Fragment {
                    id: 1,
                    fragment_num: 1,
                    is_final: true,
                    contents: b"b".to_vec(),
                })
                .unwrap()
                .is_none()
        );
        // Conflicting is_final at different index.
        assert!(
            assembler
                .push(Fragment {
                    id: 1,
                    fragment_num: 2,
                    is_final: true,
                    contents: b"c".to_vec(),
                })
                .is_err()
        );
        // Completing id 1 works.
        assert_eq!(
            assembler
                .push(Fragment {
                    id: 1,
                    fragment_num: 0,
                    is_final: false,
                    contents: b"a".to_vec(),
                })
                .unwrap()
                .unwrap(),
            b"ab"
        );

        // u64::MAX completes once and ignores duplicates.
        let max_frag = Fragment {
            id: u64::MAX,
            fragment_num: 0,
            is_final: true,
            contents: b"end".to_vec(),
        };
        assert_eq!(assembler.push(max_frag.clone()).unwrap().unwrap(), b"end");
        assert!(assembler.push(max_frag).unwrap().is_none());
    }

    #[test]
    fn enforces_assembled_byte_limit() {
        let mut assembler = FragmentAssembler::new();
        let half = vec![0u8; MAX_ASSEMBLED_BYTES / 2 + 1];
        assert!(
            assembler
                .push(Fragment {
                    id: 5,
                    fragment_num: 0,
                    is_final: false,
                    contents: half.clone(),
                })
                .unwrap()
                .is_none()
        );
        assert!(
            assembler
                .push(Fragment {
                    id: 5,
                    fragment_num: 1,
                    is_final: true,
                    contents: half,
                })
                .is_err()
        );
    }
}
