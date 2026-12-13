use serde::{Deserialize, Serialize};
use sha1::{Digest, Sha1};
use std::collections::BTreeMap;
use thiserror::Error;

const MAX_DEPTH: usize = 64;

#[derive(Debug, Error)]
pub enum BencodeError {
    #[error("unexpected end of input")]
    Eof,
    #[error("invalid bencode syntax at offset {0}: {1}")]
    Syntax(usize, String),
    #[error("trailing bytes after root value")]
    TrailingBytes,
    #[error("nesting depth exceeded")]
    DepthExceeded,
    #[error("invalid torrent metadata: {0}")]
    InvalidTorrent(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BValue {
    Int(i64),
    Bytes(Vec<u8>),
    List(Vec<BValue>),
    Dict(BTreeMap<Vec<u8>, BValue>),
}

impl BValue {
    pub fn as_dict(&self) -> Option<&BTreeMap<Vec<u8>, BValue>> {
        match self {
            BValue::Dict(d) => Some(d),
            _ => None,
        }
    }

    pub fn as_dict_mut(&mut self) -> Option<&mut BTreeMap<Vec<u8>, BValue>> {
        match self {
            BValue::Dict(d) => Some(d),
            _ => None,
        }
    }

    pub fn as_list(&self) -> Option<&[BValue]> {
        match self {
            BValue::List(l) => Some(l),
            _ => None,
        }
    }

    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            BValue::Bytes(b) => Some(b),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        self.as_bytes().and_then(|b| std::str::from_utf8(b).ok())
    }

    pub fn as_int(&self) -> Option<i64> {
        match self {
            BValue::Int(i) => Some(*i),
            _ => None,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode_into(&mut out);
        out
    }

    pub fn encode_into(&self, out: &mut Vec<u8>) {
        match self {
            BValue::Int(i) => {
                out.push(b'i');
                out.extend_from_slice(i.to_string().as_bytes());
                out.push(b'e');
            }
            BValue::Bytes(b) => {
                out.extend_from_slice(b.len().to_string().as_bytes());
                out.push(b':');
                out.extend_from_slice(b);
            }
            BValue::List(list) => {
                out.push(b'l');
                for item in list {
                    item.encode_into(out);
                }
                out.push(b'e');
            }
            BValue::Dict(dict) => {
                out.push(b'd');
                for (k, v) in dict {
                    out.extend_from_slice(k.len().to_string().as_bytes());
                    out.push(b':');
                    out.extend_from_slice(k);
                    v.encode_into(out);
                }
                out.push(b'e');
            }
        }
    }
}

pub fn decode(input: &[u8]) -> Result<BValue, BencodeError> {
    let (val, pos) = decode_at(input, 0, 0)?;
    if pos != input.len() {
        return Err(BencodeError::TrailingBytes);
    }
    Ok(val)
}

fn decode_at(input: &[u8], pos: usize, depth: usize) -> Result<(BValue, usize), BencodeError> {
    if depth > MAX_DEPTH {
        return Err(BencodeError::DepthExceeded);
    }
    let &tag = input.get(pos).ok_or(BencodeError::Eof)?;
    match tag {
        b'i' => {
            let end_rel = input[pos + 1..]
                .iter()
                .position(|&b| b == b'e')
                .ok_or(BencodeError::Eof)?;
            let slice = &input[pos + 1..pos + 1 + end_rel];
            let s = std::str::from_utf8(slice)
                .map_err(|_| BencodeError::Syntax(pos, "non-utf8 int".into()))?;
            if s.is_empty()
                || s == "-0"
                || (s.starts_with('0') && s.len() > 1)
                || (s.starts_with("-0") && s.len() > 2)
            {
                return Err(BencodeError::Syntax(pos, format!("invalid integer '{s}'")));
            }
            let val = s
                .parse::<i64>()
                .map_err(|_| BencodeError::Syntax(pos, format!("integer overflow '{s}'")))?;
            Ok((BValue::Int(val), pos + 1 + end_rel + 1))
        }
        b'l' => {
            let mut cur = pos + 1;
            let mut items = Vec::new();
            loop {
                let &b = input.get(cur).ok_or(BencodeError::Eof)?;
                if b == b'e' {
                    return Ok((BValue::List(items), cur + 1));
                }
                let (item, next) = decode_at(input, cur, depth + 1)?;
                items.push(item);
                cur = next;
            }
        }
        b'd' => {
            let mut cur = pos + 1;
            let mut map = BTreeMap::new();
            loop {
                let &b = input.get(cur).ok_or(BencodeError::Eof)?;
                if b == b'e' {
                    return Ok((BValue::Dict(map), cur + 1));
                }
                let (key_val, after_key) = decode_at(input, cur, depth + 1)?;
                let key = match key_val {
                    BValue::Bytes(k) => k,
                    _ => return Err(BencodeError::Syntax(cur, "dict key must be bytes".into())),
                };
                if map.contains_key(&key) {
                    return Err(BencodeError::Syntax(cur, "duplicate dict key".into()));
                }
                let (val, after_val) = decode_at(input, after_key, depth + 1)?;
                map.insert(key, val);
                cur = after_val;
            }
        }
        b'0'..=b'9' => {
            let colon_rel = input[pos..]
                .iter()
                .position(|&b| b == b':')
                .ok_or(BencodeError::Eof)?;
            let len_str = std::str::from_utf8(&input[pos..pos + colon_rel])
                .map_err(|_| BencodeError::Syntax(pos, "bad byte len".into()))?;
            if len_str.starts_with('0') && len_str.len() > 1 {
                return Err(BencodeError::Syntax(pos, "leading zero in byte length".into()));
            }
            let len = len_str
                .parse::<usize>()
                .map_err(|_| BencodeError::Syntax(pos, "invalid byte length".into()))?;
            let start = pos + colon_rel + 1;
            let end = start
                .checked_add(len)
                .ok_or_else(|| BencodeError::Syntax(pos, "byte length overflow".into()))?;
            if end > input.len() {
                return Err(BencodeError::Eof);
            }
            Ok((BValue::Bytes(input[start..end].to_vec()), end))
        }
        other => Err(BencodeError::Syntax(pos, format!("unexpected byte 0x{other:02x}"))),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TorrentFileEntry {
    pub path: String,
    pub size_bytes: u64,
}

#[derive(Debug, Clone)]
pub struct CanonicalTorrent {
    pub name: String,
    pub infohash: [u8; 20],
    pub info_bytes: Vec<u8>,
    pub size_bytes: u64,
    pub files: Vec<TorrentFileEntry>,
}

/// Decode uploaded `.torrent`, sanitize/enforce `private = 1` and `source = source_flag`,
/// validate paths/pieces, and extract canonical `info_bytes` + SHA-1 `infohash`.
pub fn canonicalize_torrent_upload(
    raw_torrent: &[u8],
    source_flag: &str,
) -> Result<CanonicalTorrent, BencodeError> {
    let root = decode(raw_torrent)?;
    let root_dict = root
        .as_dict()
        .ok_or_else(|| BencodeError::InvalidTorrent("root must be a dict".into()))?;
    let info_val = root_dict
        .get(b"info".as_slice())
        .ok_or_else(|| BencodeError::InvalidTorrent("missing info dictionary".into()))?;
    let mut info = info_val
        .as_dict()
        .ok_or_else(|| BencodeError::InvalidTorrent("info must be a dict".into()))?
        .clone();

    let name = info
        .get(b"name.utf-8".as_slice())
        .or_else(|| info.get(b"name".as_slice()))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| BencodeError::InvalidTorrent("missing valid torrent name".into()))?
        .to_string();
    validate_safe_segment(&name)?;

    let piece_len = info
        .get(b"piece length".as_slice())
        .and_then(|v| v.as_int())
        .ok_or_else(|| BencodeError::InvalidTorrent("missing piece length".into()))?;
    if piece_len <= 0 {
        return Err(BencodeError::InvalidTorrent("piece length must be positive".into()));
    }

    let pieces = info
        .get(b"pieces".as_slice())
        .and_then(|v| v.as_bytes())
        .ok_or_else(|| BencodeError::InvalidTorrent("missing pieces".into()))?;
    if pieces.is_empty() || pieces.len() % 20 != 0 {
        return Err(BencodeError::InvalidTorrent(
            "pieces must be a non-empty multiple of 20 bytes".into(),
        ));
    }

    let (size_bytes, files) = if let Some(file_list) = info.get(b"files".as_slice()).and_then(|v| v.as_list()) {
        if file_list.is_empty() {
            return Err(BencodeError::InvalidTorrent("multi-file torrent has 0 files".into()));
        }
        let mut total: u64 = 0;
        let mut entries = Vec::with_capacity(file_list.len());
        for f in file_list {
            let fdict = f
                .as_dict()
                .ok_or_else(|| BencodeError::InvalidTorrent("file entry must be dict".into()))?;
            let length = fdict
                .get(b"length".as_slice())
                .and_then(|v| v.as_int())
                .and_then(|n| u64::try_from(n).ok())
                .ok_or_else(|| BencodeError::InvalidTorrent("invalid file length".into()))?;
            let path_parts = fdict
                .get(b"path.utf-8".as_slice())
                .or_else(|| fdict.get(b"path".as_slice()))
                .and_then(|v| v.as_list())
                .ok_or_else(|| BencodeError::InvalidTorrent("missing file path".into()))?;
            if path_parts.is_empty() {
                return Err(BencodeError::InvalidTorrent("empty file path".into()));
            }
            let mut segs = Vec::with_capacity(path_parts.len());
            for seg_v in path_parts {
                let seg = seg_v
                    .as_str()
                    .ok_or_else(|| BencodeError::InvalidTorrent("non-utf8 path segment".into()))?;
                validate_safe_segment(seg)?;
                segs.push(seg);
            }
            total = total
                .checked_add(length)
                .ok_or_else(|| BencodeError::InvalidTorrent("total size overflow".into()))?;
            entries.push(TorrentFileEntry {
                path: segs.join("/"),
                size_bytes: length,
            });
        }
        (total, entries)
    } else {
        let length = info
            .get(b"length".as_slice())
            .and_then(|v| v.as_int())
            .and_then(|n| u64::try_from(n).ok())
            .ok_or_else(|| BencodeError::InvalidTorrent("missing valid single-file length".into()))?;
        (
            length,
            vec![TorrentFileEntry {
                path: name.clone(),
                size_bytes: length,
            }],
        )
    };

    if size_bytes == 0 {
        return Err(BencodeError::InvalidTorrent("torrent size must be > 0".into()));
    }

    // Enforce closed-swarm private flag and canonical source tag
    info.insert(b"private".to_vec(), BValue::Int(1));
    info.insert(b"source".to_vec(), BValue::Bytes(source_flag.as_bytes().to_vec()));

    let info_bytes = BValue::Dict(info).encode();
    let mut hasher = Sha1::new();
    hasher.update(&info_bytes);
    let infohash: [u8; 20] = hasher.finalize().into();

    Ok(CanonicalTorrent {
        name,
        infohash,
        info_bytes,
        size_bytes,
        files,
    })
}

fn validate_safe_segment(seg: &str) -> Result<(), BencodeError> {
    if seg.is_empty() || seg == "." || seg == ".." || seg.contains('\0') || seg.contains('/') || seg.contains('\\') {
        return Err(BencodeError::InvalidTorrent(format!("unsafe path segment '{seg}'")));
    }
    Ok(())
}

/// O(1) download torrent generator: splices `announce`, optional BEP-12 `announce-list`,
/// optional `comment`, and pre-computed `info_bytes` in exact canonical key order
/// (`announce` < `announce-list` < `comment` < `info`) WITHOUT decoding `pieces`.
pub fn splice_download_torrent(
    info_bytes: &[u8],
    announce_url: &str,
    announce_tiers: &[Vec<String>],
    comment: Option<&str>,
) -> Vec<u8> {
    let extra = 128 + announce_url.len() + comment.map_or(0, str::len);
    let mut out = Vec::with_capacity(extra + info_bytes.len());
    out.push(b'd');

    // 1. "announce"
    write_bencode_str(&mut out, b"announce");
    write_bencode_str(&mut out, announce_url.as_bytes());

    // 2. "announce-list" (BEP 12)
    if !announce_tiers.is_empty() {
        write_bencode_str(&mut out, b"announce-list");
        out.push(b'l');
        for tier in announce_tiers {
            out.push(b'l');
            for url in tier {
                write_bencode_str(&mut out, url.as_bytes());
            }
            out.push(b'e');
        }
        out.push(b'e');
    }

    // 3. "comment"
    if let Some(c) = comment.filter(|c| !c.is_empty()) {
        write_bencode_str(&mut out, b"comment");
        write_bencode_str(&mut out, c.as_bytes());
    }

    // 4. "info" -> pre-validated canonical raw slice
    write_bencode_str(&mut out, b"info");
    out.extend_from_slice(info_bytes);

    out.push(b'e');
    out
}

fn write_bencode_str(out: &mut Vec<u8>, s: &[u8]) {
    out.extend_from_slice(s.len().to_string().as_bytes());
    out.push(b':');
    out.extend_from_slice(s);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_torrent_bytes() -> Vec<u8> {
        let mut info = BTreeMap::new();
        info.insert(b"length".to_vec(), BValue::Int(12345));
        info.insert(b"name".to_vec(), BValue::Bytes(b"Album - 2026".to_vec()));
        info.insert(b"piece length".to_vec(), BValue::Int(16384));
        info.insert(b"pieces".to_vec(), BValue::Bytes(vec![0xAA; 20]));

        let mut root = BTreeMap::new();
        root.insert(b"announce".to_vec(), BValue::Bytes(b"http://old.tracker/announce".to_vec()));
        root.insert(b"info".to_vec(), BValue::Dict(info));
        BValue::Dict(root).encode()
    }

    #[test]
    fn canonicalize_and_splice_roundtrip() {
        let raw = sample_torrent_bytes();
        let parsed = canonicalize_torrent_upload(&raw, "OBOL").unwrap();
        assert_eq!(parsed.name, "Album - 2026");
        assert_eq!(parsed.size_bytes, 12345);
        assert_eq!(parsed.files.len(), 1);

        let dl = splice_download_torrent(
            &parsed.info_bytes,
            "https://obol.example/abc123/announce",
            &[vec!["https://obol.example/abc123/announce".into()]],
            Some("https://obol.example/torrents/1"),
        );

        let decoded = decode(&dl).unwrap();
        let dict = decoded.as_dict().unwrap();
        assert_eq!(
            dict.get(b"announce".as_slice()).unwrap().as_str().unwrap(),
            "https://obol.example/abc123/announce"
        );
        let dl_info = dict.get(b"info".as_slice()).unwrap().encode();
        assert_eq!(dl_info, parsed.info_bytes);
        assert_eq!(
            dict.get(b"info".as_slice())
                .unwrap()
                .as_dict()
                .unwrap()
                .get(b"private".as_slice())
                .unwrap()
                .as_int(),
            Some(1)
        );
        assert_eq!(
            dict.get(b"info".as_slice())
                .unwrap()
                .as_dict()
                .unwrap()
                .get(b"source".as_slice())
                .unwrap()
                .as_str(),
            Some("OBOL")
        );
    }

    #[test]
    fn rejects_path_traversal_and_bad_ints() {
        let mut info = BTreeMap::new();
        info.insert(
            b"files".to_vec(),
            BValue::List(vec![BValue::Dict(BTreeMap::from([
                (b"length".to_vec(), BValue::Int(100)),
                (
                    b"path".to_vec(),
                    BValue::List(vec![
                        BValue::Bytes(b"..".to_vec()),
                        BValue::Bytes(b"evil".to_vec()),
                    ]),
                ),
            ]))]),
        );
        info.insert(b"name".to_vec(), BValue::Bytes(b"dir".to_vec()));
        info.insert(b"piece length".to_vec(), BValue::Int(16384));
        info.insert(b"pieces".to_vec(), BValue::Bytes(vec![1; 20]));
        let raw = BValue::Dict(BTreeMap::from([(b"info".to_vec(), BValue::Dict(info))])).encode();

        assert!(canonicalize_torrent_upload(&raw, "OBOL").is_err());
        assert!(decode(b"i-0e").is_err());
        assert!(decode(b"i01e").is_err());
    }
}
