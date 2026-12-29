//! Generalized 100% safe pure-Rust read-only SQLite 3 B-tree + WAL overlay reader.
//!
//! Supports reading arbitrary table rootpages from `sqlite_master`, full column decoding
//! including optional `BLOB` payload extraction, overflow page chains, and committed WAL frames.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::os::unix::fs::FileExt;

pub const DEFAULT_MAX_OVERFLOW_PAGES: usize = 32;
pub const DEFAULT_MAX_VISITED_PAGES: usize = 4_096;
pub const DEFAULT_MAX_WAL_FRAMES: usize = 8_192;

fn read_be_u16(buf: &[u8], offset: usize) -> Option<u16> {
    let b0 = *buf.get(offset)?;
    let b1 = *buf.get(offset.checked_add(1)?)?;
    Some(u16::from_be_bytes([b0, b1]))
}

fn read_be_u32(buf: &[u8], offset: usize) -> Option<u32> {
    let b0 = *buf.get(offset)?;
    let b1 = *buf.get(offset.checked_add(1)?)?;
    let b2 = *buf.get(offset.checked_add(2)?)?;
    let b3 = *buf.get(offset.checked_add(3)?)?;
    Some(u32::from_be_bytes([b0, b1, b2, b3]))
}

fn read_sqlite_varint(buf: &[u8], offset: usize) -> Option<(u64, usize)> {
    let mut val: u64 = 0;
    for i in 0..8 {
        let b = *buf.get(offset.checked_add(i)?)?;
        val = (val << 7) | u64::from(b & 0x7f);
        if (b & 0x80) == 0 {
            return Some((val, i + 1));
        }
    }
    let b9 = *buf.get(offset.checked_add(8)?)?;
    val = (val << 8) | u64::from(b9);
    Some((val, 9))
}

#[derive(Debug, Clone)]
pub enum SqliteValue {
    Null,
    Int(i64),
    Float,
    Text(String),
    Blob(Vec<u8>),
}

impl SqliteValue {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Text(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Int(v) => Some(*v),
            _ => None,
        }
    }

    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Blob(b) => Some(b.as_slice()),
            _ => None,
        }
    }
}

fn decode_record_columns(
    payload: &[u8],
    max_cols: usize,
    include_blobs: bool,
) -> Option<Vec<SqliteValue>> {
    let (hdr_size_u64, varint_len) = read_sqlite_varint(payload, 0)?;
    let hdr_size = usize::try_from(hdr_size_u64).ok()?;
    if hdr_size < varint_len || hdr_size > payload.len() {
        return None;
    }

    let mut serial_types = Vec::with_capacity(max_cols.min(32));
    let mut hdr_pos = varint_len;
    while hdr_pos < hdr_size && serial_types.len() < max_cols {
        let (stype, slen) = read_sqlite_varint(payload, hdr_pos)?;
        hdr_pos = hdr_pos.checked_add(slen)?;
        if hdr_pos > hdr_size {
            return None;
        }
        serial_types.push(stype);
    }

    let mut body_pos = hdr_size;
    let mut out = Vec::with_capacity(serial_types.len());
    for stype in serial_types {
        let val = match stype {
            0 => SqliteValue::Null,
            1 => {
                let b0 = *payload.get(body_pos)?;
                body_pos = body_pos.checked_add(1)?;
                SqliteValue::Int(i64::from(b0 as i8))
            }
            2 => {
                let b0 = *payload.get(body_pos)?;
                let b1 = *payload.get(body_pos.checked_add(1)?)?;
                body_pos = body_pos.checked_add(2)?;
                SqliteValue::Int(i64::from(i16::from_be_bytes([b0, b1])))
            }
            3 => {
                let b0 = i32::from(*payload.get(body_pos)?);
                let b1 = i32::from(*payload.get(body_pos.checked_add(1)?)?);
                let b2 = i32::from(*payload.get(body_pos.checked_add(2)?)?);
                body_pos = body_pos.checked_add(3)?;
                let raw = (b0 << 24) | (b1 << 16) | (b2 << 8);
                SqliteValue::Int(i64::from(raw >> 8))
            }
            4 => {
                let b0 = *payload.get(body_pos)?;
                let b1 = *payload.get(body_pos.checked_add(1)?)?;
                let b2 = *payload.get(body_pos.checked_add(2)?)?;
                let b3 = *payload.get(body_pos.checked_add(3)?)?;
                body_pos = body_pos.checked_add(4)?;
                SqliteValue::Int(i64::from(i32::from_be_bytes([b0, b1, b2, b3])))
            }
            5 => {
                let b0 = i64::from(*payload.get(body_pos)?);
                let b1 = i64::from(*payload.get(body_pos.checked_add(1)?)?);
                let b2 = i64::from(*payload.get(body_pos.checked_add(2)?)?);
                let b3 = i64::from(*payload.get(body_pos.checked_add(3)?)?);
                let b4 = i64::from(*payload.get(body_pos.checked_add(4)?)?);
                let b5 = i64::from(*payload.get(body_pos.checked_add(5)?)?);
                body_pos = body_pos.checked_add(6)?;
                let raw =
                    (b0 << 56) | (b1 << 48) | (b2 << 40) | (b3 << 32) | (b4 << 24) | (b5 << 16);
                SqliteValue::Int(raw >> 16)
            }
            6 => {
                let slice = payload.get(body_pos..body_pos.checked_add(8)?)?;
                let mut arr = [0u8; 8];
                arr.copy_from_slice(slice);
                body_pos = body_pos.checked_add(8)?;
                SqliteValue::Int(i64::from_be_bytes(arr))
            }
            7 => {
                let _slice = payload.get(body_pos..body_pos.checked_add(8)?)?;
                body_pos = body_pos.checked_add(8)?;
                SqliteValue::Float
            }
            8 => SqliteValue::Int(0),
            9 => SqliteValue::Int(1),
            10 | 11 => return None,
            n if n >= 12 && n % 2 == 0 => {
                let len = usize::try_from((n - 12) / 2).ok()?;
                let end = body_pos.checked_add(len)?;
                let slice = payload.get(body_pos..end)?;
                body_pos = end;
                if include_blobs {
                    SqliteValue::Blob(slice.to_vec())
                } else {
                    SqliteValue::Blob(Vec::new())
                }
            }
            n => {
                let len = usize::try_from((n.checked_sub(13)?) / 2).ok()?;
                let end = body_pos.checked_add(len)?;
                let slice = payload.get(body_pos..end)?;
                body_pos = end;
                SqliteValue::Text(String::from_utf8_lossy(slice).into_owned())
            }
        };
        out.push(val);
    }

    Some(out)
}

struct ScanScratch {
    free_pages: Vec<Vec<u8>>,
    ovf_page: Vec<u8>,
    payload: Vec<u8>,
}

impl ScanScratch {
    fn new() -> Self {
        Self {
            free_pages: Vec::new(),
            ovf_page: Vec::new(),
            payload: Vec::new(),
        }
    }
}

pub struct SqliteReader {
    db_file: File,
    db_len: u64,
    wal_file: Option<File>,
    wal_len: u64,
    page_size: usize,
    usable_size: usize,
    committed_wal_offsets: BTreeMap<u32, u64>,
}

impl SqliteReader {
    /// Validate SQLite header and overlay committed WAL frames if a `-wal` file is provided.
    pub fn open(db_file: File, db_len: u64, wal: Option<(File, u64)>) -> Option<Self> {
        if db_len < 100 {
            return None;
        }
        let mut hdr = [0u8; 100];
        db_file.read_exact_at(&mut hdr, 0).ok()?;
        if hdr.get(0..16) != Some(b"SQLite format 3\0".as_slice()) {
            return None;
        }

        let raw_psize = read_be_u16(&hdr, 16)?;
        let page_size: usize = if raw_psize == 1 {
            65_536
        } else {
            raw_psize as usize
        };
        if !(512..=65_536).contains(&page_size) || !page_size.is_power_of_two() {
            return None;
        }
        let reserved_space = hdr.get(20).copied().unwrap_or(0) as usize;
        let usable_size = page_size.saturating_sub(reserved_space);
        if usable_size < 480 {
            return None;
        }

        let mut committed_wal_offsets: BTreeMap<u32, u64> = BTreeMap::new();
        let mut saved_wal: Option<(File, u64)> = None;
        if let Some((wal_file, wal_len)) = wal {
            if wal_len >= 32 {
                let mut whdr = [0u8; 32];
                if wal_file.read_exact_at(&mut whdr, 0).is_ok() {
                    let magic = read_be_u32(&whdr, 0).unwrap_or(0);
                    let wal_psize_raw = read_be_u32(&whdr, 8).unwrap_or(0);
                    let wal_psize = if wal_psize_raw == 1 {
                        65_536usize
                    } else {
                        wal_psize_raw as usize
                    };
                    let salt1 = read_be_u32(&whdr, 16).unwrap_or(0);
                    let salt2 = read_be_u32(&whdr, 20).unwrap_or(0);

                    if (magic == 0x377f_0682 || magic == 0x377f_0683) && wal_psize == page_size {
                        let frame_size = 24usize.saturating_add(page_size) as u64;
                        let mut offset = 32u64;
                        let mut frames_read = 0usize;
                        let mut pending_offsets: Vec<(u32, u64)> = Vec::new();

                        while frames_read < DEFAULT_MAX_WAL_FRAMES
                            && offset
                                .checked_add(frame_size)
                                .is_some_and(|end| end <= wal_len)
                        {
                            frames_read += 1;
                            let mut fhdr = [0u8; 24];
                            if wal_file.read_exact_at(&mut fhdr, offset).is_err() {
                                break;
                            }
                            let pgno = read_be_u32(&fhdr, 0).unwrap_or(0);
                            let commit_db_size = read_be_u32(&fhdr, 4).unwrap_or(0);
                            let fsalt1 = read_be_u32(&fhdr, 8).unwrap_or(0);
                            let fsalt2 = read_be_u32(&fhdr, 12).unwrap_or(0);

                            if fsalt1 != salt1 || fsalt2 != salt2 || pgno == 0 {
                                break;
                            }

                            let Some(payload_off) = offset.checked_add(24) else {
                                break;
                            };
                            pending_offsets.push((pgno, payload_off));

                            if commit_db_size > 0 {
                                for (k, off) in pending_offsets.drain(..) {
                                    committed_wal_offsets.insert(k, off);
                                }
                            }

                            match offset.checked_add(frame_size) {
                                Some(next) => offset = next,
                                None => break,
                            }
                        }

                        if !committed_wal_offsets.is_empty() {
                            saved_wal = Some((wal_file, wal_len));
                        }
                    }
                }
            }
        }

        let (wal_file, wal_len) = match saved_wal {
            Some((f, l)) => (Some(f), l),
            None => (None, 0),
        };

        Some(Self {
            db_file,
            db_len,
            wal_file,
            wal_len,
            page_size,
            usable_size,
            committed_wal_offsets,
        })
    }

    fn read_page_into(&self, pgno: u32, buf: &mut Vec<u8>) -> bool {
        if pgno == 0 {
            return false;
        }
        if let (Some(wal_file), Some(&payload_off)) =
            (&self.wal_file, self.committed_wal_offsets.get(&pgno))
        {
            if payload_off
                .checked_add(self.page_size as u64)
                .is_some_and(|end| end <= self.wal_len)
            {
                buf.resize(self.page_size, 0);
                return wal_file.read_exact_at(buf, payload_off).is_ok();
            }
            return false;
        }
        let Some(byte_off) = u64::from(pgno - 1).checked_mul(self.page_size as u64) else {
            return false;
        };
        let Some(end_off) = byte_off.checked_add(self.page_size as u64) else {
            return false;
        };
        if end_off > self.db_len {
            return false;
        }
        buf.resize(self.page_size, 0);
        self.db_file.read_exact_at(buf, byte_off).is_ok()
    }

    fn extract_leaf_cell_payload_into(
        &self,
        page: &[u8],
        cell_offset: usize,
        max_payload: usize,
        out: &mut Vec<u8>,
        ovf_buf: &mut Vec<u8>,
    ) -> bool {
        out.clear();
        if self.usable_size < 480 || self.usable_size > page.len() {
            return false;
        }
        let Some((payload_len_u64, vlen1)) = read_sqlite_varint(page, cell_offset) else {
            return false;
        };
        let Some(pos_after_p) = cell_offset.checked_add(vlen1) else {
            return false;
        };
        let Some((_rowid, vlen2)) = read_sqlite_varint(page, pos_after_p) else {
            return false;
        };
        let Some(data_start) = pos_after_p.checked_add(vlen2) else {
            return false;
        };
        let Ok(p) = usize::try_from(payload_len_u64) else {
            return false;
        };
        if p == 0 || p > 1_048_576 {
            return false;
        }

        let Some(x) = self.usable_size.checked_sub(35) else {
            return false;
        };
        let Some(m_base) = self.usable_size.checked_sub(12) else {
            return false;
        };
        let Some(m) = (m_base * 32 / 255).checked_sub(23) else {
            return false;
        };

        if p <= x {
            let Some(data_end) = data_start.checked_add(p) else {
                return false;
            };
            if data_end > self.usable_size {
                return false;
            }
            let take = p.min(max_payload);
            let Some(slice_end) = data_start.checked_add(take) else {
                return false;
            };
            let Some(slice) = page.get(data_start..slice_end) else {
                return false;
            };
            out.extend_from_slice(slice);
            return true;
        }

        let Some(u_minus_4) = self.usable_size.checked_sub(4) else {
            return false;
        };
        if u_minus_4 == 0 {
            return false;
        }
        let Some(p_minus_m) = p.checked_sub(m) else {
            return false;
        };
        let Some(k) = m.checked_add(p_minus_m % u_minus_4) else {
            return false;
        };
        let local_len = if k <= x { k } else { m };
        let Some(local_end) = data_start.checked_add(local_len) else {
            return false;
        };
        let Some(local_tail_end) = local_end.checked_add(4) else {
            return false;
        };
        if local_tail_end > self.usable_size {
            return false;
        }

        let cap = p.min(max_payload);
        out.reserve(cap);
        let take_local = local_len.min(cap);
        let Some(local_slice_end) = data_start.checked_add(take_local) else {
            return false;
        };
        let Some(local_slice) = page.get(data_start..local_slice_end) else {
            return false;
        };
        out.extend_from_slice(local_slice);

        let Some(mut next_pgno) = read_be_u32(page, local_end) else {
            return false;
        };
        let mut ovf_steps = 0usize;
        while next_pgno != 0 && out.len() < cap && ovf_steps < DEFAULT_MAX_OVERFLOW_PAGES {
            ovf_steps += 1;
            if !self.read_page_into(next_pgno, ovf_buf) {
                return false;
            }
            let Some(next) = read_be_u32(ovf_buf, 0) else {
                return false;
            };
            next_pgno = next;
            let Some(avail) = ovf_buf.get(4..self.usable_size) else {
                return false;
            };
            let need = cap - out.len();
            let take_n = avail.len().min(need);
            let Some(chunk) = avail.get(..take_n) else {
                return false;
            };
            out.extend_from_slice(chunk);
        }

        true
    }

    fn traverse_table_btree(
        &self,
        pgno: u32,
        depth: u8,
        max_payload: usize,
        visited: &mut BTreeSet<u32>,
        scratch: &mut ScanScratch,
        on_leaf_record: &mut dyn FnMut(&[u8]),
    ) {
        if pgno == 0
            || depth > 12
            || visited.len() >= DEFAULT_MAX_VISITED_PAGES
            || !visited.insert(pgno)
        {
            return;
        }
        let mut page = scratch.free_pages.pop().unwrap_or_default();
        if !self.read_page_into(pgno, &mut page) {
            scratch.free_pages.push(page);
            return;
        }
        let bhdr = if pgno == 1 { 100usize } else { 0usize };
        let Some(&page_type) = page.get(bhdr) else {
            scratch.free_pages.push(page);
            return;
        };
        let Some(cell_count_u16) = read_be_u16(&page, bhdr + 3) else {
            scratch.free_pages.push(page);
            return;
        };
        let cell_count = (cell_count_u16 as usize).min(2048);

        match page_type {
            0x0d => {
                let ptr_base = bhdr + 8;
                for i in 0..cell_count {
                    let Some(cell_off_u16) = read_be_u16(&page, ptr_base + i * 2) else {
                        break;
                    };
                    if self.extract_leaf_cell_payload_into(
                        &page,
                        cell_off_u16 as usize,
                        max_payload,
                        &mut scratch.payload,
                        &mut scratch.ovf_page,
                    ) {
                        on_leaf_record(&scratch.payload);
                    }
                }
                scratch.free_pages.push(page);
            }
            0x05 => {
                let Some(right_child) = read_be_u32(&page, bhdr + 8) else {
                    scratch.free_pages.push(page);
                    return;
                };
                let ptr_base = bhdr + 12;
                let mut child_pages = Vec::with_capacity(cell_count + 1);
                for i in 0..cell_count {
                    let Some(cell_off_u16) = read_be_u16(&page, ptr_base + i * 2) else {
                        break;
                    };
                    if let Some(left_child) = read_be_u32(&page, cell_off_u16 as usize) {
                        child_pages.push(left_child);
                    }
                }
                child_pages.push(right_child);
                scratch.free_pages.push(page);
                for child_pgno in child_pages {
                    self.traverse_table_btree(
                        child_pgno,
                        depth + 1,
                        max_payload,
                        visited,
                        scratch,
                        on_leaf_record,
                    );
                }
            }
            _ => {
                scratch.free_pages.push(page);
            }
        }
    }

    /// Locate the root page number of `table_name` via `sqlite_master` (page 1).
    pub fn find_table_rootpage(&self, table_name: &str) -> Option<u32> {
        let mut target_rootpage: Option<u32> = None;
        let mut master_visited = BTreeSet::new();
        let mut scratch = ScanScratch::new();
        self.traverse_table_btree(
            1,
            0,
            16_384,
            &mut master_visited,
            &mut scratch,
            &mut |payload| {
                if target_rootpage.is_some() {
                    return;
                }
                let Some(cols) = decode_record_columns(payload, 5, false) else {
                    return;
                };
                let is_table = cols.first().and_then(SqliteValue::as_str) == Some("table");
                let is_target = cols.get(1).and_then(SqliteValue::as_str) == Some(table_name);
                if is_table && is_target {
                    if let Some(rp) = cols.get(3).and_then(SqliteValue::as_i64) {
                        if let Ok(rp_u32) = u32::try_from(rp) {
                            if rp_u32 >= 2 {
                                target_rootpage = Some(rp_u32);
                            }
                        }
                    }
                }
            },
        );
        target_rootpage
    }

    /// Scan all rows in the table B-tree rooted at `rootpage`.
    pub fn scan_table(
        &self,
        rootpage: u32,
        max_cols: usize,
        include_blobs: bool,
        max_payload: usize,
        on_row: &mut dyn FnMut(Vec<SqliteValue>),
    ) {
        let mut visited = BTreeSet::new();
        let mut scratch = ScanScratch::new();
        self.traverse_table_btree(
            rootpage,
            0,
            max_payload,
            &mut visited,
            &mut scratch,
            &mut |payload| {
                if let Some(cols) = decode_record_columns(payload, max_cols, include_blobs) {
                    on_row(cols);
                }
            },
        );
    }

    /// Zero-copy scan of a single BLOB column: parses serial types only up to `blob_col_idx`
    /// and passes a borrowed `&[u8]` slice directly into `on_blob` without allocating `Vec<SqliteValue>`.
    pub fn scan_table_column_blobs(
        &self,
        rootpage: u32,
        blob_col_idx: usize,
        max_payload: usize,
        on_blob: &mut dyn FnMut(&[u8]),
    ) {
        let mut visited = BTreeSet::new();
        let mut scratch = ScanScratch::new();
        self.traverse_table_btree(
            rootpage,
            0,
            max_payload,
            &mut visited,
            &mut scratch,
            &mut |payload| {
            let Some((hdr_size_u64, varint_len)) = read_sqlite_varint(payload, 0) else {
                return;
            };
            let Ok(hdr_size) = usize::try_from(hdr_size_u64) else {
                return;
            };
            if hdr_size < varint_len || hdr_size > payload.len() {
                return;
            }
            let mut hdr_pos = varint_len;
            let mut body_pos = hdr_size;
            for col in 0..=blob_col_idx {
                if hdr_pos >= hdr_size {
                    return;
                }
                let Some((stype, slen)) = read_sqlite_varint(payload, hdr_pos) else {
                    return;
                };
                hdr_pos = match hdr_pos.checked_add(slen) {
                    Some(p) if p <= hdr_size => p,
                    _ => return,
                };
                let byte_len = match stype {
                    0 | 8 | 9 => 0usize,
                    1 => 1,
                    2 => 2,
                    3 => 3,
                    4 => 4,
                    5 => 6,
                    6 | 7 => 8,
                    10 | 11 => return,
                    n if n >= 12 && n % 2 == 0 => {
                        let Ok(l) = usize::try_from((n - 12) / 2) else {
                            return;
                        };
                        if col == blob_col_idx {
                            if let Some(end) = body_pos.checked_add(l) {
                                if let Some(slice) = payload.get(body_pos..end) {
                                    on_blob(slice);
                                }
                            }
                            return;
                        }
                        l
                    }
                    n => match n.checked_sub(13).and_then(|v| usize::try_from(v / 2).ok()) {
                        Some(l) => l,
                        None => return,
                    },
                };
                if col == blob_col_idx {
                    return;
                }
                body_pos = match body_pos.checked_add(byte_len) {
                    Some(p) if p <= payload.len() => p,
                    _ => return,
                };
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::{self, OpenOptions};
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;

    fn make_temp_pair(tag: &str) -> (std::path::PathBuf, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("agy_sqlite_wal_{tag}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        (dir.join("test.db"), dir.join("test.db-wal"))
    }

    fn write_wal_frame(buf: &mut Vec<u8>, pgno: u32, commit_db_size: u32, salt1: u32, salt2: u32, page: &[u8]) {
        let mut fhdr = [0u8; 24];
        fhdr[0..4].copy_from_slice(&pgno.to_be_bytes());
        fhdr[4..8].copy_from_slice(&commit_db_size.to_be_bytes());
        fhdr[8..12].copy_from_slice(&salt1.to_be_bytes());
        fhdr[12..16].copy_from_slice(&salt2.to_be_bytes());
        buf.extend_from_slice(&fhdr);
        buf.extend_from_slice(page);
    }

    #[test]
    fn lazy_wal_offsets_commit_uncommitted_and_read_error_no_fallback() {
        let (db_path, wal_path) = make_temp_pair("lazy_offsets");
        let psize = 4096usize;
        let salt1 = 0x1122_3344u32;
        let salt2 = 0x5566_7788u32;

        // 3-page SQLite file: page 1 valid header, page 2 = 0xAA, page 3 = 0xBB.
        let mut db_bytes = vec![0u8; psize * 3];
        db_bytes[0..16].copy_from_slice(b"SQLite format 3\0");
        db_bytes[16..18].copy_from_slice(&(psize as u16).to_be_bytes());
        db_bytes[psize..psize * 2].fill(0xAA);
        db_bytes[psize * 2..psize * 3].fill(0xBB);
        fs::write(&db_path, &db_bytes).unwrap();

        // WAL: header + committed overwrite of page 2 (0xCC) + uncommitted overwrite of page 3 (0xDD).
        let mut wal_bytes = Vec::new();
        let mut whdr = [0u8; 32];
        whdr[0..4].copy_from_slice(&0x377f_0682u32.to_be_bytes());
        whdr[8..12].copy_from_slice(&(psize as u32).to_be_bytes());
        whdr[16..20].copy_from_slice(&salt1.to_be_bytes());
        whdr[20..24].copy_from_slice(&salt2.to_be_bytes());
        wal_bytes.extend_from_slice(&whdr);

        let page2_new = vec![0xCCu8; psize];
        let page3_uncommitted = vec![0xDDu8; psize];
        write_wal_frame(&mut wal_bytes, 2, 3, salt1, salt2, &page2_new);
        write_wal_frame(&mut wal_bytes, 3, 0, salt1, salt2, &page3_uncommitted);
        fs::write(&wal_path, &wal_bytes).unwrap();

        let db_file = File::open(&db_path).unwrap();
        let wal_file = File::open(&wal_path).unwrap();
        let reader = SqliteReader::open(db_file, db_bytes.len() as u64, Some((wal_file, wal_bytes.len() as u64)))
            .expect("open sqlite reader");

        let mut buf = Vec::new();
        assert!(reader.read_page_into(2, &mut buf));
        assert!(buf.iter().all(|&b| b == 0xCC), "committed WAL frame must overwrite page 2");

        assert!(reader.read_page_into(3, &mut buf));
        assert!(buf.iter().all(|&b| b == 0xBB), "uncommitted WAL frame must be ignored");

        // Truncating the WAL after open makes the lazy read fail without falling back to stale 0xAA DB page.
        let mut trunc = OpenOptions::new().write(true).open(&wal_path).unwrap();
        trunc.set_len(32).unwrap();
        trunc.flush().unwrap();
        assert!(!reader.read_page_into(2, &mut buf), "WAL read error must return false without stale DB fallback");

        if let Some(dir) = db_path.parent() {
            let _ = fs::remove_dir_all(dir);
        }
    }
}
