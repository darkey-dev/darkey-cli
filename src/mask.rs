//! Output masking: every occurrence of a secret value, or of its base64 / URL-encoded forms,
//! is replaced by `[darkey:NAME]`, including when it is split across read chunks.

use std::sync::Arc;

use aho_corasick::{AhoCorasick, MatchKind};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use zeroize::Zeroizing;

use crate::secrets::{Resolved, Secrets};

/// Raw values are always masked; encoded forms only from this length on, because short base64
/// fragments would match unrelated output.
const MIN_ENCODED_LEN: usize = 8;

/// Like JavaScript's `encodeURIComponent`.
const URI_COMPONENT: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

pub struct Masker {
    ac: Option<AhoCorasick>,
    patterns: Vec<Zeroizing<Vec<u8>>>,
    replacements: Vec<Vec<u8>>,
    max_len: usize,
}

impl std::fmt::Debug for Masker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Masker")
            .field("patterns", &self.patterns.len())
            .finish()
    }
}

impl Masker {
    pub fn new(secrets: &Secrets) -> Arc<Self> {
        Self::build(
            secrets
                .iter()
                .map(|(name, value)| (name, forms(value.as_bytes()))),
        )
    }

    /// Masks text secrets as [`Masker::new`] does, plus the contents of file secrets: see
    /// [`file_forms`].
    pub fn for_resolved(resolved: &Resolved) -> Arc<Self> {
        let text = resolved
            .secrets
            .iter()
            .map(|(name, value)| (name, forms(value.as_bytes())));
        let files = resolved
            .files
            .iter()
            .map(|(name, file)| (name.as_str(), file_forms(&file.content)));
        Self::build(text.chain(files))
    }

    fn build<'a>(
        entries: impl IntoIterator<Item = (&'a str, Vec<Zeroizing<Vec<u8>>>)>,
    ) -> Arc<Self> {
        let mut patterns: Vec<Zeroizing<Vec<u8>>> = Vec::new();
        let mut replacements = Vec::new();
        for (name, forms) in entries {
            let label = format!("[darkey:{name}]").into_bytes();
            for form in forms {
                if !patterns.iter().any(|p| **p == *form) {
                    patterns.push(form);
                    replacements.push(label.clone());
                }
            }
        }
        let max_len = patterns.iter().map(|p| p.len()).max().unwrap_or(0);
        let ac = (!patterns.is_empty()).then(|| {
            AhoCorasick::builder()
                .match_kind(MatchKind::LeftmostLongest)
                .build(patterns.iter().map(|p| p.as_slice()))
                .expect("patterns are small byte strings")
        });
        Arc::new(Self {
            ac,
            patterns,
            replacements,
            max_len,
        })
    }

    pub fn mask(&self, data: &[u8]) -> Vec<u8> {
        let Some(ac) = &self.ac else {
            return data.to_vec();
        };
        let mut out = Vec::with_capacity(data.len());
        let mut pos = 0;
        for m in ac.find_iter(data) {
            out.extend_from_slice(&data[pos..m.start()]);
            out.extend_from_slice(&self.replacements[m.pattern().as_usize()]);
            pos = m.end();
        }
        out.extend_from_slice(&data[pos..]);
        out
    }

    pub fn mask_str(&self, s: &str) -> String {
        String::from_utf8_lossy(&self.mask(s.as_bytes())).into_owned()
    }

    /// True if `tail` is the start of a pattern, so more bytes may complete a (longer) match.
    fn could_grow(&self, tail: &[u8]) -> bool {
        self.patterns
            .iter()
            .any(|p| p.len() > tail.len() && p.starts_with(tail))
    }
}

/// Masks a byte stream chunk by chunk. Holds back only the bytes that may be the start of a
/// secret, so prompts without a trailing newline are still shown promptly.
pub struct MaskStream {
    masker: Arc<Masker>,
    carry: Zeroizing<Vec<u8>>,
}

impl MaskStream {
    pub fn new(masker: Arc<Masker>) -> Self {
        Self {
            masker,
            carry: Zeroizing::new(Vec::new()),
        }
    }

    pub fn push(&mut self, chunk: &[u8]) -> Vec<u8> {
        let Some(ac) = &self.masker.ac else {
            return chunk.to_vec();
        };
        let mut buf = Zeroizing::new(std::mem::take(&mut *self.carry));
        buf.extend_from_slice(chunk);
        let len = buf.len();
        // Only a tail shorter than the longest pattern can still grow into a match.
        let cut = len.saturating_sub(self.masker.max_len.saturating_sub(1));
        let pending = |i: usize| i >= cut && self.masker.could_grow(&buf[i..]);

        let mut out = Vec::with_capacity(len);
        let mut pos = 0;
        let mut hold = None;
        for m in ac.find_iter(buf.as_slice()) {
            if let Some(i) = (pos.max(cut)..=m.start()).find(|&i| pending(i)) {
                hold = Some(i);
                break;
            }
            out.extend_from_slice(&buf[pos..m.start()]);
            out.extend_from_slice(&self.masker.replacements[m.pattern().as_usize()]);
            pos = m.end();
        }
        let hold = hold
            .or_else(|| (pos.max(cut)..len).find(|&i| pending(i)))
            .unwrap_or(len);
        out.extend_from_slice(&buf[pos..hold]);
        self.carry.extend_from_slice(&buf[hold..]);
        out
    }

    pub fn finish(mut self) -> Vec<u8> {
        let rest = std::mem::take(&mut *self.carry);
        let out = self.masker.mask(&rest);
        drop(Zeroizing::new(rest));
        out
    }
}

/// Byte strings that reveal `value`: itself, its URL-encoded and base64 forms, and the part of
/// its base64 encoding that stays the same whatever bytes surround it (e.g. `user:KEY` in a
/// Basic auth header, or `KEY\n` from `echo $KEY | base64`).
fn forms(value: &[u8]) -> Vec<Zeroizing<Vec<u8>>> {
    let mut out: Vec<Zeroizing<Vec<u8>>> = Vec::new();
    if value.is_empty() {
        return out;
    }
    let mut push = |v: Vec<u8>, min: usize| {
        let v = Zeroizing::new(v);
        if v.len() >= min && !out.contains(&v) {
            out.push(v);
        }
    };
    push(value.to_vec(), 1);

    if let Ok(s) = std::str::from_utf8(value) {
        let upper = utf8_percent_encode(s, URI_COMPONENT).to_string();
        let lower = lowercase_percent_escapes(&upper);
        let form = upper.replace("%20", "+");
        for v in [upper, lower, form] {
            if v.as_bytes() != value {
                push(v.into_bytes(), MIN_ENCODED_LEN);
            }
        }
    }

    for engine in [&STANDARD, &STANDARD_NO_PAD, &URL_SAFE, &URL_SAFE_NO_PAD] {
        push(engine.encode(value).into_bytes(), MIN_ENCODED_LEN);
    }
    for engine in [&STANDARD_NO_PAD, &URL_SAFE_NO_PAD] {
        for offset in 0..3 {
            let mut shifted = Zeroizing::new(vec![0u8; offset]);
            shifted.extend_from_slice(value);
            let encoded = Zeroizing::new(engine.encode(&*shifted).into_bytes());
            // The first group mixes in preceding bytes, a trailing partial group following ones.
            let start = if offset == 0 { 0 } else { 4 };
            let end = shifted.len() / 3 * 4;
            if end > start {
                push(encoded[start..end].to_vec(), MIN_ENCODED_LEN);
            }
        }
    }
    out
}

/// A line of a text file is masked on its own from this length on, so a partial print (`head`,
/// `grep`) does not reveal a key; shorter lines are too common to mask.
const MIN_FILE_LINE_LEN: usize = 16;

/// Byte strings that reveal a file secret. Text files (PEM, JSON...) of at least
/// [`MIN_ENCODED_LEN`] bytes: the whole content with and without its trailing newline, and each
/// long enough line, each with its encoded forms as for text secrets. PEM armor lines
/// (`-----BEGIN ...-----`) are public and left alone. Any file, text or binary: its base64
/// encoding, whole and as wrapped by `base64` (76 columns) and `openssl base64` (64).
fn file_forms(content: &[u8]) -> Vec<Zeroizing<Vec<u8>>> {
    let mut out: Vec<Zeroizing<Vec<u8>>> = Vec::new();
    let mut add = |forms: Vec<Zeroizing<Vec<u8>>>| {
        for f in forms {
            if !out.contains(&f) {
                out.push(f);
            }
        }
    };
    if let Ok(text) = std::str::from_utf8(content) {
        let trimmed = text.trim_end();
        if trimmed.len() >= MIN_ENCODED_LEN {
            add(forms(content));
            add(forms(trimmed.as_bytes()));
            for line in trimmed.lines().map(str::trim) {
                let armor = line.starts_with("-----") && line.ends_with("-----");
                if line.len() >= MIN_FILE_LINE_LEN && !armor {
                    add(forms(line.as_bytes()));
                }
            }
        }
    }
    let b64 = Zeroizing::new(STANDARD.encode(content));
    if b64.len() >= MIN_ENCODED_LEN {
        let mut wrapped = vec![Zeroizing::new(b64.as_bytes().to_vec())];
        for width in [76, 64] {
            wrapped.extend(
                b64.as_bytes()
                    .chunks(width)
                    .filter(|c| c.len() >= MIN_ENCODED_LEN)
                    .map(|c| Zeroizing::new(c.to_vec())),
            );
        }
        add(wrapped);
    }
    out
}

fn lowercase_percent_escapes(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut left = 0;
    for c in s.chars() {
        if c == '%' {
            left = 2;
            out.push(c);
        } else if left > 0 {
            left -= 1;
            out.push(c.to_ascii_lowercase());
        } else {
            out.push(c);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn masker(pairs: &[(&str, &str)]) -> Arc<Masker> {
        Masker::new(&Secrets::from_pairs(
            pairs.iter().map(|(n, v)| (n.to_string(), v.to_string())),
        ))
    }

    fn stream_in_chunks(m: &Arc<Masker>, input: &[u8], size: usize) -> Vec<u8> {
        let mut s = MaskStream::new(m.clone());
        let mut out = Vec::new();
        for chunk in input.chunks(size) {
            out.extend(s.push(chunk));
        }
        out.extend(s.finish());
        out
    }

    const KEY: &str = "sk-test-0123456789abcdef";

    #[test]
    fn masks_raw_value() {
        let m = masker(&[("OPENAI_API_KEY", KEY)]);
        let out = m.mask_str(&format!("key={KEY}, again {KEY}."));
        assert_eq!(
            out,
            "key=[darkey:OPENAI_API_KEY], again [darkey:OPENAI_API_KEY]."
        );
    }

    #[test]
    fn masks_across_every_chunk_boundary() {
        let m = masker(&[("OPENAI_API_KEY", KEY), ("OTHER", "hunter2-hunter2")]);
        let input = format!("a{KEY}b\nhunter2-hunter2{KEY}{KEY}\nend");
        let expected = m.mask(input.as_bytes());
        assert!(!String::from_utf8_lossy(&expected).contains(KEY));
        for size in 1..=input.len() {
            assert_eq!(
                stream_in_chunks(&m, input.as_bytes(), size),
                expected,
                "chunk size {size}"
            );
        }
    }

    #[test]
    fn masks_every_split_point() {
        let m = masker(&[("K", KEY)]);
        let input = format!("before {KEY} after");
        for split in 0..=input.len() {
            let mut s = MaskStream::new(m.clone());
            let mut out = s.push(&input.as_bytes()[..split]);
            out.extend(s.push(&input.as_bytes()[split..]));
            out.extend(s.finish());
            assert_eq!(String::from_utf8(out).unwrap(), "before [darkey:K] after");
        }
    }

    #[test]
    fn masks_base64_forms() {
        let m = masker(&[("K", KEY)]);
        for encoded in [
            STANDARD.encode(KEY),
            URL_SAFE_NO_PAD.encode(KEY),
            STANDARD.encode(format!("{KEY}\n")),
            STANDARD.encode(format!("user:{KEY}")),
            STANDARD.encode(format!("ab:{KEY}:cd")),
            URL_SAFE.encode(format!("x{KEY}")),
        ] {
            let out = m.mask_str(&format!("Basic {encoded}"));
            assert!(out.contains("[darkey:K]"), "{encoded} -> {out}");
            assert!(
                !out.contains(&encoded[encoded.len() / 3..encoded.len() * 2 / 3]),
                "{encoded} -> {out}"
            );
        }
    }

    #[test]
    fn masks_url_encoded_forms() {
        let value = "p@ss w/rd+&=?long";
        let m = masker(&[("PW", value)]);
        let upper = utf8_percent_encode(value, URI_COMPONENT).to_string();
        for encoded in [
            upper.clone(),
            lowercase_percent_escapes(&upper),
            upper.replace("%20", "+"),
        ] {
            assert_eq!(m.mask_str(&format!("?q={encoded}")), "?q=[darkey:PW]");
        }
    }

    #[test]
    fn prefers_longest_match() {
        let m = masker(&[("SHORT", "abcdef"), ("LONG", "abcdef-and-more")]);
        assert_eq!(m.mask_str("abcdef-and-more"), "[darkey:LONG]");
        let streamed = stream_in_chunks(&m, b"xx abcdef-and-more yy abcdef", 4);
        assert_eq!(
            String::from_utf8(streamed).unwrap(),
            "xx [darkey:LONG] yy [darkey:SHORT]"
        );
    }

    #[test]
    fn only_holds_back_possible_prefixes() {
        let m = masker(&[("K", KEY)]);
        let mut s = MaskStream::new(m.clone());
        assert_eq!(s.push(b"Password: "), b"Password: ");
        assert_eq!(s.push(b"value sk-te"), b"value ");
        assert_eq!(s.push(b"st-0123456789abcdef!"), b"[darkey:K]!");
        assert!(s.finish().is_empty());
    }

    #[test]
    fn short_encoded_forms_are_not_masked() {
        let m = masker(&[("PIN", "1234")]);
        assert_eq!(m.mask_str("pin 1234"), "pin [darkey:PIN]");
        assert_eq!(m.mask_str("MTIzNA"), "MTIzNA");
    }

    #[test]
    fn random_chunking_matches_whole_buffer() {
        let secrets = [
            ("A", "abcabcabd"),
            ("B", "abcab"),
            ("C", "zz-top-secret-zz"),
        ];
        let m = masker(&secrets);
        let alphabet = b"abcdz-tops \n";
        let mut seed: u64 = 0x5eed;
        let mut next = |n: u64| {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (seed >> 33) % n
        };
        for _ in 0..300 {
            let mut input = Vec::new();
            for _ in 0..next(60) {
                if next(5) == 0 {
                    let (_, v) = secrets[next(3) as usize];
                    input.extend_from_slice(v.as_bytes());
                    if next(3) == 0 {
                        input.extend_from_slice(STANDARD.encode(v).as_bytes());
                    }
                } else {
                    input.push(alphabet[next(alphabet.len() as u64) as usize]);
                }
            }
            let expected = m.mask(&input);
            let mut s = MaskStream::new(m.clone());
            let mut out = Vec::new();
            let mut rest = &input[..];
            while !rest.is_empty() {
                let n = (next(7) as usize + 1).min(rest.len());
                out.extend(s.push(&rest[..n]));
                rest = &rest[n..];
            }
            out.extend(s.finish());
            assert_eq!(out, expected, "input {:?}", String::from_utf8_lossy(&input));
        }
    }

    const PEM: &str = "-----BEGIN PRIVATE KEY-----\nMIGTAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBHkwdwIBAQQgZmFrZQ\nc29tZS1mYWtlLWtleS1tYXRlcmlhbC0xMjM0NTY3ODkwYWJjZGVm\n-----END PRIVATE KEY-----\n";

    fn with_file(name: &str, content: &[u8]) -> Arc<Masker> {
        let mut r = Resolved::default();
        r.files.insert(
            name.into(),
            crate::secrets::SecretFile {
                filename: "AuthKey.p8".into(),
                content: Zeroizing::new(content.to_vec()),
            },
        );
        Masker::for_resolved(&r)
    }

    #[test]
    fn masks_text_file_contents_lines_and_base64() {
        let m = with_file("APPLE_KEY", PEM.as_bytes());
        assert_eq!(m.mask_str(PEM), "[darkey:APPLE_KEY]");
        assert_eq!(m.mask_str(PEM.trim_end()), "[darkey:APPLE_KEY]");
        let body = PEM.lines().nth(1).unwrap();
        assert_eq!(
            m.mask_str(&format!("line: {body}\n")),
            "line: [darkey:APPLE_KEY]\n"
        );
        // Armor lines are public.
        assert_eq!(
            m.mask_str("-----BEGIN PRIVATE KEY-----"),
            "-----BEGIN PRIVATE KEY-----"
        );
        let b64 = STANDARD.encode(PEM);
        assert_eq!(m.mask_str(&b64), "[darkey:APPLE_KEY]");
        for width in [76, 64] {
            let wrapped: Vec<String> = b64
                .as_bytes()
                .chunks(width)
                .map(|c| String::from_utf8(c.to_vec()).unwrap())
                .collect();
            let out = m.mask_str(&wrapped.join("\n"));
            assert!(!out.contains(&wrapped[0]), "{out}");
            assert!(!out.contains(&wrapped[1]), "{out}");
        }
        // Streaming across chunk boundaries gives the same result.
        let input = format!("cat:\n{PEM}done");
        assert_eq!(
            stream_in_chunks(&m, input.as_bytes(), 7),
            m.mask(input.as_bytes())
        );
    }

    #[test]
    fn masks_base64_of_binary_files_only() {
        let binary: Vec<u8> = (0u8..=255).cycle().take(300).collect();
        let m = with_file("P12", &binary);
        let b64 = STANDARD.encode(&binary);
        assert_eq!(m.mask_str(&b64), "[darkey:P12]");
        let first_line = &b64[..76];
        assert_eq!(m.mask_str(first_line), "[darkey:P12]");
        // Raw binary is not a text pattern.
        assert_eq!(m.mask(&binary[..20]), binary[..20].to_vec());
    }

    #[test]
    fn short_text_files_are_not_masked_raw() {
        let m = with_file("TINY", b"abc\n");
        assert_eq!(m.mask_str("abc"), "abc");
    }

    #[test]
    fn no_secrets_passes_through() {
        let m = masker(&[]);
        assert_eq!(stream_in_chunks(&m, b"hello", 2), b"hello");
    }
}
