//! SSH host keys for guests taking an identity of their own.
//!
//! A clone of a warm snapshot would otherwise answer with its template's host
//! keys, and a guest making its own pays for them on its create. Sets are made
//! ahead of time and kept in memory only; a set is handed out once.

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use base64::Engine as _;
use burrow_proto::guest::v1::SshHostKey;
use ring::rand::{SecureRandom as _, SystemRandom};
use ring::signature::{self, KeyPair as _};

const POOL: usize = 16;

static SETS: Mutex<Vec<Vec<SshHostKey>>> = Mutex::new(Vec::new());
static IS_FILLING: AtomicBool = AtomicBool::new(false);

/// One set of host keys, ed25519 and ECDSA P-256, never handed out before.
pub fn take() -> Vec<SshHostKey> {
    let (set, left) = {
        let mut sets = SETS.lock().unwrap();
        (sets.pop(), sets.len())
    };
    if left < POOL / 2 && !IS_FILLING.swap(true, Ordering::AcqRel) {
        std::thread::spawn(|| {
            while SETS.lock().unwrap().len() < POOL {
                let set = generate();
                SETS.lock().unwrap().push(set);
            }
            IS_FILLING.store(false, Ordering::Release);
        });
    }
    set.unwrap_or_else(generate)
}

fn generate() -> Vec<SshHostKey> {
    let rng = SystemRandom::new();
    vec![ed25519(&rng), ecdsa(&rng)]
}

fn ed25519(rng: &SystemRandom) -> SshHostKey {
    let pkcs8 = signature::Ed25519KeyPair::generate_pkcs8(rng).expect("the system RNG works");
    let pair = signature::Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("ring's own PKCS#8");
    // ring's PKCS#8 v2 document holds the seed at a fixed offset.
    let seed = &pkcs8.as_ref()[16..48];
    let public = pair.public_key().as_ref();
    let blob = [string(b"ssh-ed25519"), string(public)].concat();
    let private = [
        string(b"ssh-ed25519"),
        string(public),
        string(&[seed, public].concat()),
    ]
    .concat();
    key("ed25519", "ssh-ed25519", &blob, &private, rng)
}

fn ecdsa(rng: &SystemRandom) -> SshHostKey {
    let alg = &signature::ECDSA_P256_SHA256_FIXED_SIGNING;
    let pkcs8 = signature::EcdsaKeyPair::generate_pkcs8(alg, rng).expect("the system RNG works");
    let pair =
        signature::EcdsaKeyPair::from_pkcs8(alg, pkcs8.as_ref(), rng).expect("ring's own PKCS#8");
    // ring's P-256 PKCS#8 document holds the scalar at a fixed offset.
    let scalar = &pkcs8.as_ref()[36..68];
    let point = pair.public_key().as_ref();
    let name = b"ecdsa-sha2-nistp256";
    let blob = [string(name), string(b"nistp256"), string(point)].concat();
    let private = [
        string(name),
        string(b"nistp256"),
        string(point),
        mpint(scalar),
    ]
    .concat();
    key("ecdsa", "ecdsa-sha2-nistp256", &blob, &private, rng)
}

/// The key in OpenSSH's own unencrypted format, and its public line.
fn key(kind: &str, name: &str, blob: &[u8], private: &[u8], rng: &SystemRandom) -> SshHostKey {
    let mut check = [0u8; 4];
    rng.fill(&mut check).expect("the system RNG works");
    let mut section = [&check[..], &check, private, &string(b"")].concat();
    let mut pad = 1u8;
    while section.len() % 8 != 0 {
        section.push(pad);
        pad += 1;
    }
    let body = [
        &b"openssh-key-v1\0"[..],
        &string(b"none"),
        &string(b"none"),
        &string(b""),
        &1u32.to_be_bytes(),
        &string(blob),
        &string(&section),
    ]
    .concat();
    let encoded = base64::engine::general_purpose::STANDARD.encode(body);
    let mut pem = String::from("-----BEGIN OPENSSH PRIVATE KEY-----\n");
    for line in encoded.as_bytes().chunks(70) {
        pem.push_str(std::str::from_utf8(line).expect("base64 is ASCII"));
        pem.push('\n');
    }
    pem.push_str("-----END OPENSSH PRIVATE KEY-----\n");
    SshHostKey {
        kind: kind.to_string(),
        private_key: pem,
        public_key: format!(
            "{name} {}",
            base64::engine::general_purpose::STANDARD.encode(blob)
        ),
    }
}

fn string(bytes: &[u8]) -> Vec<u8> {
    [&(bytes.len() as u32).to_be_bytes()[..], bytes].concat()
}

fn mpint(magnitude: &[u8]) -> Vec<u8> {
    let start = magnitude
        .iter()
        .position(|&byte| byte != 0)
        .unwrap_or(magnitude.len());
    let magnitude = &magnitude[start..];
    match magnitude.first() {
        Some(byte) if byte & 0x80 != 0 => string(&[&[0][..], magnitude].concat()),
        _ => string(magnitude),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_set_is_new() {
        let (a, b) = (take(), take());
        assert_eq!(a.len(), 2);
        for (a, b) in a.iter().zip(&b) {
            assert_eq!(a.kind, b.kind);
            assert_ne!(a.private_key, b.private_key);
            assert_ne!(a.public_key, b.public_key);
        }
    }

    #[test]
    fn ring_documents_have_the_layout_read_from_them() {
        let rng = SystemRandom::new();
        let pkcs8 = signature::Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let pair = signature::Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let again =
            signature::Ed25519KeyPair::from_seed_unchecked(&pkcs8.as_ref()[16..48]).unwrap();
        assert_eq!(pair.public_key().as_ref(), again.public_key().as_ref());

        let alg = &signature::ECDSA_P256_SHA256_FIXED_SIGNING;
        let pkcs8 = signature::EcdsaKeyPair::generate_pkcs8(alg, &rng).unwrap();
        let pair = signature::EcdsaKeyPair::from_pkcs8(alg, pkcs8.as_ref(), &rng).unwrap();
        let again = signature::EcdsaKeyPair::from_private_key_and_public_key(
            alg,
            &pkcs8.as_ref()[36..68],
            pair.public_key().as_ref(),
            &rng,
        );
        assert!(again.is_ok());
    }

    #[test]
    fn mpints_are_minimal_and_positive() {
        assert_eq!(mpint(&[0, 0, 0x7f]), vec![0, 0, 0, 1, 0x7f]);
        assert_eq!(mpint(&[0, 0x80]), vec![0, 0, 0, 2, 0, 0x80]);
        assert_eq!(mpint(&[0, 0]), vec![0, 0, 0, 0]);
    }

    /// ssh-keygen derives the same public key from each private one, where
    /// it is installed.
    #[test]
    fn ssh_keygen_reads_the_keys() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = std::env::temp_dir().join(format!("burrow-hostkeys-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        for key in take() {
            let path = dir.join(&key.kind);
            std::fs::write(&path, &key.private_key).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            let Ok(output) = std::process::Command::new("ssh-keygen")
                .arg("-y")
                .arg("-f")
                .arg(&path)
                .output()
            else {
                break;
            };
            assert!(output.status.success(), "{}", key.kind);
            let derived = String::from_utf8(output.stdout).unwrap();
            assert_eq!(derived.trim(), key.public_key);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
