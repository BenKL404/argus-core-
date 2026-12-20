//! The crate against vectors written by an independent implementation
//! (`vectors/generate.mjs`, Node `crypto`), plus round trips.

use argus_vault::*;

fn vectors() -> serde_json::Value {
    let raw = include_str!("../../vectors/vault.json");
    serde_json::from_str(raw).unwrap()
}

fn material(v: &serde_json::Value, name: &str) -> KeyMaterial {
    KeyMaterial::from_json(&v[name].to_string()).unwrap()
}

fn dek(v: &serde_json::Value) -> [u8; 32] {
    let hex = v["dek_hex"].as_str().unwrap();
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

#[test]
fn unlocks_argon2id_material_with_the_password() {
    let v = vectors();
    let m = material(&v, "material_v2");
    let u = unlock(v["password"].as_str().unwrap(), &m).unwrap().expect("password accepted");
    assert_eq!(*u.dek, dek(&v));
    assert!(u.migrated.is_none(), "already Argon2id: nothing to migrate");
}

#[test]
fn password_is_compared_after_nfkc() {
    let v = vectors();
    let m = material(&v, "material_v2");
    let u = unlock(v["password_nfd"].as_str().unwrap(), &m).unwrap().expect("NFD form accepted");
    assert_eq!(*u.dek, dek(&v));
}

#[test]
fn wrong_password_is_none_not_an_error() {
    let v = vectors();
    let m = material(&v, "material_v2");
    assert!(unlock("not the password", &m).unwrap().is_none());
}

#[test]
fn recovers_with_the_typed_recovery_key() {
    let v = vectors();
    let m = material(&v, "material_v2");
    let (key, next) = recover(v["recovery_key_typed"].as_str().unwrap(), "new password", &m)
        .unwrap()
        .expect("recovery key accepted");
    assert_eq!(*key, dek(&v));
    // Both slots rewritten: the new password and the same recovery key work.
    assert_eq!(*unlock("new password", &next).unwrap().unwrap().dek, dek(&v));
    assert!(recover(v["recovery_key"].as_str().unwrap(), "x", &next).unwrap().is_some());
}

#[test]
fn unlocks_scrypt_material_and_migrates_the_password_slot() {
    let v = vectors();
    let m = material(&v, "material_v1_scrypt");
    let u = unlock(v["password"].as_str().unwrap(), &m).unwrap().expect("password accepted");
    assert_eq!(*u.dek, dek(&v));
    let next = u.migrated.expect("legacy material is re-wrapped");
    assert_eq!(next.v, MATERIAL_VERSION);
    assert!(!next.pw.is_legacy());
    assert!(next.rk.is_legacy(), "rk needs the recovery key to be re-wrapped");
    assert_eq!(*unlock(v["password"].as_str().unwrap(), &next).unwrap().unwrap().dek, dek(&v));
    assert!(recover(v["recovery_key"].as_str().unwrap(), "p", &next).unwrap().is_some());
}

#[test]
fn rejects_argon2_cost_beyond_the_bounds() {
    let v = vectors();
    let m = material(&v, "material_out_of_bounds");
    assert_eq!(m.pw.m, Some(4 * 1024 * 1024));
    // Refused before any allocation, as if the password were wrong.
    assert!(unlock(v["password"].as_str().unwrap(), &m).unwrap().is_none());
}

#[test]
fn decrypts_data_written_by_the_reference() {
    let v = vectors();
    let plain = decrypt(&dek(&v), v["data"]["ciphertext"].as_str().unwrap());
    assert_eq!(plain.as_deref(), v["data"]["plaintext"].as_str());
    assert!(decrypt(&[9u8; 32], v["data"]["ciphertext"].as_str().unwrap()).is_none());
}

#[test]
fn moves_legacy_guest_data_under_the_dek() {
    let v = vectors();
    let k = dek(&v);
    let old = v["legacy_guest"]["ciphertext"].as_str().unwrap().to_string();
    let current = encrypt(&k, "déjà sur la clé").unwrap();
    let out = reencrypt_legacy(&k, &[old, current.clone(), "garbage".into()], None);
    assert_eq!(decrypt(&k, out[0].as_ref().unwrap()).as_deref(), v["legacy_guest"]["plaintext"].as_str());
    assert_eq!(out[1].as_ref(), Some(&current), "already on the DEK: unchanged");
    assert!(out[2].is_none());
}

#[test]
fn setup_round_trip() {
    let key = new_dek();
    let rk = new_recovery_key();
    assert_eq!(rk.len(), 39);
    let m = setup("pw", &rk, &key).unwrap();
    let json = m.to_json().unwrap();
    let back = KeyMaterial::from_json(&json).unwrap();
    assert_eq!(*unlock("pw", &back).unwrap().unwrap().dek, *key);
    let changed = change_password("pw", "pw2", &back).unwrap().unwrap();
    assert!(unlock("pw", &changed).unwrap().is_none());
    assert_eq!(*unlock("pw2", &changed).unwrap().unwrap().dek, *key);
    assert!(change_password("wrong", "x", &back).unwrap().is_none());
}
