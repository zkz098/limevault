#![no_main]

use std::sync::OnceLock;

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use vault_crypto::{Argon2Params, RecoveryKey, VaultHeader, VaultMasterKey};

#[derive(Debug, Arbitrary)]
struct HeaderFuzzInput {
    raw: Vec<u8>,
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
    rp_id: String,
    label: String,
    cred_id: Vec<u8>,
}

fn base_header_and_vmk() -> &'static (VaultHeader, VaultMasterKey) {
    static BASE: OnceLock<(VaultHeader, VaultMasterKey)> = OnceLock::new();
    BASE.get_or_init(|| {
        let (hdr, keys, _) =
            VaultHeader::create_v1(b"fuzz-pw", Argon2Params::fast_for_tests()).unwrap();
        let vmk = VaultMasterKey::from_bytes(*keys.vmk().as_bytes());
        (hdr, vmk)
    })
}

fuzz_target!(|input: HeaderFuzzInput| {
    if let Ok(header) = VaultHeader::from_bytes(&input.raw)
        && let Ok(reencoded) = header.to_bytes()
    {
        let reparsed = VaultHeader::from_bytes(&reencoded)
            .expect("valid VaultHeader must roundtrip through to_bytes/from_bytes");
        assert_eq!(header, reparsed);
    }

    let params = Argon2Params {
        m_cost_kib: input.m_cost_kib,
        t_cost: input.t_cost,
        p_cost: input.p_cost,
    };
    let _ = params.validate();

    let (base_hdr, vmk) = base_header_and_vmk();
    let mut hdr = base_hdr.clone();
    let _ = hdr.add_fido2_slot(
        vmk,
        input.label,
        input.rp_id,
        input.cred_id,
        [0x33; 32],
        &[0x44; 32],
    );
    if let Ok(encoded) = hdr.to_bytes() {
        let round = VaultHeader::from_bytes(&encoded).expect("v2 header roundtrip");
        assert_eq!(hdr, round);
    }

    if let Ok(text) = std::str::from_utf8(&input.raw) {
        let _ = RecoveryKey::from_display_string(text);
    }
});
