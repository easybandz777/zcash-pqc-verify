//! Staged externally awaiting maintainer confirmation on `zcash/librustzcash#3339`.
#![no_main]

use libfuzzer_sys::fuzz_target;
use zcash_address::unified::{
    Address, Encoding, PqP2shReceiver, PqScheme, Receiver, Revision, Uitem,
};
use zcash_protocol::consensus::NetworkType;

fuzz_target!(|commitment: [u8; 32]| {
    let pq = PqP2shReceiver::from_parts(PqScheme::BONSAI, commitment);
    let items = vec![Uitem::Data(Receiver::PqP2sh(pq))];
    let address = Address::try_from_items(Revision::R2, items).expect("one R2 receiver");
    let text = address.encode(&NetworkType::Test);
    let parsed = Address::decode(&text).expect("read serializer output");
    assert_eq!(parsed, (NetworkType::Test, Revision::R2, address));
});
