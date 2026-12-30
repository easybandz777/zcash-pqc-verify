//! Staged externally awaiting maintainer confirmation on `zcash/librustzcash#3339`.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pczt::{roles::creator::Creator, Pczt};
use zcash_protocol::{
    consensus::{BlockHeight, BranchId},
    constants::mainnet,
};

fuzz_target!(|expiry: u16| {
    let height = BlockHeight::from_u32(u32::from(expiry));
    let creator = Creator::new_v7(BranchId::Nu8, height, mainnet::COIN_TYPE).expect("V7 fields");
    let original = creator
        .build()
        .expect("empty PCZT")
        .serialize()
        .expect("encode");
    let parsed = Pczt::parse(&original).expect("read serializer output");
    assert_eq!(parsed.serialize().expect("encode again"), original);
});
