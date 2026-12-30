//! Staged externally awaiting maintainer confirmation on `zcash/librustzcash#3339`.
#![no_main]

use libfuzzer_sys::fuzz_target;
use zcash_primitives::transaction::{Authorized, Transaction, TransactionData, TxVersion};
use zcash_protocol::consensus::{BlockHeight, BranchId};

// A V5 serialization fixture. No inputs, outputs or spend authorization.
fuzz_target!(|lock_time: u32| {
    let data = TransactionData::<Authorized>::from_parts(
        TxVersion::V5,
        BranchId::Nu5,
        lock_time,
        BlockHeight::from_u32(0),
        None,
        None,
        None,
        None,
    )
    .expect("V5 fields");
    let mut original = Vec::new();
    data.freeze()
        .expect("V5 fixture")
        .write(&mut original)
        .expect("serialize");
    let parsed =
        Transaction::read(original.as_slice(), BranchId::Nu5).expect("read serializer output");
    let mut encoded = Vec::new();
    parsed.write(&mut encoded).expect("serialize again");
    assert_eq!(encoded, original);
});
