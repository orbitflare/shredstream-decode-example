use reed_solomon_erasure::galois_8::ReedSolomon;
use std::cell::RefCell;
use std::collections::HashMap;

thread_local! {
    // The coding matrix is costly to build, and most FEC sets share a shape.
    static CODECS: RefCell<HashMap<(usize, usize), ReedSolomon>> = RefCell::new(HashMap::new());
}

pub fn recover_shards(
    num_data: usize,
    num_coding: usize,
    shards: &mut [Option<Vec<u8>>],
) -> anyhow::Result<()> {
    if num_data == 0 || num_coding == 0 {
        anyhow::bail!("Invalid FEC parameters: num_data={num_data}, num_coding={num_coding}");
    }

    CODECS.with(|codecs| {
        let mut codecs = codecs.borrow_mut();
        let rs = match codecs.entry((num_data, num_coding)) {
            std::collections::hash_map::Entry::Occupied(e) => e.into_mut(),
            std::collections::hash_map::Entry::Vacant(e) => e.insert(
                ReedSolomon::new(num_data, num_coding)
                    .map_err(|e| anyhow::anyhow!("Failed to create ReedSolomon encoder: {e}"))?,
            ),
        };
        rs.reconstruct_data(shards)
            .map_err(|e| anyhow::anyhow!("Reed-Solomon recovery failed: {e}"))
    })
}
