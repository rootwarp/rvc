# bn-e2e

## Storage gate (`storage-gate`)

`storage-gate` replays an exported slice of Hoodi through a `cl-chain` process in node mode, and measures the block import and its writes (#1568). It does not say if the gate passes. `$ANCHOR` is an output directory of `anchor-fetch`.

```bash
cargo build --release --locked -p testkit --bin archiver
python3 scripts/storage_gate_export.py --anchor 4699904 --last 4709904 \
  --out "$DATA/slice" --archiver target/release/archiver \
  --fork-digest 5ad30129 --columns 4,15,22,42,67,106,112,117
cargo bench --locked -p bn-e2e --bench storage-gate -- check "$ANCHOR" "$DATA/slice"
RAYON_NUM_THREADS=2 cargo bench --locked -p bn-e2e --bench storage-gate -- \
  --anchor "$ANCHOR" --slice "$DATA/slice" --until 4709904 --out "$DATA/run-1" \
  --node-id 0x9748d46d774c019145e646c7f3eef88867134a021cf1142e5195b56b2bf36c6e
```

- The export reads the local beacon node first, and then `--remote`. It waits for finality. After a stop, the same command goes on, also if the stop cut off the last line of `pins.txt`. Each window is one sealed `testkit` archive with a line in `pins.txt`. The anchor is alone in the first one. `--columns` are the 8 sampling columns of the node ID.
- `check` reads each segment that is sealed now. It and the replay refuse a segment that is not the pinned one, an object outside its slots or with no block, and a hole in the chain of the blocks or of the payloads that they build on.
- `--out` must be on the disk to measure, and must have no `data` directory. The replay can start before the export ends. It cannot resume: after a stop, start again with a new `--out`.
- The replay sets the free floor of cl-chain to 3% of the volume, or 10 GiB if that is more. The default is 5%. Below the floor cl-chain stops the import. The replay of 10,000 slots leaves about 3 GB.
- A slice can be old. cl-chain stores no columns below its serve window (about 18 days on Hoodi), so if the slice ended before now, the clock of cl-chain starts one epoch after `--until`. `clock_behind_s` has the difference, 0 for a new slice. Only a build with the feature `test-hooks` can set that clock, and no config key does. A test binary without the feature refuses the variable of the clock.
- The percentiles are exact. The driver starts cl-chain with `CL_CHAIN_TEST_RAW_SAMPLES`, and `/metrics` then has the newest 4,096 raw durations of each time. A deployed cl-chain has only the histograms.
- `report.json` and `samples.txt` come after the first block of each epoch, when the snapshots are counted. `complete` is `true` only at the end. `cl-chain.log` comes at the end, also after an error.
- `cl-chain.log` has the census of the heap that the chain core writes when it stops. With `CL_CHAIN_TEST_HEAP_LINE_SECS=10` in the environment of the driver, cl-chain also writes its heap each 10 seconds, until that census (`census: the heap now`). Without the variable it writes no such line.
- `whole_import`: the whole block import, from the queue of the core to the answer. A block that got no verdict goes again. Only its last import is a sample, and `whole_import_samples_taken_out` counts the other ones.
- `import_write_transaction`: only the MDBX write transaction of the import, from the call to the return of the commit. The wait for the write lock is in it. The fsync of `import.log` is not. The run fails if a block does not have exactly one sample of each of the two.
- `state_part_commit`: one write transaction of a part of a state snapshot. The first import of an epoch commits the 16 MiB parts of the state before its own transaction (#1602). They are in `whole_import`, and not in `import_write_transaction`.
- `column_chunk_commit`: one write transaction of at most 16 columns. The chunk of the anchor is in it.
- `last_block`: no block is on it. So if it has no envelope, or if `until_slot` is after it, nothing proves that the slice has all.
- `a_commit_flushes_the_drive`: `false` on macOS, because the libmdbx of this tree calls `F_FULLFSYNC` in no commit of `SyncMode::Durable`. So each commit is faster than on Linux.
- `page_cache`: always `not dropped`. The gate does not drop the page cache.
- The execution layer is a mock that permits each payload. BLS and KZG are verified.
- `cl-chain` writes an envelope in its own transaction. It has the columns in an MDBX environment of their own, so a commit of columns shares the disk with the block import, and not the write lock.
- A node with the least custody samples 8 columns, so each block gives one chunk of 8. They come after the import of the block and before the next one. `--column-load-ms N`, 1 or more, writes the 8 columns of the last block with blobs each N ms into one more column store on the same disk, during the imports too. Their times are in `column_load_chunk_commit` only.
