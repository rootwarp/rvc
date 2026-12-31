# testing/asn/

The pin of the prefix-to-AS table that cl-p2p reads as `asn_table`, for the cap of 25 % on the peers of one autonomous system (`crates/bn/cl-p2p/src/peers/ip_asn.rs`). The data itself is not in this repository.

| File | Purpose |
|---|---|
| `manifest.toml` | The date, the URLs and the sha256 of the two archives, and the sha256 of the joined table |
| `fetch-pfx2as.sh` | Downloads the archives from CAIDA, verifies them, and joins them into `target/asn/routeviews.pfx2as`. Fails closed |
| `tests/fetch-pfx2as.test.sh` | Offline tests of the script, with synthetic archives |

## Terms of use

The table is made from two CAIDA datasets, RouteViews prefix2as (IPv4) and prefix2as for IPv6. The [CAIDA Acceptable Use Agreement for Publicly Accessible Datasets](https://www.caida.org/about/legal/aua/public_aua/) applies to them. The download directory has the same text as `caida-aua.pdf`. A person must read and accept it before the data is fetched: each operator, and the maintainer who rotates the pin.

- The licence is limited, non-transferable, non-assignable and terminable, and the data comes "as is", with no warranty. Thus we do not pass the data on: each operator fetches it from CAIDA, under their own acceptance of the agreement. Do not commit a `.pfx2as` or `.gz` file, and do not put one in a release, an image, a CI cache or a CI artifact.
- The agreement does not say if an operator may use the data for a commercial service. `data-info@caida.org` answers questions.
- A publication that uses the data must cite it. Web pages, papers of a third party and public presentations are publications too. Each one must be [reported to CAIDA](https://www.caida.org/catalog/datasets/publications/report-publication/), with a copy or a link. The form is that of the agreement, with the name from the [dataset page](https://www.caida.org/catalog/datasets/routeviews-prefix2as/). `citation` in `manifest.toml` has the date of the pin:

  > The CAIDA UCSD Routeviews Prefix to AS mappings Dataset for IPv4 and IPv6 - \<date>, https://catalog.caida.org/dataset/routeviews_prefix2as

## Fetch and configure

The script needs bash, curl, gzip, and Python 3.11 or later.

```bash
testing/asn/fetch-pfx2as.sh        # ASN_OUT_DIR=<dir> writes to a different directory
sudo install -o root -g root -m 0644 target/asn/routeviews.pfx2as /etc/ethswarm/routeviews.pfx2as
```

The script hashes each archive before it decompresses it, and hashes the joined table before it gives the file its name. It does not retry. At the start it deletes an earlier `routeviews.pfx2as` in the output directory, so a failed run leaves no table. Do not set `ASN_OUT_DIR` to the directory that cl-p2p reads.

Set the two keys in `[p2p]` of `cl-p2p.toml`. The script prints the second one:

```toml
mode = "public"
asn_table = "/etc/ethswarm/routeviews.pfx2as"
asn_table_sha256 = "<sha256 of [table] in manifest.toml>"
```

cl-p2p reads the file at the start, and exits with code 2 when the sha256 is different. It looks nothing up over the network.

## Check the real table

```bash
cargo nextest run --locked -p cl-p2p --test asn_manifest --no-capture
```

The test loads `target/asn/routeviews.pfx2as` through `AsnTable::load` and looks up known prefixes. `RVC_ASN_SNAPSHOT_PATH` names a file at a different place. Without a table, the test checks only the manifest. CI does not fetch the table.

## Rotate the pin

1. Take the newest day that has a file in both datasets: the last lines of `pfx2as-creation.log` in [`routeviews-prefix2as/`](https://publicdata.caida.org/datasets/routing/routeviews-prefix2as/) and [`routeviews6-prefix2as/`](https://publicdata.caida.org/datasets/routing/routeviews6-prefix2as/).
2. Download the two archives into a new directory in `target/`. Get the digests with `sha256sum <v4>.gz <v6>.gz` and `cat <v4>.gz <v6>.gz | gzip -dc | sha256sum`, and the size with `cat <v4>.gz <v6>.gz | gzip -dc | wc -c`.
3. Change `date`, `citation`, `sha256` and `bytes` of `[table]`, and `url` and `sha256` of each `[[archive]]`. `max_bytes` stays at or below `ip_asn::MAX_TABLE_BYTES` (64 MiB).
4. Run the script and the test above. The test also shows that the table is within the prefix limits of `ip_asn`.
5. Delete the data, and look for data files in `git status` before the commit.
6. Each operator fetches again, installs the new file, changes `asn_table_sha256`, and restarts cl-p2p.
