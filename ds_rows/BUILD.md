# ds_rows 2026.49.3: how to build it again

`ds_rows` is scan's own library (architect note 2026-49-180 §3). It takes an xlsx sheet's member, inflates it, checks it as
lxml would, and gives back the sheet's rows as cleaned text columns, a part at a time. Scan installs it from
`../wheels/` with its hash, on linux/amd64 only. Without it, scan reads every workbook the present way.

## What it was built with

- Linux x86_64, glibc 2.39 (Ubuntu). The wheel uses no symbol newer than glibc 2.34: maturin checked it for `manylinux_2_34`.
  Scan's image is Debian trixie (glibc 2.41).
- rustc 1.97.0 (2d8144b78 2026-07-07), cargo 1.97.0 (c980f4866 2026-06-30)
- maturin 1.13.1 (MIT OR Apache-2.0), in a virtual environment of its own; Python 3.13.
- Every crate at the version `Cargo.lock` pins, from crates.io.

## To build it again

```
python3 -m venv ~/maturin && ~/maturin/bin/pip install maturin==1.13.1
cd scan/ds_rows
~/maturin/bin/maturin build --release --locked --compatibility manylinux_2_34 -o dist
sha256sum dist/ds_rows-2026.49.3-cp311-abi3-manylinux_2_34_x86_64.whl
```

Then put the wheel in `../wheels/`, and its sha256 in `../wheels/SHA256SUMS` and `../requirements-libraries.txt`. A
build of the same source on another machine may not give the same bytes, so its hash is the one to pin. Run
`tests/test_same_results.py` with the wheel installed before handing it off.

A build for a Mac (to run the worker there outside a container) isn't part of the distribution: keep it out of git.
Without the library the worker reads workbooks the present way, with the same results.

## The crates and their licenses

Compiled into the library:

| Crate | Version | License |
|---|---|---|
| adler2 | 2.0.1 | 0BSD OR MIT OR Apache-2.0 |
| cfg-if | 1.0.5 | MIT OR Apache-2.0 |
| crc32fast | 1.5.6 | MIT OR Apache-2.0 |
| flate2 | 1.1.11 | MIT OR Apache-2.0 |
| libc | 0.2.191 | MIT OR Apache-2.0 |
| memchr | 2.8.4 | Unlicense OR MIT |
| memoffset | 0.9.1 | MIT |
| miniz_oxide | 0.9.1 | MIT OR Zlib OR Apache-2.0 |
| once_cell | 1.21.4 | MIT OR Apache-2.0 |
| pyo3 | 0.23.5 | MIT OR Apache-2.0 |
| pyo3-ffi | 0.23.5 | MIT OR Apache-2.0 |
| quick-xml | 0.36.2 | MIT |
| simd-adler32 | 0.3.10 | MIT |
| tinyvec | 1.13.3 | Zlib OR Apache-2.0 OR MIT |
| unicode-normalization | 0.1.23 | MIT/Apache-2.0 |

Used only while it is built (macros and build scripts), not in the library:

| Crate | Version | License |
|---|---|---|
| autocfg | 1.5.2 | Apache-2.0 OR MIT |
| heck | 0.5.0 | MIT OR Apache-2.0 |
| indoc | 2.0.8 | MIT OR Apache-2.0 |
| proc-macro2 | 1.0.107 | MIT OR Apache-2.0 |
| pyo3-build-config | 0.23.5 | MIT OR Apache-2.0 |
| pyo3-macros | 0.23.5 | MIT OR Apache-2.0 |
| pyo3-macros-backend | 0.23.5 | MIT OR Apache-2.0 |
| quote | 1.0.47 | MIT OR Apache-2.0 |
| rustversion | 1.0.23 | MIT OR Apache-2.0 |
| syn | 2.0.119 | MIT OR Apache-2.0 |
| target-lexicon | 0.12.16 | Apache-2.0 WITH LLVM-exception |
| unicode-ident | 1.0.27 | (MIT OR Apache-2.0) AND Unicode-3.0 |
| unindent | 0.2.4 | MIT OR Apache-2.0 |

The library's own code: Data Sentinel's (LICENSE).
