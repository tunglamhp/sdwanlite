# SBOM — SDWANLITE

Sinh tự động từ `Cargo.lock` bằng `scripts/sbom.sh`; sửa tay sẽ bị
`scripts/verify.sh` phát hiện lệch. Danh sách gồm cả dependency chỉ
dùng lúc build/test và nền tảng khác mà Cargo.lock ghi nhận.

Tổng số package trong Cargo.lock: 75.

| Package | Phiên bản | Nguồn | Checksum |
|---|---|---|---|
| argon2 | 0.5.3 | registry+https://github.com/rust-lang/crates.io-index | 3c3610892ee6e0cbce8ae2700349fcf8f98adb0dbfbee85aec3c9179d29cc072 |
| base64ct | 1.8.3 | registry+https://github.com/rust-lang/crates.io-index | 2af50177e190e07a26ab74f8b1efbfe2ef87da2116221318cb1c2e82baf7de06 |
| blake2 | 0.10.6 | registry+https://github.com/rust-lang/crates.io-index | 46502ad458c9a52b69d4d4d32775c788b7a1b85e8bc9d482d92250fc0e3f8efe |
| block-buffer | 0.10.4 | registry+https://github.com/rust-lang/crates.io-index | 3078c7629b62d3f0439517fa394996acacc5cbc91c5a20d8c658e77abd503a71 |
| block-buffer | 0.12.3 | registry+https://github.com/rust-lang/crates.io-index | 43e7eabd7bc4da18c621ff9b7b3c6709f373bc4894616cdc37a72d4cf98b5e88 |
| cc | 1.16.0 | registry+https://github.com/rust-lang/crates.io-index | 7739e4728d64ba8d226aaa7b43327ae0f9c96845bd55e846e2611132900b3be4 |
| cfg-if | 1.0.5 | registry+https://github.com/rust-lang/crates.io-index | 4e7648175b45a9a48536d676f68d918270699102aa8dab5496df06904c914600 |
| cpufeatures | 0.2.17 | registry+https://github.com/rust-lang/crates.io-index | 59ed5838eebb26a2bb2e58f6d5b5316989ae9d08bab10e0e6d103e656d1b0280 |
| cpufeatures | 0.3.2 | registry+https://github.com/rust-lang/crates.io-index | 792875f53bfca91efff5671af88fdc4e2522c9f2252002f23045316c3aaaba4f |
| crypto-common | 0.1.7 | registry+https://github.com/rust-lang/crates.io-index | 78c8292055d1c1df0cce5d180393dc8cce0abec0a7102adb6c7b1eef6016d60a |
| crypto-common | 0.2.2 | registry+https://github.com/rust-lang/crates.io-index | ce6e4c961d6cd6c9a86db418387425e8bdeaf05b3c8bc1411e6dca4c252f1453 |
| curve25519-dalek | 5.1.0 | registry+https://github.com/rust-lang/crates.io-index | 94c1aa5a9b7626ed65ac0cf5ea9d4f1547af89017fbac20bd4de40022fff516f |
| curve25519-dalek-derive | 0.1.1 | registry+https://github.com/rust-lang/crates.io-index | f46882e17999c6cc590af592290432be3bce0428cb0d5f8b6715e4dc7b383eb3 |
| deranged | 0.5.9 | registry+https://github.com/rust-lang/crates.io-index | 9e9de72ce2ad1f90dc62fa25f0f430ef85eb4b0d8fa0be4f30373bc40a21d28e |
| digest | 0.10.7 | registry+https://github.com/rust-lang/crates.io-index | 9ed9a281f7bc9b7576e61468ba615a66a5c8cfdff42420a70aa82701a3b1e292 |
| digest | 0.11.3 | registry+https://github.com/rust-lang/crates.io-index | f1dd6dbb5841937940781866fa1281a1ff7bd3bf827091440879f9994983d5c2 |
| ed25519 | 3.0.0 | registry+https://github.com/rust-lang/crates.io-index | 29fcf32e6c73d1079f83ab4d782de2d81620346a5f38c6237a86a22f8368980a |
| ed25519-dalek | 3.0.0 | registry+https://github.com/rust-lang/crates.io-index | 6ebaa1a2bf1290ab3bfe5a7b771d050ebffab2711c19a81691c683a5144a25de |
| fiat-crypto | 0.3.0 | registry+https://github.com/rust-lang/crates.io-index | 64cd1e32ddd350061ae6edb1b082d7c54915b5c672c389143b9a63403a109f24 |
| find-msvc-tools | 0.1.18 | registry+https://github.com/rust-lang/crates.io-index | 4bdf85a5bc8b49a7a104626cda0d7687a65acf630529b5486b88f92a0d1160c1 |
| fs2 | 0.4.3 | registry+https://github.com/rust-lang/crates.io-index | 9564fc758e15025b46aa6643b1b77d047d1a56a1aea6e01002ac0c7026876213 |
| generic-array | 0.14.7 | registry+https://github.com/rust-lang/crates.io-index | 85649ca51fd72272d7821adaf274ad91c288277713d9c18820d8499a7ff69e9a |
| getrandom | 0.2.17 | registry+https://github.com/rust-lang/crates.io-index | ff2abc00be7fca6ebc474524697ae276ad847ad0a6b3faa4bcb027e9a4614ad0 |
| hybrid-array | 0.4.16 | registry+https://github.com/rust-lang/crates.io-index | bddab54b28b8a2c2c8b5c976a5a325b3f166910cf5b0f64f0a415e9317072a89 |
| libc | 0.2.192 | registry+https://github.com/rust-lang/crates.io-index | 8cccbe505377e09edd634cc071be482879f2a2c6e8503a71693da34dba924308 |
| num-conv | 0.2.2 | registry+https://github.com/rust-lang/crates.io-index | 521739c6d2bac4aa25192232afe6841231376b2b26d4d9fae5ecf8ca5772e441 |
| once_cell | 1.21.4 | registry+https://github.com/rust-lang/crates.io-index | 9f7c3e4beb33f85d45ae3e3a1792185706c8e16d043238c593331cc7cd313b50 |
| password-hash | 0.5.0 | registry+https://github.com/rust-lang/crates.io-index | 346f04948ba92c43e8469c1ee6736c7563d71012b17d40745260fe106aac2166 |
| powerfmt | 0.2.1 | registry+https://github.com/rust-lang/crates.io-index | 4a6394b9e965e73d0a289ee54f589087e2c676aedf60885baf52c76b771e4958 |
| proc-macro2 | 1.0.108 | registry+https://github.com/rust-lang/crates.io-index | 1963008aae6e8f70ab88410a96388f7c8b11b0e49e6bc8f346fbb2fb4f25985c |
| quote | 1.0.47 | registry+https://github.com/rust-lang/crates.io-index | 1fbf4db142a473a8d80c26bbf18454ed458bf8d26c8219c331daecfdbd079001 |
| rand_core | 0.10.1 | registry+https://github.com/rust-lang/crates.io-index | 63b8176103e19a2643978565ca18b50549f6101881c443590420e4dc998a3c69 |
| rand_core | 0.6.4 | registry+https://github.com/rust-lang/crates.io-index | ec0be4795e2f6a28069bec0b5ff3e2ac9bafc99e6a9a7dc3547996c5c816922c |
| rcgen | 0.13.2 | registry+https://github.com/rust-lang/crates.io-index | 75e669e5202259b5314d1ea5397316ad400819437857b90861765f24c4cf80a2 |
| ring | 0.17.14 | registry+https://github.com/rust-lang/crates.io-index | a4689e6c2294d81e88dc6261c768b63bc4fcdb852be6d1352498b114f61383b7 |
| rustc_version | 0.4.1 | registry+https://github.com/rust-lang/crates.io-index | cfcb3a22ef46e85b45de6ee7e79d063319ebb6594faafcf1c225ea92ab6e9b92 |
| rustls | 0.23.49 | registry+https://github.com/rust-lang/crates.io-index | 4f50569e424c72a5b49c9f321ca3ecde65f8eb362d4e4c97d651575eb6bec11f |
| rustls-pki-types | 1.16.0 | registry+https://github.com/rust-lang/crates.io-index | 102f35f7de7b06d8c61f1cff6592f5253e0dea431c74867aad5dfd70f44663fb |
| rustls-webpki | 0.103.17 | registry+https://github.com/rust-lang/crates.io-index | e3a0760a887c14823fca5a1c970b01d47c328c696c0c64829d1df50e8f853fd5 |
| sdwan-controller | 0.6.0 | workspace (mã của dự án) | — |
| sdwan-core | 0.6.0 | workspace (mã của dự án) | — |
| sdwan-edge | 0.6.0 | workspace (mã của dự án) | — |
| semver | 1.0.28 | registry+https://github.com/rust-lang/crates.io-index | 8a7852d02fc848982e0c167ef163aaff9cd91dc640ba85e263cb1ce46fae51cd |
| serde_core | 1.0.230 | registry+https://github.com/rust-lang/crates.io-index | 10d1b8f4d9b0d838d1d99669695e4f1624eee663c864b8082bf19e9ee97d9d28 |
| serde_derive | 1.0.230 | registry+https://github.com/rust-lang/crates.io-index | b0ae7ca74a3d1f19b1f0505dd53c9be96d8f4b54175516764124da7422cfb85e |
| sha2 | 0.10.9 | registry+https://github.com/rust-lang/crates.io-index | a7507d819769d01a365ab707794a4084392c824f54a7a6a7862f8c3d0892b283 |
| sha2 | 0.11.3 | registry+https://github.com/rust-lang/crates.io-index | 820083d430c52864bf834423fc988cbcf61685d6f9d22a765a64e3f6cfe3521c |
| shlex | 2.0.1 | registry+https://github.com/rust-lang/crates.io-index | f8fadd59c855ef2080decdef8ff161eb6661b86933c9d82e5ba29dc602a55aba |
| signature | 3.0.0 | registry+https://github.com/rust-lang/crates.io-index | 28d567dcbaf0049cb8ac2608a76cd95ff9e4412e1899d389ee400918ca7537f5 |
| subtle | 2.6.1 | registry+https://github.com/rust-lang/crates.io-index | 13c2bddecc57b384dee18652358fb23172facb8a2c51ccc10d74c157bdea3292 |
| syn | 2.0.119 | registry+https://github.com/rust-lang/crates.io-index | 872831b642d1a07999a962a351ed35b955ea2cfc8f3862091e2a240a84f17297 |
| syn | 3.0.10 | registry+https://github.com/rust-lang/crates.io-index | 4ae9ccbea3a7b0b09443036490c8f34a8b1b760fd345e5c0dae0aac718faea79 |
| time | 0.3.55 | registry+https://github.com/rust-lang/crates.io-index | cdb87b95ec50ddfa440816d227a17b2ccbdda963a316a727fda0fc4334f7d134 |
| time-core | 0.1.9 | registry+https://github.com/rust-lang/crates.io-index | 9e1c906769ad99c88eaa54e728060edef082f8e358ff32030cb7c7d315e81109 |
| typenum | 1.20.1 | registry+https://github.com/rust-lang/crates.io-index | b6f5e870be6c3b371b77fe0ee0bafb859fa4964b4404c27de1d380043c4dda20 |
| unicode-ident | 1.0.27 | registry+https://github.com/rust-lang/crates.io-index | a2c754d6c33795a1c324727428e5a7dedb5b06195f9890bdbcba760d3e246563 |
| untrusted | 0.9.0 | registry+https://github.com/rust-lang/crates.io-index | 8ecb6da28b8a351d773b68d5825ac39017e680750f980f3a1a85cd8dd28a47c1 |
| version_check | 0.9.5 | registry+https://github.com/rust-lang/crates.io-index | 0b928f33d975fc6ad9f86c8f283853ad26bdd5b10b7f1542aa2fa15e2289105a |
| wasi | 0.11.1+wasi-snapshot-preview1 | registry+https://github.com/rust-lang/crates.io-index | ccf3ec651a847eb01de73ccad15eb7d99f80485de043efb2f370cd654f4ea44b |
| winapi | 0.3.9 | registry+https://github.com/rust-lang/crates.io-index | 5c839a674fcd7a98952e593242ea400abe93992746761e38641405d28b00f419 |
| winapi-i686-pc-windows-gnu | 0.4.0 | registry+https://github.com/rust-lang/crates.io-index | ac3b87c63620426dd9b991e5ce0329eff545bccbbb34f3be09ff6fb6ab51b7b6 |
| winapi-x86_64-pc-windows-gnu | 0.4.0 | registry+https://github.com/rust-lang/crates.io-index | 712e227841d057c1ee1cd2fb22fa7e5a5461ae8e48fa2ca79ec42cfc1931183f |
| windows-sys | 0.52.0 | registry+https://github.com/rust-lang/crates.io-index | 282be5f36a8ce781fad8c8ae18fa3f9beff57ec1b52cb3de0789201425d9a33d |
| windows-targets | 0.52.6 | registry+https://github.com/rust-lang/crates.io-index | 9b724f72796e036ab90c1021d4780d4d3d648aca59e491e6b98e725b84e99973 |
| windows_aarch64_gnullvm | 0.52.6 | registry+https://github.com/rust-lang/crates.io-index | 32a4622180e7a0ec044bb555404c800bc9fd9ec262ec147edd5989ccd0c02cd3 |
| windows_aarch64_msvc | 0.52.6 | registry+https://github.com/rust-lang/crates.io-index | 09ec2a7bb152e2252b53fa7803150007879548bc709c039df7627cabbd05d469 |
| windows_i686_gnu | 0.52.6 | registry+https://github.com/rust-lang/crates.io-index | 8e9b5ad5ab802e97eb8e295ac6720e509ee4c243f69d781394014ebfe8bbfa0b |
| windows_i686_gnullvm | 0.52.6 | registry+https://github.com/rust-lang/crates.io-index | 0eee52d38c090b3caa76c563b86c3a4bd71ef1a819287c19d586d7334ae8ed66 |
| windows_i686_msvc | 0.52.6 | registry+https://github.com/rust-lang/crates.io-index | 240948bc05c5e7c6dabba28bf89d89ffce3e303022809e73deaefe4f6ec56c66 |
| windows_x86_64_gnu | 0.52.6 | registry+https://github.com/rust-lang/crates.io-index | 147a5c80aabfbf0c7d901cb5895d1de30ef2907eb21fbbab29ca94c5b08b1a78 |
| windows_x86_64_gnullvm | 0.52.6 | registry+https://github.com/rust-lang/crates.io-index | 24d5b23dc417412679681396f2b49f3de8c1473deb516bd34410872eff51ed0d |
| windows_x86_64_msvc | 0.52.6 | registry+https://github.com/rust-lang/crates.io-index | 589f6da84c646204747d1270a2a5661ea66ed1cced2631d546fdfb155959f9ec |
| x25519-dalek | 3.0.0 | registry+https://github.com/rust-lang/crates.io-index | e7e8131a03190127fb2263afc72b322ecadae46b6ff8c6f399ff5d02f5559af6 |
| yasna | 0.5.2 | registry+https://github.com/rust-lang/crates.io-index | e17bb3549cc1321ae1296b9cdc2698e2b6cb1992adfa19a8c72e5b7a738f44cd |
| zeroize | 1.9.2 | registry+https://github.com/rust-lang/crates.io-index | 85ccff8a4805aba1eaa4cd4afcd49f7557dd2cf5fd79ffc37f8959466effc5aa |

## Rà soát advisory

- `cargo audit` 0.23.0 đã chạy trên máy vận hành 2026-12-26 (đợt
  0.6.0): lần đầu bắt 1 lỗ hổng curve25519-dalek 4.1.3
  (RUSTSEC-2026-0620, backend AVX-512); đã nâng ed25519-dalek/
  x25519-dalek lên 3.0.0, curve25519-dalek 5.1.0, chạy lại sạch
  (0 lỗ hổng trong 75 dependency của Cargo.lock lúc đó). CI chạy
  rà advisory mỗi PR/push để advisory mới không lọt. Kết quả sạch
  chỉ đúng tại thời điểm rà và phạm vi cơ sở dữ liệu RustSec.
