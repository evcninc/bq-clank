# BQ CLANK — kontrak

Gerbang dual post-quantum untuk launch token Clanker v5 di Base, model
pqclank.com: sebuah launch hanya jalan bila **dua** signature sekaligus valid
atas digest yang sama — ML-DSA-65 (FIPS 204) **dan** SLH-DSA-SHA2-128s
(FIPS 205). Satu signature gagal = seluruh transaksi revert. Tidak ada
fallback satu signature, tidak ada owner, tidak ada jalur upgrade.

> **Jangan deploy ke mainnet tanpa konfirmasi EL + audit eksternal.**
> Verifier post-quantum yang dipakai (solidity-pqc 0.1.0) adalah kode riset
> **unaudited**; wrapper ML-DSA-65 di bawah sudah dibangun + dites lokal dan
> fork, tapi belum diaudit eksternal dan kontraknya **belum deploy**.
> Batas EL (27 Des 2026): tahap berikutnya hanya deploy kontrak BQ —
> **jangan membuat/launch token Clanker apa pun** (termasuk di fork)
> sampai ada perintah EL terpisah.

## Kontrak

| File | Isi |
|---|---|
| `src/IBQVerifier.sol` | Interface verifier ERC-7913: `register(bytes publicKey) returns bytes key`, `verify(bytes key, bytes32 digest, bytes signature) returns bytes4` (selector `0x024ad318` = valid). Sama persis dengan `IPQVerifier` di solidity-pqc. |
| `src/BQRegistry.sol` | Registry ownerless. Deployer set launcher **sekali** via `setLauncher`; sesudah itu hanya launcher yang bisa `record(token, creator, manifestHash, digest, keyVersion)`, sekali per token, tidak bisa ditimpa. `getRecord(token)` untuk baca, event `Recorded`. |
| `src/BQMLDSA65Kernel.sol` | Kernel verifikasi ML-DSA-65 atas expanded key 38.112 byte di calldata (core packed solidity-pqc + SHAKE helper terikat codehash). Hanya cek bentuk blob — jangan percaya langsung untuk key yang tidak diekspansi sendiri; entry point aman adalah wrapper. |
| `src/BQMLDSA65Verifier.sol` | Wrapper register/verify ML-DSA-65 pola MLDSA44Verifier: `register` mengekspansi public key standar 1.952 byte on-chain (ExpandA, NTT(t1·2^13), tr) dan menyimpan expanded key 38.112 byte sebagai **dua** chunk SSTORE2 (melebihi EIP-170 bila satu), key handle = pasangan pointer 40 byte yang wajib terdaftar bersama (anti key-substitution/mixing). `verify` hanya menerima pasangan terdaftar, lalu staticcall kernel. |
| `src/BQVerifiers.sol` | Import shim supaya Hardhat meng-compile `SLHDSASHA2128sVerifier` solidity-pqc apa adanya + daftar urutan deploy. |
| `src/BQClankerLauncher.sol` | Gerbangnya. Immutable: `mlVerifier`, `slhVerifier`, `registry`, `clankerFactory`, `mlPublicKeyHash`, `slhPublicKeyHash`, `keyVersion`. `mlKey`/`slhKey` handle pre-registered (register di tx terpisah, bukan constructor). Nonce per creator, reentrancy guard, `receive()` payable. |
| `src/mocks/` | `MockBQVerifier` + `MockClankerFactory` (+ `MockToken`) untuk tes lokal saja. **Bukan kriptografi** — signature mock = `keccak256(abi.encode(key, digest))`, bisa dipalsukan siapa pun. Jangan pernah deploy sebagai verifier beneran. |

Clanker v5 factory di Base: `0x572e88D3cD7f23E4241EB6ceDD96667271bF09A0`.

## Digest yang ditandatangani

Kedua kunci menandatangani digest yang sama persis:

```
domain = "BQCLANK.ClankerV5.Launcher.v1"
digest = keccak256(abi.encode(
    domain, block.chainid, launcherAddress, creator, expectedToken,
    manifestHash, keccak256(clankerCalldata), value, deadline, nonce))
```

`creator` = `msg.sender` dan `value` = `msg.value` saat `launch` dipanggil,
`nonce` = `nonceOf[creator]` saat itu. Jadi signature tidak bisa dipakai
ulang di chain/kontrak/creator/token/calldata/nilai lain, dan setelah launch
sukses nonce bergerak sehingga pasangan signature yang sama mati.
`digestFor(...)` di kontrak adalah referensi kanonisnya; tes lokal
memverifikasi reproduksi off-chain-nya byte-for-byte.

Ukuran standar: ML-DSA-65 public key 1.952 byte, signature 3.309 byte;
SLH-DSA-SHA2-128s public key 32 byte, signature 7.856 byte.

## Alur `launch`

```
launch(expectedToken, manifestHash, clankerCalldata, deadline, mlSignature, slhSignature) payable
```

1. Cek `deadline` belum lewat (`Expired`), `expectedToken != 0`, token belum
   tercatat di registry (`AlreadyRecorded`).
2. Hitung digest dengan nonce creator saat ini.
3. Verifikasi ML-DSA-65 (`BadMLSignature` bila gagal), lalu SLH-DSA
   (`BadSLHSignature` bila gagal). Urutan ini tetap: ML dulu.
4. `nonceOf[creator]++`.
5. Call Clanker factory dengan `value = msg.value` (diteruskan penuh:
   launch fee + dev buy) dan calldata persis yang ditandatangani.
   Gagal = `CallFailed(returnData)`.
6. Cek `expectedToken.code.length > 0` (`TokenNotDeployed` bila tidak) —
   `expectedToken` diprediksi off-chain dari salt CREATE2 Clanker.
7. `registry.record(...)`, emit `Launched(creator, expectedToken, manifestHash, digest)`.

`isValidDualSignature(digest, mlSig, slhSig)` mengembalikan `(bool, bool)`
untuk cek pasangan signature tanpa launch (dipakai site/backend).

Catatan: launch yang revert tidak membakar nonce dan tidak mencatat apa pun,
jadi pasangan signature yang sama masih bisa dicoba lagi sebelum deadline.
Rotasi kunci = deploy launcher baru dengan `keyVersion` naik **plus registry
baru**, karena launcher di registry hanya bisa diset sekali.

## Urutan deploy (belum dilakukan — jangan tanpa konfirmasi EL)

1. **Keccak-f[1600] helper** — runtime `helpers/f1600_170.hex` solidity-pqc
   dideploy apa adanya; kernel/wrapper mengikatnya via codehash
   `0xc81c3252…20b` dan menolak helper lain.
2. **Kernel + wrapper ML-DSA-65** — `BQMLDSA65Kernel(helper)` lalu
   `BQMLDSA65Verifier(kernel)`. Wrapper mengikuti pola `MLDSA44Verifier`
   (register mengekspansi public key standar via SSTORE2, verify selector
   ERC-7913), dengan expanded key 38.112 byte dipecah dua chunk karena
   EIP-170. Verifikasi sesudah deploy: `wrapper.kernel()`,
   `kernel.f1600Helper()` codehash, dan `isValidDualSignature` launcher.
3. **Verifier SLH-DSA-SHA2-128s** — `SLHDSASHA2128sVerifier` dari
   solidity-pqc 0.1.0 (`src/slhdsa/`), sudah memenuhi `IBQVerifier`.
4. **`BQRegistry`** — deploy biasa; deployer adalah satu-satunya yang bisa
   langkah lock terakhir.
5. **Register Key v0 terpisah** — `wrapper.register(mlPublicKey)` lalu
   `slhVerifier.register(slhPublicKey)`, masing-masing tx sendiri.
   Halaman deploy memprediksi handle via `eth_call`, lalu memverifikasi
   handle terikat hash public key + signature uji. Register di dalam
   constructor launcher (satu tx 16.251.013 gas) ditolak smart account
   OKX/MetaMask sebelum broadcast — itu penyebab deploy pertama gagal.
6. **`BQClankerLauncher`** — constructor:
   `(mlVerifier, slhVerifier, registry, clankerFactory, mlKey, slhKey, mlPublicKeyHash, slhPublicKeyHash, keyVersion)`
   dengan handle pre-registered. Handle salah hanya membuat verify gagal
   (DoS), tidak bisa memalsukan seal.
7. **`registry.setLauncher(launcher)`** — sekali, oleh deployer registry,
   hanya setelah halaman membuktikan `isValidDualSignature` true/true.
   Setelah ini registry terkunci selamanya ke launcher tersebut.
8. Verifikasi: `mlPublicKeyHash`/`slhPublicKeyHash` cocok dengan kunci yang
   dipegang backend signer, `isValidDualSignature` true untuk pasangan
   signature uji. Launch token apa pun menunggu perintah EL terpisah —
   deploy kontrak saja tidak membuat token.

## Gas

- Terukur di fork Base (27 Des 2026, `scripts/fork-check.cjs`, deploy +
  register + verify saja, **tanpa launch token**): helper 5.015.365,
  kernel 4.374.065, wrapper 1.617.381, SLH verifier 554.002, registry
  414.783, register ML-DSA-65 14.885.474 (ExpandA + code deposit 38 KB),
  register SLH-DSA 23.140, launcher 1.376.305, `setLauncher` 45.037 —
  total set kontrak **±28,31 juta gas**, tx terbesar 14,89 juta.
  `isValidDualSignature` (ML+SLH) 2.015.034 gas di
  fork; verify ML saja ±1,15 juta gas lokal.
- Launch nyata belum diukur dan tidak dites ke factory Clanker (batas EL):
  dual verify ±2,04 juta + biaya launch Clanker v5 itu sendiri. Angka
  pqclank ±8,7 juta adalah model referensi mereka, bukan ukur kontrak ini.
- Gas lokal mock (hanya logika gerbang): launch sukses 276.936.

## Tes

```
npm test        # hardhat test, jaringan lokal saja
```

20 tes (13 gerbang mock + 7 verifier asli): signature ML-DSA-65 asli
(@noble/post-quantum, pk 1.952 B / sig 3.309 B) VALID, tamper/digest lain/
panjang salah INVALID, pasangan pointer swapped/mixed/tidak terdaftar
ditolak (key substitution), register pk panjang salah revert, helper
codehash binding, launcher end-to-end verifier ML+SLH asli dengan factory
**mock** (tidak ada token Clanker dibuat), plus 13 tes gerbang: launch
valid (event + registry + nonce + value diteruskan),
`digestFor` cocok dengan reproduksi off-chain, `isValidDualSignature`
per-signature, ML gagal revert, SLH gagal revert, replay gagal (token
tercatat + nonce bergerak), deadline lewat revert, token sama dua kali
revert, token nol, factory gagal (`CallFailed`, nonce tidak terbakar),
`expectedToken` tanpa code, dan aturan registry (setLauncher sekali oleh
deployer saja, `record` khusus launcher).

Stack sama dengan `~/workspace/dog-pq-proof/contracts` (Hardhat 2.30,
ethers 6, solc 0.8.30, viaIR, evm osaka); `node_modules` di-symlink dari
sana supaya tidak install ulang. Fork rehearsal deploy+register+verify
(tanpa launch token): `FORK_BASE=1 npx hardhat run scripts/fork-check.cjs`.
