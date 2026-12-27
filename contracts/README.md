# BQ CLANK — kontrak

Gerbang dual post-quantum untuk launch token Clanker v5 di Base, model
pqclank.com: sebuah launch hanya jalan bila **dua** signature sekaligus valid
atas digest yang sama — ML-DSA-65 (FIPS 204) **dan** SLH-DSA-SHA2-128s
(FIPS 205). Satu signature gagal = seluruh transaksi revert. Tidak ada
fallback satu signature, tidak ada owner, tidak ada jalur upgrade.

> **Jangan deploy ke mainnet tanpa konfirmasi EL + audit.** Verifier
> post-quantum yang dipakai (solidity-pqc 0.1.0) adalah kode riset
> **unaudited**, dan wrapper ML-DSA-65-nya bahkan belum ada (lihat di bawah).

## Kontrak

| File | Isi |
|---|---|
| `src/IBQVerifier.sol` | Interface verifier ERC-7913: `register(bytes publicKey) returns bytes key`, `verify(bytes key, bytes32 digest, bytes signature) returns bytes4` (selector `0x024ad318` = valid). Sama persis dengan `IPQVerifier` di solidity-pqc. |
| `src/BQRegistry.sol` | Registry ownerless. Deployer set launcher **sekali** via `setLauncher`; sesudah itu hanya launcher yang bisa `record(token, creator, manifestHash, digest, keyVersion)`, sekali per token, tidak bisa ditimpa. `getRecord(token)` untuk baca, event `Recorded`. |
| `src/BQClankerLauncher.sol` | Gerbangnya. Immutable: `mlVerifier`, `slhVerifier`, `registry`, `clankerFactory`, `mlPublicKeyHash`, `slhPublicKeyHash`, `keyVersion`. `mlKey`/`slhKey` hasil `register` di constructor. Nonce per creator, reentrancy guard, `receive()` payable. |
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

1. **Verifier ML-DSA-65** — ⚠️ **belum ada di solidity-pqc 0.1.0.** Paket itu
   menyediakan `MLDSA44Verifier` (ML-DSA-44) dan core ML-DSA-65
   (`src/mldsa/ZKNOX_dilithium65_core_packed.sol`), tapi **belum ada wrapper
   `register`/`verify` untuk ML-DSA-65**. Wrapper itu harus ditulis mengikuti
   pola `MLDSA44Verifier` (register menyimpan public key terkompresi via
   SSTORE2, verify mengembalikan selector ERC-7913) dan diaudit sebelum
   dipakai. Sampai wrapper itu ada, launcher tidak bisa dideploy sesuai
   spesifikasi dual ML-DSA-65 + SLH-DSA.
2. **Verifier SLH-DSA-SHA2-128s** — `SLHDSASHA2128sVerifier` dari
   solidity-pqc 0.1.0 (`src/slhdsa/`), sudah memenuhi `IBQVerifier`.
3. **`BQRegistry`** — deploy biasa; deployer adalah satu-satunya yang bisa
   langkah 5.
4. **`BQClankerLauncher`** — constructor:
   `(mlVerifier, slhVerifier, registry, clankerFactory, mlPublicKey, slhPublicKey, keyVersion)`.
   Constructor memanggil `register` ke kedua verifier dan menyimpan hash
   kedua public key.
5. **`registry.setLauncher(launcher)`** — sekali, oleh deployer registry.
   Setelah ini registry terkunci selamanya ke launcher tersebut.
6. Verifikasi: `mlPublicKeyHash`/`slhPublicKeyHash` cocok dengan kunci yang
   dipegang backend signer, `isValidDualSignature` true untuk pasangan
   signature uji, lalu satu launch uji bernilai kecil sebelum dibuka publik.

## Gas

- Perkiraan launch nyata (dual verify ML-DSA-65 + SLH-DSA-SHA2-128s +
  launch Clanker): **~8,7 juta gas**, mengikuti angka pqclank. Verifikasi
  SLH-DSA adalah porsi terbesarnya. Ini perkiraan dari model referensi,
  bukan hasil ukur kontrak ini — ukur ulang di fork Base begitu wrapper
  ML-DSA-65 ada.
- Gas lokal terukur (Hardhat, mock verifier — hanya logika gerbang):
  deploy `BQRegistry` 414.783, deploy `BQClankerLauncher` 1.387.148
  (termasuk dua `register` mock), satu `launch` sukses 276.936. Angka ini
  **bukan** perkiraan biaya mainnet.

## Tes

```
npm test        # hardhat test, jaringan lokal saja
```

13 tes: launch valid (event + registry + nonce + value diteruskan),
`digestFor` cocok dengan reproduksi off-chain, `isValidDualSignature`
per-signature, ML gagal revert, SLH gagal revert, replay gagal (token
tercatat + nonce bergerak), deadline lewat revert, token sama dua kali
revert, token nol, factory gagal (`CallFailed`, nonce tidak terbakar),
`expectedToken` tanpa code, dan aturan registry (setLauncher sekali oleh
deployer saja, `record` khusus launcher).

Stack sama dengan `~/workspace/dog-pq-proof/contracts` (Hardhat 2.30,
ethers 6, solc 0.8.30, viaIR, evm osaka); `node_modules` di-symlink dari
sana supaya tidak install ulang.
