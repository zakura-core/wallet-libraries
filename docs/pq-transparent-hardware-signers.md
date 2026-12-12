# Post-quantum transparent payments on hardware wallets

This plan follows [the wallet architecture](pq-transparent-wallet.md). It covers how a
hardware wallet holds the Bonsai keys, hands the wallet their public keys, and signs a
payment the user has reviewed on its screen. Vizor will support Ledger and Keystone.
Keystone goes first, starting in its firmware simulator, because its Regtest branch
already signs. Ledger follows.

For ZIP 48 multisig, see the [detached signing example](pq-transparent-multisig.md#detached-device-or-service).
It shows how the host retains the approved transaction and checks the device's
replies. The Regtest example uses a software signer to model the device.

## Where things stand

- **The wallet side is built for any signer.** The key pool asks for public keys in
  batches, a payment becomes a signing request (a ZIP 374 PCZT v3) that names each key by
  its origin, and coins stay reserved while a device is working. Only the software
  signer exists.
- **Bonsai runs on a real Ledger, in a research app.** The Bonsai repository's Ledger
  signer (`ledger/` in valargroup/bonsai) has run on a Nano S Plus and a Flex. Setting
  up one key took about 11 s on both, and signing took 12 to 13 s at p90 over USB. It
  is built to fit the 36 KB of RAM a Flex gives an app. It asks for no confirmation and is
  a benchmark, not a wallet app.
- **Vizor signs with Ledger's own Zcash app today.** That is `LedgerHQ/app-zcash`
  (versions 3.9.3 to 3.10.0), over USB on desktop and Bluetooth on macOS, iOS and
  Android. Vizor streams a cut-down PCZT to it in sections, one command per section, and
  then asks for each signature. The app is public (Apache-2.0) and written in Rust on
  Ledger's Rust SDK; outside contributions go to its `develop` branch as pull requests.
  It has no Bonsai support. Vizor's Bonsai branch refuses Ledger accounts with "Ledger
  cannot derive this wallet's Bonsai addresses".
- **Keystone has a Regtest firmware branch.** It provisions PQ transparent receivers from the
  seed and signs a payment after the user reviews it, but it was built on Bonsai 0.1.0
  and has been tested only through a host-side adapter, not over QR codes. A device
  signer builds `zakura-pczt` with the `v3-signer` feature, which leaves out the OS RNG
  and Common's transparent key derivation, and signs legacy inputs with its own keys
  through `Pczt::sign_legacy_external`. It reads the request with `Pczt::parse_on_device`,
  which takes the network from the device and needs no mining height, and it doesn't
  need the funding transactions. Every v7 signature commits to the amount and script of
  each legacy coin spent and to every PQ transparent coin spent, as ZIP 244 does for v5,
  so a misstated coin only yields a signature that doesn't verify.

## What the Ledger work has to solve

Bonsai differs from the ECDSA keys the Zcash app signs with today in four ways that
shape the design.

1. **The wallet cannot compute public keys.** There is no extended public key, so the
   device derives every key, and each one costs a key setup of about 11 s. The window is
   one key (W = 1), so pairing costs one setup, and a restore costs one more for each
   later key it finds paid.
2. **Signing needs data the device cannot hold.** A Bonsai signature walks the key's
   top tree (512 leaves, about 10 KB of public data per key). The research app sends the
   leaves out during setup and keeps only the tree's root, so the wallet must store the
   leaves and send back the path for each signature. The device keeps the root only until
   the next key setup, so today every key in a payment costs a fresh setup (11 s) before
   its signature (13 s).
3. **Signatures are large.** 7,812 bytes is about 31 replies of 255 bytes.
4. **The device must not sign blind.** It has to compute the transaction's signature
   digest itself, show the recipients, amounts and fee, and recognize the wallet's own
   change without trusting the phone.

## Design

### Keys and provisioning

- The device derives keys exactly as the software signer does (the zcash/zips#1521 path
  with ZIP number `333`, its scope level and 2-byte tag `[scheme, mode]`,
  Bonsai 0.4.0-rc.2, regular profile). The tag holds no derivation version and no network byte, so Testnet and Regtest give the same
  keys, separated from Mainnet only by the coin type. The same seed gives the same
  addresses in software, on Ledger and on Keystone, so a seed moved between them restores
  the same funds. Only scope 0, the external scope, is defined: a device derives and signs
  for that scope and refuses any other value in a key origin.
- **Pairing** reads the device's seed fingerprint and app version. The wallet binds the
  account to that fingerprint and refuses to sign or provision with a device holding
  another seed.
- **Provisioning a key** returns the public key, the 512 top-tree leaves, the extra
  sibling nodes, and a 32-byte tag. The tag is a MAC over the key's origin and its
  top-tree root, under a key the device derives from the seed for this purpose only.
  The wallet stores all of it with the key.
- **Why the tag:** at signing time the device checks the tag instead of rebuilding the
  tree, so a key costs one setup in its life, not one per payment. The tag key comes from
  the seed, so tags survive app restarts and a restore re-creates them. A tag proves only
  that this device computed that root, so the wallet learns nothing secret from it.
- The wallet provisions key 0 at pairing and the next key after a payment to the highest
  watched key settles, whenever the device is connected. It issues only key 0 and shows
  it again on later requests once the user agrees, so receiving never waits for the
  device.
- W stays fixed by the key policy (decision 3 of the architecture). A Ledger account
  uses the same W as a software one, so either can restore the other.

### Signing a payment

1. The wallet builds the ZIP 374 PCZT v3 as it does for the software signer, and attaches
   for each input key its stored leaves and tag. The device must reject pre-ZIP-374 version 4
   requests before decoding the body.
2. Vizor streams the transaction to the device in sections, as it does for the Zcash app
   today: header, PQ inputs, outputs.
3. The device computes the v7 signature digest from what it received. It checks each
   output that pays one of the account's keys by its key origin and the tag sent with it
   (no key setup). Those origins are in scope 0, which zcash/zips#1521 does not let a
   signer present as change, so the device shows such an output as a payment to the
   user's own address. It shows every other recipient, the amounts and the fee.
4. After the user approves, the wallet asks for each input's signature. For each input
   it sends the top-tree path and tag; the device checks both against the key origin,
   signs, and returns the signature in pieces.
5. The wallet checks each signature against the input's public key before it finishes
   the transaction.

At 13 s per input, a payment with 8 PQ inputs takes under two minutes after approval.
The Ledger signer reports a signing batch limit of 8 (`max_sign_batch`), so larger
payments split, as long shielding does today.

### Where the code goes

| Part | Repository | Work |
| --- | --- | --- |
| Device app | Our fork, valargroup/app-zcash, offered upstream to `LedgerHQ/app-zcash` (decision 1) | Key setup with the tag, the streamed review, signing, the seed fingerprint |
| Signer data in the wallet | wallet-libraries | Store each Ledger key's leaves, sibling nodes and tag beside its public key; accept public keys provisioned outside the software signer |
| Transport and screens | Vizor | Pairing, provisioning progress, the command plan for signing over USB and Bluetooth; drop the "Ledger Bonsai signing is unavailable" refusal |
| Proof | wallet-libraries and Vizor | Fund, spend and restore a Ledger account on a live Regtest, like the software signer's test |

The wallet-libraries part lands with the first device that needs it, not ahead of it.

## Order of work

1. **Device protocol.** Write the command list (pairing, provisioning, review, signing)
   in the fork of Ledger's Zcash app, starting from the research app's commands, and
   share it with Ledger before building on it.
2. **Ledger app on Regtest.** Build the fork with Ledger's developer Docker image on
   Bonsai 0.4.0-rc.2 and the zcash/zips#1521 derivation with its scope level, the
   `[scheme, mode]` tag and the `Zcash PQ transparent keys` context string,
   run it in the Speculos emulator in CI, and sideload it on a Nano S Plus and a Flex.
   Prove the keys match the software signer's vectors.
3. **Wallet storage and provisioning.** Add the signer data in wallet-libraries and the
   provisioning path that takes keys from a device.
4. **Vizor.** Pairing, provisioning and signing screens over USB, then Bluetooth.
5. **Live Regtest.** Fund, spend and restore with a physical Ledger, and time provisioning
   and signing over USB and Bluetooth.
6. **Keystone** (started ahead of the Ledger steps). Move its firmware branch to Bonsai 0.4.0-rc.2, the `[scheme, mode]` tag and the
   `Zcash PQ transparent keys` context string,
   carry provisioning batches and
   the ZIP 374 PCZT v3 over QR codes, and run the same Regtest proof. Its Regtest branch
   computes each whole key on the device as it signs, so it needs neither the stored
   leaves nor the tag; time that against the Ledger approach before settling it.

## Decided

| # | Decision | Why |
| --- | --- | --- |
| 1 | Bonsai goes into Ledger's Zcash app. We build it in our fork, [valargroup/app-zcash](https://github.com/valargroup/app-zcash), sideload the fork for Regtest testing, and open a pull request to `LedgerHQ/app-zcash` (its `develop` branch), talking to Ledger before we send it. | Both are Rust, so the research signer's code can move in, and users keep one Zcash app. Testing never waits on Ledger, since the fork builds and sideloads on its own; merging and Mainnet do. Measure the fork's peak memory use early, since the signer needs most of an app's RAM. |

## Decisions to make

| # | Question | Recommendation | Why |
| --- | --- | --- | --- |
| 2 | Add the seed-derived tag to the device protocol? | Yes | Without it every key in a payment costs an extra 11 s setup, and checking the change output costs another |
| 3 | Signing batch limit per payment on Ledger | 8 inputs | About two minutes of signing, well inside Vizor's five-minute operation limit |
| 4 | Which Ledger devices first? | Nano S Plus and Flex | They are the only two measured. Stax is unmeasured, and Nano X has an older chip and unexplained Bluetooth pauses in Vizor today |

## Open questions

- **Bluetooth time.** All measurements are over USB. A signature is about 31 replies, and
  provisioning sends about 10 KB per key, so Bluetooth may add noticeably to both.
- **Ledger's review.** Users install apps Ledger has reviewed and signed; anything else
  needs a developer sideload (Nano S Plus, Stax and Flex allow it; Nano X does not).
  Ledger decides when the pull requests merge and when Mainnet support can ship.

## What this plan does not build

- High-volume (custody) keys on a device, thresholds, or mixing PQ coins with shielded
  inputs.
- A signature counter on the device (decision 4 of the architecture).
- Nano X support or Bluetooth tuning beyond measuring it.
- A listing in Ledger Live.
