# Organic fee router (public source)

The Solana program that routes trading fees for coins launched on Organic Hub. This repository
holds the program source only, copied from the Organic repository for each release.

Source commit in the Organic repository: `2e953b5cc1f8e8324108fee7e6ef7e8ba585d89b`

## Verifiable build

The build runs inside a Docker image chosen by digest, so anyone gets the same bytes.

- solana-verify: 0.6.1
- image: `solanafoundation/solana-verifiable-build@sha256:79e0183af639cc2565f33cad2744b64f758e54ac491ac5e97322177caa64cb57`
- inside the image: cargo-build-sbf 4.1.0, platform-tools v1.54
- program format: SBPF v3
- features: none (the empty default set)

From the root of this repository:

```
solana-verify build "$PWD/programs/fee-router" --base-image solanafoundation/solana-verifiable-build@sha256:79e0183af639cc2565f33cad2744b64f758e54ac491ac5e97322177caa64cb57 --library-name fee_router --arch v3
```

The program file is `programs/fee-router/target/deploy/fee_router.so`.

Expected result for this source commit:

- sha256 of the whole file: `9ed6c52f59e98a8adfb094188d679eb19091857d5fb77ae987ee01fbaabb1989`
- hash printed by solana-verify (trailing zero bytes ignored): `35c05ac3a7b7d986a58243bfd101c49cdb895ef117c97c08c93b56e7c40bcd5f`

## Licence

GNU Affero General Public License v3.0 only. See `LICENSE`.

Internal references in source comments (file paths, ticket and ruling ids) are rewritten when this
copy is made. Code and strings are never changed.
