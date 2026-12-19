These are the MIT-licensed OpenMLS provider and basic credential adapters from
the published 0.7.0-rc.3 crates at upstream revision
`564e52fa06b3af04f1dc726de912c21cace5d26d`. See LICENSE and the individual
Cargo source metadata. OpenMLS itself remains the published 0.10.0-rc.3 crate.

The local changes remove the classical Edwards signing dependency and match
arms, use ML-DSA-87 in the credential serialization tests, and restrict the
provider's advertised and accepted ciphersuites to 0x0022. The upstream
ML-DSA and HPKE implementations are unchanged. Recheck these changes and
the WASM dependency tree on every upstream upgrade.
