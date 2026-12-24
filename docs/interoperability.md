# Interoperability

ATP is designed to complement:
- [Google A2A Protocol](https://github.com/google/A2A): trust proof in agent cards
- [SLSA](https://slsa.dev): provenance level factors into trust score
- [Sigstore](https://sigstore.dev): keyless co-signing of trust proofs ([Sigstore co-signature rules](../ATP-SPEC.md#431-sigstore-co-signature))
- [Certificate Transparency (RFC 6962)](https://datatracker.ietf.org/doc/html/rfc6962): compatible log structure
- [W3C DID Core](https://www.w3.org/TR/did-core/): agent identifiers
- [W3C Verifiable Credentials Data Model 2.0](https://www.w3.org/TR/vc-data-model-2.0/): ATX maps member for member onto the credential structure ([mapping, example and schema](../README.md#verifiable-credential-form))

## Two Verifiable Credential mappings

An ATX credential can be written in the structure of a Verifiable Credential in two ways. They differ in structure by design, so a document of one is not a document of the other. The second entry of `type` tells them apart.

- **The Section 4.6 form, type `AtxCredential`.** It moves each member of an ATX credential to a Verifiable Credential property and changes no value. It keeps the ATX `signatures` and has no `proof`. It is for a reader that handles Verifiable Credential structure and can also verify ATX: that reader recovers the ATX credential and verifies its signatures. [ATP-SPEC.md Section 4.6, "Verifiable Credential Form"](../ATP-SPEC.md#verifiable-credential-form) defines it, for a credential that does not carry `atcVersion`.
- **The ATX export, type `AgentTrustCredential`.** It is a Verifiable Credential made from a fixture of the ATX conformance suite, with a Data Integrity `proof` in place of the ATX `signatures`. It is for a developer who tests a Verifiable Credential verifier. The proof is signed with the suite's published test keys, so it is not evidence about a live agent. The [export command of atx-conformance](https://github.com/opena2a-standards/atx-conformance/tree/main/cmd/atx-export) defines it, as a draft form. On 2026-12-24 the ATX specification, [atx-spec core.md](https://github.com/opena2a-standards/atx-spec/blob/main/core.md), had no section on it.

Neither mapping makes a permission decision. In both, `capabilities` are the operations the agent's build is attested to be able to perform. Whether the agent may perform one is decided by the policy of the broker or relying party, which can take the verified set as one input.
