# card_ref

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](./LICENSE)

A deterministic, content addressed reference to an A2A AgentCard.

    card_ref = "sha256:" + SHA-256(JCS(AgentCard without the signatures field))

It recomputes offline with only RFC 8785 (JCS) and SHA-256. No JWS, no JWKS, no key infrastructure.

## Why

A2A lets an agent optionally sign its AgentCard (specification section 8.4). A signature proves a key signed a blob, and verifying it needs JWKS key infrastructure. It does not give a stable, offline reference that says "the agent I dealt with advertised exactly these bytes." Change one skill or one security scheme and a consumer cannot tell. card_ref closes that gap: it is the byte identity of the card itself.

## Construction

The preimage is exactly the payload A2A canonicalizes for AgentCard signing (specification section 8.4.1: exclude the signatures field). So card_ref is the content address of the same bytes an A2A signature signs over.

Properties:

- including or excluding the signatures field does not change card_ref
- key order does not change it (RFC 8785 JCS)
- changing any advertised field (a skill, a scheme, the url, the version) changes it

## Use

Python:

    from card_ref import card_ref
    ref = card_ref(agent_card_dict)

Node:

    import { cardRef } from "./card_ref.mjs";
    const ref = cardRef(agentCard);

CLI:

    python cli.py path/to/agent-card.json
    cat agent-card.json | python cli.py

## Conformance

Vectors live in the algovoi-jcs-conformance-vectors corpus, set card_ref_v1: positives, invariants (signature exclusion, key reorder), and negatives (changed skill, changed scheme), verified byte for byte across independent Python and Node runners.

## Signing (A2A section 8.4)

`card_sign.py` adds the optional JWS side that `card_ref` content-addresses, so you can sign a card, content-address it, or both, and both sign over identical bytes.

    payload   = AgentCard without the signatures field
    canonical = JCS(payload)                       (RFC 8785)
    protected = {"alg":"EdDSA","typ":"JOSE","kid":..., "jku":...}
    signature = Ed25519( BASE64URL(protected) "." BASE64URL(canonical) )
    card["signatures"] = [{"protected": ..., "signature": ...}]

`kid` is the SHA-256 thumbprint of the raw Ed25519 public key, so the JWKS key at `jku` is self-identifying. A verifier resolves the key by `kid` and recomputes the canonical form; `verify_card` does exactly this. Keyless verification stays available via `card_ref`: because both sign over the same canonical bytes, `card_ref == "sha256:" + SHA-256(signing payload)`.

This reference reproduces the signature construction AlgoVoi runs in production (the signed AgentCard at `https://api.algovoi.co.uk/.well-known/agent.json`) byte for byte: the same canonicalization, protected header, and Ed25519 detached JWS. Signing uses your own key; the example uses a demo key only. Note: A2A section 8.4.1 also specifies Protocol Buffer field-presence handling for cards that carry present-but-default fields. This reference, like our production signer, canonicalizes the card as served (RFC 8785, `signatures` excluded), which is byte-identical for AgentCards that do not carry present-but-default fields.

## Open Licence for A2A Partners

card_ref carries an open licence for A2A partners.

### Under Apache 2.0 Licence

Implementers may adopt, implement, and build on it freely under Apache 2.0. Retain the NOTICE file and licence header in derivative works.

## Keystone (L2)

card_ref is an L1 content-addressed primitive. It composes into Keystone, AlgoVoi's open L2 layer, as the identity element of a recomputable chain: card_ref (agent identity), then task_ref (the task), then artifact_ref (the output), each binding the prior by hash. Here card_ref records who the agent is.

Every element recomputes independently from retained bytes, so each one can be verified, or challenged, on its own rather than as one opaque record. Further elements (a quote, a settlement receipt, a compliance verdict) attach as additional Keystone steps without changing the existing refs. No lock-in: the L1 refs stand alone under Apache 2.0, and Keystone is the optional L2 that composes them.

## Licence

Apache 2.0. Copyright (c) 2026 AlgoVoi (chopmob-cloud).

## Related

<!-- related:begin -->
Part of the AlgoVoi **agents** category — [browse the agents category](https://github.com/chopmob-cloud?tab=repositories&q=topic%3Aagents).

- [`AlgoVoi-A2A-Task`](https://github.com/chopmob-cloud/AlgoVoi-A2A-Task): content-addressed refs for A2A task delegations
- [`AlgoVoi-A2A-Artifact`](https://github.com/chopmob-cloud/AlgoVoi-A2A-Artifact): content-addressed refs for A2A task outputs
- [`algovoi-substrate`](https://github.com/chopmob-cloud/algovoi-substrate): the JCS (RFC 8785) canonicalisation substrate underneath
- [`algovoi-a2a-glink`](https://github.com/chopmob-cloud/algovoi-a2a-glink): AlgoVoi gibberlink + A2A reference
- [`algovoi-compliance-gate-a2a`](https://github.com/chopmob-cloud/algovoi-compliance-gate-a2a): Open, A2A-interoperable AlgoVoi Compliance Gate
- [`AlgoVoi-MCP-Server`](https://github.com/chopmob-cloud/AlgoVoi-MCP-Server): MCP server exposing AlgoVoi payment tools to Claude Desktop, Claude Code, Cursor and Windsurf — npm + PyPI
- [`algovoi-reference-agent`](https://github.com/chopmob-cloud/algovoi-reference-agent): Apache 2.0 reference implementation of an agent that emits an AlgoVoi settlement-attestation-v1 receipt for a Base…
<!-- related:end -->
