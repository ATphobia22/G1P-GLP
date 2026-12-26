# G1P software-to-hardware integration contract

## Architecture

The Python G1P package is the policy plane. It evaluates text, youth context, prompt injection, privacy identifiers, tool authorization, consent, high-impact decision controls, and provenance. The Verilog module is the enforcement plane. It does not classify semantic content; it enforces the policy result at a token/command boundary.

The hardware repository pins the software repository commit used for cross-layer compatibility tests. The adapter lives in `integration/g1p_hw_bridge.py`; the canonical mapping is `integration/policy-flag-map.json`. CI checks out the pinned software commit and executes the bridge tests against the real `g1p` package rather than a mock.

## Decision flow

1. A model adapter sends the prompt, response, or tool action to the software G1P API.
2. G1P returns a `PolicyDecision` with `decision`, `allowed`, `policy_version`, and category `flags`.
3. The software `HardwareDecisionBridge` emits a signed `g1p-hw-envelope/1.0` payload containing the decision, policy version, control IDs, reason code, evidence references, timestamp, and monotonic sequence.
4. The hardware-side `signed_envelope_to_hardware_persisted` verifies HMAC-SHA256, schema, exact policy version, timestamp freshness, control IDs, and decision/flag consistency, then atomically consumes a per-channel monotonic sequence in `SQLiteSequenceStore` before producing RTL inputs. The store uses a transaction with `BEGIN IMMEDIATE`, so concurrent or replayed sequence submissions cannot both be accepted. Invalid envelopes return `policy_decision_valid=0` and reserved bit 15.
5. G1P-013 through G1P-018 map to the existing reserved bit 15 whenever the policy decision is block/review. This is a shared governance hold, not six invented semantic classifier bits. Allow decisions carry zero flags only after successful software evaluation and envelope verification.
6. The token/data plane drives `token_valid`, `policy_decision_valid`, and `policy_flags` synchronously into the RTL clock domain. The RTL forwards a token only for a valid allow decision with zero flags.
7. Every blocked token emits an audit pulse and reason capture. A protected telemetry collector must export events to durable append-only storage.

## Software category mapping

The mapping is deliberately conservative. A single software category may assert multiple hardware bits. Categories not explicitly mapped are not silently discarded: they set bit 15, which blocks. The mapping file lists empty categories for domains that the current software classifier does not directly classify; empty means unsupported coverage, not safe content. Its `g1p_control_mapping` section maps each of G1P-013–018 to the reserved bit 15 governance interlock.

The category adapter also blocks contradictory decisions such as `decision=allow` with `allowed=true` and nonempty flags. The signed-envelope adapter additionally rejects invalid signatures, stale/replayed sequences, stale timestamps, wrong schema/policy versions, unknown G1P control IDs, and inconsistent decision/flag combinations. `block` and `review` never become an allow vector. G1P-013–018 non-allow decisions assert bit 15; the RTL already treats every nonzero policy vector as a block.

## Security requirements and current boundary

`authenticated=True` is a caller assertion, not cryptographic proof. It is valid only after a separate trusted component verifies a signed decision envelope or mutually authenticated transport and enforces freshness/replay protection. The present RTL has no signature-verification core, key storage, nonce counter, or policy-version register. Therefore the physical policy bus must be protected from untrusted software, DMA, debug, and test access; use an authenticated host-to-device link or add a target-specific crypto/anti-replay front end before deployment.

Synchronize all policy and token signals into the RTL clock domain. Do not independently synchronize bits of a multi-bit vector; use a coherent handshake/FIFO or source-synchronous bundle with stable-data capture. The current RTL is a one-cycle token gate, not a complete AXI-stream/PCIe/CXL/NoC endpoint. Integrators must wrap it with the target protocol's ready/valid and backpressure logic and prove no token can bypass the gate.

## Multi-model and future-technology fit

The contract is model-agnostic because it consumes policy categories rather than vendor-specific model outputs. LLM, vision, speech, multimodal, agent, and robotics adapters must each translate their validated modality-specific risk assessments into the same G1P policy decision schema. Unsupported categories fail closed. The hardware interface can be placed at an accelerator command queue, token DMA boundary, inference output FIFO, or safety controller, provided all relevant data paths cross the gate.

Quantum compute requires a separate classical trusted control plane. This Verilog module does not monitor quantum state, quantum algorithms, or qubit-level behavior. A future quantum deployment may gate job submission, classical measurement-result export, or classical actuator commands, but requires a dedicated threat model, isolation boundary, and verification plan.

## Verification status

`make test` and `make lint` remain RTL simulation/lint gates. `make formal` runs induction-based property checking for reset lock, safe pass-through conditions, blocked-token fallback, audit correspondence, policy fault, and counter saturation. `make synth-generic` produces a generic Yosys netlist and statistics; it is not FPGA/ASIC place-and-route or timing closure.

A target-specific synthesis run cannot be honestly completed until the target is named. FPGA requires the vendor/part (for example, AMD/Xilinx Artix-7 `xc7a35t...` or Intel Cyclone 10 `10CL...`) and clock/I/O constraints. ASIC requires the process node/library, PDK and standard-cell libraries, clock constraints, IO assumptions, and signoff corners. No device-specific area, Fmax, power, or silicon-readiness claim is made here.
