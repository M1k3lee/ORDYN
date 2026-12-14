<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/ordyn-banner-dark.png">
    <img src="assets/ordyn-banner-light.png" alt="ORDYN - A New Foundation for Software" width="600"/>
  </picture>
</p>

<p align="center">
  <strong>Capability-Secure Language &amp; Sandbox Runtime for AI Agents, Untrusted Plugins, and Critical Workflows.</strong><br/>
  <em>Zero ambient authority • Single-use <code>linear</code> capabilities • Built-in <code>QF_LIA</code> contract prover • Embeddable in Python, Node.js &amp; Rust (v0.1.0).</em>
</p>

<p align="center">
  <a href="https://github.com/M1k3lee/ORDYN/actions"><img src="https://github.com/M1k3lee/ORDYN/workflows/CI/badge.svg" alt="CI Status" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0%20OR%20MIT-blue.svg" alt="License" /></a>
  <a href="docs/development/IMPLEMENTATION_STATUS.md"><img src="https://img.shields.io/badge/status-active%20development-emerald.svg" alt="Status" /></a>
  <a href="https://m1k3lee.github.io/ORDYN/"><img src="https://img.shields.io/badge/Home%20Portal-Sovereign%20Computing-gold.svg" alt="Official Portal" /></a>
  <a href="https://m1k3lee.github.io/ORDYN/studio/"><img src="https://img.shields.io/badge/Live%20Studio-Web%20IDE%20%26%20Prover-purple.svg" alt="Live Studio" /></a>
  <a href="https://m1k3lee.github.io/ORDYN/arena/"><img src="https://img.shields.io/badge/CTF%20Arena-Hack%20The%20Vault-crimson.svg" alt="CTF Arena" /></a>
</p>

---

## 🏛️ Interactive Web Tools & Documentation

Explore the ORDYN ecosystem directly in your browser with zero installation:

- **[Official Home & Documentation Portal](https://m1k3lee.github.io/ORDYN/)**: The primary documentation site with live in-browser WebAssembly verification, syntax cheatsheets, and the 6 foundational language constructs.
- **[Threat Model & Breach Post-Mortem](https://m1k3lee.github.io/ORDYN/security/)**: An engineering teardown detailing how ORDYN handles real-world vulnerabilities (Log4j, supply-chain poisoning, financial ledger underflows), blast-radius containment, and operational threat boundaries.
- **[Developer Experience: Building Webapps](https://m1k3lee.github.io/ORDYN/dx/)**: A pragmatic look at day-to-day development in ORDYN—why 30 seconds of upfront boundary declaration enables fearless refactoring and more reliable AI code generation.
- **[Web Studio IDE](https://m1k3lee.github.io/ORDYN/studio/)**: In-browser IDE with live architectural DAG visualization, SMT-LIB2 contract inspector, and verification diagnostics.
- **[CTF Exploit Arena](https://m1k3lee.github.io/ORDYN/arena/)**: Test real exploit payloads (Capability Forgery, Lattice Widening, Contract Underflows, SSRF Egress) against the WebAssembly-compiled Security Kernel.

---

## ⚡ Quickstart in 60 Seconds

### 1. Install the Unified ORDYN Toolchain

**macOS & Linux (One-line installer):**
```bash
curl -fsSL https://raw.githubusercontent.com/M1k3lee/ORDYN/main/scripts/install.sh | bash
```

**Windows (PowerShell):**
```powershell
irm https://raw.githubusercontent.com/M1k3lee/ORDYN/main/scripts/install.ps1 | iex
```

**Via Cargo (Rust developers):**
```bash
cargo install --git https://github.com/M1k3lee/ORDYN.git ordyn-cli
```

---

## 🤖 AI Agent Sandboxes (Python & TypeScript SDKs + Runnable Showcase)

Let LLMs and autonomous agents write and execute business logic safely inside your existing Python, Node.js, or Rust stack—with **zero ambient authority**, **single-use `linear` tokens**, **compile-time `QF_LIA` contract proofs**, and **bounded instruction fuel**:

### Try the End-to-End AI Agent Containment Showcase Locally
```bash
# 1. Statically prove all 4 agent refund postconditions via Fourier-Motzkin QF_LIA solver:
cargo run -p ordyn-cli -- verify examples/ai_agent_tool_sandbox.ordyn

# 2. Run the Node.js showcase (verifies legitimate agent tool, blocks OPENAI_API_KEY theft, and synthesizes Hoare auto-fix on underflow):
node examples/ai_agent_sandbox_demo.mjs
```

### TypeScript / Node (`@ordyn/sandbox`)
```bash
npm install @ordyn/sandbox
```
```typescript
import { runOrdyn } from '@ordyn/sandbox';

const result = await runOrdyn(untrustedAgentCode, { fuelLimit: 50_000 });
if (result.success) {
  console.log(`[PASS in ${result.elapsedUs}µs] Contracts proven sound, zero ambient leaks!`);
} else {
  console.error(`[TRAPPED] ${result.errorMessage}`);
}
```

### Python (`ordyn-sandbox`)
```bash
pip install ordyn-sandbox
```
```python
from ordyn import run_ordyn

result = run_ordyn(untrusted_agent_code, fuel_limit=50_000)
if result.is_valid:
    print(f"[PASS in {result.elapsed_us}µs] Contracts proven sound, zero ambient leaks!")
else:
    print(f"[TRAPPED] {result.error_message}")
```

---

### 2. Scaffold a New Project
Choose from pre-configured production templates:
```bash
# Options: --template web | cli | ledger | minimal
ordyn new my_cloud_service --template web
cd my_cloud_service
```

### 3. Verify Security Invariants & Formal Contracts
Run static semantic checks, algebraic effect verification, and SMT contract proving:
```bash
ordyn verify main.ordyn
```

### 4. Run Inside the Sandboxed Runtime & Record Flight Traces
Execute functions with strict instruction fuel budgets, non-strippable contract traps, and deterministic flight recorder traces:
```bash
ordyn run main.ordyn --function get_status
# Generates main.ordyn-trace for deterministic time-travel forensics
ordyn replay main.ordyn-trace
```

### 5. Generate Hardware Enclave Confidential Manifests
Generate cryptographic PCR0 measurement manifests for confidential computing environments (AMD SEV-SNP, AWS Nitro Enclaves):
```bash
ordyn enclave main.ordyn --target sev-snp
# Outputs main.ordyn-enclave with SHA-256 PCR0 measurement
```

### 6. Generate Visual Architecture Diagrams
Export an interactive Mermaid DAG showing capability delegations, boundaries, and quotas:
```bash
ordyn visual main.ordyn
# Opens an interactive HTML explorer: main.html
```

---

## 🛠️ Building Any Type of Application in ORDYN

ORDYN is engineered as a **general-purpose, sovereign computing platform**. The language provides native constructs that replace complex middleware, access controls, and firewall configurations:

```
┌────────────────────────────────────────────────────────────────────────┐
│                        WHAT CAN YOU BUILD IN ORDYN?                    │
└───────────────────────────────────┬────────────────────────────────────┘
                                    │
    ┌───────────────────┬───────────┴───────────┬───────────────────┐
    ▼                   ▼                       ▼                   ▼
Cloud Microservices  Financial Systems      AI Agent Sandboxes  WASM Edge Services
(ORDYN Orbit)       (SMT Verified)          (Zero Ambience)     (Component Model)
```

### 1. Zero-Trust Cloud Microservices (ORDYN Orbit)
Build high-throughput web APIs and microservices where handlers are isolated inside cryptographic `boundary` sandboxes. A vulnerability in an image parser or logging library cannot leak environment variables, read unauthorized database tables, or open outbound sockets.
- **Reference:** [`examples/orbit_payment_service.ordyn`](examples/orbit_payment_service.ordyn)

### 2. High-Assurance Financial & Ledger Engines
Write financial code with mathematical certainty. Invariants (`balance >= 0`), preconditions (`amount > 0`), and postconditions (`self.balance == old(self.balance) + amount`) are either proven at compile-time by the SMT prover or enforced via non-strippable hardware/software traps.
- **Reference:** [`examples/secure_banking_service.ordyn`](examples/secure_banking_service.ordyn)

### 3. Autonomous AI Agent Execution Environments
A dedicated execution language for AI-generated tool actions, MCP plugins, and untrusted automations. Entities run with strict fuel limits (preventing infinite loops), single-use `linear` capabilities (preventing replay/double-refunds), mounted workspace path confinement, and zero ambient file, secret, or network access.
- **Reference:** [`examples/ai_agent_tool_sandbox.ordyn`](examples/ai_agent_tool_sandbox.ordyn) & [`examples/ai_agent_sandbox_demo.mjs`](examples/ai_agent_sandbox_demo.mjs)

### 📊 v0.1.0 Engineering Reality & Verification Summary

ORDYN v0.1.0 is an open-source research preview and embeddable sandbox toolchain backed by **77 automated unit, adversarial, and V8 WebAssembly tests** across 20 Rust crates:

| Subsystem | v0.1.0 Implementation Status | Honest Boundary / Next Milestone |
|---|---|---|
| **Zero Ambient Authority & Effects** | **Implemented & Tested** (`ordyn-effects`, `ordyn-guard`) — pure by default; `ordyn::*` stdlib & FFI calls strictly gated at compile time and runtime. | Host OS Ring-0 kernel & hardware side-channels remain part of external TCB. |
| **Linear & Attenuated Capabilities** | **Implemented & Tested** (`ordyn-guard`) — single-use `linear` tokens, owner-bound handles, TTL expiry, monotonic prefix attenuation, SHA-256 hash-chained audit log. | Distributed cross-node capability delegation planned. |
| **Formal Contract Prover (`QF_LIA`)** | **Implemented & Tested** (`ordyn-prover`) — Fourier–Motzkin elimination + Gomory GCD integer tightening + Hoare `old(...)` transitions + `wp` auto-fix synthesis. | Non-linear (`x * y`), float, and loop-mutated contracts fall back to non-strippable runtime traps; optional `Z3` pipe planned. |
| **Sandbox VM & WASM 1.0 Compiler** | **Implemented & Tested** (`ordyn-runtime`) — tagged-value CFG VM (`if`/`while`/`match`, recursion, mounted FS confinement, `.ordyn-trace` replay) + WASM 1.0 binary codegen verified in V8. | Standalone `.wasm` lowers scalars/fields to `i64` linear memory; full Component Model string lifting & Cranelift AOT planned. |

See [`docs/development/IMPLEMENTATION_STATUS.md`](docs/development/IMPLEMENTATION_STATUS.md), [`docs/security/VERIFICATION_STATUS.md`](docs/security/VERIFICATION_STATUS.md), and [`docs/development/KNOWN_LIMITATIONS.md`](docs/development/KNOWN_LIMITATIONS.md) for the complete assurance matrix.

### 4. WebAssembly Edge Components (WASI 0.2 / Component Model)
Compile ORDYN components to standard WebAssembly Component Model `.wasm` and `.wit` interfaces for deployment on Cloudflare Workers, Fastly Compute, or Wasmtime:
```bash
ordyn wit main.ordyn --output main.wit
ordyn build main.ordyn --output main.wasm
```

### 5. Secure CLI Tools & System Daemons
Build command-line utilities and system daemons with capability-gated access to environment variables (`EnvRead`), monotonic clock timers (`Clock`), and sandboxed filesystems (`StorageRead`, `StorageWrite`).

---

## 🧩 The Six Foundational Constructs

ORDYN eliminates accidental complexity by replacing fragile middleware with 6 first-class language constructs:

```ordyn
// 1. CAPABILITY: Unforgeable, typed token of authority
capability StorageWrite {
    namespace: String;
}

// 2. INTERFACE: Typed cross-boundary contract
interface VaultProtocol {
    fn deposit(amount: Int) -> Result<Int, String> with [StorageWrite];
}

// 3. ENTITY: Autonomous, stateful domain component
entity BankVault {
    let vault_id: String;
    mut balance: Int;

    // 4. CONTRACT: Mathematical pre/postconditions
    pub fn deposit(amount: Int) -> Result<Int, String>
        requires amount > 0
        ensures self.balance == old(self.balance) + amount
    {
        self.balance = self.balance + amount;
        return Ok(self.balance);
    }
}

// 5. BOUNDARY: Hardware/Software isolated execution sandbox
boundary FinancialCoreBoundary {
    grant StorageWrite { namespace: "prod/vault/v1" };

    quota {
        memory_limit: 128; // Megabytes
        fuel_limit: 1000000; // Instructions
    }

    bind BankVault;
}

// 6. FLOW: Declarative, verifiable data pipeline
flow AuditPipeline(entry: String) -> Unit with [StorageWrite] {
    // Declarative verifiable stream processing
}
```

---

## ⚖️ Why ORDYN? (Platform Comparison)

| Feature | ORDYN | Rust | Go | TypeScript / Node |
|---|:---:|:---:|:---:|:---:|
| **Zero Ambient Authority** | **Native (Kernel)** | ❌ (Ambient OS) | ❌ (Ambient OS) | ❌ (Ambient OS) |
| **Formal SMT Contract Prover** | **Built-in (SMT-LIB2 / LIA)** | ❌ (External Tools) | ❌ (None) | ❌ (None) |
| **Non-Strippable Contract Traps** | **Intrinsic** | Optional (`debug_assert`) | Manual | Manual |
| **Algebraic Effect System** | **Pure by default** | ❌ (No Effects) | ❌ (No Effects) | ❌ (No Effects) |
| **Architectural Boundaries** | **First-Class (`boundary`)** | ❌ (Processes/VMs) | ❌ (Processes/VMs) | ❌ (Containers) |
| **Supply-Chain Capability Diffs** | **Built-in (`ordyn add`)** | ❌ (Cargo Audits) | ❌ (None) | ❌ (NPM Audits) |
| **Instruction Fuel Governor** | **Built-in** | ❌ (None) | ❌ (None) | ❌ (None) |
| **WASM Component Model (`.wit`)**| **Native Generator** | Via External Crates | Partial | ❌ (None) |

---

## 💻 Complete CLI Reference

| Command | Usage | Description |
|---|---|---|
| `ordyn new` | `ordyn new <name> [--template <type>]` | Scaffolds a new project (`web`, `cli`, `ledger`, `minimal`) |
| `ordyn check` | `ordyn check <file.ordyn>` | Static type checking and algebraic effect analysis |
| `ordyn verify` | `ordyn verify <file.ordyn>` | Formal contract proving via SMT-LIB2 / Presburger LIA with self-healing auto-fix |
| `ordyn run` | `ordyn run <file.ordyn> [--function <fn>]` | Executes functions inside sandboxed fuel-governed runtime with flight recording |
| `ordyn replay`| `ordyn replay <trace.ordyn-trace>` | Deterministically replays execution steps, register states, and fuel consumption |
| `ordyn enclave`| `ordyn enclave <file.ordyn> [--target sev-snp]` | Generates Confidential Computing manifest with SHA-256 PCR0 measurement |
| `ordyn build` | `ordyn build <file.ordyn>` | Compiles Typed SSA IR to WebAssembly Core bytecode |
| `ordyn visual` | `ordyn visual <file.ordyn>` | Generates Mermaid security DAG and interactive HTML explorer |
| `ordyn wit` | `ordyn wit <file.ordyn>` | Emits standard WebAssembly Component Model `.wit` interfaces |
| `ordyn add` | `ordyn add <pkg> [--grant-cap <cap>]` | Adds dependency with zero-ambient capability constraints |
| `ordyn lock` | `ordyn lock` | Generates immutable SHA-256 cryptographic lockfile (`ordyn.lock`) |
| `ordyn publish`| `ordyn publish <file.ordyn>` | Digitally signs and packages project into `.ordyn-pkg` archive |
| `ordyn inspect`| `ordyn inspect <pkg.ordyn-pkg>` | Statically inspects package capabilities, quotas, and hashes |
| `ordyn studio` | `ordyn studio [--port 3000]` | Launches the interactive Sovereign Studio in your browser |
| `ordyn repl` | `ordyn repl` | Starts an interactive evaluation and security check session |

---

## 🏛️ Ecosystem Architecture (17 Workspace Crates)

```text
/ORDYN
├── assets/                          # Official brand identity & dark/light banners
├── demo/                            # Interactive CTF Challenge & Sovereign Studio Web App
├── studio/                          # Standalone Sovereign Studio sources
├── editors/code/                    # Official VS Code Language Extension
├── tree-sitter-ordyn/               # Official Tree-sitter Grammar (Neovim, Zed, Helix)
├── examples/                        # Canonical sample applications (.ordyn)
└── crates/
    ├── ordyn-diagnostics/           # Source byte spans & miette rich diagnostics
    ├── ordyn-ast/                   # Typed AST for all 6 foundational constructs
    ├── ordyn-lexer/                 # Zero-copy tokenizer with exact span tracking
    ├── ordyn-parser/                # Recursive descent & Pratt precedence parser
    ├── ordyn-types/                 # Bidirectional type checker & null-safety
    ├── ordyn-effects/               # Algebraic effect checker (Pure by default)
    ├── ordyn-ir/                    # Typed SSA Intermediate Representation
    ├── ordyn-guard/                 # Security Kernel & Capability Table
    ├── ordyn-prover/                # SMT-LIB2 / Presburger LIA formal contract prover
    ├── ordyn-ffi/                   # C-ABI foreign function bridge & capability gate
    ├── ordyn-orbit/                 # Zero-trust cloud microservices framework
    ├── ordyn-wit/                   # WASM Component Model WIT interface emitter
    ├── ordyn-runtime/               # Sandboxed execution engine & fuel governor
    ├── ordyn-stdlib/                # Transactional storage, clocks, and environment
    ├── ordyn-forge/                 # Package manager, capability differ, digital signatures
    ├── ordyn-lsp/                   # Language Server Protocol engine & daemon
    ├── ordyn-visual/                # Visual DAG compiler & interactive HTML explorer
    ├── ordyn-red-lab/               # Adversarial attack harness & CVE proofs (Log4j, Heartbleed)
    ├── ordyn-wasm/                  # In-browser WebAssembly compiler exports
    └── ordyn-cli/                   # Unified developer CLI binary (`ordyn`)
```

---

## 📜 License

Dual-licensed under either:
- **Apache License, Version 2.0** ([LICENSE-APACHE](LICENSE) or `http://www.apache.org/licenses/LICENSE-2.0`)
- **MIT license** ([LICENSE-MIT](LICENSE) or `http://opensource.org/licenses/MIT`)

at your option.

---

<sub>Initiated by Michael Wady (aka M1k3) and maintained by the ORDYN project contributors.</sub>
