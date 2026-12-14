# ORDYN Known Limitations & Technical Constraints

**Current Baseline:** v0.1.0 (Public Testing & Research Preview)

---

## 1. Formal Verification Scope (`ordyn-prover`)
- **Implemented Today:** Quantifier-Free Linear Integer Arithmetic (`QF_LIA`) over affine preconditions (`requires`), postconditions (`ensures` with Hoare pre-state `old(...)`), and straight-line variable/entity field assignments via DNF normalization, Gomory GCD integer tightening, Fourier–Motzkin variable elimination, concrete counterexample back-substitution, and Hoare weakest-precondition (`wp`) auto-fix synthesis.
- **Current Boundaries:** Contracts containing non-linear variable multiplication (`x * y`), floating-point invariants, string predicates, or mutations across branching/looping bodies conservatively return `VerificationResult::Indeterminate` and are preserved as **non-strippable runtime/WASM traps** (`ContractAssert`). Full quantifier, bitvector, and loop-invariant discharging via external `Z3` / `CVC5` pipes is planned for a subsequent milestone.

## 2. Compilation & Execution Targets (`ordyn-runtime`)
- **Implemented Today:**
  - **Tagged-Value Sandbox VM (`SandboxRuntime`):** Supports `Int`, `Float`, `Bool`, `String`, `Unit`, opaque handles, algebraic `enum` variants, multi-block `if`/`while`/`match` CFGs, multi-function recursion, deterministic per-instruction fuel metering, `.ordyn-trace` flight recording, and capability-gated `ordyn::*` stdlib + mounted sandbox directory filesystem I/O.
  - **WebAssembly 1.0 Core Compiler (`WasmBytecodeEmitter`):** Compiles multi-block IR functions, entity linear-memory fields, inter-function calls, contract hardware traps (`unreachable`), host capability imports, and native global fuel counters (`__fuel_remaining`) into spec-compliant 32-bit WebAssembly 1.0 binaries.
- **Current Boundaries:** In standalone `.wasm` emission, values are lowered to 64-bit integer (`i64`) slots and linear-memory field offsets; full WebAssembly GC / Component Model canonical string lifting and native Cranelift/LLVM machine-code AOT compilation are scheduled for future milestones.

## 3. Trusted Computing Base (TCB) & Host Boundaries
- ORDYN enforces memory, capability, fuel, and contract isolation **within** the ORDYN compiler, Security Kernel (`ordyn-guard`), and WebAssembly / Sandbox runtime boundary.
- Physical hardware side-channels (Spectre/Meltdown), Ring-0 host OS kernel compromise, and bugs in the underlying WebAssembly host engine (e.g., V8 / Wasmtime) remain part of the external Trusted Computing Base and are outside ORDYN's software-only guarantee boundary.
