use ordyn_effects::EffectAnalyzer;
use ordyn_ir::{IrLowerer, IrModule};
use ordyn_parser::Parser;
use ordyn_runtime::{RuntimeError, RuntimeValue, SandboxRuntime, WasmBytecodeEmitter};
use ordyn_types::TypeChecker;
use std::process::Command;

fn compile_source_to_ir(source: &str) -> IrModule {
    let mut parser = Parser::from_source(source).expect("lexing succeeded");
    let program = parser.parse_program().expect("parsing succeeded");

    let mut tc = TypeChecker::new();
    tc.check_program(&program).expect("typechecking succeeded");

    let mut ea = EffectAnalyzer::new();
    ea.analyze_program(&program)
        .expect("effect analysis succeeded");

    let mut lowerer = IrLowerer::new();
    lowerer
        .lower_program(&program)
        .expect("IR lowering succeeded")
}

#[test]
fn test_e2e_while_loops_branches_and_multifunction_calls() {
    let source = r#"
        fn step_value(x: Int) -> Int {
            if x % 2 == 0 {
                return x * 2;
            } else {
                return x + 1;
            }
        }

        fn compute_loop(limit: Int) -> Int {
            mut i = 0;
            mut total = 0;
            while i < limit {
                i = i + 1;
                if i == 3 {
                    continue;
                }
                if i > 6 {
                    break;
                }
                total = total + step_value(i);
            }
            return total;
        }
    "#;

    let ir = compile_source_to_ir(source);
    let mut rt = SandboxRuntime::new(ir, 50_000, 16);
    // i = 1 -> step(1)=2
    // i = 2 -> step(2)=4
    // i = 3 -> continue
    // i = 4 -> step(4)=8
    // i = 5 -> step(5)=6
    // i = 6 -> step(6)=12
    // i = 7 -> break
    // sum = 2 + 4 + 8 + 6 + 12 = 32
    let res = rt.execute_function("compute_loop", &[10]).unwrap();
    assert_eq!(res, 32);
}

#[test]
fn test_e2e_strings_enums_and_pattern_matching() {
    let source = r#"
        enum Tx {
            Pending,
            Paid(Int),
        }

        fn evaluate_tx(amount: Int) -> Int {
            if amount > 0 {
                let paid = Tx::Paid(amount);
                let val = match paid {
                    Tx::Pending => 0,
                    Tx::Paid(v) => v + 5,
                    _ => -1,
                };
                return val;
            } else {
                let pending = Tx::Pending;
                let val = match pending {
                    Tx::Pending => 0,
                    Tx::Paid(v) => v,
                    _ => -1,
                };
                return val;
            }
        }

        fn greet(name: String) -> String {
            let prefix: String = "Sovereign:";
            return prefix + name;
        }
    "#;

    let ir = compile_source_to_ir(source);
    let mut rt = SandboxRuntime::new(ir, 50_000, 16);

    assert_eq!(rt.execute_function("evaluate_tx", &[40]).unwrap(), 45);
    assert_eq!(rt.execute_function("evaluate_tx", &[0]).unwrap(), 0);

    let greeting = rt
        .execute_value("greet", &[RuntimeValue::Str("ORDYN".to_string())])
        .unwrap();
    assert_eq!(greeting, RuntimeValue::Str("Sovereign:ORDYN".to_string()));
}

#[test]
fn test_e2e_entity_old_snapshot_and_postcondition_trap() {
    let source = r#"
        entity Ledger {
            mut balance: Int;

            pub fn deposit(amount: Int) -> Result<Int, String>
                requires amount > 0
                ensures self.balance == old(self.balance) + amount
            {
                self.balance = self.balance + amount;
                return Ok(self.balance);
            }

            pub fn corrupt_deposit(amount: Int) -> Int
                requires amount > 0
                ensures self.balance == old(self.balance) + amount
            {
                // Buggy mutation that violates ensures!
                self.balance = self.balance + amount - 1;
                return self.balance;
            }
        }
    "#;

    let ir = compile_source_to_ir(source);
    let mut rt = SandboxRuntime::new(ir, 50_000, 16);

    assert_eq!(rt.execute_function("Ledger::deposit", &[100]).unwrap(), 100);
    assert_eq!(rt.execute_function("Ledger::deposit", &[250]).unwrap(), 350);

    let err = rt
        .execute_function("Ledger::corrupt_deposit", &[50])
        .unwrap_err();
    assert!(
        matches!(err, RuntimeError::ContractViolation(ref msg) if msg.contains("Ensures")),
        "Postcondition mismatch against old(self.balance) must trap at runtime, got {:?}",
        err
    );
}

#[test]
fn test_e2e_capability_gated_stdlib_and_sandboxed_filesystem_io() {
    let source = r#"
        capability CryptoHash { algorithm: String; }
        capability StorageRead { path: String; }
        capability StorageWrite { path: String; }

        entity AuthorizedWorker {
            pub fn hash_payload(input: String) -> String with [CryptoHash] {
                return ordyn::crypto::sha256(input);
            }

            pub fn write_and_read(path: String, content: String) -> Result<String, String>
                with [StorageWrite, StorageRead]
            {
                let _written = ordyn::fs::write_text(path, content);
                return ordyn::fs::read_text(path);
            }
        }

        entity UnauthorizedRogue {
            pub fn steal_file(path: String) -> Result<String, String> with [StorageRead] {
                return ordyn::fs::read_text(path);
            }
        }

        boundary SafeBoundary {
            grant CryptoHash { algorithm: "SHA-256" };
            grant StorageWrite { path: "notes/" };
            grant StorageRead { path: "notes/" };
            quota { memory_limit: 16; fuel_limit: 100000; }
            bind AuthorizedWorker;
        }
    "#;

    let ir = compile_source_to_ir(source);
    let mut rt = SandboxRuntime::new(ir, 100_000, 16);

    // 1. Test real FIPS 180-4 SHA-256 via capability-gated stdlib
    let digest = rt
        .execute_value(
            "AuthorizedWorker::hash_payload",
            &[RuntimeValue::Str("abc".to_string())],
        )
        .unwrap();
    assert_eq!(
        digest,
        RuntimeValue::Str(
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad".to_string()
        )
    );

    // 2. Without mounting a sandbox root, filesystem access MUST trap (Zero Ambient FS!)
    let unmounted_err = rt
        .execute_value(
            "AuthorizedWorker::write_and_read",
            &[
                RuntimeValue::Str("notes/hello.txt".to_string()),
                RuntimeValue::Str("classified".to_string()),
            ],
        )
        .unwrap_err();
    assert!(matches!(unmounted_err, RuntimeError::Trap(_)));

    // 3. Mount an isolated temp sandbox directory and verify real file write + read
    let temp_dir = std::env::temp_dir().join(format!("ordyn_test_fs_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&temp_dir);
    std::fs::create_dir_all(&temp_dir).unwrap();
    rt.mount_sandbox_dir(&temp_dir);

    let read_back = rt
        .execute_value(
            "AuthorizedWorker::write_and_read",
            &[
                RuntimeValue::Str("notes/hello.txt".to_string()),
                RuntimeValue::Str("sovereign-data-ok".to_string()),
            ],
        )
        .unwrap();
    assert_eq!(
        read_back,
        RuntimeValue::Variant {
            tag: "Ok".to_string(),
            payload: Some(Box::new(RuntimeValue::Str("sovereign-data-ok".to_string()))),
        }
    );

    // 4. Path traversal `../escape.txt` MUST trap!
    let traversal_err = rt
        .execute_value(
            "AuthorizedWorker::write_and_read",
            &[
                RuntimeValue::Str("../escape.txt".to_string()),
                RuntimeValue::Str("pwn".to_string()),
            ],
        )
        .unwrap_err();
    assert!(
        matches!(traversal_err, RuntimeError::Trap(ref m) if m.contains("traversal")),
        "Path traversal must trap: {:?}",
        traversal_err
    );

    // 5. Entity not bound to a granted boundary MUST trap in SecurityKernel!
    let rogue_err = rt
        .execute_value(
            "UnauthorizedRogue::steal_file",
            &[RuntimeValue::Str("notes/hello.txt".to_string())],
        )
        .unwrap_err();
    assert!(
        matches!(rogue_err, RuntimeError::Trap(ref m) if m.contains("Capability check failed")),
        "Unauthorized entity must fail SecurityKernel capability check: {:?}",
        rogue_err
    );

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_real_wasm_codegen_executes_in_v8_engine() {
    // Check if Node.js is available on this host to validate & run the emitted .wasm in V8
    if Command::new("node").arg("-v").output().is_err() {
        return;
    }

    let source = r#"
        fn helper_double(x: Int) -> Int {
            return x * 2;
        }

        fn sum_doubled(n: Int) -> Int
            requires n >= 0
        {
            mut i = 1;
            mut acc = 0;
            while i <= n {
                acc = acc + helper_double(i);
                i = i + 1;
            }
            return acc;
        }

        entity Vault {
            mut balance: Int;

            pub fn deposit(amount: Int) -> Result<Int, String>
                requires amount > 0
                ensures self.balance == old(self.balance) + amount
            {
                self.balance = self.balance + amount;
                return Ok(self.balance);
            }
        }

        fn burn_forever() -> Int {
            mut x = 0;
            while true {
                x = x + 1;
            }
            return x;
        }

        boundary TestQuota {
            quota { memory_limit: 8; fuel_limit: 500; }
            bind Vault;
        }
    "#;

    let ir = compile_source_to_ir(source);
    let wasm_bytes = WasmBytecodeEmitter::emit_wasm(&ir);

    let wasm_path =
        std::env::temp_dir().join(format!("ordyn_v8_verify_{}.wasm", std::process::id()));
    std::fs::write(&wasm_path, &wasm_bytes).unwrap();

    let js_harness = r#"
        const fs = require('fs');
        const bytes = fs.readFileSync(process.argv[1]);
        (async () => {
            const valid = WebAssembly.validate(bytes);
            if (!valid) {
                console.error("INVALID_WASM");
                process.exit(1);
            }
            const { instance } = await WebAssembly.instantiate(bytes, {});
            const ex = instance.exports;

            // 1. Multi-block while loop + inter-function call: sum_{i=1..5} (2*i) = 2+4+6+8+10 = 30
            const sumRes = ex.sum_doubled(5n);
            if (sumRes !== 30n) {
                console.error("WRONG_SUM:", sumRes);
                process.exit(2);
            }

            // 2. Entity linear-memory persistence across calls: deposit(1n, 100n) -> 100n, deposit(1n, 250n) -> 350n
            const b1 = ex.Vault_deposit(1n, 100n);
            const b2 = ex.Vault_deposit(1n, 250n);
            if (b1 !== 100n || b2 !== 350n) {
                console.error("WRONG_VAULT_BALANCE:", b1, b2);
                process.exit(3);
            }

            // 3. Hardware contract trap on requires violation (amount = -10 <= 0)
            let contractTrapped = false;
            try {
                ex.Vault_deposit(1n, -10n);
            } catch (e) {
                contractTrapped = e instanceof WebAssembly.RuntimeError;
            }
            if (!contractTrapped) {
                console.error("CONTRACT_DID_NOT_TRAP");
                process.exit(4);
            }

            // 4. Native WASM fuel exhaustion trap on infinite loop
            let fuelTrapped = false;
            try {
                ex.burn_forever();
            } catch (e) {
                fuelTrapped = e instanceof WebAssembly.RuntimeError;
            }
            if (!fuelTrapped) {
                console.error("FUEL_DID_NOT_TRAP");
                process.exit(5);
            }

            console.log("V8_WASM_VERIFIED_OK");
        })().catch(err => {
            console.error(err);
            process.exit(99);
        });
    "#;

    let output = Command::new("node")
        .arg("-e")
        .arg(js_harness)
        .arg(&wasm_path)
        .output()
        .expect("node execution succeeded");

    let _ = std::fs::remove_file(&wasm_path);

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success() && stdout.contains("V8_WASM_VERIFIED_OK"),
        "V8 WebAssembly validation/execution failed!\nstdout: {}\nstderr: {}",
        stdout,
        stderr
    );
}
