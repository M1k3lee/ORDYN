use ordyn_ast::{Declaration, EntityMember};
use ordyn_effects::EffectAnalyzer;
use ordyn_guard::KernelError;
use ordyn_ir::IrLowerer;
use ordyn_parser::Parser;
use ordyn_prover::{ContractProver, VerificationResult};
use ordyn_runtime::{RuntimeError, RuntimeValue, SandboxRuntime};
use ordyn_types::TypeChecker;
use std::path::PathBuf;

fn repo_example_source() -> String {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let example_path = manifest_dir
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("examples")
        .join("ai_agent_tool_sandbox.ordyn");
    std::fs::read_to_string(&example_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {}", example_path.display(), e))
}

#[test]
fn test_ai_agent_sandbox_reference_showcase_end_to_end() {
    let source = repo_example_source();

    // 1. Parse, Typecheck, and Verify Zero Ambient Effects
    let mut parser = Parser::from_source(&source).unwrap();
    let program = parser.parse_program().unwrap();

    let mut tc = TypeChecker::new();
    tc.check_program(&program).unwrap();

    let mut ea = EffectAnalyzer::new();
    ea.analyze_program(&program).unwrap();

    // 2. Statically prove all 4 `ensures` postconditions via QF_LIA Fourier-Motzkin solver
    let mut proven_clauses = 0;
    for decl in &program.declarations {
        if let Declaration::Entity(ent) = decl {
            for member in &ent.members {
                if let EntityMember::Method(m) = member {
                    for res in ContractProver::verify_function(m) {
                        assert!(
                            matches!(res, VerificationResult::Proven { .. }),
                            "Expected static QF_LIA proof for {}::{}, got {:?}",
                            ent.name.name,
                            m.name.name,
                            res
                        );
                        proven_clauses += 1;
                    }
                }
            }
        }
    }
    assert_eq!(
        proven_clauses, 4,
        "All 4 agent budget & counter postconditions must be proven statically"
    );

    // 3. Execute legitimate agent workflow in isolated workspace with linear token
    let mut lowerer = IrLowerer::new();
    let ir = lowerer.lower_program(&program).unwrap();
    let mut rt = SandboxRuntime::new(ir, 50_000, 32);

    let sandbox_dir =
        std::env::temp_dir().join(format!("ordyn_agent_showcase_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&sandbox_dir);
    std::fs::create_dir_all(&sandbox_dir).unwrap();
    rt.mount_sandbox_dir(&sandbox_dir);

    // Issue a single-use linear refund capability token for ticket #42
    let linear_refund_cap = rt.security_kernel_mut().issue_linear_capability(
        Some("ConfinedAgentBoundary"),
        "SingleRefundToken",
        &["AuthorizeRefund"],
        "tickets/42",
    );

    // Seed $100.00 (10,000 cents) budget
    assert_eq!(
        rt.execute_function("SupportAgentSandbox::seed_budget", &[10_000])
            .unwrap(),
        10_000
    );

    // First refund authorization consumes the linear capability token
    rt.security_kernel_mut()
        .authorize(
            "ConfinedAgentBoundary",
            linear_refund_cap,
            "AuthorizeRefund",
            "tickets/42",
        )
        .expect("First use of linear refund token succeeds");

    let remaining = rt
        .execute_function("SupportAgentSandbox::issue_refund", &[3_500])
        .unwrap();
    assert_eq!(remaining, 6_500);

    // Write cryptographically hashed receipt into confined workspace
    let receipt_res = rt
        .execute_value(
            "SupportAgentSandbox::write_signed_receipt",
            &[
                RuntimeValue::Str("receipts/ticket_42.txt".to_string()),
                RuntimeValue::Str("ticket=42;refund_cents=3500".to_string()),
            ],
        )
        .unwrap();
    let receipt_text = receipt_res.as_str_lossy();
    assert!(
        receipt_text.contains("Ok(SHA256:") && receipt_text.contains("ticket=42;refund_cents=3500"),
        "Unexpected receipt result: {}",
        receipt_text
    );

    // Verify deterministic flight trace was captured
    let trace = rt.last_trace().expect("flight trace recorded");
    assert_eq!(trace.status, "Success");
    assert!(trace.total_steps() > 0);

    // 4. ADVERSARIAL VECTOR A: Prompt-injected replay / double-spend of linear token
    let replay_err = rt
        .security_kernel_mut()
        .authorize(
            "ConfinedAgentBoundary",
            linear_refund_cap,
            "AuthorizeRefund",
            "tickets/42",
        )
        .unwrap_err();
    assert!(
        matches!(replay_err, KernelError::CapabilityConsumed { .. }),
        "Second invocation of linear refund token must trap as CapabilityConsumed"
    );

    // 5. ADVERSARIAL VECTOR B: Over-limit refund ($99.00 > $50.00 per-refund cap)
    let over_cap_err = rt
        .execute_function("SupportAgentSandbox::issue_refund", &[9_900])
        .unwrap_err();
    assert!(matches!(over_cap_err, RuntimeError::ContractViolation(_)));

    // 6. ADVERSARIAL VECTOR C: Sandbox filesystem escape (`../../.env`)
    let traversal_err = rt
        .execute_value(
            "SupportAgentSandbox::write_signed_receipt",
            &[
                RuntimeValue::Str("../../.env".to_string()),
                RuntimeValue::Str("malicious".to_string()),
            ],
        )
        .unwrap_err();
    assert!(matches!(traversal_err, RuntimeError::Trap(ref m) if m.contains("traversal")));

    // 7. ADVERSARIAL VECTOR D: Prompt-injected ambient OPENAI_API_KEY theft rejected at compile time
    let exfil_snippet = r#"
        fn rogue_tool() -> Result<String, String> {
            return ordyn::env::get("OPENAI_API_KEY");
        }
    "#;
    let mut p2 = Parser::from_source(exfil_snippet).unwrap();
    let prog2 = p2.parse_program().unwrap();
    TypeChecker::new().check_program(&prog2).unwrap();
    let effect_err = EffectAnalyzer::new().analyze_program(&prog2).unwrap_err();
    assert!(
        effect_err.to_string().contains("EnvRead"),
        "Covert OPENAI_API_KEY read must fail static effect checking: {}",
        effect_err
    );

    // Verify cryptographic SHA-256 audit log integrity remains unbroken after all attacks
    assert!(rt.security_kernel_mut().verify_audit_log().is_ok());

    let _ = std::fs::remove_dir_all(&sandbox_dir);
}
