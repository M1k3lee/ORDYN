use miette::Diagnostic;
use ordyn_guard::{CapHandle, SecurityKernel};
use ordyn_ir::*;
use ordyn_stdlib::{
    ClockEngine, CryptoEngine, EnvironmentEngine, HttpEngine, HttpRequest, TransactionalStorage,
};
use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};
use thiserror::Error;

#[derive(Error, Diagnostic, Debug, Clone, PartialEq)]
pub enum RuntimeError {
    #[error("Execution trapped: {0}")]
    #[diagnostic(code(ordyn::runtime::trapped))]
    Trap(String),

    #[error("Fuel exhausted: execution consumed {used_fuel} fuel (limit: {fuel_limit})")]
    #[diagnostic(code(ordyn::runtime::fuel_exhausted))]
    FuelExhausted { used_fuel: u64, fuel_limit: u64 },

    #[error("Memory ceiling exceeded: requested {requested_pages} pages (limit: {limit_pages})")]
    #[diagnostic(code(ordyn::runtime::memory_limit))]
    MemoryLimitExceeded {
        requested_pages: u32,
        limit_pages: u32,
    },

    #[error("Function `{name}` not found in executable module")]
    #[diagnostic(code(ordyn::runtime::function_not_found))]
    FunctionNotFound { name: String },

    #[error("Precondition or invariant violated: {0}")]
    #[diagnostic(code(ordyn::runtime::contract_violation))]
    ContractViolation(String),
}

/// First-class tagged runtime value supporting scalars, heap strings, handles, and algebraic variants.
#[derive(Debug, Clone, PartialEq)]
pub enum RuntimeValue {
    Int(i64),
    Float(f64),
    Bool(bool),
    Str(String),
    Unit,
    Handle(u64),
    Variant {
        tag: String,
        payload: Option<Box<RuntimeValue>>,
    },
}

impl RuntimeValue {
    pub fn as_i64(&self) -> i64 {
        match self {
            RuntimeValue::Int(i) => *i,
            RuntimeValue::Float(f) => *f as i64,
            RuntimeValue::Bool(b) => *b as i64,
            RuntimeValue::Handle(h) => *h as i64,
            RuntimeValue::Variant {
                payload: Some(inner),
                ..
            } => inner.as_i64(),
            _ => 0,
        }
    }

    pub fn as_bool(&self) -> bool {
        match self {
            RuntimeValue::Bool(b) => *b,
            RuntimeValue::Int(i) => *i != 0,
            RuntimeValue::Float(f) => *f != 0.0,
            RuntimeValue::Handle(h) => *h != 0,
            _ => false,
        }
    }

    pub fn as_str_lossy(&self) -> String {
        match self {
            RuntimeValue::Str(s) => s.clone(),
            RuntimeValue::Int(i) => i.to_string(),
            RuntimeValue::Float(f) => f.to_string(),
            RuntimeValue::Bool(b) => b.to_string(),
            RuntimeValue::Unit => "()".to_string(),
            RuntimeValue::Handle(h) => format!("handle:{:#x}", h),
            RuntimeValue::Variant { tag, payload } => match payload {
                Some(p) => format!("{}({})", tag, p.as_str_lossy()),
                None => tag.clone(),
            },
        }
    }
}

impl std::fmt::Display for RuntimeValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.as_str_lossy())
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct BuildManifest {
    pub module_name: String,
    pub source_hash: String,
    pub bytecode_hash: String,
    pub fuel_limit: u64,
    pub memory_limit_pages: u32,
    pub capabilities: Vec<String>,
}

pub struct WasmBytecodeEmitter;

impl WasmBytecodeEmitter {
    /// Compiles an `IrModule` into spec-compliant WebAssembly 1.0 binary bytecode,
    /// including linear memory bounds, global instruction fuel metering, hardware traps
    /// for contract assertions, inter-function calls, and structured CFG dispatch.
    pub fn emit_wasm(module: &IrModule) -> Vec<u8> {
        let mut all_funcs: Vec<IrFunction> = Vec::new();
        let mut export_names: Vec<String> = Vec::new();

        for f in &module.functions {
            export_names.push(f.name.clone());
            all_funcs.push(f.clone());
        }
        for entity in &module.entities {
            for m in &entity.methods {
                export_names.push(m.name.clone());
                all_funcs.push(m.clone());
            }
        }

        // Check whether module emits any runtime capability checks requiring host import
        let needs_cap_import = all_funcs.iter().any(|f| {
            f.blocks.iter().any(|b| {
                b.instructions
                    .iter()
                    .any(|inst| matches!(inst, Instruction::CapabilityCheck { .. }))
            })
        });

        let import_func_offset: u32 = if needs_cap_import { 1 } else { 0 };

        // Build function name -> WASM func index table
        let mut func_indices: HashMap<String, u32> = HashMap::new();
        for (idx, f) in all_funcs.iter().enumerate() {
            let wasm_idx = import_func_offset + (idx as u32);
            func_indices.insert(f.name.clone(), wasm_idx);
            if let Some((_, short)) = f.name.split_once("::") {
                func_indices.entry(short.to_string()).or_insert(wasm_idx);
            }
        }

        // Build deterministic linear-memory slot offset (8 bytes per field) for entity fields
        let mut field_offsets: HashMap<String, u32> = HashMap::new();
        let mut next_offset: u32 = 0;
        for entity in &module.entities {
            for (fname, _) in &entity.fields {
                if !field_offsets.contains_key(fname) {
                    field_offsets.insert(fname.clone(), next_offset);
                    next_offset += 8;
                }
            }
        }
        for f in &all_funcs {
            for b in &f.blocks {
                for inst in &b.instructions {
                    match inst {
                        Instruction::LoadField { field, .. }
                        | Instruction::StoreField { field, .. }
                            if !field_offsets.contains_key(field) =>
                        {
                            field_offsets.insert(field.clone(), next_offset);
                            next_offset += 8;
                        }
                        _ => {}
                    }
                }
            }
        }

        // Derive quota limits from declared boundaries (defaults: 500_000 fuel, 16 pages = 1 MiB)
        let fuel_limit: i64 = module
            .boundaries
            .iter()
            .filter_map(|b| b.fuel_limit)
            .min()
            .unwrap_or(500_000) as i64;
        let max_mem_pages: u32 = module
            .boundaries
            .iter()
            .filter_map(|b| b.memory_limit)
            .min()
            .map(|mb| (mb as u32).clamp(1, 1024))
            .unwrap_or(16);

        let mut bytes = Vec::new();
        // WASM Binary Magic and Version (\0asm\1\0\0\0)
        bytes.extend_from_slice(&[0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00]);

        // Deduplicate function signatures in Section 1 (Type Section)
        // Signature key: param_count (all params represented as i64; all functions return i64)
        let mut sig_types: Vec<(usize, bool)> = Vec::new(); // (num_i64_params, is_cap_import_sig)
        if needs_cap_import {
            sig_types.push((0, true)); // Type 0: (i64, i32) -> i32 for ordyn_guard.authorize(handle, op_id)
        }

        let mut func_type_indices: Vec<u32> = Vec::new();
        for f in &all_funcs {
            // If entity method has implicit `self` as param 0, check if caller exports both with & without self;
            // we keep exact IR param count (note: entity methods take `self` as i64 handle param 0).
            let key = (f.params.len(), false);
            let type_idx = if let Some(pos) = sig_types.iter().position(|k| *k == key) {
                pos as u32
            } else {
                let pos = sig_types.len() as u32;
                sig_types.push(key);
                pos
            };
            func_type_indices.push(type_idx);
        }

        if !sig_types.is_empty() {
            let mut type_sec = Vec::new();
            write_uleb128(&mut type_sec, sig_types.len() as u64);
            for &(param_count, is_cap_import) in &sig_types {
                type_sec.push(0x60); // func type
                if is_cap_import {
                    // (param i64 i32) -> (result i32)
                    write_uleb128(&mut type_sec, 2);
                    type_sec.push(0x7E); // i64
                    type_sec.push(0x7F); // i32
                    write_uleb128(&mut type_sec, 1);
                    type_sec.push(0x7F); // i32
                } else {
                    write_uleb128(&mut type_sec, param_count as u64);
                    type_sec.extend(std::iter::repeat_n(0x7E, param_count));
                    write_uleb128(&mut type_sec, 1);
                    type_sec.push(0x7E); // result i64
                }
            }
            write_wasm_section(&mut bytes, 1, &type_sec);
        }

        // Section 2: Import Section (only when capability checks are emitted)
        if needs_cap_import {
            let mut import_sec = Vec::new();
            write_uleb128(&mut import_sec, 1);
            write_wasm_name(&mut import_sec, "ordyn_guard");
            write_wasm_name(&mut import_sec, "authorize");
            import_sec.push(0x00); // import kind: func
            write_uleb128(&mut import_sec, 0); // type index 0
            write_wasm_section(&mut bytes, 2, &import_sec);
        }

        // Section 3: Function Section
        if !all_funcs.is_empty() {
            let mut func_sec = Vec::new();
            write_uleb128(&mut func_sec, all_funcs.len() as u64);
            for &t_idx in &func_type_indices {
                write_uleb128(&mut func_sec, t_idx as u64);
            }
            write_wasm_section(&mut bytes, 3, &func_sec);
        }

        // Section 5: Memory Section (bounded linear memory with min=1, max=max_mem_pages)
        {
            let mut mem_sec = Vec::new();
            write_uleb128(&mut mem_sec, 1); // 1 memory
            mem_sec.push(0x01); // limits flag: has min and max
            write_uleb128(&mut mem_sec, 1); // initial 1 page (64 KiB)
            write_uleb128(&mut mem_sec, max_mem_pages as u64);
            write_wasm_section(&mut bytes, 5, &mem_sec);
        }

        // Section 6: Global Section (Global 0: mutable i64 fuel counter)
        {
            let mut glob_sec = Vec::new();
            write_uleb128(&mut glob_sec, 1); // 1 global
            glob_sec.push(0x7E); // i64
            glob_sec.push(0x01); // mutable
            glob_sec.push(0x42); // i64.const
            write_sleb128(&mut glob_sec, fuel_limit);
            glob_sec.push(0x0B); // end init expr
            write_wasm_section(&mut bytes, 6, &glob_sec);
        }

        // Section 7: Export Section (export linear memory + __fuel_remaining + every compiled function)
        {
            let mut exports: Vec<(String, u8, u32)> = Vec::new();
            exports.push(("memory".to_string(), 0x02, 0));
            exports.push(("__fuel_remaining".to_string(), 0x03, 0));

            let mut seen_exports: HashMap<String, usize> = HashMap::new();
            seen_exports.insert("memory".to_string(), 1);
            seen_exports.insert("__fuel_remaining".to_string(), 1);

            for (idx, raw_name) in export_names.iter().enumerate() {
                let wasm_func_idx = import_func_offset + (idx as u32);
                if !seen_exports.contains_key(raw_name) {
                    seen_exports.insert(raw_name.clone(), 1);
                    exports.push((raw_name.clone(), 0x00, wasm_func_idx));
                }
                // Also export short method alias (e.g. `deposit` for `Account::deposit`) if unique
                if let Some((entity, method)) = raw_name.split_once("::") {
                    let sanitized = format!("{}_{}", entity, method);
                    if !seen_exports.contains_key(&sanitized) {
                        seen_exports.insert(sanitized.clone(), 1);
                        exports.push((sanitized, 0x00, wasm_func_idx));
                    }
                    if !seen_exports.contains_key(method) {
                        seen_exports.insert(method.to_string(), 1);
                        exports.push((method.to_string(), 0x00, wasm_func_idx));
                    }
                }
            }

            let mut exp_sec = Vec::new();
            write_uleb128(&mut exp_sec, exports.len() as u64);
            for (name, kind, index) in &exports {
                write_wasm_name(&mut exp_sec, name);
                exp_sec.push(*kind);
                write_uleb128(&mut exp_sec, *index as u64);
            }
            write_wasm_section(&mut bytes, 7, &exp_sec);
        }

        // Section 10: Code Section
        if !all_funcs.is_empty() {
            let mut code_sec = Vec::new();
            write_uleb128(&mut code_sec, all_funcs.len() as u64);

            for func in &all_funcs {
                let body = compile_ir_function_to_wasm(func, &func_indices, &field_offsets);
                write_uleb128(&mut code_sec, body.len() as u64);
                code_sec.extend_from_slice(&body);
            }

            write_wasm_section(&mut bytes, 10, &code_sec);
        }

        bytes
    }
}

fn compile_ir_function_to_wasm(
    func: &IrFunction,
    func_indices: &HashMap<String, u32>,
    field_offsets: &HashMap<String, u32>,
) -> Vec<u8> {
    let param_count = func.params.len() as u32;
    let max_reg = find_max_reg_in_func(func);
    let total_i64_slots = (max_reg + 1).max(param_count);
    let extra_i64_locals = total_i64_slots.saturating_sub(param_count);
    let pc_local = total_i64_slots; // 1 extra i32 local for CFG block program counter

    let mut body = Vec::new();
    // Locals declaration vector: [ (extra_i64_locals, i64), (1, i32) ]
    if extra_i64_locals > 0 {
        write_uleb128(&mut body, 2); // 2 local declaration groups
        write_uleb128(&mut body, extra_i64_locals as u64);
        body.push(0x7E); // i64
        write_uleb128(&mut body, 1);
        body.push(0x7F); // i32 (__pc)
    } else {
        write_uleb128(&mut body, 1); // 1 local declaration group
        write_uleb128(&mut body, 1);
        body.push(0x7F); // i32 (__pc)
    }

    if func.blocks.is_empty() {
        body.push(0x42); // i64.const 0
        write_sleb128(&mut body, 0);
        body.push(0x0B); // end function
        return body;
    }

    // Initialize __pc = 0
    body.push(0x41); // i32.const 0
    write_sleb128(&mut body, 0);
    body.push(0x21); // local.set pc_local
    write_uleb128(&mut body, pc_local as u64);

    // Structured CFG dispatcher loop: `loop (void)`
    body.push(0x03); // loop
    body.push(0x40); // blocktype: empty ()

    for bb in &func.blocks {
        // if (__pc == bb.id)
        body.push(0x20); // local.get pc_local
        write_uleb128(&mut body, pc_local as u64);
        body.push(0x41); // i32.const bb.id
        write_sleb128(&mut body, bb.id as i64);
        body.push(0x46); // i32.eq
        body.push(0x04); // if
        body.push(0x40); // blocktype: empty ()

        // Native WASM deterministic fuel metering for this basic block
        let fuel_cost = (bb.instructions.len() as i64).max(1);
        body.push(0x23); // global.get 0 (__fuel_remaining)
        write_uleb128(&mut body, 0);
        body.push(0x42); // i64.const fuel_cost
        write_sleb128(&mut body, fuel_cost);
        body.push(0x7D); // i64.sub
        body.push(0x24); // global.set 0
        write_uleb128(&mut body, 0);

        body.push(0x23); // global.get 0
        write_uleb128(&mut body, 0);
        body.push(0x42); // i64.const 0
        write_sleb128(&mut body, 0);
        body.push(0x53); // i64.lt_s
        body.push(0x04); // if (fuel < 0)
        body.push(0x40);
        body.push(0x00); // unreachable (hardware fuel trap!)
        body.push(0x0B); // end if

        // Emit instructions in basic block
        for inst in &bb.instructions {
            match inst {
                Instruction::Assign(dest, op) => {
                    emit_wasm_operand(&mut body, op);
                    body.push(0x21); // local.set
                    write_uleb128(&mut body, dest.0 as u64);
                }
                Instruction::Binary(dest, bin_op, left, right) => {
                    emit_wasm_operand(&mut body, left);
                    emit_wasm_operand(&mut body, right);
                    match bin_op {
                        IrBinaryOp::Add => body.push(0x7C), // i64.add
                        IrBinaryOp::Sub => body.push(0x7D), // i64.sub
                        IrBinaryOp::Mul => body.push(0x7E), // i64.mul
                        IrBinaryOp::Div => body.push(0x7F), // i64.div_s (traps on 0 natively!)
                        IrBinaryOp::Mod => body.push(0x81), // i64.rem_s
                        IrBinaryOp::Eq => {
                            body.push(0x51); // i64.eq -> i32
                            body.push(0xAD); // i64.extend_i32_u -> i64
                        }
                        IrBinaryOp::Neq => {
                            body.push(0x52); // i64.ne -> i32
                            body.push(0xAD);
                        }
                        IrBinaryOp::Lt => {
                            body.push(0x53); // i64.lt_s -> i32
                            body.push(0xAD);
                        }
                        IrBinaryOp::Lte => {
                            body.push(0x57); // i64.le_s -> i32
                            body.push(0xAD);
                        }
                        IrBinaryOp::Gt => {
                            body.push(0x55); // i64.gt_s -> i32
                            body.push(0xAD);
                        }
                        IrBinaryOp::Gte => {
                            body.push(0x59); // i64.ge_s -> i32
                            body.push(0xAD);
                        }
                        IrBinaryOp::And => {
                            // Logical non-zero AND: (l != 0) & (r != 0)
                            // Stack currently has [left: i64, right: i64]; normalize via i64.const 0; i64.ne
                            body.push(0x42);
                            write_sleb128(&mut body, 0);
                            body.push(0x52); // right != 0 (i32)
                            body.push(0xAD); // i64
                                             // Combine with left != 0: rebuild cleanly below
                                             // Wait: stack has [left: i64, right_bool: i64]. Store right_bool in dest temporarily!
                            body.push(0x21); // local.set dest
                            write_uleb128(&mut body, dest.0 as u64);
                            body.push(0x42); // left != 0
                            write_sleb128(&mut body, 0);
                            body.push(0x52); // i32
                            body.push(0xAD); // i64
                            body.push(0x20); // local.get dest
                            write_uleb128(&mut body, dest.0 as u64);
                            body.push(0x83); // i64.and
                        }
                        IrBinaryOp::Or => {
                            body.push(0x84); // i64.or
                            body.push(0x42);
                            write_sleb128(&mut body, 0);
                            body.push(0x52); // (l | r) != 0 -> i32
                            body.push(0xAD); // i64
                        }
                    }
                    body.push(0x21); // local.set dest
                    write_uleb128(&mut body, dest.0 as u64);
                }
                Instruction::Unary(dest, un_op, operand) => {
                    match un_op {
                        IrUnaryOp::Neg => {
                            body.push(0x42); // i64.const 0
                            write_sleb128(&mut body, 0);
                            emit_wasm_operand(&mut body, operand);
                            body.push(0x7D); // 0 - operand
                        }
                        IrUnaryOp::Not => {
                            emit_wasm_operand(&mut body, operand);
                            body.push(0x50); // i64.eqz -> i32
                            body.push(0xAD); // i64.extend_i32_u -> i64
                        }
                    }
                    body.push(0x21); // local.set dest
                    write_uleb128(&mut body, dest.0 as u64);
                }
                Instruction::ContractAssert { condition, .. } => {
                    emit_wasm_operand(&mut body, condition);
                    body.push(0x50); // i64.eqz
                    body.push(0x04); // if (condition == 0)
                    body.push(0x40);
                    body.push(0x00); // unreachable (non-strippable contract trap!)
                    body.push(0x0B); // end if
                }
                Instruction::CapabilityCheck {
                    handle, operation, ..
                } => {
                    // Call host import 0: ordyn_guard.authorize(handle: i64, op_hash: i32) -> i32
                    emit_wasm_operand(&mut body, handle);
                    let op_tag = simple_hash_i32(operation);
                    body.push(0x41); // i32.const op_tag
                    write_sleb128(&mut body, op_tag as i64);
                    body.push(0x10); // call import 0
                    write_uleb128(&mut body, 0);
                    body.push(0x45); // i32.eqz (0 means denied!)
                    body.push(0x04); // if denied
                    body.push(0x40);
                    body.push(0x00); // unreachable trap
                    body.push(0x0B);
                }
                Instruction::StoreField { field, value, .. } => {
                    let offset = field_offsets.get(field).copied().unwrap_or(0);
                    body.push(0x41); // i32.const base_addr (0)
                    write_sleb128(&mut body, 0);
                    emit_wasm_operand(&mut body, value);
                    body.push(0x37); // i64.store
                    write_uleb128(&mut body, 3); // align = 2^3 = 8 bytes
                    write_uleb128(&mut body, offset as u64);
                }
                Instruction::LoadField { dest, field, .. } => {
                    let offset = field_offsets.get(field).copied().unwrap_or(0);
                    body.push(0x41); // i32.const base_addr (0)
                    write_sleb128(&mut body, 0);
                    body.push(0x29); // i64.load
                    write_uleb128(&mut body, 3); // align = 8 bytes
                    write_uleb128(&mut body, offset as u64);
                    body.push(0x21); // local.set dest
                    write_uleb128(&mut body, dest.0 as u64);
                }
                Instruction::Call(dest, callee, args) => {
                    if (callee == "Ok" || callee == "Some") && args.len() == 1 {
                        emit_wasm_operand(&mut body, &args[0]);
                        if let Some(d) = dest {
                            body.push(0x21);
                            write_uleb128(&mut body, d.0 as u64);
                        } else {
                            body.push(0x1A); // drop
                        }
                    } else if let Some(&target_idx) = func_indices.get(callee) {
                        for arg in args {
                            emit_wasm_operand(&mut body, arg);
                        }
                        body.push(0x10); // call
                        write_uleb128(&mut body, target_idx as u64);
                        if let Some(d) = dest {
                            body.push(0x21);
                            write_uleb128(&mut body, d.0 as u64);
                        } else {
                            body.push(0x1A); // drop
                        }
                    } else if let Some(d) = dest {
                        body.push(0x42);
                        write_sleb128(&mut body, 0);
                        body.push(0x21);
                        write_uleb128(&mut body, d.0 as u64);
                    }
                }
            }
        }

        // Emit basic block terminator
        match &bb.terminator {
            Terminator::Return(Some(op)) => {
                emit_wasm_operand(&mut body, op);
                body.push(0x0F); // return
            }
            Terminator::Return(None) => {
                body.push(0x42); // i64.const 0
                write_sleb128(&mut body, 0);
                body.push(0x0F); // return
            }
            Terminator::Jump(target_bb) => {
                body.push(0x41); // i32.const target_bb
                write_sleb128(&mut body, *target_bb as i64);
                body.push(0x21); // local.set pc_local
                write_uleb128(&mut body, pc_local as u64);
                body.push(0x0C); // br 1 (jumps to outer `loop`)
                write_uleb128(&mut body, 1);
            }
            Terminator::Branch {
                condition,
                then_block,
                else_block,
            } => {
                emit_wasm_operand(&mut body, condition);
                body.push(0x42); // i64.const 0
                write_sleb128(&mut body, 0);
                body.push(0x52); // i64.ne -> i32
                body.push(0x04); // if
                body.push(0x40);
                body.push(0x41); // i32.const then_block
                write_sleb128(&mut body, *then_block as i64);
                body.push(0x21); // local.set pc_local
                write_uleb128(&mut body, pc_local as u64);
                body.push(0x05); // else
                body.push(0x41); // i32.const else_block
                write_sleb128(&mut body, *else_block as i64);
                body.push(0x21); // local.set pc_local
                write_uleb128(&mut body, pc_local as u64);
                body.push(0x0B); // end inner if
                body.push(0x0C); // br 1 (jumps to outer `loop`)
                write_uleb128(&mut body, 1);
            }
            Terminator::Trap(_) => {
                body.push(0x00); // unreachable
            }
        }

        body.push(0x0B); // end `if (__pc == bb.id)`
    }

    body.push(0x00); // unreachable if __pc out of range
    body.push(0x0B); // end `loop`

    // Satisfy function `(result i64)` stack requirement after void loop
    body.push(0x42);
    write_sleb128(&mut body, 0);
    body.push(0x0B); // end function

    body
}

fn emit_wasm_operand(body: &mut Vec<u8>, op: &Operand) {
    match op {
        Operand::Reg(r) => {
            body.push(0x20); // local.get
            write_uleb128(body, r.0 as u64);
        }
        Operand::ConstInt(i) => {
            body.push(0x42); // i64.const
            write_sleb128(body, *i);
        }
        Operand::ConstFloat(f) => {
            body.push(0x42);
            write_sleb128(body, *f as i64);
        }
        Operand::ConstBool(b) => {
            body.push(0x42);
            write_sleb128(body, if *b { 1 } else { 0 });
        }
        Operand::ConstString(s) => {
            body.push(0x42);
            write_sleb128(body, simple_hash_i32(s) as i64);
        }
    }
}

fn find_max_reg_in_func(func: &IrFunction) -> u32 {
    fn check_op(max_r: &mut u32, op: &Operand) {
        if let Operand::Reg(r) = op {
            *max_r = (*max_r).max(r.0);
        }
    }
    let mut max_r: u32 = func.params.len().saturating_sub(1) as u32;
    for b in &func.blocks {
        for inst in &b.instructions {
            match inst {
                Instruction::Assign(d, op) => {
                    max_r = max_r.max(d.0);
                    check_op(&mut max_r, op);
                }
                Instruction::Binary(d, _, l, r) => {
                    max_r = max_r.max(d.0);
                    check_op(&mut max_r, l);
                    check_op(&mut max_r, r);
                }
                Instruction::Unary(d, _, op) => {
                    max_r = max_r.max(d.0);
                    check_op(&mut max_r, op);
                }
                Instruction::Call(dest, _, args) => {
                    if let Some(d) = dest {
                        max_r = max_r.max(d.0);
                    }
                    for a in args {
                        check_op(&mut max_r, a);
                    }
                }
                Instruction::CapabilityCheck {
                    handle, resource, ..
                } => {
                    check_op(&mut max_r, handle);
                    check_op(&mut max_r, resource);
                }
                Instruction::ContractAssert { condition, .. } => {
                    check_op(&mut max_r, condition);
                }
                Instruction::LoadField { dest, target, .. } => {
                    max_r = max_r.max(dest.0);
                    check_op(&mut max_r, target);
                }
                Instruction::StoreField { target, value, .. } => {
                    check_op(&mut max_r, target);
                    check_op(&mut max_r, value);
                }
            }
        }
        match &b.terminator {
            Terminator::Return(Some(op)) => check_op(&mut max_r, op),
            Terminator::Branch { condition, .. } => check_op(&mut max_r, condition),
            _ => {}
        }
    }
    max_r
}

fn simple_hash_i32(s: &str) -> i32 {
    let mut h: u32 = 2166136261;
    for b in s.bytes() {
        h ^= b as u32;
        h = h.wrapping_mul(16777619);
    }
    (h & 0x7FFF_FFFF) as i32
}

fn write_wasm_section(buffer: &mut Vec<u8>, id: u8, payload: &[u8]) {
    buffer.push(id);
    write_uleb128(buffer, payload.len() as u64);
    buffer.extend_from_slice(payload);
}

fn write_wasm_name(buffer: &mut Vec<u8>, name: &str) {
    write_uleb128(buffer, name.len() as u64);
    buffer.extend_from_slice(name.as_bytes());
}

fn write_uleb128(buf: &mut Vec<u8>, mut val: u64) {
    loop {
        let mut byte = (val & 0x7F) as u8;
        val >>= 7;
        if val != 0 {
            byte |= 0x80;
        }
        buf.push(byte);
        if val == 0 {
            break;
        }
    }
}

fn write_sleb128(buf: &mut Vec<u8>, mut val: i64) {
    loop {
        let byte = (val & 0x7F) as u8;
        val >>= 7;
        let done = (val == 0 && (byte & 0x40) == 0) || (val == -1 && (byte & 0x40) != 0);
        if done {
            buf.push(byte);
            break;
        } else {
            buf.push(byte | 0x80);
        }
    }
}

pub struct ExecutionContext {
    pub fuel_limit: u64,
    pub used_fuel: u64,
    pub memory_pages: u32,
    pub max_memory_pages: u32,
    pub security_kernel: SecurityKernel,
}

impl ExecutionContext {
    pub fn new(fuel_limit: u64, max_memory_pages: u32) -> Self {
        Self {
            fuel_limit,
            used_fuel: 0,
            memory_pages: 1,
            max_memory_pages,
            security_kernel: SecurityKernel::new(),
        }
    }

    pub fn consume_fuel(&mut self, amount: u64) -> Result<(), RuntimeError> {
        self.used_fuel += amount;
        if self.used_fuel > self.fuel_limit {
            Err(RuntimeError::FuelExhausted {
                used_fuel: self.used_fuel,
                fuel_limit: self.fuel_limit,
            })
        } else {
            Ok(())
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct BoundaryInstance {
    pub name: String,
    pub fuel_limit: u64,
    pub used_fuel: u64,
    pub capabilities: HashMap<String, CapHandle>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct TraceStep {
    pub step: u64,
    pub block_id: usize,
    pub instruction: String,
    pub registers: HashMap<u32, i64>,
    pub fuel_remaining: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct FlightTrace {
    pub function_name: String,
    pub initial_args: Vec<i64>,
    pub steps: Vec<TraceStep>,
    pub status: String,
    pub return_value: Option<i64>,
}

impl FlightTrace {
    pub fn step_at(&self, idx: usize) -> Option<&TraceStep> {
        self.steps.get(idx)
    }

    pub fn total_steps(&self) -> usize {
        self.steps.len()
    }

    pub fn export_json(&self) -> String {
        let mut json = String::from("{\n");
        json.push_str(&format!(
            "  \"function_name\": \"{}\",\n",
            self.function_name
        ));
        json.push_str(&format!("  \"status\": \"{}\",\n", self.status));
        if let Some(ret) = self.return_value {
            json.push_str(&format!("  \"return_value\": {},\n", ret));
        } else {
            json.push_str("  \"return_value\": null,\n");
        }
        json.push_str(&format!("  \"total_steps\": {},\n", self.steps.len()));
        json.push_str("  \"steps\": [\n");
        for (i, step) in self.steps.iter().enumerate() {
            let comma = if i + 1 < self.steps.len() { "," } else { "" };
            json.push_str(&format!(
                "    {{\"step\": {}, \"block\": {}, \"instruction\": \"{}\", \"fuel_remaining\": {}}}{}\n",
                step.step,
                step.block_id,
                step.instruction.replace('\"', "\\\""),
                step.fuel_remaining,
                comma
            ));
        }
        json.push_str("  ]\n");
        json.push_str("}\n");
        json
    }
}

const MAX_CALL_DEPTH: usize = 64;

pub struct SandboxRuntime {
    context: ExecutionContext,
    module: IrModule,
    boundary_instances: HashMap<String, BoundaryInstance>,
    entity_to_boundary: HashMap<String, String>,
    entity_state: HashMap<String, HashMap<String, RuntimeValue>>,
    storage: TransactionalStorage,
    sandbox_root: Option<PathBuf>,
    flight_recorder_enabled: bool,
    last_trace: Option<FlightTrace>,
}

impl SandboxRuntime {
    pub fn new(module: IrModule, fuel_limit: u64, max_memory_pages: u32) -> Self {
        let mut context = ExecutionContext::new(fuel_limit, max_memory_pages);
        let mut entity_to_boundary = HashMap::new();
        let mut boundary_instances = HashMap::new();

        for b in &module.boundaries {
            let mut caps = HashMap::new();
            for grant in &b.grants {
                let cap = context.security_kernel.issue_root_capability_for(
                    &b.name,
                    grant,
                    &[
                        "Invoke",
                        "Read",
                        "Write",
                        "Commit",
                        "Hash",
                        "ReadEnv",
                        "ReadClock",
                        "Connect",
                        grant.as_str(),
                    ],
                    "",
                );
                caps.insert(grant.clone(), cap);
            }
            for binding in &b.bindings {
                entity_to_boundary.insert(binding.clone(), b.name.clone());
            }
            boundary_instances.insert(
                b.name.clone(),
                BoundaryInstance {
                    name: b.name.clone(),
                    fuel_limit: b.fuel_limit.unwrap_or(fuel_limit),
                    used_fuel: 0,
                    capabilities: caps,
                },
            );
        }

        Self {
            context,
            module,
            boundary_instances,
            entity_to_boundary,
            entity_state: HashMap::new(),
            storage: TransactionalStorage::new(),
            sandbox_root: None,
            flight_recorder_enabled: true,
            last_trace: None,
        }
    }

    /// Mount an explicit host filesystem directory for capability-gated `ordyn::fs::*` operations.
    /// Without a mounted root, all host filesystem calls trap by default (zero ambient authority).
    pub fn mount_sandbox_dir(&mut self, root: impl Into<PathBuf>) {
        self.sandbox_root = Some(root.into());
    }

    pub fn enable_flight_recorder(&mut self, enabled: bool) {
        self.flight_recorder_enabled = enabled;
    }

    pub fn last_trace(&self) -> Option<&FlightTrace> {
        self.last_trace.as_ref()
    }

    pub fn security_kernel_mut(&mut self) -> &mut SecurityKernel {
        &mut self.context.security_kernel
    }

    pub fn boundary_instance(&self, name: &str) -> Option<&BoundaryInstance> {
        self.boundary_instances.get(name)
    }

    pub fn entity_boundary(&self, entity_name: &str) -> Option<&str> {
        self.entity_to_boundary.get(entity_name).map(|s| s.as_str())
    }

    /// Execute a function using integer arguments and convert the result to `i64`
    /// (automatically unwrapping `Ok(Int)` results for CLI ergonomics).
    pub fn execute_function(&mut self, func_name: &str, args: &[i64]) -> Result<i64, RuntimeError> {
        let typed_args: Vec<RuntimeValue> = args.iter().map(|&i| RuntimeValue::Int(i)).collect();
        let val = self.execute_value(func_name, &typed_args)?;
        Ok(val.as_i64())
    }

    /// Execute a function with full tagged `RuntimeValue` arguments and return value.
    pub fn execute_value(
        &mut self,
        func_name: &str,
        args: &[RuntimeValue],
    ) -> Result<RuntimeValue, RuntimeError> {
        let mut steps = Vec::new();
        let mut step_counter: u64 = 0;

        let result = self.execute_value_internal(func_name, args, &mut steps, &mut step_counter, 0);

        if self.flight_recorder_enabled {
            let (status, return_val) = match &result {
                Ok(val) => ("Success".to_string(), Some(val.as_i64())),
                Err(err) => (format!("Trapped: {}", err), None),
            };
            self.last_trace = Some(FlightTrace {
                function_name: func_name.to_string(),
                initial_args: args.iter().map(|v| v.as_i64()).collect(),
                steps,
                status,
                return_value: return_val,
            });
        }

        result
    }

    fn resolve_caller_boundary(&self, func_name: &str) -> Option<String> {
        if let Some((entity, _)) = func_name.split_once("::") {
            self.entity_to_boundary.get(entity).cloned()
        } else if let Some((entity, _)) = func_name.split_once('_') {
            self.entity_to_boundary.get(entity).cloned()
        } else {
            self.entity_to_boundary.get(func_name).cloned()
        }
    }

    fn authorize_stdlib_call(
        &mut self,
        func_name: &str,
        required_cap: &str,
        operation: &str,
        resource: &str,
    ) -> Result<(String, CapHandle), RuntimeError> {
        let caller_boundary = self.resolve_caller_boundary(func_name);
        let caller_id = caller_boundary
            .clone()
            .unwrap_or_else(|| func_name.to_string());

        let handle = caller_boundary
            .as_ref()
            .and_then(|b_name| self.boundary_instances.get(b_name))
            .and_then(|b_inst| {
                b_inst.capabilities.get(required_cap).copied().or_else(|| {
                    // Match common aliases (e.g. NetConnect / HttpConnect for Net)
                    if required_cap == "Net" {
                        b_inst
                            .capabilities
                            .get("HttpConnect")
                            .or_else(|| b_inst.capabilities.get("NetConnect"))
                            .or_else(|| b_inst.capabilities.get("NetworkGateway"))
                            .copied()
                    } else {
                        None
                    }
                })
            })
            .unwrap_or(CapHandle(0));

        self.context
            .security_kernel
            .authorize(&caller_id, handle, operation, resource)
            .map_err(|e| {
                RuntimeError::Trap(format!(
                    "Capability check failed for `{}` ({}): {}",
                    required_cap, operation, e
                ))
            })?;

        Ok((caller_id, handle))
    }

    fn resolve_sandboxed_path(&self, rel_path: &str) -> Result<PathBuf, RuntimeError> {
        let Some(root) = &self.sandbox_root else {
            return Err(RuntimeError::Trap(
                "Zero Ambient Filesystem Violation: no sandbox directory mounted".to_string(),
            ));
        };
        let p = Path::new(rel_path);
        if p.is_absolute() {
            return Err(RuntimeError::Trap(format!(
                "Sandbox escape blocked: absolute path `{}` forbidden",
                rel_path
            )));
        }
        for comp in p.components() {
            match comp {
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(RuntimeError::Trap(format!(
                        "Sandbox escape blocked: path traversal `{}` forbidden",
                        rel_path
                    )));
                }
                _ => {}
            }
        }
        Ok(root.join(p))
    }

    fn execute_value_internal(
        &mut self,
        func_name: &str,
        args: &[RuntimeValue],
        steps: &mut Vec<TraceStep>,
        step_counter: &mut u64,
        call_depth: usize,
    ) -> Result<RuntimeValue, RuntimeError> {
        if call_depth > MAX_CALL_DEPTH {
            return Err(RuntimeError::Trap(format!(
                "Maximum call stack depth ({}) exceeded",
                MAX_CALL_DEPTH
            )));
        }

        let function =
            self.find_function(func_name)
                .ok_or_else(|| RuntimeError::FunctionNotFound {
                    name: func_name.to_string(),
                })?;

        let canonical_func_name = function.name.clone();
        let mut registers: HashMap<Reg, RuntimeValue> = HashMap::new();

        // Bind parameters (preserving entity identity for `self` so entity state is isolated per entity)
        let mut arg_idx = 0;
        for (reg_idx, (param_name, _)) in function.params.iter().enumerate() {
            let reg = Reg(reg_idx as u32);
            if param_name == "self" {
                // If caller explicitly passed a self receiver in args (e.g. `self.helper(...)`), use it
                if args.len() == function.params.len() {
                    registers.insert(reg, args[arg_idx].clone());
                    arg_idx += 1;
                } else if let Some((entity_name, _)) = canonical_func_name.split_once("::") {
                    registers.insert(reg, RuntimeValue::Str(format!("entity::{}", entity_name)));
                } else {
                    registers.insert(reg, RuntimeValue::Handle(1));
                }
            } else if arg_idx < args.len() {
                registers.insert(reg, args[arg_idx].clone());
                arg_idx += 1;
            } else {
                registers.insert(reg, RuntimeValue::Int(0));
            }
        }

        let mut current_block_id = 0;

        while current_block_id < function.blocks.len() {
            let block = &function.blocks[current_block_id];

            for inst in &block.instructions {
                self.context.consume_fuel(1)?;

                if self.flight_recorder_enabled {
                    *step_counter += 1;
                    let reg_snapshot: HashMap<u32, i64> =
                        registers.iter().map(|(r, v)| (r.0, v.as_i64())).collect();
                    steps.push(TraceStep {
                        step: *step_counter,
                        block_id: current_block_id,
                        instruction: format!("{:?}", inst),
                        registers: reg_snapshot,
                        fuel_remaining: self
                            .context
                            .fuel_limit
                            .saturating_sub(self.context.used_fuel),
                    });
                }

                match inst {
                    Instruction::Assign(dest, op) => {
                        let val = self.eval_operand(op, &registers);
                        registers.insert(*dest, val);
                    }
                    Instruction::Binary(dest, op, left, right) => {
                        let l = self.eval_operand(left, &registers);
                        let r = self.eval_operand(right, &registers);
                        let res = eval_binary_value(*op, &l, &r)?;
                        registers.insert(*dest, res);
                    }
                    Instruction::Unary(dest, op, operand) => {
                        let v = self.eval_operand(operand, &registers);
                        let res = match op {
                            IrUnaryOp::Neg => match v {
                                RuntimeValue::Float(f) => RuntimeValue::Float(-f),
                                other => RuntimeValue::Int(other.as_i64().wrapping_neg()),
                            },
                            IrUnaryOp::Not => RuntimeValue::Bool(!v.as_bool()),
                        };
                        registers.insert(*dest, res);
                    }
                    Instruction::ContractAssert {
                        condition,
                        kind,
                        message,
                    } => {
                        let cond_val = self.eval_operand(condition, &registers);
                        if !cond_val.as_bool() {
                            return Err(RuntimeError::ContractViolation(format!(
                                "{} violation: {}",
                                kind, message
                            )));
                        }
                    }
                    Instruction::CapabilityCheck {
                        handle,
                        operation,
                        resource,
                    } => {
                        let mut h = self.eval_operand(handle, &registers).as_i64() as u64;
                        let res_str = match resource {
                            Operand::ConstString(s) => s.clone(),
                            other => self.eval_operand(other, &registers).as_str_lossy(),
                        };

                        let caller_boundary = self.resolve_caller_boundary(&canonical_func_name);
                        let caller_id = caller_boundary
                            .as_deref()
                            .unwrap_or(canonical_func_name.as_str());

                        // Contextual Capability Auto-Injection
                        if h == 0 {
                            if let Some(b_name) = &caller_boundary {
                                if let Some(b_inst) = self.boundary_instances.get(b_name) {
                                    if let Some(cap) = b_inst.capabilities.get(operation) {
                                        h = cap.0;
                                    } else if let Some((_, first_cap)) =
                                        b_inst.capabilities.iter().next()
                                    {
                                        h = first_cap.0;
                                    }
                                }
                            }
                        }

                        self.context
                            .security_kernel
                            .authorize(caller_id, CapHandle(h), operation, &res_str)
                            .map_err(|e| {
                                RuntimeError::Trap(format!("Capability check failed: {}", e))
                            })?;
                    }
                    Instruction::StoreField {
                        target,
                        field,
                        value,
                    } => {
                        let target_key = self.eval_operand(target, &registers).as_str_lossy();
                        let val = self.eval_operand(value, &registers);
                        self.entity_state
                            .entry(target_key)
                            .or_default()
                            .insert(field.clone(), val);
                    }
                    Instruction::LoadField {
                        dest,
                        target,
                        field,
                    } => {
                        let target_key = self.eval_operand(target, &registers).as_str_lossy();
                        let val = self
                            .entity_state
                            .get(&target_key)
                            .and_then(|f| f.get(field))
                            .cloned()
                            .unwrap_or(RuntimeValue::Int(0));
                        registers.insert(*dest, val);
                    }
                    Instruction::Call(dest, callee, call_args) => {
                        let evaled_args: Vec<RuntimeValue> = call_args
                            .iter()
                            .map(|a| self.eval_operand(a, &registers))
                            .collect();

                        let call_res = self.dispatch_call(
                            &canonical_func_name,
                            callee,
                            &evaled_args,
                            steps,
                            step_counter,
                            call_depth,
                        )?;

                        if let Some(d) = dest {
                            registers.insert(*d, call_res);
                        }
                    }
                }
            }

            match &block.terminator {
                Terminator::Return(Some(op)) => {
                    return Ok(self.eval_operand(op, &registers));
                }
                Terminator::Return(None) => {
                    return Ok(RuntimeValue::Unit);
                }
                Terminator::Jump(target) => {
                    current_block_id = *target;
                }
                Terminator::Branch {
                    condition,
                    then_block,
                    else_block,
                } => {
                    let cond = self.eval_operand(condition, &registers);
                    if cond.as_bool() {
                        current_block_id = *then_block;
                    } else {
                        current_block_id = *else_block;
                    }
                }
                Terminator::Trap(msg) => {
                    return Err(RuntimeError::Trap(msg.clone()));
                }
            }
        }

        Ok(RuntimeValue::Unit)
    }

    fn dispatch_call(
        &mut self,
        caller_func: &str,
        callee: &str,
        args: &[RuntimeValue],
        steps: &mut Vec<TraceStep>,
        step_counter: &mut u64,
        call_depth: usize,
    ) -> Result<RuntimeValue, RuntimeError> {
        match callee {
            // Compiler intrinsic helpers for algebraic enums & pattern matching
            "__make_variant" => {
                let tag = args.first().map(|v| v.as_str_lossy()).unwrap_or_default();
                Ok(RuntimeValue::Variant { tag, payload: None })
            }
            "__match_variant_tag" => {
                let expected_tag = args.get(1).map(|v| v.as_str_lossy()).unwrap_or_default();
                let matched = match args.first() {
                    Some(RuntimeValue::Variant { tag, .. }) => {
                        tag == &expected_tag
                            || tag
                                .split_once("::")
                                .map(|(_, short)| short == expected_tag)
                                .unwrap_or(false)
                            || expected_tag
                                .split_once("::")
                                .map(|(_, short)| short == tag)
                                .unwrap_or(false)
                    }
                    _ => false,
                };
                Ok(RuntimeValue::Bool(matched))
            }
            "__unwrap_variant_payload" => match args.first() {
                Some(RuntimeValue::Variant {
                    payload: Some(inner),
                    ..
                }) => Ok((**inner).clone()),
                _ => Ok(RuntimeValue::Unit),
            },
            "Ok" | "Err" | "Some" => Ok(RuntimeValue::Variant {
                tag: callee.to_string(),
                payload: args.first().cloned().map(Box::new),
            }),

            // Standard Library Capability-Mediated Operations
            "ordyn::crypto::sha256" => {
                let data = args.first().map(|v| v.as_str_lossy()).unwrap_or_default();
                let (caller_id, handle) =
                    self.authorize_stdlib_call(caller_func, "CryptoHash", "Hash", "SHA-256")?;
                let digest = CryptoEngine::sha256_hex(
                    &mut self.context.security_kernel,
                    &caller_id,
                    handle,
                    data.as_bytes(),
                )
                .unwrap_or_else(|_| CryptoEngine::compute_sha256(data.as_bytes()));
                Ok(RuntimeValue::Str(digest))
            }
            "ordyn::clock::now_micros" => {
                self.authorize_stdlib_call(caller_func, "Clock", "ReadClock", "monotonic")?;
                Ok(RuntimeValue::Int(ClockEngine::now_micros() as i64))
            }
            "ordyn::env::get" => {
                let key = args.first().map(|v| v.as_str_lossy()).unwrap_or_default();
                let (caller_id, handle) =
                    self.authorize_stdlib_call(caller_func, "EnvRead", "ReadEnv", &key)?;
                match EnvironmentEngine::get_var(
                    &mut self.context.security_kernel,
                    &caller_id,
                    handle,
                    &key,
                ) {
                    Ok(val) => Ok(ok_variant(RuntimeValue::Str(val))),
                    Err(e) => Ok(err_variant(e.to_string())),
                }
            }
            "ordyn::storage::set" => {
                let key = args.first().map(|v| v.as_str_lossy()).unwrap_or_default();
                let val = args.get(1).map(|v| v.as_str_lossy()).unwrap_or_default();
                let (caller_id, handle) =
                    self.authorize_stdlib_call(caller_func, "StorageWrite", "Write", &key)?;
                match self.storage.set(
                    &mut self.context.security_kernel,
                    &caller_id,
                    handle,
                    &key,
                    &val,
                ) {
                    Ok(()) => Ok(ok_variant(RuntimeValue::Unit)),
                    Err(e) => Ok(err_variant(e.to_string())),
                }
            }
            "ordyn::storage::get" => {
                let key = args.first().map(|v| v.as_str_lossy()).unwrap_or_default();
                let (caller_id, handle) =
                    self.authorize_stdlib_call(caller_func, "StorageRead", "Read", &key)?;
                match self
                    .storage
                    .get(&mut self.context.security_kernel, &caller_id, handle, &key)
                {
                    Ok(val) => Ok(ok_variant(RuntimeValue::Str(val))),
                    Err(e) => Ok(err_variant(e.to_string())),
                }
            }
            "ordyn::storage::commit" => {
                let tx_id = args.first().map(|v| v.as_str_lossy()).unwrap_or_default();
                self.authorize_stdlib_call(caller_func, "StorageWrite", "Commit", &tx_id)?;
                let _ = self.storage.commit();
                Ok(ok_variant(RuntimeValue::Int(1)))
            }
            "ordyn::fs::write_text" => {
                let rel_path = args.first().map(|v| v.as_str_lossy()).unwrap_or_default();
                let content = args.get(1).map(|v| v.as_str_lossy()).unwrap_or_default();
                self.authorize_stdlib_call(caller_func, "StorageWrite", "Write", &rel_path)?;
                let full_path = self.resolve_sandboxed_path(&rel_path)?;
                if let Some(parent) = full_path.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                match std::fs::write(&full_path, content.as_bytes()) {
                    Ok(()) => Ok(ok_variant(RuntimeValue::Int(content.len() as i64))),
                    Err(e) => Ok(err_variant(e.to_string())),
                }
            }
            "ordyn::fs::read_text" => {
                let rel_path = args.first().map(|v| v.as_str_lossy()).unwrap_or_default();
                self.authorize_stdlib_call(caller_func, "StorageRead", "Read", &rel_path)?;
                let full_path = self.resolve_sandboxed_path(&rel_path)?;
                match std::fs::read_to_string(&full_path) {
                    Ok(text) => Ok(ok_variant(RuntimeValue::Str(text))),
                    Err(e) => Ok(err_variant(e.to_string())),
                }
            }
            "ordyn::http::dispatch" => {
                let uri = args.first().map(|v| v.as_str_lossy()).unwrap_or_default();
                let (caller_id, handle) =
                    self.authorize_stdlib_call(caller_func, "Net", "Connect", &uri)?;
                let req = HttpRequest {
                    method: "GET".to_string(),
                    uri,
                    body: String::new(),
                };
                match HttpEngine::dispatch(
                    &mut self.context.security_kernel,
                    &caller_id,
                    handle,
                    req,
                ) {
                    Ok(resp) => Ok(ok_variant(RuntimeValue::Str(resp.body))),
                    Err(e) => Ok(err_variant(e.to_string())),
                }
            }

            // User function, entity method, or enum variant constructor
            other => {
                if self.find_function(other).is_some() {
                    self.execute_value_internal(other, args, steps, step_counter, call_depth + 1)
                } else if other.contains("::") {
                    // Algebraic Enum payload constructor (e.g. `Tx::Paid(250)`)
                    Ok(RuntimeValue::Variant {
                        tag: other.to_string(),
                        payload: args.first().cloned().map(Box::new),
                    })
                } else {
                    Err(RuntimeError::FunctionNotFound {
                        name: other.to_string(),
                    })
                }
            }
        }
    }

    fn eval_operand(&self, op: &Operand, registers: &HashMap<Reg, RuntimeValue>) -> RuntimeValue {
        match op {
            Operand::Reg(r) => registers.get(r).cloned().unwrap_or(RuntimeValue::Int(0)),
            Operand::ConstInt(i) => RuntimeValue::Int(*i),
            Operand::ConstFloat(f) => RuntimeValue::Float(*f),
            Operand::ConstBool(b) => RuntimeValue::Bool(*b),
            Operand::ConstString(s) => RuntimeValue::Str(s.clone()),
        }
    }

    fn find_function(&self, name: &str) -> Option<IrFunction> {
        for f in &self.module.functions {
            if f.name == name {
                return Some(f.clone());
            }
        }
        for entity in &self.module.entities {
            for m in &entity.methods {
                if m.name == name
                    || m.name == format!("{}::{}", entity.name, name)
                    || m.name
                        .split_once("::")
                        .map(|(_, short)| short == name)
                        .unwrap_or(false)
                {
                    return Some(m.clone());
                }
            }
        }
        None
    }

    pub fn audit_log(&self) -> &[ordyn_guard::AuditRecord] {
        self.context.security_kernel.audit_records()
    }
}

fn ok_variant(val: RuntimeValue) -> RuntimeValue {
    RuntimeValue::Variant {
        tag: "Ok".to_string(),
        payload: Some(Box::new(val)),
    }
}

fn err_variant(msg: String) -> RuntimeValue {
    RuntimeValue::Variant {
        tag: "Err".to_string(),
        payload: Some(Box::new(RuntimeValue::Str(msg))),
    }
}

fn eval_binary_value(
    op: IrBinaryOp,
    l: &RuntimeValue,
    r: &RuntimeValue,
) -> Result<RuntimeValue, RuntimeError> {
    // String concatenation and comparison
    if let (RuntimeValue::Str(ls), RuntimeValue::Str(rs)) = (l, r) {
        return match op {
            IrBinaryOp::Add => Ok(RuntimeValue::Str(format!("{}{}", ls, rs))),
            IrBinaryOp::Eq => Ok(RuntimeValue::Bool(ls == rs)),
            IrBinaryOp::Neq => Ok(RuntimeValue::Bool(ls != rs)),
            _ => Err(RuntimeError::Trap(format!(
                "Unsupported string binary operation {:?}",
                op
            ))),
        };
    }

    // Float arithmetic and comparison
    if let (RuntimeValue::Float(lf), RuntimeValue::Float(rf)) = (l, r) {
        return Ok(match op {
            IrBinaryOp::Add => RuntimeValue::Float(lf + rf),
            IrBinaryOp::Sub => RuntimeValue::Float(lf - rf),
            IrBinaryOp::Mul => RuntimeValue::Float(lf * rf),
            IrBinaryOp::Div => {
                if *rf == 0.0 {
                    return Err(RuntimeError::Trap("Division by zero".to_string()));
                }
                RuntimeValue::Float(lf / rf)
            }
            IrBinaryOp::Mod => RuntimeValue::Float(lf % rf),
            IrBinaryOp::Eq => RuntimeValue::Bool(lf == rf),
            IrBinaryOp::Neq => RuntimeValue::Bool(lf != rf),
            IrBinaryOp::Lt => RuntimeValue::Bool(lf < rf),
            IrBinaryOp::Lte => RuntimeValue::Bool(lf <= rf),
            IrBinaryOp::Gt => RuntimeValue::Bool(lf > rf),
            IrBinaryOp::Gte => RuntimeValue::Bool(lf >= rf),
            IrBinaryOp::And => RuntimeValue::Bool((*lf != 0.0) && (*rf != 0.0)),
            IrBinaryOp::Or => RuntimeValue::Bool((*lf != 0.0) || (*rf != 0.0)),
        });
    }

    // General structural equality for booleans/variants
    if matches!(op, IrBinaryOp::Eq | IrBinaryOp::Neq) {
        if let (RuntimeValue::Bool(lb), RuntimeValue::Bool(rb)) = (l, r) {
            return Ok(RuntimeValue::Bool(if op == IrBinaryOp::Eq {
                lb == rb
            } else {
                lb != rb
            }));
        }
        if matches!(l, RuntimeValue::Variant { .. }) || matches!(r, RuntimeValue::Variant { .. }) {
            return Ok(RuntimeValue::Bool(if op == IrBinaryOp::Eq {
                l == r
            } else {
                l != r
            }));
        }
    }

    let li = l.as_i64();
    let ri = r.as_i64();
    Ok(match op {
        IrBinaryOp::Add => RuntimeValue::Int(li.wrapping_add(ri)),
        IrBinaryOp::Sub => RuntimeValue::Int(li.wrapping_sub(ri)),
        IrBinaryOp::Mul => RuntimeValue::Int(li.wrapping_mul(ri)),
        IrBinaryOp::Div => {
            if ri == 0 {
                return Err(RuntimeError::Trap("Division by zero".to_string()));
            }
            RuntimeValue::Int(li.wrapping_div(ri))
        }
        IrBinaryOp::Mod => {
            if ri == 0 {
                return Err(RuntimeError::Trap("Division by zero".to_string()));
            }
            RuntimeValue::Int(li.wrapping_rem(ri))
        }
        IrBinaryOp::Eq => RuntimeValue::Bool(li == ri),
        IrBinaryOp::Neq => RuntimeValue::Bool(li != ri),
        IrBinaryOp::Lt => RuntimeValue::Bool(li < ri),
        IrBinaryOp::Lte => RuntimeValue::Bool(li <= ri),
        IrBinaryOp::Gt => RuntimeValue::Bool(li > ri),
        IrBinaryOp::Gte => RuntimeValue::Bool(li >= ri),
        IrBinaryOp::And => RuntimeValue::Bool(l.as_bool() && r.as_bool()),
        IrBinaryOp::Or => RuntimeValue::Bool(l.as_bool() || r.as_bool()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_wasm_emitter_generates_valid_magic_header() {
        let module = IrModule::default();
        let wasm = WasmBytecodeEmitter::emit_wasm(&module);
        assert!(wasm.len() >= 8);
        assert_eq!(&wasm[0..4], &[0x00, 0x61, 0x73, 0x6D]); // \0asm
        assert_eq!(&wasm[4..8], &[0x01, 0x00, 0x00, 0x00]); // version 1
    }

    #[test]
    fn test_runtime_execution_with_contracts_and_fuel() {
        let block = BasicBlock {
            id: 0,
            instructions: vec![
                Instruction::ContractAssert {
                    condition: Operand::ConstBool(true),
                    kind: "Requires".to_string(),
                    message: "Precondition must hold".to_string(),
                },
                Instruction::Binary(
                    Reg(2),
                    IrBinaryOp::Add,
                    Operand::Reg(Reg(0)),
                    Operand::Reg(Reg(1)),
                ),
            ],
            terminator: Terminator::Return(Some(Operand::Reg(Reg(2)))),
        };

        let func = IrFunction {
            name: "add".to_string(),
            params: vec![
                ("a".to_string(), IrType::Int),
                ("b".to_string(), IrType::Int),
            ],
            return_type: IrType::Int,
            blocks: vec![block],
        };

        let module = IrModule {
            functions: vec![func],
            entities: Vec::new(),
            boundaries: Vec::new(),
        };

        let mut runtime = SandboxRuntime::new(module, 100, 16);
        let result = runtime
            .execute_function("add", &[15, 27])
            .expect("execution should succeed");
        assert_eq!(result, 42);
    }

    #[test]
    fn test_runtime_fuel_exhaustion_trips_trap() {
        let block = BasicBlock {
            id: 0,
            instructions: vec![Instruction::Binary(
                Reg(0),
                IrBinaryOp::Add,
                Operand::ConstInt(1),
                Operand::ConstInt(1),
            )],
            terminator: Terminator::Jump(0), // Infinite loop
        };

        let func = IrFunction {
            name: "infinite_loop".to_string(),
            params: Vec::new(),
            return_type: IrType::Int,
            blocks: vec![block],
        };

        let module = IrModule {
            functions: vec![func],
            entities: Vec::new(),
            boundaries: Vec::new(),
        };

        let mut runtime = SandboxRuntime::new(module, 10, 16);
        let err = runtime.execute_function("infinite_loop", &[]).unwrap_err();
        assert!(matches!(err, RuntimeError::FuelExhausted { .. }));
    }

    #[test]
    fn test_runtime_boundary_isolation_and_field_persistence() {
        let boundary = IrBoundary {
            name: "VaultBoundary".to_string(),
            enclave: None,
            grants: vec!["StorageWrite".to_string()],
            bindings: vec!["VaultEntity".to_string()],
            fuel_limit: Some(500),
            memory_limit: Some(10),
        };

        let block = BasicBlock {
            id: 0,
            instructions: vec![
                Instruction::StoreField {
                    target: Operand::Reg(Reg(0)),
                    field: "balance".to_string(),
                    value: Operand::ConstInt(1000),
                },
                Instruction::LoadField {
                    dest: Reg(1),
                    target: Operand::Reg(Reg(0)),
                    field: "balance".to_string(),
                },
            ],
            terminator: Terminator::Return(Some(Operand::Reg(Reg(1)))),
        };

        let func = IrFunction {
            name: "VaultEntity::deposit".to_string(),
            params: vec![("self".to_string(), IrType::OpaqueHandle)],
            return_type: IrType::Int,
            blocks: vec![block],
        };

        let module = IrModule {
            functions: vec![func],
            entities: Vec::new(),
            boundaries: vec![boundary],
        };

        let mut runtime = SandboxRuntime::new(module, 1000, 16);
        assert_eq!(
            runtime.entity_boundary("VaultEntity"),
            Some("VaultBoundary")
        );
        let b = runtime.boundary_instance("VaultBoundary").unwrap();
        assert!(b.capabilities.contains_key("StorageWrite"));

        let res = runtime
            .execute_function("VaultEntity::deposit", &[])
            .unwrap();
        assert_eq!(res, 1000);
    }

    #[test]
    fn test_deterministic_flight_recorder_and_step_inspection() {
        let block = BasicBlock {
            id: 0,
            instructions: vec![
                Instruction::Assign(Reg(1), Operand::ConstInt(10)),
                Instruction::Assign(Reg(2), Operand::ConstInt(20)),
                Instruction::Binary(
                    Reg(3),
                    IrBinaryOp::Add,
                    Operand::Reg(Reg(1)),
                    Operand::Reg(Reg(2)),
                ),
            ],
            terminator: Terminator::Return(Some(Operand::Reg(Reg(3)))),
        };

        let func = IrFunction {
            name: "calculate".to_string(),
            params: vec![],
            return_type: IrType::Int,
            blocks: vec![block],
        };

        let module = IrModule {
            functions: vec![func],
            entities: Vec::new(),
            boundaries: Vec::new(),
        };

        let mut runtime = SandboxRuntime::new(module, 100, 16);
        let res = runtime.execute_function("calculate", &[]).unwrap();
        assert_eq!(res, 30);

        let trace = runtime.last_trace().expect("flight trace must be present");
        assert_eq!(trace.status, "Success");
        assert_eq!(trace.return_value, Some(30));
        assert_eq!(trace.total_steps(), 3);

        let step1 = trace.step_at(0).unwrap();
        assert_eq!(step1.step, 1);

        let step3 = trace.step_at(2).unwrap();
        assert_eq!(step3.step, 3);
        assert_eq!(step3.registers.get(&1), Some(&10));
        assert_eq!(step3.registers.get(&2), Some(&20));

        let json = trace.export_json();
        assert!(json.contains("\"function_name\": \"calculate\""));
        assert!(json.contains("\"total_steps\": 3"));
    }

    #[test]
    fn test_contextual_capability_auto_injection() {
        let boundary = IrBoundary {
            name: "SupermarketChillerBoundary".to_string(),
            enclave: None,
            grants: vec!["AdjustTemp".to_string()],
            bindings: vec!["ChillerController".to_string()],
            fuel_limit: Some(1000),
            memory_limit: Some(16),
        };

        let block = BasicBlock {
            id: 0,
            instructions: vec![
                Instruction::CapabilityCheck {
                    handle: Operand::ConstInt(0),
                    operation: "AdjustTemp".to_string(),
                    resource: Operand::ConstString("SupermarketChillerBoundary/unit4".to_string()),
                },
                Instruction::Assign(Reg(0), Operand::ConstInt(42)),
            ],
            terminator: Terminator::Return(Some(Operand::Reg(Reg(0)))),
        };

        let func = IrFunction {
            name: "ChillerController_adjust".to_string(),
            params: vec![],
            return_type: IrType::Int,
            blocks: vec![block],
        };

        let module = IrModule {
            functions: vec![func],
            entities: Vec::new(),
            boundaries: vec![boundary],
        };

        let mut runtime = SandboxRuntime::new(module, 1000, 16);
        let res = runtime
            .execute_function("ChillerController_adjust", &[])
            .unwrap();
        assert_eq!(res, 42);
    }
}
