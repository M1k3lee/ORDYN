use miette::Diagnostic;
use ordyn_ast::*;
use std::collections::HashMap;
use thiserror::Error;

#[derive(Error, Diagnostic, Debug, Clone, PartialEq)]
pub enum IrError {
    #[error("IR lowering error: {0}")]
    #[diagnostic(code(ordyn::ir::lowering_failed))]
    LoweringFailed(String),

    #[error("Malformed basic block: block {block_id} has no terminator")]
    #[diagnostic(code(ordyn::ir::unterminated_block))]
    UnterminatedBlock { block_id: usize },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Reg(pub u32);

#[derive(Debug, Clone, PartialEq)]
pub enum Operand {
    Reg(Reg),
    ConstInt(i64),
    ConstFloat(f64),
    ConstBool(bool),
    ConstString(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IrType {
    Int,
    Float,
    Bool,
    String,
    Unit,
    OpaqueHandle,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IrBinaryOp {
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    Eq,
    Neq,
    Lt,
    Lte,
    Gt,
    Gte,
    And,
    Or,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IrUnaryOp {
    Neg,
    Not,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Instruction {
    Assign(Reg, Operand),
    Binary(Reg, IrBinaryOp, Operand, Operand),
    Unary(Reg, IrUnaryOp, Operand),
    Call(Option<Reg>, String, Vec<Operand>),
    CapabilityCheck {
        handle: Operand,
        operation: String,
        resource: Operand,
    },
    ContractAssert {
        condition: Operand,
        kind: String, // "Requires", "Ensures", "Invariant"
        message: String,
    },
    LoadField {
        dest: Reg,
        target: Operand,
        field: String,
    },
    StoreField {
        target: Operand,
        field: String,
        value: Operand,
    },
}

#[derive(Debug, Clone, PartialEq)]
pub enum Terminator {
    Return(Option<Operand>),
    Branch {
        condition: Operand,
        then_block: usize,
        else_block: usize,
    },
    Jump(usize),
    Trap(String),
}

#[derive(Debug, Clone, PartialEq)]
pub struct BasicBlock {
    pub id: usize,
    pub instructions: Vec<Instruction>,
    pub terminator: Terminator,
}

#[derive(Debug, Clone, PartialEq)]
pub struct IrFunction {
    pub name: String,
    pub params: Vec<(String, IrType)>,
    pub return_type: IrType,
    pub blocks: Vec<BasicBlock>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct IrEntity {
    pub name: String,
    pub fields: Vec<(String, IrType)>,
    pub methods: Vec<IrFunction>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct IrBoundary {
    pub name: String,
    pub enclave: Option<String>,
    pub grants: Vec<String>,
    pub bindings: Vec<String>,
    pub fuel_limit: Option<u64>,
    pub memory_limit: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct IrModule {
    pub functions: Vec<IrFunction>,
    pub entities: Vec<IrEntity>,
    pub boundaries: Vec<IrBoundary>,
}

pub struct IrLowerer {
    next_reg: u32,
    blocks: Vec<BasicBlock>,
    block_terminated: Vec<bool>,
    current_block: usize,
    var_map: HashMap<String, Reg>,
    enum_unit_variants: HashMap<String, String>,
    old_snapshots: HashMap<String, Reg>,
    current_ensures: Vec<Expr>,
    current_entity_name: Option<String>,
    loop_stack: Vec<(usize, usize)>, // (continue_target, break_target)
}

impl Default for IrLowerer {
    fn default() -> Self {
        Self::new()
    }
}

impl IrLowerer {
    pub fn new() -> Self {
        Self {
            next_reg: 0,
            blocks: Vec::new(),
            block_terminated: Vec::new(),
            current_block: 0,
            var_map: HashMap::new(),
            enum_unit_variants: HashMap::new(),
            old_snapshots: HashMap::new(),
            current_ensures: Vec::new(),
            current_entity_name: None,
            loop_stack: Vec::new(),
        }
    }

    pub fn lower_program(&mut self, program: &Program) -> Result<IrModule, IrError> {
        let mut module = IrModule::default();
        self.enum_unit_variants.clear();

        // Pre-scan unit enum variants so `Tx::Pending` lowers to a tagged variant value
        for decl in &program.declarations {
            if let Declaration::Enum(en) = decl {
                for v in &en.variants {
                    if v.payload.is_none() {
                        let qualified = format!("{}::{}", en.name.name, v.name.name);
                        self.enum_unit_variants
                            .insert(qualified.clone(), v.name.name.clone());
                    }
                }
            }
        }

        for decl in &program.declarations {
            match decl {
                Declaration::Function(func) => {
                    let ir_func = self.lower_function(func, None)?;
                    module.functions.push(ir_func);
                }
                Declaration::Entity(entity) => {
                    let mut fields = Vec::new();
                    let mut methods = Vec::new();

                    for member in &entity.members {
                        match member {
                            EntityMember::Field(f) => {
                                fields.push((f.name.name.clone(), map_type_ref(&f.ty)));
                            }
                            EntityMember::Method(m) => {
                                let ir_method = self.lower_function(m, Some(&entity.name.name))?;
                                methods.push(ir_method);
                            }
                        }
                    }

                    module.entities.push(IrEntity {
                        name: entity.name.name.clone(),
                        fields,
                        methods,
                    });
                }
                Declaration::Boundary(boundary) => {
                    let grants = boundary
                        .grants
                        .iter()
                        .map(|g| g.capability_name.name.clone())
                        .collect();
                    let bindings = boundary.bindings.iter().map(|b| b.name.clone()).collect();
                    let (fuel_limit, memory_limit) = if let Some(ref q) = boundary.quota {
                        (q.fuel_limit, q.memory_limit)
                    } else {
                        (None, None)
                    };
                    let enclave = boundary.enclave.as_ref().map(|e| e.target.clone());
                    module.boundaries.push(IrBoundary {
                        name: boundary.name.name.clone(),
                        enclave,
                        grants,
                        bindings,
                        fuel_limit,
                        memory_limit,
                    });
                }
                _ => {}
            }
        }

        Ok(module)
    }

    fn lower_function(
        &mut self,
        func: &FunctionDecl,
        entity_name: Option<&str>,
    ) -> Result<IrFunction, IrError> {
        self.next_reg = 0;
        self.blocks.clear();
        self.block_terminated.clear();
        self.var_map.clear();
        self.old_snapshots.clear();
        self.current_ensures.clear();
        self.loop_stack.clear();
        self.current_entity_name = entity_name.map(|s| s.to_string());

        let entry_bb = self.alloc_block();
        self.current_block = entry_bb;

        let mut params = Vec::new();
        if let Some(_e_name) = entity_name {
            let self_reg = self.alloc_reg();
            self.var_map.insert("self".to_string(), self_reg);
            params.push(("self".to_string(), IrType::OpaqueHandle));
        }

        for p in &func.params {
            let reg = self.alloc_reg();
            self.var_map.insert(p.name.name.clone(), reg);
            params.push((p.name.name.clone(), map_type_ref(&p.ty)));
        }

        let return_type = if let Some(r) = &func.return_type {
            map_type_ref(r)
        } else {
            IrType::Unit
        };

        // Lower contracts (Preconditions / requires)
        let mut old_targets = Vec::new();
        for contract in &func.contracts {
            match contract {
                ContractClause::Requires(expr, _) => {
                    let cond_op = self.lower_expr(expr)?;
                    self.emit(Instruction::ContractAssert {
                        condition: cond_op,
                        kind: "Requires".to_string(),
                        message: "Precondition failed".to_string(),
                    });
                }
                ContractClause::Ensures(expr, _) => {
                    collect_old_exprs(expr, &mut old_targets);
                    self.current_ensures.push(expr.clone());
                }
                ContractClause::Invariant(expr, _) => {
                    let cond_op = self.lower_expr(expr)?;
                    self.emit(Instruction::ContractAssert {
                        condition: cond_op,
                        kind: "Invariant".to_string(),
                        message: "Invariant failed".to_string(),
                    });
                    self.current_ensures.push(expr.clone());
                }
            }
        }

        // Snapshot all `old(...)` expressions in pre-state before body mutations execute
        for old_inner in &old_targets {
            let key = old_expr_key(old_inner);
            if !self.old_snapshots.contains_key(&key) {
                let val_op = self.lower_expr(old_inner)?;
                let snap_reg = self.alloc_reg();
                self.emit(Instruction::Assign(snap_reg, val_op));
                self.old_snapshots.insert(key, snap_reg);
            }
        }

        // Lower body statements
        for stmt in &func.body.statements {
            self.lower_stmt(stmt)?;
        }

        // Finalize fallthrough path if current block was not explicitly terminated by `return`
        if !self.is_current_terminated() {
            self.emit_postconditions(None)?;
            self.terminate(Terminator::Return(None));
        }

        Ok(IrFunction {
            name: if let Some(e_name) = entity_name {
                format!("{}::{}", e_name, func.name.name)
            } else {
                func.name.name.clone()
            },
            params,
            return_type,
            blocks: std::mem::take(&mut self.blocks),
        })
    }

    fn emit_postconditions(&mut self, ret_val: Option<&Operand>) -> Result<(), IrError> {
        let previous_result_reg = self.var_map.get("result").copied();
        if let Some(op) = ret_val {
            let res_reg = self.alloc_reg();
            self.emit(Instruction::Assign(res_reg, op.clone()));
            self.var_map.insert("result".to_string(), res_reg);
        }

        let ensures = self.current_ensures.clone();
        for expr in &ensures {
            let cond_op = self.lower_expr(expr)?;
            self.emit(Instruction::ContractAssert {
                condition: cond_op,
                kind: "Ensures".to_string(),
                message: "Postcondition failed".to_string(),
            });
        }

        if let Some(prev) = previous_result_reg {
            self.var_map.insert("result".to_string(), prev);
        } else {
            self.var_map.remove("result");
        }
        Ok(())
    }

    fn lower_stmt(&mut self, stmt: &Stmt) -> Result<(), IrError> {
        if self.is_current_terminated() {
            return Ok(());
        }

        match stmt {
            Stmt::Let { name, init, .. } => {
                let reg = self.alloc_reg();
                if let Some(init_expr) = init {
                    let op = self.lower_expr(init_expr)?;
                    self.emit(Instruction::Assign(reg, op));
                } else {
                    self.emit(Instruction::Assign(reg, Operand::ConstInt(0)));
                }
                self.var_map.insert(name.name.clone(), reg);
            }
            Stmt::Assign { target, value, .. } => {
                let val_op = self.lower_expr(value)?;
                match target {
                    Expr::Ident(id) => {
                        if let Some(&reg) = self.var_map.get(&id.name) {
                            self.emit(Instruction::Assign(reg, val_op));
                        }
                    }
                    Expr::FieldAccess {
                        target: inner_target,
                        field,
                        ..
                    } => {
                        let target_op = self.lower_expr(inner_target)?;
                        self.emit(Instruction::StoreField {
                            target: target_op,
                            field: field.name.clone(),
                            value: val_op,
                        });
                    }
                    _ => {}
                }
            }
            Stmt::Return { value, .. } => {
                let ret_op = if let Some(expr) = value {
                    Some(self.lower_expr(expr)?)
                } else {
                    None
                };
                self.emit_postconditions(ret_op.as_ref())?;
                self.terminate(Terminator::Return(ret_op));
            }
            Stmt::If {
                condition,
                then_branch,
                else_branch,
                ..
            } => {
                let cond_op = self.lower_expr(condition)?;
                let then_bb = self.alloc_block();
                let else_bb = self.alloc_block();
                let merge_bb = self.alloc_block();

                self.terminate(Terminator::Branch {
                    condition: cond_op,
                    then_block: then_bb,
                    else_block: else_bb,
                });

                // Then branch
                self.current_block = then_bb;
                for s in &then_branch.statements {
                    self.lower_stmt(s)?;
                }
                if !self.is_current_terminated() {
                    self.terminate(Terminator::Jump(merge_bb));
                }

                // Else branch
                self.current_block = else_bb;
                if let Some(eb) = else_branch {
                    for s in &eb.statements {
                        self.lower_stmt(s)?;
                    }
                }
                if !self.is_current_terminated() {
                    self.terminate(Terminator::Jump(merge_bb));
                }

                self.current_block = merge_bb;
            }
            Stmt::While {
                condition, body, ..
            } => {
                let cond_bb = self.alloc_block();
                let body_bb = self.alloc_block();
                let exit_bb = self.alloc_block();

                self.terminate(Terminator::Jump(cond_bb));

                // Condition evaluation block
                self.current_block = cond_bb;
                let cond_op = self.lower_expr(condition)?;
                self.terminate(Terminator::Branch {
                    condition: cond_op,
                    then_block: body_bb,
                    else_block: exit_bb,
                });

                // Loop body block
                self.loop_stack.push((cond_bb, exit_bb));
                self.current_block = body_bb;
                for s in &body.statements {
                    self.lower_stmt(s)?;
                }
                if !self.is_current_terminated() {
                    self.terminate(Terminator::Jump(cond_bb));
                }
                self.loop_stack.pop();

                self.current_block = exit_bb;
            }
            Stmt::Break(_) => {
                if let Some(&(_, exit_bb)) = self.loop_stack.last() {
                    self.terminate(Terminator::Jump(exit_bb));
                }
            }
            Stmt::Continue(_) => {
                if let Some(&(cond_bb, _)) = self.loop_stack.last() {
                    self.terminate(Terminator::Jump(cond_bb));
                }
            }
            Stmt::Expr(expr, _) => {
                self.lower_expr(expr)?;
            }
        }
        Ok(())
    }

    fn lower_expr(&mut self, expr: &Expr) -> Result<Operand, IrError> {
        match expr {
            Expr::Literal(lit, _) => Ok(match lit {
                Literal::Integer(i) => Operand::ConstInt(*i),
                Literal::Float(f) => Operand::ConstFloat(*f),
                Literal::Bool(b) => Operand::ConstBool(*b),
                Literal::String(s) => Operand::ConstString(s.clone()),
                Literal::None => Operand::ConstInt(0),
            }),
            Expr::Ident(id) => {
                if let Some(&reg) = self.var_map.get(&id.name) {
                    Ok(Operand::Reg(reg))
                } else if self.enum_unit_variants.contains_key(&id.name) {
                    let dest = self.alloc_reg();
                    self.emit(Instruction::Call(
                        Some(dest),
                        "__make_variant".to_string(),
                        vec![Operand::ConstString(id.name.clone())],
                    ));
                    Ok(Operand::Reg(dest))
                } else {
                    Ok(Operand::ConstString(id.name.clone()))
                }
            }
            Expr::Binary {
                left, op, right, ..
            } => {
                let left_op = self.lower_expr(left)?;
                let right_op = self.lower_expr(right)?;
                let dest = self.alloc_reg();
                let ir_op = map_binary_op(*op);
                self.emit(Instruction::Binary(dest, ir_op, left_op, right_op));
                Ok(Operand::Reg(dest))
            }
            Expr::Unary { op, operand, .. } => {
                let op_val = self.lower_expr(operand)?;
                let dest = self.alloc_reg();
                let ir_op = map_unary_op(*op);
                self.emit(Instruction::Unary(dest, ir_op, op_val));
                Ok(Operand::Reg(dest))
            }
            Expr::Call { callee, args, .. } => {
                let mut arg_ops = Vec::new();
                let callee_name = match &**callee {
                    Expr::Ident(id) => id.name.clone(),
                    Expr::FieldAccess { target, field, .. } => {
                        let target_op = self.lower_expr(target)?;
                        arg_ops.push(target_op);
                        if let (Expr::Ident(tid), Some(en)) = (&**target, &self.current_entity_name)
                        {
                            if tid.name == "self" {
                                format!("{}::{}", en, field.name)
                            } else {
                                field.name.clone()
                            }
                        } else {
                            field.name.clone()
                        }
                    }
                    _ => "indirect_call".to_string(),
                };

                for arg in args {
                    arg_ops.push(self.lower_expr(arg)?);
                }

                let dest = self.alloc_reg();
                self.emit(Instruction::Call(Some(dest), callee_name, arg_ops));
                Ok(Operand::Reg(dest))
            }
            Expr::FieldAccess { target, field, .. } => {
                let target_op = self.lower_expr(target)?;
                let dest = self.alloc_reg();
                self.emit(Instruction::LoadField {
                    dest,
                    target: target_op,
                    field: field.name.clone(),
                });
                Ok(Operand::Reg(dest))
            }
            Expr::Old { expr: inner, .. } => {
                let key = old_expr_key(inner);
                if let Some(&snap_reg) = self.old_snapshots.get(&key) {
                    Ok(Operand::Reg(snap_reg))
                } else {
                    self.lower_expr(inner)
                }
            }
            Expr::Match { target, arms, .. } => {
                let target_op = self.lower_expr(target)?;
                let result_reg = self.alloc_reg();
                self.emit(Instruction::Assign(result_reg, Operand::ConstInt(0)));
                let merge_bb = self.alloc_block();

                for arm in arms {
                    let arm_bb = self.alloc_block();
                    let next_bb = self.alloc_block();

                    match &arm.pattern {
                        Pattern::Wildcard(_) => {
                            self.terminate(Terminator::Jump(arm_bb));
                            self.current_block = arm_bb;
                            let val_op = self.lower_expr(&arm.body)?;
                            self.emit(Instruction::Assign(result_reg, val_op));
                            if !self.is_current_terminated() {
                                self.terminate(Terminator::Jump(merge_bb));
                            }
                            self.current_block = next_bb;
                        }
                        Pattern::Ident(bind_id) => {
                            self.terminate(Terminator::Jump(arm_bb));
                            self.current_block = arm_bb;
                            let bind_reg = self.alloc_reg();
                            self.emit(Instruction::Assign(bind_reg, target_op.clone()));
                            let prev = self.var_map.insert(bind_id.name.clone(), bind_reg);
                            let val_op = self.lower_expr(&arm.body)?;
                            if let Some(p) = prev {
                                self.var_map.insert(bind_id.name.clone(), p);
                            } else {
                                self.var_map.remove(&bind_id.name);
                            }
                            self.emit(Instruction::Assign(result_reg, val_op));
                            if !self.is_current_terminated() {
                                self.terminate(Terminator::Jump(merge_bb));
                            }
                            self.current_block = next_bb;
                        }
                        Pattern::Literal(lit, _) => {
                            let lit_op = match lit {
                                Literal::Integer(i) => Operand::ConstInt(*i),
                                Literal::Float(f) => Operand::ConstFloat(*f),
                                Literal::Bool(b) => Operand::ConstBool(*b),
                                Literal::String(s) => Operand::ConstString(s.clone()),
                                Literal::None => Operand::ConstInt(0),
                            };
                            let cmp_reg = self.alloc_reg();
                            self.emit(Instruction::Binary(
                                cmp_reg,
                                IrBinaryOp::Eq,
                                target_op.clone(),
                                lit_op,
                            ));
                            self.terminate(Terminator::Branch {
                                condition: Operand::Reg(cmp_reg),
                                then_block: arm_bb,
                                else_block: next_bb,
                            });
                            self.current_block = arm_bb;
                            let val_op = self.lower_expr(&arm.body)?;
                            self.emit(Instruction::Assign(result_reg, val_op));
                            if !self.is_current_terminated() {
                                self.terminate(Terminator::Jump(merge_bb));
                            }
                            self.current_block = next_bb;
                        }
                        Pattern::Variant {
                            enum_name,
                            variant_name,
                            payload_pattern,
                            ..
                        } => {
                            let tag = if let Some(en) = enum_name {
                                format!("{}::{}", en.name, variant_name.name)
                            } else {
                                variant_name.name.clone()
                            };
                            let cmp_reg = self.alloc_reg();
                            self.emit(Instruction::Call(
                                Some(cmp_reg),
                                "__match_variant_tag".to_string(),
                                vec![target_op.clone(), Operand::ConstString(tag)],
                            ));
                            self.terminate(Terminator::Branch {
                                condition: Operand::Reg(cmp_reg),
                                then_block: arm_bb,
                                else_block: next_bb,
                            });

                            self.current_block = arm_bb;
                            let mut saved_binding = None;
                            if let Some(Pattern::Ident(bind_id)) = payload_pattern.as_deref() {
                                let payload_reg = self.alloc_reg();
                                self.emit(Instruction::Call(
                                    Some(payload_reg),
                                    "__unwrap_variant_payload".to_string(),
                                    vec![target_op.clone()],
                                ));
                                let prev = self.var_map.insert(bind_id.name.clone(), payload_reg);
                                saved_binding = Some((bind_id.name.clone(), prev));
                            }

                            let val_op = self.lower_expr(&arm.body)?;
                            if let Some((bname, prev)) = saved_binding {
                                if let Some(p) = prev {
                                    self.var_map.insert(bname, p);
                                } else {
                                    self.var_map.remove(&bname);
                                }
                            }
                            self.emit(Instruction::Assign(result_reg, val_op));
                            if !self.is_current_terminated() {
                                self.terminate(Terminator::Jump(merge_bb));
                            }
                            self.current_block = next_bb;
                        }
                    }
                }

                if !self.is_current_terminated() {
                    self.terminate(Terminator::Jump(merge_bb));
                }
                self.current_block = merge_bb;
                Ok(Operand::Reg(result_reg))
            }
            Expr::Block(block) => {
                for stmt in &block.statements {
                    self.lower_stmt(stmt)?;
                }
                Ok(Operand::ConstInt(0))
            }
        }
    }

    fn alloc_reg(&mut self) -> Reg {
        let r = Reg(self.next_reg);
        self.next_reg += 1;
        r
    }

    fn alloc_block(&mut self) -> usize {
        let id = self.blocks.len();
        self.blocks.push(BasicBlock {
            id,
            instructions: Vec::new(),
            terminator: Terminator::Return(None),
        });
        self.block_terminated.push(false);
        id
    }

    fn is_current_terminated(&self) -> bool {
        self.block_terminated
            .get(self.current_block)
            .copied()
            .unwrap_or(true)
    }

    fn emit(&mut self, inst: Instruction) {
        if !self.is_current_terminated() {
            self.blocks[self.current_block].instructions.push(inst);
        }
    }

    fn terminate(&mut self, terminator: Terminator) {
        if !self.is_current_terminated() {
            self.blocks[self.current_block].terminator = terminator;
            self.block_terminated[self.current_block] = true;
        }
    }
}

fn collect_old_exprs(expr: &Expr, out: &mut Vec<Expr>) {
    match expr {
        Expr::Old { expr: inner, .. } => {
            out.push((**inner).clone());
        }
        Expr::Binary { left, right, .. } => {
            collect_old_exprs(left, out);
            collect_old_exprs(right, out);
        }
        Expr::Unary { operand, .. } => {
            collect_old_exprs(operand, out);
        }
        Expr::Call { callee, args, .. } => {
            collect_old_exprs(callee, out);
            for a in args {
                collect_old_exprs(a, out);
            }
        }
        Expr::FieldAccess { target, .. } => {
            collect_old_exprs(target, out);
        }
        _ => {}
    }
}

fn old_expr_key(expr: &Expr) -> String {
    match expr {
        Expr::Ident(id) => id.name.clone(),
        Expr::FieldAccess { target, field, .. } => {
            format!("{}.{}", old_expr_key(target), field.name)
        }
        other => format!("{:?}", other),
    }
}

fn map_type_ref(ty: &TypeRef) -> IrType {
    match ty {
        TypeRef::Primitive(prim, _) => match prim {
            PrimitiveType::Int => IrType::Int,
            PrimitiveType::Float => IrType::Float,
            PrimitiveType::Bool => IrType::Bool,
            PrimitiveType::String => IrType::String,
            PrimitiveType::Bytes => IrType::OpaqueHandle,
            PrimitiveType::Unit => IrType::Unit,
        },
        TypeRef::Named(_) => IrType::OpaqueHandle,
        TypeRef::Generic(..) => IrType::OpaqueHandle,
    }
}

fn map_binary_op(op: BinaryOp) -> IrBinaryOp {
    match op {
        BinaryOp::Add => IrBinaryOp::Add,
        BinaryOp::Sub => IrBinaryOp::Sub,
        BinaryOp::Mul => IrBinaryOp::Mul,
        BinaryOp::Div => IrBinaryOp::Div,
        BinaryOp::Mod => IrBinaryOp::Mod,
        BinaryOp::Eq => IrBinaryOp::Eq,
        BinaryOp::Neq => IrBinaryOp::Neq,
        BinaryOp::Lt => IrBinaryOp::Lt,
        BinaryOp::Lte => IrBinaryOp::Lte,
        BinaryOp::Gt => IrBinaryOp::Gt,
        BinaryOp::Gte => IrBinaryOp::Gte,
        BinaryOp::And => IrBinaryOp::And,
        BinaryOp::Or => IrBinaryOp::Or,
    }
}

fn map_unary_op(op: UnaryOp) -> IrUnaryOp {
    match op {
        UnaryOp::Neg => IrUnaryOp::Neg,
        UnaryOp::Not => IrUnaryOp::Not,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ordyn_parser::Parser;

    #[test]
    fn test_lower_function_with_contracts() {
        let source = r#"
            entity Vault {
                mut balance: Int;

                pub fn deposit(amount: Int) -> Int
                    requires amount > 0
                    ensures self.balance >= old(self.balance)
                {
                    self.balance = self.balance + amount;
                    return self.balance;
                }
            }
        "#;

        let mut parser = Parser::from_source(source).unwrap();
        let program = parser.parse_program().unwrap();

        let mut lowerer = IrLowerer::new();
        let module = lowerer
            .lower_program(&program)
            .expect("IR lowering should succeed");

        assert_eq!(module.entities.len(), 1);
        let entity = &module.entities[0];
        assert_eq!(entity.name, "Vault");
        assert_eq!(entity.methods.len(), 1);

        let method = &entity.methods[0];
        assert_eq!(method.name, "Vault::deposit");

        let has_requires = method.blocks.iter().any(|b| {
            b.instructions.iter().any(|inst| {
                matches!(
                    inst,
                    Instruction::ContractAssert { kind, .. } if kind == "Requires"
                )
            })
        });
        let has_ensures = method.blocks.iter().any(|b| {
            b.instructions.iter().any(|inst| {
                matches!(
                    inst,
                    Instruction::ContractAssert { kind, .. } if kind == "Ensures"
                )
            })
        });
        assert!(has_requires, "IR must emit Requires ContractAssert");
        assert!(
            has_ensures,
            "IR must emit Ensures ContractAssert before Return"
        );
    }

    #[test]
    fn test_lower_if_and_while_emit_branch_cfg() {
        let source = r#"
            fn sum_to(n: Int) -> Int {
                mut i = 0;
                mut acc = 0;
                while i < n {
                    if i == 10 {
                        break;
                    }
                    acc = acc + i;
                    i = i + 1;
                }
                return acc;
            }
        "#;
        let mut parser = Parser::from_source(source).unwrap();
        let program = parser.parse_program().unwrap();
        let mut lowerer = IrLowerer::new();
        let module = lowerer.lower_program(&program).unwrap();
        let func = &module.functions[0];
        assert!(
            func.blocks.len() >= 5,
            "While + If must generate multi-block CFG, got {} blocks",
            func.blocks.len()
        );
        let has_branch = func
            .blocks
            .iter()
            .any(|b| matches!(b.terminator, Terminator::Branch { .. }));
        assert!(has_branch, "CFG must emit Terminator::Branch");
    }
}
