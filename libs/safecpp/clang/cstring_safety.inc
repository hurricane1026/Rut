// C-string termination and off-by-one safety gate (strict whitelist mode):
// - Enforces Rust-CStr-like NUL-termination proofs on unbounded C-string sinks
//   (strlen, strcmp, strchr, strstr, strdup, atoi/strtol, puts, strncat dst,
//   strlcpy/strlcat src, and unbounded %s in printf/snprintf/syslog):
//     * Only accepts string literals, SAFECPP_NUL_TERMINATED annotations (such
//       as c_string_view::c_str() / bounded_cstring_writer::c_str()),
//       std::basic_string::c_str()/data(), const literal-initialized char
//       arrays/pointers, and local buffers proven NUL-terminated on every CFG
//       path (MUST-analysis intersection at joins).
//     * Rejects raw/unannotated const char* parameters, struct fields, external
//       returns, non-NUL views (std::string_view/span/array/vector/raw_view),
//       raw byte-pointer casts (curl CVE-2024-7264), local char arrays populated
//       without guaranteed NUL termination, pointer-alias overwrites, and local
//       buffers mutated through non-const external calls.
// - Rejects unbounded C-string write functions (strcpy, strcat, stpcpy, gets,
//   sprintf, vsprintf) and non-literal format strings.
// - Rejects classic off-by-one bugs:
//     * constant out-of-bounds array indexing (e.g. buf[sizeof(buf)] = '\0')
//     * loop condition `<= N` indexing a constant array of size <= N
//     * pointer bound check `p <= end` against one-past-the-end `buf + N` or
//       `&buf[N]` with dereference (Nginx CVE-2021-23017 pattern)
//     * strncat size omitting `- 1` for the trailing NUL terminator
//     * sizeof(pointer) passed as buffer capacity to snprintf/strncpy/strncat
//     * unchecked `pos += snprintf(...)` truncation/error accumulation.
class CStringSafetyVisitor : public RecursiveASTVisitor<CStringSafetyVisitor> {
    ASTContext& context;
    std::string checkout;
    std::set<std::pair<unsigned, std::string>> reported;
    // Direct operands of `&` / `__builtin_addressof` (e.g. `&buf[N]`), where
    // one-past-the-end element addressing is valid C++.
    std::set<const Expr*> addr_of_subscripts;

    struct FlowState {
        // MUST-set (intersected at CFG joins): local variables proven NUL-terminated.
        std::set<const VarDecl*> proven_nul;
        // MUST-set (intersected at CFG joins): local char[N] arrays whose last
        // byte `arr[N - 1]` is guaranteed '\0' (so constant writes at [0, N-1)
        // preserve NUL termination).
        std::set<const VarDecl*> proven_nul_tail;
        // MUST-set (intersected at CFG joins): local integer variables whose
        // value is provably in [0, INT_MAX] (safe as dynamic `%.*s` precision).
        std::set<const VarDecl*> nonneg_ints;
        // MAY-set (unioned at CFG joins): local pointer -> local char arrays it may alias.
        std::map<const VarDecl*, std::set<const VarDecl*>> ptr_aliases;
        // MAY-set (unioned at CFG joins): local non-const pointer-to-pointer / void* ->
        // local pointer or integer variables whose addresses it may hold.
        std::map<const VarDecl*, std::set<const VarDecl*>> ptr_ptr_aliases;
    };

    bool in_scope(SourceLocation loc) const {
        const auto& source = context.getSourceManager();
        loc = source.getExpansionLoc(loc);
        if (loc.isInvalid() || source.isInSystemHeader(loc)) return false;
        const auto file = source.getFileEntryRefForID(source.getFileID(loc));
        if (!file) return false;
        const llvm::StringRef name = file->getName();
        const llvm::StringRef real = file->getFileEntry().tryGetRealPathName();
        // Narrow TCB for reviewed safecpp C-string & trap primitives.
        if (name.ends_with("/safecpp/cstring_view.h") ||
            real.ends_with("/safecpp/cstring_view.h") ||
            name.ends_with("/safecpp/trap.h") || real.ends_with("/safecpp/trap.h"))
            return false;
        if (checkout.empty()) return true;
        auto runtime = [&](llvm::StringRef path) {
            return path.consume_front(checkout) && path.consume_front("/") &&
                   (path.starts_with("src/runtime/") || path.starts_with("include/rut/runtime/"));
        };
        return runtime(name) || runtime(real);
    }

    void report(SourceRange range, const std::string& reason) {
        const auto& sm = context.getSourceManager();
        const SourceLocation loc = sm.getExpansionLoc(range.getBegin());
        if (!in_scope(loc)) return;
        if (!reported.emplace(loc.getRawEncoding(), reason).second) return;
        warnings.report(context, loc, ("[cstring] " + reason).c_str(), sm.getExpansionRange(range));
    }

    static bool has_annot(const Decl* decl, llvm::StringRef key) {
        if (!decl) return false;
        for (const auto* attr : decl->specific_attrs<AnnotateAttr>()) {
            if (attr->getAnnotation() == key) return true;
        }
        return false;
    }

    static bool decl_has_annot_any_redecl(const Decl* decl, llvm::StringRef key) {
        if (!decl) return false;
        for (const auto* r : decl->redecls()) {
            if (has_annot(r, key)) return true;
        }
        return false;
    }

    static bool is_non_char_byte_type(QualType type) {
        type = type.getCanonicalType().getUnqualifiedType();
        if (const auto* bt = type->getAs<BuiltinType>()) {
            return bt->getKind() == BuiltinType::UChar || bt->getKind() == BuiltinType::SChar;
        }
        if (const auto* ed = type->getAs<EnumType>()) {
            const auto* decl = ed->getDecl();
            return decl && decl->isInStdNamespace() && decl->getIdentifier() &&
                   decl->getName() == "byte";
        }
        return false;
    }

    static bool is_plain_char_type(QualType type) {
        type = type.getCanonicalType().getUnqualifiedType();
        if (const auto* bt = type->getAs<BuiltinType>()) {
            return bt->getKind() == BuiltinType::Char_S || bt->getKind() == BuiltinType::Char_U;
        }
        return false;
    }

    static bool is_char_array_var(const VarDecl* var, uint64_t& size_out) {
        if (!var) return false;
        const QualType t = var->getType().getCanonicalType();
        const auto* cat = dyn_cast<ConstantArrayType>(t.getTypePtr());
        if (!cat || cat->isDependentType() || !is_plain_char_type(cat->getElementType()))
            return false;
        if (cat->getSize().getActiveBits() > 64) return false;
        size_out = cat->getSize().getZExtValue();
        return true;
    }

    bool eval_u64(const Expr* expr, uint64_t& out) const {
        if (!expr || expr->isValueDependent() || expr->isTypeDependent()) return false;
        Expr::EvalResult res;
        if (!expr->EvaluateAsInt(res, context, Expr::SE_NoSideEffects) || res.HasSideEffects ||
            !res.Val.isInt())
            return false;
        const llvm::APSInt& v = res.Val.getInt();
        if (v.isNegative() || v.getActiveBits() > 64) return false;
        out = v.getZExtValue();
        return true;
    }

    bool eval_i64(const Expr* expr, int64_t& out) const {
        if (!expr || expr->isValueDependent() || expr->isTypeDependent()) return false;
        Expr::EvalResult res;
        if (!expr->EvaluateAsInt(res, context, Expr::SE_NoSideEffects) || res.HasSideEffects ||
            !res.Val.isInt())
            return false;
        const llvm::APSInt& v = res.Val.getInt();
        if (v.isNegative()) {
            if (!v.isSignedIntN(64)) return false;
            out = v.getSExtValue();
            return true;
        }
        if (v.getActiveBits() > 63) return false;
        out = static_cast<int64_t>(v.getZExtValue());
        return true;
    }

    static const Expr* addr_of_operand(const Expr* expr) {
        if (!expr) return nullptr;
        expr = expr->IgnoreParens();
        if (const auto* op = dyn_cast<UnaryOperator>(expr); op && op->getOpcode() == UO_AddrOf)
            return op->getSubExpr();
        if (const auto* call = dyn_cast<CallExpr>(expr);
            call && call->getBuiltinCallee() == Builtin::BI__builtin_addressof &&
            call->getNumArgs() == 1)
            return call->getArg(0);
        return nullptr;
    }

    static bool is_zero_char_expr(const Expr* expr) {
        if (!expr) return false;
        expr = expr->IgnoreParenImpCasts();
        if (const auto* cl = dyn_cast<CharacterLiteral>(expr)) return cl->getValue() == 0;
        if (const auto* il = dyn_cast<IntegerLiteral>(expr)) return il->getValue() == 0;
        return false;
    }

    // Check whether a char[cap] initializer guarantees NUL termination (and
    // whether `tail_nul` holds, i.e., `arr[cap - 1] == '\0'`).
    static bool char_array_init_is_nul_terminated(const Expr* init, uint64_t cap, bool& tail_nul) {
        tail_nul = false;
        if (!init || cap == 0) return false;
        init = init->IgnoreParenImpCasts();
        if (const auto* lit = dyn_cast<StringLiteral>(init)) {
            if (lit->getLength() < cap) {
                tail_nul = true;
                return true;
            }
            return false;
        }
        if (const auto* il = dyn_cast<InitListExpr>(init)) {
            const InitListExpr* sem = il->isSemanticForm() ? il : il->getSemanticForm();
            const InitListExpr* target = sem ? sem : il;
            const unsigned n = target->getNumInits();
            if (n == 0) {
                tail_nul = true;
                return true;
            }
            if (n == 1) {
                if (const auto* lit =
                        dyn_cast<StringLiteral>(target->getInit(0)->IgnoreParenImpCasts())) {
                    if (lit->getLength() < cap) {
                        tail_nul = true;
                        return true;
                    }
                    return false;
                }
            }
            // C++ zero-fills unspecified trailing elements of an aggregate array.
            if (n < cap) {
                tail_nul = true;
                return true;
            }
            if (n == cap && is_zero_char_expr(target->getInit(n - 1))) {
                tail_nul = true;
                return true;
            }
            for (unsigned i = 0; i < n; ++i) {
                if (is_zero_char_expr(target->getInit(i))) return true;
            }
        }
        return false;
    }

    // Strip parentheses, implicit casts, and explicit void*/char* casts to see
    // whether an expression originates from unsigned/signed byte or std::byte storage.
    static const Expr* unwrap_byte_casts(const Expr* expr, bool& crossed_non_char_byte) {
        crossed_non_char_byte = false;
        while (expr) {
            expr = expr->IgnoreParens();
            if (const auto* cleanups = dyn_cast<ExprWithCleanups>(expr)) {
                expr = cleanups->getSubExpr();
                continue;
            }
            if (const auto* imp = dyn_cast<ImplicitCastExpr>(expr)) {
                const auto kind = imp->getCastKind();
                if (kind == CK_BitCast || kind == CK_NoOp || kind == CK_LValueToRValue ||
                    kind == CK_ArrayToPointerDecay) {
                    expr = imp->getSubExpr();
                    continue;
                }
            }
            if (const auto* exp = dyn_cast<ExplicitCastExpr>(expr)) {
                const QualType dst = exp->getType().getCanonicalType();
                if (dst->isPointerType()) {
                    const QualType pt = dst->getPointeeType().getCanonicalType().getUnqualifiedType();
                    if (is_plain_char_type(pt) || pt->isVoidType() || is_non_char_byte_type(pt)) {
                        const Expr* sub = exp->getSubExpr()->IgnoreParenImpCasts();
                        const QualType st = sub->getType().getCanonicalType();
                        QualType spt;
                        if (st->isPointerType())
                            spt = st->getPointeeType();
                        else if (st->isArrayType())
                            spt = st->getAsArrayTypeUnsafe()->getElementType();
                        if (!spt.isNull() && is_non_char_byte_type(spt))
                            crossed_non_char_byte = true;
                        expr = exp->getSubExpr();
                        continue;
                    }
                }
            }
            break;
        }
        return expr;
    }

    static bool is_non_nul_container_data_call(const Expr* expr, std::string& desc) {
        expr = expr->IgnoreParenImpCasts();
        if (const auto* mem = dyn_cast<MemberExpr>(expr)) {
            if (const auto* fd = dyn_cast<FieldDecl>(mem->getMemberDecl());
                fd && fd->getIdentifier() && fd->getName() == "data") {
                if (const auto* rd = dyn_cast<CXXRecordDecl>(fd->getParent());
                    rd && rd->getIdentifier() &&
                    (rd->getName() == "Str" || rd->getName() == "rut_crypto_span_v1")) {
                    desc = rd->getName().str() + "::data";
                    return true;
                }
            }
        }
        const auto* mcall = dyn_cast<CXXMemberCallExpr>(expr);
        if (!mcall) return false;
        const auto* md = mcall->getMethodDecl();
        if (!md || !md->getIdentifier() || md->getName() != "data") return false;
        const auto* rd = md->getParent();
        if (!rd || !rd->getIdentifier()) return false;
        const llvm::StringRef rname = rd->getName();
        if (rd->isInStdNamespace() &&
            (rname == "basic_string_view" || rname == "span" || rname == "array" ||
             rname == "vector")) {
            desc = "std::" + rname.str() + "::data()";
            return true;
        }
        if (rname == "raw_view") {
            desc = "safecpp::raw_view::data()";
            return true;
        }
        return false;
    }

    static const VarDecl* direct_local_var(const Expr* expr, const FunctionDecl* fn) {
        if (!expr) return nullptr;
        expr = expr->IgnoreParenImpCasts();
        if (const auto* bin = dyn_cast<BinaryOperator>(expr);
            bin && (bin->getOpcode() == BO_Add || bin->getOpcode() == BO_Sub)) {
            const Expr* lhs = bin->getLHS()->IgnoreParenImpCasts();
            if (lhs->getType()->isPointerType() || lhs->getType()->isArrayType())
                return direct_local_var(lhs, fn);
            const Expr* rhs = bin->getRHS()->IgnoreParenImpCasts();
            if (rhs->getType()->isPointerType() || rhs->getType()->isArrayType())
                return direct_local_var(rhs, fn);
            return nullptr;
        }
        if (const Expr* addr = addr_of_operand(expr)) {
            const Expr* sub = addr->IgnoreParens();
            if (const auto* arr = dyn_cast<ArraySubscriptExpr>(sub))
                return direct_local_var(arr->getBase(), fn);
            return direct_local_var(sub, fn);
        }
        if (const auto* ref = dyn_cast<DeclRefExpr>(expr)) {
            if (const auto* v = dyn_cast<VarDecl>(ref->getDecl());
                v && (!fn || v->getDeclContext() == fn))
                return v;
        }
        return nullptr;
    }

    static const VarDecl* direct_unadjusted_local_var(const Expr* expr, const FunctionDecl* fn) {
        while (expr) {
            expr = expr->IgnoreParenImpCasts();
            if (const auto* cleanups = dyn_cast<ExprWithCleanups>(expr)) {
                expr = cleanups->getSubExpr();
                continue;
            }
            break;
        }
        if (const auto* ref = dyn_cast<DeclRefExpr>(expr)) {
            if (const auto* v = dyn_cast<VarDecl>(ref->getDecl());
                v && (!fn || v->getDeclContext() == fn))
                return v;
        }
        return nullptr;
    }

    static bool is_lambda_type(QualType t) {
        if (t.isNull()) return false;
        t = t.getCanonicalType().getNonReferenceType();
        if (t->isPointerType()) t = t->getPointeeType().getCanonicalType();
        const auto* rd = t->getAsCXXRecordDecl();
        return rd && rd->isLambda();
    }

    static const Expr* unwrap_closure_expr(const Expr* expr) {
        while (expr) {
            expr = expr->IgnoreParenImpCasts();
            if (const auto* cleanups = dyn_cast<ExprWithCleanups>(expr)) {
                expr = cleanups->getSubExpr();
                continue;
            }
            if (const auto* mte = dyn_cast<MaterializeTemporaryExpr>(expr)) {
                expr = mte->getSubExpr();
                continue;
            }
            if (const auto* ctor = dyn_cast<CXXConstructExpr>(expr);
                ctor && ctor->getNumArgs() == 1 && is_lambda_type(ctor->getType())) {
                expr = ctor->getArg(0);
                continue;
            }
            break;
        }
        return expr;
    }

    void collect_lambda_mutable_captures(const LambdaExpr* lambda, const FlowState& state,
                                         const FunctionDecl* fn,
                                         std::set<const VarDecl*>& arrays_out,
                                         std::set<const VarDecl*>& slots_out) const {
        if (!lambda) return;
        auto init_it = lambda->capture_init_begin();
        for (const LambdaCapture& cap : lambda->captures()) {
            const Expr* init = (init_it != lambda->capture_init_end()) ? *init_it++ : nullptr;
            if (!cap.capturesVariable()) continue;
            const auto* cv = dyn_cast_or_null<VarDecl>(cap.getCapturedVar());
            if (!cv) continue;
            if (cv->isInitCapture() && init) {
                if (cap.getCaptureKind() == LCK_ByRef) {
                    if (!cv->getType().getNonReferenceType().isConstQualified()) {
                        collect_ref_array_aliases(init, state, fn, arrays_out);
                        collect_mutable_ref_targets(init, state, fn, slots_out);
                        collect_aliased_local_ptrs_or_ints(init, state, fn, slots_out);
                    }
                } else if (is_non_const_pointee_ptr(cv->getType())) {
                    collect_aliased_char_arrays(init, state, fn, arrays_out);
                    collect_aliased_local_ptrs_or_ints(init, state, fn, slots_out);
                } else if (is_lambda_type(cv->getType())) {
                    collect_closure_captures(init, state, fn, arrays_out, slots_out);
                }
                continue;
            }
            if (!(!fn || cv->getDeclContext() == fn) || !cv->hasLocalStorage()) continue;
            if (cap.getCaptureKind() == LCK_ByRef) {
                const QualType nt = cv->getType().getNonReferenceType();
                const bool mutable_pointee_ptr = is_non_const_pointee_ptr(nt);
                if (nt.isConstQualified() && !is_lambda_type(nt) && !mutable_pointee_ptr) continue;
                uint64_t cap_sz = 0;
                if (is_char_array_var(cv, cap_sz)) arrays_out.insert(cv);
                if (auto it = state.ptr_aliases.find(cv); it != state.ptr_aliases.end())
                    arrays_out.insert(it->second.begin(), it->second.end());
                if (!nt.isConstQualified() && (nt->isPointerType() || nt->isIntegerType()))
                    slots_out.insert(cv);
                if (auto it = state.ptr_ptr_aliases.find(cv); it != state.ptr_ptr_aliases.end())
                    slots_out.insert(it->second.begin(), it->second.end());
            } else if (is_non_const_pointee_ptr(cv->getType())) {
                if (auto it = state.ptr_aliases.find(cv); it != state.ptr_aliases.end())
                    arrays_out.insert(it->second.begin(), it->second.end());
                if (auto it = state.ptr_ptr_aliases.find(cv); it != state.ptr_ptr_aliases.end())
                    slots_out.insert(it->second.begin(), it->second.end());
            } else if (is_lambda_type(cv->getType())) {
                if (auto it = state.ptr_aliases.find(cv); it != state.ptr_aliases.end())
                    arrays_out.insert(it->second.begin(), it->second.end());
                if (auto it = state.ptr_ptr_aliases.find(cv); it != state.ptr_ptr_aliases.end())
                    slots_out.insert(it->second.begin(), it->second.end());
            }
        }
    }

    void collect_closure_captures(const Expr* expr, const FlowState& state,
                                  const FunctionDecl* fn,
                                  std::set<const VarDecl*>& arrays_out,
                                  std::set<const VarDecl*>& slots_out) const {
        const Expr* inner = unwrap_closure_expr(expr);
        if (!inner) return;
        if (const auto* lambda = dyn_cast<LambdaExpr>(inner)) {
            collect_lambda_mutable_captures(lambda, state, fn, arrays_out, slots_out);
            return;
        }
        if (const auto* ref = dyn_cast<DeclRefExpr>(inner)) {
            if (const auto* v = dyn_cast<VarDecl>(ref->getDecl());
                v && is_lambda_type(v->getType())) {
                if (auto it = state.ptr_aliases.find(v); it != state.ptr_aliases.end())
                    arrays_out.insert(it->second.begin(), it->second.end());
                if (auto it = state.ptr_ptr_aliases.find(v); it != state.ptr_ptr_aliases.end())
                    slots_out.insert(it->second.begin(), it->second.end());
            }
        }
    }

    static void collect_slot_backing_arrays(const std::set<const VarDecl*>& slots,
                                            const FlowState& state,
                                            std::set<const VarDecl*>& arrays_out) {
        std::vector<const VarDecl*> stack(slots.begin(), slots.end());
        std::set<const VarDecl*> seen(slots.begin(), slots.end());
        while (!stack.empty()) {
            const VarDecl* slot = stack.back();
            stack.pop_back();
            if (is_non_const_pointee_ptr(slot->getType().getNonReferenceType())) {
                if (auto it = state.ptr_aliases.find(slot); it != state.ptr_aliases.end())
                    arrays_out.insert(it->second.begin(), it->second.end());
            }
            if (auto pit = state.ptr_ptr_aliases.find(slot); pit != state.ptr_ptr_aliases.end()) {
                for (const VarDecl* inner_slot : pit->second) {
                    if (seen.insert(inner_slot).second) stack.push_back(inner_slot);
                }
            }
        }
    }

    void invalidate_closure_arg(const Expr* expr, FlowState& state,
                                const FunctionDecl* fn) const {
        if (!expr) return;
        const Expr* inner = unwrap_closure_expr(expr);
        if (!inner) return;
        if (!isa<LambdaExpr>(inner) && !is_lambda_type(expr->getType())) return;
        std::set<const VarDecl*> cap_arrays;
        std::set<const VarDecl*> cap_slots;
        collect_closure_captures(inner, state, fn, cap_arrays, cap_slots);
        // Resolve current backing arrays of captured pointer slots (including
        // through captured pointer-to-pointer / pointer-reference slots) before
        // clearing those slots' aliases.
        collect_slot_backing_arrays(cap_slots, state, cap_arrays);
        invalidate_arrays(state, cap_arrays);
        invalidate_local_vars(state, cap_slots);
    }

    // Collect local char arrays that `expr` may point into (directly, via
    // conditionals/pointer arithmetic/C-string return aliases, or via a local pointer).
    void collect_aliased_char_arrays(const Expr* expr, const FlowState& state,
                                     const FunctionDecl* fn,
                                     std::set<const VarDecl*>& out,
                                     unsigned depth = 0) const {
        if (!expr || depth > 16) return;
        bool crossed = false;
        const Expr* inner = unwrap_byte_casts(expr, crossed);
        if (!inner) return;
        if (const auto* mte = dyn_cast<MaterializeTemporaryExpr>(inner)) {
            collect_aliased_char_arrays(mte->getSubExpr(), state, fn, out, depth + 1);
            return;
        }
        if (const auto* lambda = dyn_cast<LambdaExpr>(inner)) {
            std::set<const VarDecl*> ignored_slots;
            collect_lambda_mutable_captures(lambda, state, fn, out, ignored_slots);
            return;
        }
        if (const auto* call = dyn_cast<CallExpr>(inner)) {
            if (const FunctionDecl* callee = call->getDirectCallee();
                callee && !isa<CXXMethodDecl>(callee) && callee->getIdentifier() &&
                call->getNumArgs() >= 1) {
                const llvm::StringRef cname = callee->getName();
                if (cname == "strchr" || cname == "__builtin_strchr" || cname == "strrchr" ||
                    cname == "__builtin_strrchr" || cname == "strstr" ||
                    cname == "__builtin_strstr" || cname == "strcasestr" || cname == "strpbrk" ||
                    cname == "__builtin_strpbrk" || cname == "strchrnul" || cname == "memchr" ||
                    cname == "__builtin_memchr" || cname == "memrchr" || cname == "rawmemchr" ||
                    cname == "memcpy" || cname == "__builtin_memcpy" ||
                    cname == "__builtin___memcpy_chk" || cname == "memmove" ||
                    cname == "__builtin_memmove" || cname == "__builtin___memmove_chk" ||
                    cname == "memset" || cname == "__builtin_memset" ||
                    cname == "__builtin___memset_chk" || cname == "strncpy" ||
                    cname == "__builtin_strncpy" || cname == "__builtin___strncpy_chk" ||
                    cname == "strncat" || cname == "__builtin_strncat" ||
                    cname == "__builtin___strncat_chk" || cname == "stpncpy" ||
                    cname == "__builtin_stpncpy" || cname == "__builtin___stpncpy_chk") {
                    collect_aliased_char_arrays(call->getArg(0), state, fn, out, depth + 1);
                }
            }
            return;
        }
        if (const auto* cond = dyn_cast<ConditionalOperator>(inner)) {
            collect_aliased_char_arrays(cond->getTrueExpr(), state, fn, out, depth + 1);
            collect_aliased_char_arrays(cond->getFalseExpr(), state, fn, out, depth + 1);
            return;
        }
        if (const auto* bin = dyn_cast<BinaryOperator>(inner)) {
            if (bin->getOpcode() == BO_Comma) {
                collect_aliased_char_arrays(bin->getRHS(), state, fn, out, depth + 1);
                return;
            }
            if (bin->getOpcode() == BO_Add || bin->getOpcode() == BO_Sub) {
                const Expr* lhs = bin->getLHS()->IgnoreParenImpCasts();
                const Expr* rhs = bin->getRHS()->IgnoreParenImpCasts();
                if (lhs->getType()->isPointerType() || lhs->getType()->isArrayType())
                    collect_aliased_char_arrays(lhs, state, fn, out, depth + 1);
                if (rhs->getType()->isPointerType() || rhs->getType()->isArrayType())
                    collect_aliased_char_arrays(rhs, state, fn, out, depth + 1);
                return;
            }
        }
        if (const Expr* addr = addr_of_operand(inner)) {
            const Expr* sub = addr->IgnoreParens();
            if (const auto* arr = dyn_cast<ArraySubscriptExpr>(sub))
                collect_aliased_char_arrays(arr->getBase(), state, fn, out, depth + 1);
            else
                collect_aliased_char_arrays(sub, state, fn, out, depth + 1);
            return;
        }
        if (const auto* uo = dyn_cast<UnaryOperator>(inner); uo && uo->getOpcode() == UO_Deref) {
            std::set<const VarDecl*> slots;
            collect_aliased_local_ptrs_or_ints(uo->getSubExpr(), state, fn, slots, depth + 1);
            for (const VarDecl* slot : slots) {
                auto it = state.ptr_aliases.find(slot);
                if (it != state.ptr_aliases.end())
                    out.insert(it->second.begin(), it->second.end());
            }
            return;
        }
        if (const auto* sub = dyn_cast<ArraySubscriptExpr>(inner)) {
            std::set<const VarDecl*> slots;
            collect_aliased_local_ptrs_or_ints(sub->getBase(), state, fn, slots, depth + 1);
            for (const VarDecl* slot : slots) {
                auto it = state.ptr_aliases.find(slot);
                if (it != state.ptr_aliases.end())
                    out.insert(it->second.begin(), it->second.end());
            }
            return;
        }
        if (const auto* ref = dyn_cast<DeclRefExpr>(inner)) {
            if (const auto* v = dyn_cast<VarDecl>(ref->getDecl());
                v && (!fn || v->getDeclContext() == fn)) {
                uint64_t cap = 0;
                if (is_char_array_var(v, cap)) {
                    out.insert(v);
                    return;
                }
                if (v->getType()->isReferenceType()) {
                    if (auto pit = state.ptr_ptr_aliases.find(v);
                        pit != state.ptr_ptr_aliases.end()) {
                        for (const VarDecl* slot : pit->second) {
                            auto ait = state.ptr_aliases.find(slot);
                            if (ait != state.ptr_aliases.end())
                                out.insert(ait->second.begin(), ait->second.end());
                        }
                    }
                }
                auto it = state.ptr_aliases.find(v);
                if (it != state.ptr_aliases.end()) {
                    out.insert(it->second.begin(), it->second.end());
                }
            }
        }
    }

    // Collect local pointer or integer variables whose addresses `expr` may hold
    // (directly via `&v` / `__builtin_addressof(v)`, through conditionals/pointer
    // arithmetic, or through a tracked pointer-to-pointer).
    void collect_aliased_local_ptrs_or_ints(const Expr* expr, const FlowState& state,
                                            const FunctionDecl* fn,
                                            std::set<const VarDecl*>& out,
                                            unsigned depth = 0) const {
        if (!expr || depth > 16) return;
        bool crossed = false;
        const Expr* inner = unwrap_byte_casts(expr, crossed);
        if (!inner) return;
        if (const auto* mte = dyn_cast<MaterializeTemporaryExpr>(inner)) {
            collect_aliased_local_ptrs_or_ints(mte->getSubExpr(), state, fn, out, depth + 1);
            return;
        }
        if (const auto* lambda = dyn_cast<LambdaExpr>(inner)) {
            std::set<const VarDecl*> ignored_arrays;
            collect_lambda_mutable_captures(lambda, state, fn, ignored_arrays, out);
            return;
        }
        if (const auto* cond = dyn_cast<ConditionalOperator>(inner)) {
            collect_aliased_local_ptrs_or_ints(cond->getTrueExpr(), state, fn, out, depth + 1);
            collect_aliased_local_ptrs_or_ints(cond->getFalseExpr(), state, fn, out, depth + 1);
            return;
        }
        if (const auto* bin = dyn_cast<BinaryOperator>(inner)) {
            if (bin->getOpcode() == BO_Comma) {
                collect_aliased_local_ptrs_or_ints(bin->getRHS(), state, fn, out, depth + 1);
                return;
            }
            if (bin->getOpcode() == BO_Add || bin->getOpcode() == BO_Sub) {
                const Expr* lhs = bin->getLHS()->IgnoreParenImpCasts();
                const Expr* rhs = bin->getRHS()->IgnoreParenImpCasts();
                if (lhs->getType()->isPointerType() || lhs->getType()->isArrayType())
                    collect_aliased_local_ptrs_or_ints(lhs, state, fn, out, depth + 1);
                if (rhs->getType()->isPointerType() || rhs->getType()->isArrayType())
                    collect_aliased_local_ptrs_or_ints(rhs, state, fn, out, depth + 1);
                return;
            }
        }
        if (const Expr* addr = addr_of_operand(inner)) {
            if (const auto* ref = dyn_cast<DeclRefExpr>(addr->IgnoreParenImpCasts())) {
                if (const auto* v = dyn_cast<VarDecl>(ref->getDecl());
                    v && (!fn || v->getDeclContext() == fn) && v->hasLocalStorage()) {
                    if (v->getType()->isPointerType() || v->getType()->isIntegerType()) {
                        out.insert(v);
                    } else if (v->getType()->isReferenceType()) {
                        auto it = state.ptr_ptr_aliases.find(v);
                        if (it != state.ptr_ptr_aliases.end())
                            out.insert(it->second.begin(), it->second.end());
                    }
                }
            }
            return;
        }
        if (const auto* ref = dyn_cast<DeclRefExpr>(inner)) {
            if (const auto* v = dyn_cast<VarDecl>(ref->getDecl())) {
                // A reference evaluates to its referent, not its address; `&ref`
                // is handled by addr_of_operand() and ref params by
                // collect_mutable_ref_targets(). For pointer-to-pointer refs
                // (e.g. `char**&`), forward the referent's tracked pointee slots.
                if (v->getType()->isReferenceType()) {
                    if (auto pit = state.ptr_ptr_aliases.find(v);
                        pit != state.ptr_ptr_aliases.end()) {
                        for (const VarDecl* slot : pit->second) {
                            auto sit = state.ptr_ptr_aliases.find(slot);
                            if (sit != state.ptr_ptr_aliases.end())
                                out.insert(sit->second.begin(), sit->second.end());
                        }
                    }
                    return;
                }
                auto it = state.ptr_ptr_aliases.find(v);
                if (it != state.ptr_ptr_aliases.end()) {
                    out.insert(it->second.begin(), it->second.end());
                }
            }
        }
    }

    void collect_ref_array_aliases(const Expr* expr, const FlowState& state,
                                   const FunctionDecl* fn, std::set<const VarDecl*>& out,
                                   unsigned depth = 0) const {
        if (!expr || depth > 16) return;
        expr = expr->IgnoreParenImpCasts();
        if (const auto* cleanups = dyn_cast<ExprWithCleanups>(expr)) {
            collect_ref_array_aliases(cleanups->getSubExpr(), state, fn, out, depth + 1);
            return;
        }
        if (const auto* cond = dyn_cast<ConditionalOperator>(expr)) {
            collect_ref_array_aliases(cond->getTrueExpr(), state, fn, out, depth + 1);
            collect_ref_array_aliases(cond->getFalseExpr(), state, fn, out, depth + 1);
            return;
        }
        if (const auto* bin = dyn_cast<BinaryOperator>(expr);
            bin && bin->getOpcode() == BO_Comma) {
            collect_ref_array_aliases(bin->getRHS(), state, fn, out, depth + 1);
            return;
        }
        if (const auto* sub = dyn_cast<ArraySubscriptExpr>(expr)) {
            collect_aliased_char_arrays(sub->getBase(), state, fn, out, depth + 1);
            return;
        }
        if (const auto* deref = dyn_cast<UnaryOperator>(expr);
            deref && deref->getOpcode() == UO_Deref) {
            collect_aliased_char_arrays(deref->getSubExpr(), state, fn, out, depth + 1);
            return;
        }
        collect_aliased_char_arrays(expr, state, fn, out, depth + 1);
    }

    void collect_mutable_ref_targets(const Expr* expr, const FlowState& state,
                                     const FunctionDecl* fn,
                                     std::set<const VarDecl*>& out,
                                     unsigned depth = 0) const {
        if (!expr || depth > 16) return;
        expr = expr->IgnoreParenImpCasts();
        if (const auto* cleanups = dyn_cast<ExprWithCleanups>(expr)) {
            collect_mutable_ref_targets(cleanups->getSubExpr(), state, fn, out, depth + 1);
            return;
        }
        if (const auto* cond = dyn_cast<ConditionalOperator>(expr)) {
            collect_mutable_ref_targets(cond->getTrueExpr(), state, fn, out, depth + 1);
            collect_mutable_ref_targets(cond->getFalseExpr(), state, fn, out, depth + 1);
            return;
        }
        if (const auto* bin = dyn_cast<BinaryOperator>(expr);
            bin && bin->getOpcode() == BO_Comma) {
            collect_mutable_ref_targets(bin->getRHS(), state, fn, out, depth + 1);
            return;
        }
        if (const auto* ref = dyn_cast<DeclRefExpr>(expr)) {
            if (const auto* v = dyn_cast<VarDecl>(ref->getDecl());
                v && (!fn || v->getDeclContext() == fn) && v->hasLocalStorage()) {
                if (v->getType()->isPointerType() || v->getType()->isIntegerType())
                    out.insert(v);
                auto it = state.ptr_ptr_aliases.find(v);
                if (it != state.ptr_ptr_aliases.end())
                    out.insert(it->second.begin(), it->second.end());
            }
        }
    }

    static bool is_non_const_pointee_ptr(QualType t) {
        t = t.getCanonicalType();
        return t->isPointerType() && !t->getPointeeType().isConstQualified();
    }

    static void invalidate_local_vars(FlowState& state, const std::set<const VarDecl*>& vars) {
        for (const VarDecl* v : vars) {
            state.proven_nul.erase(v);
            state.ptr_aliases.erase(v);
            state.nonneg_ints.erase(v);
        }
    }

    void invalidate_mutable_arg(const Expr* arg, bool is_ref, FlowState& state,
                                const FunctionDecl* fn) const {
        if (!arg) return;
        std::set<const VarDecl*> touched_arrays;
        collect_aliased_char_arrays(arg, state, fn, touched_arrays);

        std::set<const VarDecl*> touched_vars;
        if (is_ref) {
            collect_mutable_ref_targets(arg, state, fn, touched_vars);
        } else {
            collect_aliased_local_ptrs_or_ints(arg, state, fn, touched_vars);
        }
        collect_slot_backing_arrays(touched_vars, state, touched_arrays);
        invalidate_arrays(state, touched_arrays);
        invalidate_local_vars(state, touched_vars);
    }

    // Invalidate a set of local char arrays AND any local pointers that may alias them.
    static void invalidate_arrays(FlowState& state, const std::set<const VarDecl*>& arrays) {
        if (arrays.empty()) return;
        for (const VarDecl* arr : arrays) {
            state.proven_nul.erase(arr);
            state.proven_nul_tail.erase(arr);
        }
        for (const auto& [ptr, targets] : state.ptr_aliases) {
            for (const VarDecl* arr : arrays) {
                if (targets.count(arr) != 0) {
                    state.proven_nul.erase(ptr);
                    break;
                }
            }
        }
    }

    // Whitelist check: returns true iff `expr` is proven NUL-terminated.
    bool expr_is_proven_nul(const Expr* expr, const FlowState& state, const FunctionDecl* fn,
                            unsigned depth = 0) const {
        if (!expr || depth > 16) return false;
        const Expr* stripped = expr->IgnoreParenImpCasts();

        if (const auto* cleanups = dyn_cast<ExprWithCleanups>(stripped))
            return expr_is_proven_nul(cleanups->getSubExpr(), state, fn, depth + 1);
        if (const auto* cond = dyn_cast<ConditionalOperator>(stripped)) {
            return expr_is_proven_nul(cond->getTrueExpr(), state, fn, depth + 1) &&
                   expr_is_proven_nul(cond->getFalseExpr(), state, fn, depth + 1);
        }
        if (const auto* bin = dyn_cast<BinaryOperator>(stripped);
            bin && bin->getOpcode() == BO_Comma) {
            return expr_is_proven_nul(bin->getRHS(), state, fn, depth + 1);
        }
        // `buf + 0` or `&buf[0]` preserves NUL termination of `buf`; positive
        // offsets could skip past '\0' unless `buf` has a guaranteed tail NUL.
        if (const auto* bin = dyn_cast<BinaryOperator>(stripped);
            bin && bin->getOpcode() == BO_Add) {
            uint64_t off = 0;
            const Expr* base = nullptr;
            if (eval_u64(bin->getRHS(), off))
                base = bin->getLHS();
            else if (eval_u64(bin->getLHS(), off))
                base = bin->getRHS();
            if (base) {
                if (off == 0) return expr_is_proven_nul(base, state, fn, depth + 1);
                if (const VarDecl* v = direct_unadjusted_local_var(base, fn);
                    v && state.proven_nul_tail.count(v) != 0) {
                    uint64_t cap = 0;
                    if (is_char_array_var(v, cap) && off < cap) return true;
                }
            }
            return false;
        }
        if (const Expr* addr = addr_of_operand(stripped)) {
            if (const auto* sub = dyn_cast<ArraySubscriptExpr>(addr->IgnoreParens())) {
                uint64_t idx = 0;
                if (eval_u64(sub->getIdx(), idx)) {
                    if (idx == 0) return expr_is_proven_nul(sub->getBase(), state, fn, depth + 1);
                    if (const VarDecl* v = direct_unadjusted_local_var(sub->getBase(), fn);
                        v && state.proven_nul_tail.count(v) != 0) {
                        uint64_t cap = 0;
                        if (is_char_array_var(v, cap) && idx < cap) return true;
                    }
                }
            }
            return false;
        }

        // 1. String literal is always NUL-terminated.
        if (isa<StringLiteral>(stripped)) return true;

        // 2. Variable / parameter reference.
        if (const auto* ref = dyn_cast<DeclRefExpr>(stripped)) {
            const ValueDecl* decl = ref->getDecl();
            if (decl_has_annot_any_redecl(decl, "safecpp.non_nul_bytes")) return false;
            if (decl_has_annot_any_redecl(decl, "safecpp.nul_terminated")) return true;
            if (const auto* v = dyn_cast<VarDecl>(decl)) {
                if (fn && v->getDeclContext() == fn && v->hasLocalStorage()) {
                    return state.proven_nul.count(v) != 0;
                }
                // Static/global const char array or const pointer initialized from literal.
                uint64_t cap = 0;
                if (is_char_array_var(v, cap) && v->getType().isConstQualified() && v->hasInit()) {
                    bool tail = false;
                    return char_array_init_is_nul_terminated(v->getInit(), cap, tail);
                }
                if (v->getType().isConstQualified() && v->getType()->isPointerType() &&
                    v->hasInit()) {
                    return expr_is_proven_nul(v->getInit(), state, fn, depth + 1);
                }
            }
            return false;
        }

        // 3. Field access annotated SAFECPP_NUL_TERMINATED.
        if (const auto* mem = dyn_cast<MemberExpr>(stripped)) {
            if (decl_has_annot_any_redecl(mem->getMemberDecl(), "safecpp.non_nul_bytes"))
                return false;
            return decl_has_annot_any_redecl(mem->getMemberDecl(), "safecpp.nul_terminated");
        }

        // 4. Call returning SAFECPP_NUL_TERMINATED or std::basic_string::c_str()/data().
        if (const auto* call = dyn_cast<CallExpr>(stripped)) {
            if (const auto* callee = call->getDirectCallee()) {
                if (decl_has_annot_any_redecl(callee, "safecpp.non_nul_bytes")) return false;
                if (decl_has_annot_any_redecl(callee, "safecpp.nul_terminated")) return true;
                if (const auto* md = dyn_cast<CXXMethodDecl>(callee);
                    md && md->getIdentifier() &&
                    (md->getName() == "c_str" || md->getName() == "data")) {
                    if (const auto* rd = md->getParent();
                        rd && rd->isInStdNamespace() && rd->getIdentifier() &&
                        rd->getName() == "basic_string")
                        return true;
                }
            }
            return false;
        }

        return false;
    }

    // Produce a specific, actionable diagnostic reason when `expr` fails the
    // whitelist NUL-termination proof.
    std::string describe_unproven_nul(const Expr* expr, const FlowState& state,
                                      const FunctionDecl* fn) const {
        bool crossed_byte = false;
        const Expr* inner = unwrap_byte_casts(expr, crossed_byte);
        if (inner) {
            if (const auto* ref = dyn_cast<DeclRefExpr>(inner)) {
                if (decl_has_annot_any_redecl(ref->getDecl(), "safecpp.non_nul_bytes")) {
                    return "non-NUL-terminated SAFECPP_NON_NUL_BYTES buffer '" +
                           ref->getDecl()->getNameAsString() + "'";
                }
            }
            if (const auto* mem = dyn_cast<MemberExpr>(inner)) {
                if (decl_has_annot_any_redecl(mem->getMemberDecl(), "safecpp.non_nul_bytes")) {
                    return "non-NUL-terminated SAFECPP_NON_NUL_BYTES field '" +
                           mem->getMemberDecl()->getNameAsString() + "'";
                }
            }
            if (const auto* call = dyn_cast<CallExpr>(inner)) {
                if (const auto* callee = call->getDirectCallee();
                    callee && decl_has_annot_any_redecl(callee, "safecpp.non_nul_bytes")) {
                    return "non-NUL-terminated SAFECPP_NON_NUL_BYTES return value from '" +
                           callee->getNameAsString() + "'";
                }
            }
            std::string desc;
            if (is_non_nul_container_data_call(inner, desc)) {
                return "non-NUL-terminated view '" + desc + "'";
            }
            if (crossed_byte) {
                return "non-NUL-terminated raw byte pointer cast to char* without guaranteed NUL "
                       "termination";
            }
            const QualType inner_t = inner->getType().getCanonicalType();
            if (inner_t->isPointerType() && is_non_char_byte_type(inner_t->getPointeeType())) {
                return "non-NUL-terminated raw byte pointer without guaranteed NUL termination";
            }
            if (inner_t->isArrayType() &&
                is_non_char_byte_type(inner_t->getAsArrayTypeUnsafe()->getElementType())) {
                return "non-NUL-terminated raw byte array without guaranteed NUL termination";
            }
            if (const VarDecl* lv = direct_local_var(inner, fn);
                lv && state.proven_nul.count(lv) == 0) {
                return "buffer '" + lv->getNameAsString() +
                       "' without proven NUL termination";
            }
        }
        return "pointer without proven NUL termination";
    }

    static bool is_string_literal_expr(const Expr* expr, unsigned depth = 0) {
        if (!expr || depth > 16) return false;
        expr = expr->IgnoreParenImpCasts();
        if (isa<StringLiteral>(expr)) return true;
        if (const auto* cond = dyn_cast<ConditionalOperator>(expr)) {
            return is_string_literal_expr(cond->getTrueExpr(), depth + 1) &&
                   is_string_literal_expr(cond->getFalseExpr(), depth + 1);
        }
        if (const auto* ref = dyn_cast<DeclRefExpr>(expr)) {
            if (const auto* v = dyn_cast<VarDecl>(ref->getDecl());
                v && v->hasInit() &&
                (v->isConstexpr() ||
                 (v->getType().isConstQualified() &&
                  (v->getType()->isConstantArrayType() || v->getType()->isPointerType())))) {
                return is_string_literal_expr(v->getInit(), depth + 1);
            }
        }
        return false;
    }

    static void collect_format_string_literals(const Expr* expr,
                                               std::vector<const StringLiteral*>& out,
                                               unsigned depth = 0) {
        if (!expr || depth > 16) return;
        expr = expr->IgnoreParenImpCasts();
        if (const auto* lit = dyn_cast<StringLiteral>(expr)) {
            out.push_back(lit);
            return;
        }
        if (const auto* cond = dyn_cast<ConditionalOperator>(expr)) {
            collect_format_string_literals(cond->getTrueExpr(), out, depth + 1);
            collect_format_string_literals(cond->getFalseExpr(), out, depth + 1);
            return;
        }
        if (const auto* ref = dyn_cast<DeclRefExpr>(expr)) {
            if (const auto* v = dyn_cast<VarDecl>(ref->getDecl());
                v && v->hasInit() &&
                (v->isConstexpr() ||
                 (v->getType().isConstQualified() &&
                  (v->getType()->isConstantArrayType() || v->getType()->isPointerType())))) {
                collect_format_string_literals(v->getInit(), out, depth + 1);
            }
        }
    }

    struct FormatEvent {
        enum Kind { PercentS, PercentN };
        Kind kind = PercentS;
        unsigned arg_idx = 0;
        bool has_dynamic_precision = false;
        unsigned prec_arg_idx = 0;
    };

    static bool parse_positional_arg(llvm::StringRef fmt, size_t& pos, unsigned& out_idx) {
        size_t scan = pos;
        unsigned num = 0;
        while (scan < fmt.size() && fmt[scan] >= '0' && fmt[scan] <= '9') {
            if (num > 100000u) return false;
            num = num * 10u + static_cast<unsigned>(fmt[scan] - '0');
            ++scan;
        }
        if (scan > pos && scan < fmt.size() && fmt[scan] == '$' && num > 0 && num <= 100000u) {
            out_idx = num - 1u;
            pos = scan + 1;
            return true;
        }
        return false;
    }

    // Parse printf-style format string and return `%s` (unbounded or dynamic
    // precision) and `%n` events in left-to-right format order.
    // Static precision (`%.Ns`, `%.s`) is always nonnegative and therefore bounded.
    static std::vector<FormatEvent> parse_format_events(llvm::StringRef fmt) {
        std::vector<FormatEvent> result;
        unsigned arg_idx = 0;
        size_t i = 0;
        while (i < fmt.size()) {
            if (fmt[i] != '%') {
                ++i;
                continue;
            }
            ++i;
            if (i >= fmt.size()) break;
            if (fmt[i] == '%') {
                ++i;
                continue;
            }
            // Optional POSIX positional parameter: `%1$s`
            unsigned explicit_idx = 0;
            const bool positional = parse_positional_arg(fmt, i, explicit_idx);
            // Flags
            while (i < fmt.size() &&
                   (fmt[i] == '-' || fmt[i] == '+' || fmt[i] == ' ' || fmt[i] == '#' ||
                    fmt[i] == '0' || fmt[i] == '\''))
                ++i;
            // Width
            if (i < fmt.size() && fmt[i] == '*') {
                ++i;
                unsigned width_pos = 0;
                if (!parse_positional_arg(fmt, i, width_pos) && !positional) ++arg_idx;
            } else {
                while (i < fmt.size() && fmt[i] >= '0' && fmt[i] <= '9') ++i;
            }
            // Precision
            bool has_precision = false;
            bool has_dynamic_precision = false;
            unsigned prec_arg_idx = 0;
            if (i < fmt.size() && fmt[i] == '.') {
                has_precision = true;
                ++i;
                if (i < fmt.size() && fmt[i] == '*') {
                    has_dynamic_precision = true;
                    ++i;
                    unsigned explicit_prec = 0;
                    if (parse_positional_arg(fmt, i, explicit_prec)) {
                        prec_arg_idx = explicit_prec;
                    } else if (!positional) {
                        prec_arg_idx = arg_idx++;
                    }
                } else {
                    while (i < fmt.size() && fmt[i] >= '0' && fmt[i] <= '9') ++i;
                }
            }
            // Length modifiers
            bool is_long = false;
            while (i < fmt.size() &&
                   (fmt[i] == 'h' || fmt[i] == 'l' || fmt[i] == 'j' || fmt[i] == 'z' ||
                    fmt[i] == 't' || fmt[i] == 'L')) {
                if (fmt[i] == 'l') is_long = true;
                ++i;
            }
            if (i >= fmt.size()) break;
            const char conv = fmt[i++];
            const unsigned this_idx = positional ? explicit_idx : arg_idx;
            if (conv == 's') {
                if (!is_long) {
                    if (!has_precision) {
                        result.push_back(FormatEvent{FormatEvent::PercentS, this_idx, false, 0});
                    } else if (has_dynamic_precision) {
                        result.push_back(
                            FormatEvent{FormatEvent::PercentS, this_idx, true, prec_arg_idx});
                    }
                }
            } else if (conv == 'n') {
                result.push_back(FormatEvent{FormatEvent::PercentN, this_idx, false, 0});
            }
            // `%n` consumes a pointer argument; `%m` (glibc/syslog) consumes none.
            if (!positional && conv != 'm') ++arg_idx;
        }
        return result;
    }

    uint64_t int_width() const { return context.getTypeSize(context.IntTy); }

    int64_t int_max() const {
        const uint64_t w = int_width();
        if (w == 0 || w > 64) return 0;
        return static_cast<int64_t>((uint64_t{1} << (w - 1)) - 1);
    }

    static const Expr* unwrap_value_expr(const Expr* expr, uint64_t min_int_width,
                                         const ASTContext& ctx) {
        while (expr) {
            expr = expr->IgnoreParenImpCasts();
            if (const auto* cleanups = dyn_cast<ExprWithCleanups>(expr)) {
                expr = cleanups->getSubExpr();
                continue;
            }
            if (const auto* cast = dyn_cast<ExplicitCastExpr>(expr)) {
                const QualType dt = cast->getType().getCanonicalType();
                if (dt->isIntegerType() && ctx.getTypeSize(dt) >= min_int_width) {
                    expr = cast->getSubExpr();
                    continue;
                }
            }
            break;
        }
        return expr;
    }

    bool same_simple_value(const Expr* a, const Expr* b) const {
        a = unwrap_value_expr(a, int_width(), context);
        b = unwrap_value_expr(b, int_width(), context);
        if (!a || !b) return false;
        if (const auto* ra = dyn_cast<DeclRefExpr>(a)) {
            if (const auto* rb = dyn_cast<DeclRefExpr>(b)) return ra->getDecl() == rb->getDecl();
            return false;
        }
        if (const auto* ma = dyn_cast<CXXMemberCallExpr>(a)) {
            if (const auto* mb = dyn_cast<CXXMemberCallExpr>(b)) {
                const CXXMethodDecl* md = ma->getMethodDecl();
                return ma->getNumArgs() == 0 && mb->getNumArgs() == 0 && md && md->isConst() &&
                       md == mb->getMethodDecl() &&
                       same_simple_value(ma->getImplicitObjectArgument(),
                                         mb->getImplicitObjectArgument());
            }
        }
        return false;
    }

    // Returns true iff `expr` is provably in [0, INT_MAX] when interpreted as an `int`
    // dynamic precision argument for `%.*s`.
    bool expr_is_proven_nonnegative(const Expr* expr, const FlowState& state,
                                    const FunctionDecl* fn, unsigned depth = 0) const {
        if (!expr || depth > 16) return false;
        const uint64_t iw = int_width();
        const int64_t imax = int_max();
        if (iw == 0 || imax <= 0) return false;

        const Expr* stripped = expr->IgnoreParens();
        if (const auto* cleanups = dyn_cast<ExprWithCleanups>(stripped))
            return expr_is_proven_nonnegative(cleanups->getSubExpr(), state, fn, depth + 1);

        int64_t cval = 0;
        if (eval_i64(stripped, cval)) return cval >= 0 && cval <= imax;

        const QualType t = stripped->getType().getCanonicalType();
        if (t->isUnsignedIntegerType() && context.getIntWidth(t) < iw) return true;

        if (const auto* cast = dyn_cast<CastExpr>(stripped)) {
            const Expr* sub = cast->getSubExpr();
            if (cast->getCastKind() == CK_NoOp)
                return expr_is_proven_nonnegative(sub, state, fn, depth + 1);
            const QualType st = sub->getType().getCanonicalType();
            if (t->isIntegerType() && st->isIntegerType()) {
                const uint64_t tw = context.getIntWidth(t);
                const uint64_t sw = context.getIntWidth(st);
                if (st->isUnsignedIntegerType() && sw < iw) {
                    if (t->isUnsignedIntegerType() && tw >= sw) return true;
                    if (t->isSignedIntegerType() && tw > sw) return true;
                }
                if (tw >= iw && expr_is_proven_nonnegative(sub, state, fn, depth + 1))
                    return true;
            }
            return false;
        }

        if (const auto* bin = dyn_cast<BinaryOperator>(stripped)) {
            if (bin->getOpcode() == BO_And) {
                int64_t mask = 0;
                if ((eval_i64(bin->getLHS(), mask) && mask >= 0 && mask <= imax) ||
                    (eval_i64(bin->getRHS(), mask) && mask >= 0 && mask <= imax))
                    return true;
            } else if (bin->getOpcode() == BO_Rem) {
                int64_t mod = 0;
                if (eval_i64(bin->getRHS(), mod) && mod > 0 && mod <= imax) {
                    const QualType lt = bin->getLHS()->IgnoreParenImpCasts()->getType().getCanonicalType();
                    if (lt->isUnsignedIntegerType() ||
                        expr_is_proven_nonnegative(bin->getLHS(), state, fn, depth + 1))
                        return true;
                }
            }
            return false;
        }

        if (const auto* cond = dyn_cast<ConditionalOperator>(stripped)) {
            const Expr* texpr = cond->getTrueExpr();
            const Expr* fexpr = cond->getFalseExpr();
            const bool t_ok = expr_is_proven_nonnegative(texpr, state, fn, depth + 1);
            const bool f_ok = expr_is_proven_nonnegative(fexpr, state, fn, depth + 1);
            if (t_ok && f_ok) return true;

            if (const auto* cmp = dyn_cast<BinaryOperator>(cond->getCond()->IgnoreParenImpCasts());
                cmp && cmp->isComparisonOp()) {
                const Expr* lhs = cmp->getLHS()->IgnoreParenImpCasts();
                const Expr* rhs = cmp->getRHS()->IgnoreParenImpCasts();
                int64_t k = 0;
                const bool rhs_const = eval_i64(rhs, k);
                const bool lhs_const = !rhs_const && eval_i64(lhs, k);
                if (rhs_const || lhs_const) {
                    const Expr* val_expr = rhs_const ? lhs : rhs;
                    BinaryOperatorKind op = cmp->getOpcode();
                    if (lhs_const) {
                        if (op == BO_LT)
                            op = BO_GT;
                        else if (op == BO_LE)
                            op = BO_GE;
                        else if (op == BO_GT)
                            op = BO_LT;
                        else if (op == BO_GE)
                            op = BO_LE;
                    }
                    const QualType vt = val_expr->getType().getCanonicalType();
                    // Signed `x >= 0` / `x > 0` (or negated `x < 0` / `x <= 0`) clamping.
                    if (k == 0 && vt->isSignedIntegerType() && context.getTypeSize(vt) <= iw) {
                        if ((op == BO_GE || op == BO_GT) && f_ok && same_simple_value(val_expr, texpr))
                            return true;
                        if ((op == BO_LT || op == BO_LE) && t_ok && same_simple_value(val_expr, fexpr))
                            return true;
                    }
                    // Unsigned `u < C` / `u <= C` (or negated `u > C` / `u >= C`) clamping.
                    if (vt->isUnsignedIntegerType() && k >= 0 && k <= imax) {
                        if ((op == BO_LT || op == BO_LE) && f_ok && same_simple_value(val_expr, texpr))
                            return true;
                        if ((op == BO_GT || op == BO_GE) && t_ok && same_simple_value(val_expr, fexpr))
                            return true;
                    }
                }
            }
            return false;
        }

        if (const auto* ref = dyn_cast<DeclRefExpr>(stripped)) {
            if (const auto* v = dyn_cast<VarDecl>(ref->getDecl())) {
                if (fn && v->getDeclContext() == fn && v->hasLocalStorage())
                    return state.nonneg_ints.count(v) != 0;
                if (v->getType().isConstQualified() && v->getType()->isIntegerType() &&
                    v->hasInit()) {
                    return expr_is_proven_nonnegative(v->getInit(), state, fn, depth + 1);
                }
            }
        }
        return false;
    }

    static bool is_sizeof_of_decl(const Expr* expr, const ValueDecl* target) {
        if (!expr || !target) return false;
        expr = expr->IgnoreParenImpCasts();
        const auto* uett = dyn_cast<UnaryExprOrTypeTraitExpr>(expr);
        if (!uett || uett->getKind() != UETT_SizeOf || uett->isArgumentType()) return false;
        const Expr* arg = uett->getArgumentExpr()->IgnoreParenImpCasts();
        if (const auto* ref = dyn_cast<DeclRefExpr>(arg)) return ref->getDecl() == target;
        if (const auto* mem = dyn_cast<MemberExpr>(arg)) return mem->getMemberDecl() == target;
        return false;
    }

    static const ValueDecl* direct_pointer_decl(const Expr* expr) {
        if (!expr) return nullptr;
        expr = expr->IgnoreParenImpCasts();
        const QualType t = expr->getType().getCanonicalType();
        if (!t->isPointerType()) return nullptr;
        if (const auto* ref = dyn_cast<DeclRefExpr>(expr))
            return dyn_cast<ValueDecl>(ref->getDecl());
        if (const auto* mem = dyn_cast<MemberExpr>(expr))
            return dyn_cast<ValueDecl>(mem->getMemberDecl());
        return nullptr;
    }

    static bool is_strlen_of_decl(const Expr* expr, const ValueDecl* target) {
        if (!expr || !target) return false;
        expr = expr->IgnoreParenImpCasts();
        const auto* call = dyn_cast<CallExpr>(expr);
        if (!call) return false;
        const auto* fn = call->getDirectCallee();
        if (!fn || isa<CXXMethodDecl>(fn) || !fn->getIdentifier()) return false;
        const llvm::StringRef name = fn->getName();
        if (name != "strlen" && name != "__builtin_strlen") return false;
        if (call->getNumArgs() < 1) return false;
        const Expr* a0 = call->getArg(0)->IgnoreParenImpCasts();
        if (const auto* ref = dyn_cast<DeclRefExpr>(a0)) return ref->getDecl() == target;
        if (const auto* mem = dyn_cast<MemberExpr>(a0)) return mem->getMemberDecl() == target;
        return false;
    }

    static const ValueDecl* direct_array_decl(const Expr* expr, uint64_t& cap_out) {
        if (!expr) return nullptr;
        expr = expr->IgnoreParenImpCasts();
        const QualType t = expr->getType().getCanonicalType();
        const auto* cat = dyn_cast<ConstantArrayType>(t.getTypePtr());
        if (!cat || cat->isDependentType() || cat->getSize().getActiveBits() > 64) return nullptr;
        cap_out = cat->getSize().getZExtValue();
        if (const auto* ref = dyn_cast<DeclRefExpr>(expr))
            return dyn_cast<ValueDecl>(ref->getDecl());
        if (const auto* mem = dyn_cast<MemberExpr>(expr))
            return dyn_cast<ValueDecl>(mem->getMemberDecl());
        return nullptr;
    }

    // Detect `buf + N` or `&buf[N]` where `buf` is a constant array of size `N`.
    bool is_one_past_end_expr(const Expr* expr, const ValueDecl*& arr_decl_out,
                              uint64_t& arr_size_out) const {
        if (!expr) return false;
        expr = expr->IgnoreParenImpCasts();
        if (const auto* bin = dyn_cast<BinaryOperator>(expr); bin && bin->getOpcode() == BO_Add) {
            uint64_t cap = 0;
            uint64_t off = 0;
            if (const auto* d = direct_array_decl(bin->getLHS(), cap);
                d && eval_u64(bin->getRHS(), off) && off == cap) {
                arr_decl_out = d;
                arr_size_out = cap;
                return true;
            }
            if (const auto* d = direct_array_decl(bin->getRHS(), cap);
                d && eval_u64(bin->getLHS(), off) && off == cap) {
                arr_decl_out = d;
                arr_size_out = cap;
                return true;
            }
        }
        if (const Expr* addr = addr_of_operand(expr)) {
            if (const auto* sub = dyn_cast<ArraySubscriptExpr>(addr->IgnoreParens())) {
                uint64_t cap = 0;
                uint64_t idx = 0;
                if (const auto* d = direct_array_decl(sub->getBase(), cap);
                    d && eval_u64(sub->getIdx(), idx) && idx == cap) {
                    arr_decl_out = d;
                    arr_size_out = cap;
                    return true;
                }
            }
        }
        return false;
    }

    static bool stmt_unconditionally_exits(const Stmt* s) {
        if (!s) return false;
        if (isa<BreakStmt>(s) || isa<ContinueStmt>(s) || isa<ReturnStmt>(s) || isa<GotoStmt>(s))
            return true;
        if (const auto* cs = dyn_cast<CompoundStmt>(s)) {
            for (const Stmt* child : cs->body()) {
                if (stmt_unconditionally_exits(child)) return true;
            }
            return false;
        }
        if (const auto* ifs = dyn_cast<IfStmt>(s)) {
            return ifs->getElse() && stmt_unconditionally_exits(ifs->getThen()) &&
                   stmt_unconditionally_exits(ifs->getElse());
        }
        return false;
    }

    static bool normalize_var_cmp(const BinaryOperator* cmp, const VarDecl* var,
                                  const CStringSafetyVisitor& owner, BinaryOperatorKind& op_out,
                                  uint64_t& k_out) {
        if (!cmp || !cmp->isComparisonOp()) return false;
        const Expr* lhs = cmp->getLHS()->IgnoreParenImpCasts();
        const Expr* rhs = cmp->getRHS()->IgnoreParenImpCasts();
        const auto* lref = dyn_cast<DeclRefExpr>(lhs);
        const auto* rref = dyn_cast<DeclRefExpr>(rhs);
        if (lref && lref->getDecl() == var && owner.eval_u64(rhs, k_out)) {
            op_out = cmp->getOpcode();
            return true;
        }
        if (rref && rref->getDecl() == var && owner.eval_u64(lhs, k_out)) {
            BinaryOperatorKind op = cmp->getOpcode();
            if (op == BO_LT)
                op = BO_GT;
            else if (op == BO_LE)
                op = BO_GE;
            else if (op == BO_GT)
                op = BO_LT;
            else if (op == BO_GE)
                op = BO_LE;
            op_out = op;
            return true;
        }
        return false;
    }

    void tighten_upper_bound_if_true(const Expr* cond, const VarDecl* var, uint64_t ub,
                                     uint64_t& new_ub, bool& dead) const {
        new_ub = ub;
        dead = false;
        if (!cond) return;
        cond = cond->IgnoreParenImpCasts();
        if (const auto* uop = dyn_cast<UnaryOperator>(cond); uop && uop->getOpcode() == UO_LNot) {
            tighten_upper_bound_if_false(uop->getSubExpr(), var, ub, new_ub, dead);
            return;
        }
        if (const auto* bin = dyn_cast<BinaryOperator>(cond)) {
            if (bin->getOpcode() == BO_LAnd) {
                uint64_t mid_ub = ub;
                bool mid_dead = false;
                tighten_upper_bound_if_true(bin->getLHS(), var, ub, mid_ub, mid_dead);
                if (mid_dead) {
                    dead = true;
                    return;
                }
                tighten_upper_bound_if_true(bin->getRHS(), var, mid_ub, new_ub, dead);
                return;
            }
            if (bin->getOpcode() == BO_LOr) {
                uint64_t u1 = ub;
                uint64_t u2 = ub;
                bool d1 = false;
                bool d2 = false;
                tighten_upper_bound_if_true(bin->getLHS(), var, ub, u1, d1);
                tighten_upper_bound_if_true(bin->getRHS(), var, ub, u2, d2);
                if (d1 && d2) {
                    dead = true;
                } else if (d1) {
                    new_ub = u2;
                } else if (d2) {
                    new_ub = u1;
                } else {
                    new_ub = u1 > u2 ? u1 : u2;
                }
                return;
            }
            BinaryOperatorKind op = BO_EQ;
            uint64_t k = 0;
            if (normalize_var_cmp(bin, var, *this, op, k)) {
                if (op == BO_LT) {
                    if (k == 0)
                        dead = true;
                    else if (k - 1 < ub)
                        new_ub = k - 1;
                } else if (op == BO_LE) {
                    if (k < ub) new_ub = k;
                } else if (op == BO_EQ) {
                    if (k > ub)
                        dead = true;
                    else if (k < ub)
                        new_ub = k;
                } else if (op == BO_NE) {
                    if (k == ub) {
                        if (ub == 0)
                            dead = true;
                        else
                            new_ub = ub - 1;
                    }
                } else if (op == BO_GT) {
                    if (k >= ub) dead = true;
                } else if (op == BO_GE) {
                    if (k > ub) dead = true;
                }
            }
        }
    }

    void tighten_upper_bound_if_false(const Expr* cond, const VarDecl* var, uint64_t ub,
                                      uint64_t& new_ub, bool& dead) const {
        new_ub = ub;
        dead = false;
        if (!cond) return;
        cond = cond->IgnoreParenImpCasts();
        if (const auto* uop = dyn_cast<UnaryOperator>(cond); uop && uop->getOpcode() == UO_LNot) {
            tighten_upper_bound_if_true(uop->getSubExpr(), var, ub, new_ub, dead);
            return;
        }
        if (const auto* bin = dyn_cast<BinaryOperator>(cond)) {
            if (bin->getOpcode() == BO_LOr) {
                uint64_t mid_ub = ub;
                bool mid_dead = false;
                tighten_upper_bound_if_false(bin->getLHS(), var, ub, mid_ub, mid_dead);
                if (mid_dead) {
                    dead = true;
                    return;
                }
                tighten_upper_bound_if_false(bin->getRHS(), var, mid_ub, new_ub, dead);
                return;
            }
            if (bin->getOpcode() == BO_LAnd) {
                uint64_t u1 = ub;
                uint64_t u2 = ub;
                bool d1 = false;
                bool d2 = false;
                tighten_upper_bound_if_false(bin->getLHS(), var, ub, u1, d1);
                tighten_upper_bound_if_false(bin->getRHS(), var, ub, u2, d2);
                if (d1 && d2) {
                    dead = true;
                } else if (d1) {
                    new_ub = u2;
                } else if (d2) {
                    new_ub = u1;
                } else {
                    new_ub = u1 > u2 ? u1 : u2;
                }
                return;
            }
            BinaryOperatorKind op = BO_EQ;
            uint64_t k = 0;
            if (normalize_var_cmp(bin, var, *this, op, k)) {
                // Negate comparison operator and reuse `if_true` bounds logic.
                if (op == BO_LT) {
                    if (k > ub) dead = true;
                } else if (op == BO_LE) {
                    if (k >= ub) dead = true;
                } else if (op == BO_GT) {
                    if (k < ub) new_ub = k;
                } else if (op == BO_GE) {
                    if (k == 0)
                        dead = true;
                    else if (k - 1 < ub)
                        new_ub = k - 1;
                } else if (op == BO_EQ) {
                    if (k == ub) {
                        if (ub == 0)
                            dead = true;
                        else
                            new_ub = ub - 1;
                    }
                } else if (op == BO_NE) {
                    if (k > ub)
                        dead = true;
                    else if (k < ub)
                        new_ub = k;
                }
            }
        }
    }

    bool same_ptr_end(const Expr* expr, const Expr* end_expr) const {
        if (!expr || !end_expr) return false;
        expr = expr->IgnoreParenImpCasts();
        end_expr = end_expr->IgnoreParenImpCasts();
        if (const auto* er = dyn_cast<DeclRefExpr>(expr)) {
            if (const auto* br = dyn_cast<DeclRefExpr>(end_expr))
                return er->getDecl() == br->getDecl();
        }
        const ValueDecl* d1 = nullptr;
        const ValueDecl* d2 = nullptr;
        uint64_t n1 = 0;
        uint64_t n2 = 0;
        return is_one_past_end_expr(expr, d1, n1) && is_one_past_end_expr(end_expr, d2, n2) &&
               d1 == d2 && n1 == n2;
    }

    bool normalize_ptr_cmp(const BinaryOperator* cmp, const VarDecl* ptr_var,
                           const Expr* end_expr, BinaryOperatorKind& op_out) const {
        if (!cmp || !cmp->isComparisonOp()) return false;
        const Expr* lhs = cmp->getLHS()->IgnoreParenImpCasts();
        const Expr* rhs = cmp->getRHS()->IgnoreParenImpCasts();
        const auto* lref = dyn_cast<DeclRefExpr>(lhs);
        const auto* rref = dyn_cast<DeclRefExpr>(rhs);
        if (lref && lref->getDecl() == ptr_var && same_ptr_end(rhs, end_expr)) {
            op_out = cmp->getOpcode();
            return true;
        }
        if (rref && rref->getDecl() == ptr_var && same_ptr_end(lhs, end_expr)) {
            BinaryOperatorKind op = cmp->getOpcode();
            if (op == BO_LT)
                op = BO_GT;
            else if (op == BO_LE)
                op = BO_GE;
            else if (op == BO_GT)
                op = BO_LT;
            else if (op == BO_GE)
                op = BO_LE;
            op_out = op;
            return true;
        }
        return false;
    }

    bool cond_holds_at_ptr(const Expr* cond, const VarDecl* ptr_var, const Expr* end_expr) const {
        if (!cond) return false;
        cond = cond->IgnoreParenImpCasts();
        if (const auto* uop = dyn_cast<UnaryOperator>(cond); uop && uop->getOpcode() == UO_LNot)
            return cond_excludes_ptr(uop->getSubExpr(), ptr_var, end_expr);
        if (const auto* bin = dyn_cast<BinaryOperator>(cond)) {
            if (bin->getOpcode() == BO_LOr)
                return cond_holds_at_ptr(bin->getLHS(), ptr_var, end_expr) ||
                       cond_holds_at_ptr(bin->getRHS(), ptr_var, end_expr);
            if (bin->getOpcode() == BO_LAnd)
                return cond_holds_at_ptr(bin->getLHS(), ptr_var, end_expr) &&
                       cond_holds_at_ptr(bin->getRHS(), ptr_var, end_expr);
            BinaryOperatorKind op = BO_EQ;
            if (normalize_ptr_cmp(bin, ptr_var, end_expr, op)) {
                return op == BO_EQ || op == BO_GE || op == BO_LE;
            }
        }
        return false;
    }

    bool cond_excludes_ptr(const Expr* cond, const VarDecl* ptr_var, const Expr* end_expr) const {
        if (!cond) return false;
        cond = cond->IgnoreParenImpCasts();
        if (const auto* uop = dyn_cast<UnaryOperator>(cond); uop && uop->getOpcode() == UO_LNot)
            return cond_holds_at_ptr(uop->getSubExpr(), ptr_var, end_expr);
        if (const auto* bin = dyn_cast<BinaryOperator>(cond)) {
            if (bin->getOpcode() == BO_LAnd)
                return cond_excludes_ptr(bin->getLHS(), ptr_var, end_expr) ||
                       cond_excludes_ptr(bin->getRHS(), ptr_var, end_expr);
            if (bin->getOpcode() == BO_LOr)
                return cond_excludes_ptr(bin->getLHS(), ptr_var, end_expr) &&
                       cond_excludes_ptr(bin->getRHS(), ptr_var, end_expr);
            BinaryOperatorKind op = BO_EQ;
            if (normalize_ptr_cmp(bin, ptr_var, end_expr, op)) {
                return op == BO_LT || op == BO_NE || op == BO_GT;
            }
        }
        return false;
    }

    struct DerefFinder : public RecursiveASTVisitor<DerefFinder> {
        const CStringSafetyVisitor& owner;
        const VarDecl* target = nullptr;
        const Expr* end_expr = nullptr;
        bool found = false;
        bool endpoint_exited = false;
        std::set<const Expr*> addr_of_nodes;

        explicit DerefFinder(const CStringSafetyVisitor& o) : owner(o) {}

        bool TraverseCompoundStmt(CompoundStmt* cs) {
            if (!cs) return true;
            for (Stmt* child : cs->body()) {
                if (found || endpoint_exited) break;
                if (!TraverseStmt(child)) return false;
                if (stmt_unconditionally_exits(child)) {
                    endpoint_exited = true;
                    break;
                }
            }
            return true;
        }

        bool TraverseIfStmt(IfStmt* stmt) {
            if (!stmt || found || endpoint_exited) return true;
            if (stmt->getInit() && !TraverseStmt(stmt->getInit())) return false;
            if (stmt->getConditionVariableDeclStmt() &&
                !TraverseStmt(stmt->getConditionVariableDeclStmt()))
                return false;
            const Expr* cond = stmt->getCond();
            if (cond && !TraverseStmt(const_cast<Expr*>(cond))) return false;
            if (found || endpoint_exited) return true;
            if (owner.cond_excludes_ptr(cond, target, end_expr)) {
                if (stmt->getElse()) {
                    const bool saved = endpoint_exited;
                    if (!TraverseStmt(stmt->getElse())) return false;
                    if (stmt_unconditionally_exits(stmt->getElse()) || endpoint_exited)
                        endpoint_exited = true;
                    else
                        endpoint_exited = saved;
                }
                return true;
            }
            if (owner.cond_holds_at_ptr(cond, target, end_expr)) {
                if (stmt->getThen()) {
                    const bool saved = endpoint_exited;
                    if (!TraverseStmt(stmt->getThen())) return false;
                    if (stmt_unconditionally_exits(stmt->getThen()) || endpoint_exited)
                        endpoint_exited = true;
                    else
                        endpoint_exited = saved;
                }
                return true;
            }
            bool then_exited = false;
            bool else_exited = false;
            const bool saved = endpoint_exited;
            if (stmt->getThen()) {
                endpoint_exited = saved;
                if (!TraverseStmt(stmt->getThen())) return false;
                then_exited = stmt_unconditionally_exits(stmt->getThen()) || endpoint_exited;
            }
            if (stmt->getElse()) {
                endpoint_exited = saved;
                if (!TraverseStmt(stmt->getElse())) return false;
                else_exited = stmt_unconditionally_exits(stmt->getElse()) || endpoint_exited;
            }
            endpoint_exited = saved || (then_exited && else_exited);
            return true;
        }

        bool TraverseBinaryOperator(BinaryOperator* bin) {
            if (!bin || found || endpoint_exited) return true;
            if (bin->getOpcode() == BO_LAnd) {
                if (!TraverseStmt(bin->getLHS())) return false;
                if (owner.cond_excludes_ptr(bin->getLHS(), target, end_expr)) return true;
                return TraverseStmt(bin->getRHS());
            }
            if (bin->getOpcode() == BO_LOr) {
                if (!TraverseStmt(bin->getLHS())) return false;
                if (owner.cond_holds_at_ptr(bin->getLHS(), target, end_expr)) return true;
                return TraverseStmt(bin->getRHS());
            }
            return RecursiveASTVisitor<DerefFinder>::TraverseBinaryOperator(bin);
        }

        bool TraverseConditionalOperator(ConditionalOperator* cond) {
            if (!cond || found || endpoint_exited) return true;
            if (!TraverseStmt(cond->getCond())) return false;
            if (owner.cond_excludes_ptr(cond->getCond(), target, end_expr))
                return TraverseStmt(cond->getFalseExpr());
            if (owner.cond_holds_at_ptr(cond->getCond(), target, end_expr))
                return TraverseStmt(cond->getTrueExpr());
            if (!TraverseStmt(cond->getTrueExpr())) return false;
            return TraverseStmt(cond->getFalseExpr());
        }

        bool TraverseForStmt(ForStmt* s) {
            const bool saved = endpoint_exited;
            const bool ok = RecursiveASTVisitor<DerefFinder>::TraverseForStmt(s);
            endpoint_exited = saved;
            return ok;
        }

        bool TraverseWhileStmt(WhileStmt* s) {
            const bool saved = endpoint_exited;
            const bool ok = RecursiveASTVisitor<DerefFinder>::TraverseWhileStmt(s);
            endpoint_exited = saved;
            return ok;
        }

        bool TraverseDoStmt(DoStmt* s) {
            const bool saved = endpoint_exited;
            const bool ok = RecursiveASTVisitor<DerefFinder>::TraverseDoStmt(s);
            endpoint_exited = saved;
            return ok;
        }

        bool TraverseSwitchStmt(SwitchStmt* s) {
            const bool saved = endpoint_exited;
            const bool ok = RecursiveASTVisitor<DerefFinder>::TraverseSwitchStmt(s);
            endpoint_exited = saved;
            return ok;
        }

        bool VisitUnaryOperator(const UnaryOperator* op) {
            if (op->getOpcode() == UO_AddrOf) {
                addr_of_nodes.insert(op->getSubExpr()->IgnoreParens());
                return true;
            }
            if (op->getOpcode() == UO_Deref) {
                const Expr* sub = op->getSubExpr()->IgnoreParenImpCasts();
                if (const auto* inc = dyn_cast<UnaryOperator>(sub);
                    inc && (inc->getOpcode() == UO_PostInc || inc->getOpcode() == UO_PreInc))
                    sub = inc->getSubExpr()->IgnoreParenImpCasts();
                if (const auto* ref = dyn_cast<DeclRefExpr>(sub); ref && ref->getDecl() == target)
                    found = true;
            }
            return !found;
        }

        bool VisitArraySubscriptExpr(const ArraySubscriptExpr* sub) {
            if (addr_of_nodes.count(sub) != 0) return true;
            const Expr* base = sub->getBase()->IgnoreParenImpCasts();
            if (const auto* ref = dyn_cast<DeclRefExpr>(base); ref && ref->getDecl() == target)
                found = true;
            return !found;
        }
    };

    struct IndexUseFinder : public RecursiveASTVisitor<IndexUseFinder> {
        const CStringSafetyVisitor& owner;
        const VarDecl* idx_var = nullptr;
        uint64_t upper_bound = 0;
        const ArraySubscriptExpr* hit = nullptr;
        uint64_t hit_size = 0;
        bool dead_path = false;
        std::set<const Expr*> addr_of_nodes;

        explicit IndexUseFinder(const CStringSafetyVisitor& o) : owner(o) {}

        bool TraverseCompoundStmt(CompoundStmt* cs) {
            if (!cs) return true;
            for (Stmt* child : cs->body()) {
                if (hit || dead_path) break;
                if (!TraverseStmt(child)) return false;
                if (stmt_unconditionally_exits(child)) {
                    dead_path = true;
                    break;
                }
            }
            return true;
        }

        bool TraverseIfStmt(IfStmt* stmt) {
            if (!stmt || hit || dead_path) return true;
            if (stmt->getInit() && !TraverseStmt(stmt->getInit())) return false;
            if (stmt->getConditionVariableDeclStmt() &&
                !TraverseStmt(stmt->getConditionVariableDeclStmt()))
                return false;
            const Expr* cond = stmt->getCond();
            if (cond && !TraverseStmt(const_cast<Expr*>(cond))) return false;
            if (hit || dead_path) return true;

            const uint64_t orig_ub = upper_bound;
            const bool orig_dead = dead_path;
            uint64_t then_ub = orig_ub;
            uint64_t else_ub = orig_ub;
            bool then_dead = false;
            bool else_dead = false;
            owner.tighten_upper_bound_if_true(cond, idx_var, orig_ub, then_ub, then_dead);
            owner.tighten_upper_bound_if_false(cond, idx_var, orig_ub, else_ub, else_dead);

            bool then_exited = then_dead;
            if (!then_dead && stmt->getThen()) {
                upper_bound = then_ub;
                dead_path = false;
                if (!TraverseStmt(stmt->getThen())) return false;
                then_exited = stmt_unconditionally_exits(stmt->getThen()) || dead_path;
            }
            bool else_exited = else_dead;
            if (!else_dead && stmt->getElse()) {
                upper_bound = else_ub;
                dead_path = false;
                if (!TraverseStmt(stmt->getElse())) return false;
                else_exited = stmt_unconditionally_exits(stmt->getElse()) || dead_path;
            }
            if (then_exited && else_exited) {
                dead_path = true;
            } else if (then_exited) {
                dead_path = orig_dead;
                upper_bound = else_ub;
            } else if (else_exited) {
                dead_path = orig_dead;
                upper_bound = then_ub;
            } else {
                dead_path = orig_dead;
                upper_bound = then_ub > else_ub ? then_ub : else_ub;
            }
            return true;
        }

        bool TraverseBinaryOperator(BinaryOperator* bin) {
            if (!bin || hit || dead_path) return true;
            if (bin->getOpcode() == BO_LAnd) {
                if (!TraverseStmt(bin->getLHS())) return false;
                const uint64_t saved_ub = upper_bound;
                const bool saved_dead = dead_path;
                uint64_t rhs_ub = saved_ub;
                bool rhs_dead = false;
                owner.tighten_upper_bound_if_true(bin->getLHS(), idx_var, saved_ub, rhs_ub,
                                                  rhs_dead);
                bool ok = true;
                if (!rhs_dead) {
                    upper_bound = rhs_ub;
                    dead_path = saved_dead;
                    ok = TraverseStmt(bin->getRHS());
                }
                upper_bound = saved_ub;
                dead_path = saved_dead;
                return ok;
            }
            if (bin->getOpcode() == BO_LOr) {
                if (!TraverseStmt(bin->getLHS())) return false;
                const uint64_t saved_ub = upper_bound;
                const bool saved_dead = dead_path;
                uint64_t rhs_ub = saved_ub;
                bool rhs_dead = false;
                owner.tighten_upper_bound_if_false(bin->getLHS(), idx_var, saved_ub, rhs_ub,
                                                   rhs_dead);
                bool ok = true;
                if (!rhs_dead) {
                    upper_bound = rhs_ub;
                    dead_path = saved_dead;
                    ok = TraverseStmt(bin->getRHS());
                }
                upper_bound = saved_ub;
                dead_path = saved_dead;
                return ok;
            }
            return RecursiveASTVisitor<IndexUseFinder>::TraverseBinaryOperator(bin);
        }

        bool TraverseConditionalOperator(ConditionalOperator* cond) {
            if (!cond || hit || dead_path) return true;
            if (!TraverseStmt(cond->getCond())) return false;
            const uint64_t saved_ub = upper_bound;
            const bool saved_dead = dead_path;
            uint64_t t_ub = saved_ub;
            uint64_t f_ub = saved_ub;
            bool t_dead = false;
            bool f_dead = false;
            owner.tighten_upper_bound_if_true(cond->getCond(), idx_var, saved_ub, t_ub, t_dead);
            owner.tighten_upper_bound_if_false(cond->getCond(), idx_var, saved_ub, f_ub, f_dead);
            bool ok = true;
            if (!t_dead) {
                upper_bound = t_ub;
                dead_path = saved_dead;
                ok = TraverseStmt(cond->getTrueExpr());
            }
            if (ok && !hit && !f_dead) {
                upper_bound = f_ub;
                dead_path = saved_dead;
                ok = TraverseStmt(cond->getFalseExpr());
            }
            upper_bound = saved_ub;
            dead_path = saved_dead;
            return ok;
        }

        bool TraverseForStmt(ForStmt* s) {
            const uint64_t saved_ub = upper_bound;
            const bool saved_dead = dead_path;
            const bool ok = RecursiveASTVisitor<IndexUseFinder>::TraverseForStmt(s);
            upper_bound = saved_ub;
            dead_path = saved_dead;
            return ok;
        }

        bool TraverseWhileStmt(WhileStmt* s) {
            const uint64_t saved_ub = upper_bound;
            const bool saved_dead = dead_path;
            const bool ok = RecursiveASTVisitor<IndexUseFinder>::TraverseWhileStmt(s);
            upper_bound = saved_ub;
            dead_path = saved_dead;
            return ok;
        }

        bool TraverseDoStmt(DoStmt* s) {
            const uint64_t saved_ub = upper_bound;
            const bool saved_dead = dead_path;
            const bool ok = RecursiveASTVisitor<IndexUseFinder>::TraverseDoStmt(s);
            upper_bound = saved_ub;
            dead_path = saved_dead;
            return ok;
        }

        bool TraverseSwitchStmt(SwitchStmt* s) {
            const uint64_t saved_ub = upper_bound;
            const bool saved_dead = dead_path;
            const bool ok = RecursiveASTVisitor<IndexUseFinder>::TraverseSwitchStmt(s);
            upper_bound = saved_ub;
            dead_path = saved_dead;
            return ok;
        }

        bool VisitUnaryOperator(const UnaryOperator* op) {
            if (op->getOpcode() == UO_AddrOf) addr_of_nodes.insert(op->getSubExpr()->IgnoreParens());
            return true;
        }

        bool VisitArraySubscriptExpr(const ArraySubscriptExpr* sub) {
            if (dead_path || addr_of_nodes.count(sub) != 0) return true;
            const Expr* idx = sub->getIdx()->IgnoreParenImpCasts();
            const auto* ref = dyn_cast<DeclRefExpr>(idx);
            if (!ref || ref->getDecl() != idx_var) return true;
            const QualType bt = sub->getBase()->IgnoreParenImpCasts()->getType().getCanonicalType();
            const auto* cat = dyn_cast<ConstantArrayType>(bt.getTypePtr());
            if (!cat || cat->isDependentType() || cat->getSize().getActiveBits() > 64) return true;
            const uint64_t cap = cat->getSize().getZExtValue();
            if (cap <= upper_bound) {
                hit = sub;
                hit_size = cap;
                return false;
            }
            return true;
        }
    };

    void check_loop_off_by_one(const Expr* cond, const Stmt* body,
                               const std::set<const VarDecl*>& end_ptrs) {
        if (!cond || !body) return;
        cond = cond->IgnoreParenImpCasts();
        if (const auto* land = dyn_cast<BinaryOperator>(cond);
            land && land->getOpcode() == BO_LAnd) {
            check_loop_off_by_one(land->getLHS(), body, end_ptrs);
            check_loop_off_by_one(land->getRHS(), body, end_ptrs);
            return;
        }
        const auto* cmp = dyn_cast<BinaryOperator>(cond);
        if (!cmp || (cmp->getOpcode() != BO_LE && cmp->getOpcode() != BO_GE)) return;
        const Expr* lo = cmp->getOpcode() == BO_LE ? cmp->getLHS() : cmp->getRHS();
        const Expr* hi = cmp->getOpcode() == BO_LE ? cmp->getRHS() : cmp->getLHS();
        lo = lo->IgnoreParenImpCasts();
        hi = hi->IgnoreParenImpCasts();

        if (const auto* lo_ref = dyn_cast<DeclRefExpr>(lo)) {
            if (const auto* idx_var = dyn_cast<VarDecl>(lo_ref->getDecl());
                idx_var && idx_var->getType()->isIntegerType()) {
                uint64_t bound = 0;
                if (eval_u64(hi, bound)) {
                    IndexUseFinder finder(*this);
                    finder.idx_var = idx_var;
                    finder.upper_bound = bound;
                    finder.TraverseStmt(const_cast<Stmt*>(body));
                    if (finder.hit) {
                        report(cmp->getSourceRange(),
                               "loop condition '<=' permits off-by-one index on array of size " +
                                   std::to_string(finder.hit_size) + "; use '<'");
                    }
                }
            }
        }

        if (const auto* lo_ref = dyn_cast<DeclRefExpr>(lo)) {
            if (const auto* ptr_var = dyn_cast<VarDecl>(lo_ref->getDecl());
                ptr_var && ptr_var->getType()->isPointerType()) {
                bool is_end = false;
                const ValueDecl* arr_d = nullptr;
                uint64_t arr_n = 0;
                if (is_one_past_end_expr(hi, arr_d, arr_n)) {
                    is_end = true;
                } else if (const auto* hi_ref = dyn_cast<DeclRefExpr>(hi)) {
                    if (const auto* end_v = dyn_cast<VarDecl>(hi_ref->getDecl());
                        end_v && end_ptrs.count(end_v) != 0)
                        is_end = true;
                }
                if (is_end) {
                    DerefFinder df(*this);
                    df.target = ptr_var;
                    df.end_expr = hi;
                    df.TraverseStmt(const_cast<Stmt*>(body));
                    if (df.found) {
                        report(cmp->getSourceRange(),
                               "pointer bound check '<=' against one-past-the-end pointer permits "
                               "off-by-one access; use '<'");
                    }
                }
            }
        }
    }

    struct LoopScanner : public RecursiveASTVisitor<LoopScanner> {
        CStringSafetyVisitor& owner;
        std::set<const VarDecl*> end_ptrs;

        explicit LoopScanner(CStringSafetyVisitor& o) : owner(o) {}

        bool TraverseConceptDecl(ConceptDecl*) { return true; }
        bool TraverseUnaryExprOrTypeTraitExpr(UnaryExprOrTypeTraitExpr*) { return true; }
        bool TraverseCXXNoexceptExpr(CXXNoexceptExpr*) { return true; }
        bool TraverseRequiresExpr(RequiresExpr*) { return true; }
        bool TraverseLambdaExpr(LambdaExpr*) { return true; }

        bool TraverseIfStmt(IfStmt* stmt) {
            if (!stmt) return true;
            if (stmt->isConsteval()) {
                Stmt* runtime_branch =
                    stmt->isNonNegatedConsteval() ? stmt->getElse() : stmt->getThen();
                return !runtime_branch || TraverseStmt(runtime_branch);
            }
            if (stmt->isConstexpr()) {
                if (auto selected = stmt->getNondiscardedCase(owner.context)) {
                    if (stmt->getInit() && !TraverseStmt(stmt->getInit())) return false;
                    if (stmt->getConditionVariableDeclStmt() &&
                        !TraverseStmt(stmt->getConditionVariableDeclStmt()))
                        return false;
                    return !*selected || TraverseStmt(*selected);
                }
            }
            return RecursiveASTVisitor<LoopScanner>::TraverseIfStmt(stmt);
        }

        bool VisitVarDecl(const VarDecl* v) {
            if (v && v->hasLocalStorage() && v->getType()->isPointerType() && v->hasInit()) {
                const ValueDecl* arr_d = nullptr;
                uint64_t arr_n = 0;
                if (owner.is_one_past_end_expr(v->getInit(), arr_d, arr_n)) end_ptrs.insert(v);
            }
            return true;
        }

        bool VisitForStmt(const ForStmt* stmt) {
            if (stmt && owner.in_scope(stmt->getForLoc()))
                owner.check_loop_off_by_one(stmt->getCond(), stmt->getBody(), end_ptrs);
            return true;
        }

        bool VisitWhileStmt(const WhileStmt* stmt) {
            if (stmt && owner.in_scope(stmt->getWhileLoc()))
                owner.check_loop_off_by_one(stmt->getCond(), stmt->getBody(), end_ptrs);
            return true;
        }

        bool VisitIfStmt(const IfStmt* stmt) {
            if (stmt && !stmt->isConstexpr() && !stmt->isConsteval() &&
                owner.in_scope(stmt->getIfLoc()))
                owner.check_loop_off_by_one(stmt->getCond(), stmt->getThen(), end_ptrs);
            return true;
        }
    };

    void handle_call(const CallExpr* call, FlowState& state, const FunctionDecl* enclosing_fn,
                     bool diagnose) {
        const auto* fn = call->getDirectCallee();
        if (!fn) {
            // Indirect call: invalidate local char arrays and escaped pointer/int slots
            // for any non-const pointer or non-const lvalue-reference argument.
            const FunctionProtoType* fpt = nullptr;
            if (const Expr* callee = call->getCallee()) {
                QualType ct = callee->getType().getCanonicalType();
                if (ct->isPointerType()) ct = ct->getPointeeType().getCanonicalType();
                fpt = ct->getAs<FunctionProtoType>();
            }
            for (unsigned i = 0; i < call->getNumArgs(); ++i) {
                const Expr* arg = call->getArg(i);
                invalidate_closure_arg(arg, state, enclosing_fn);
                if (fpt && i < fpt->getNumParams()) {
                    const QualType pt = fpt->getParamType(i).getCanonicalType();
                    if (is_non_const_pointee_ptr(pt)) {
                        invalidate_mutable_arg(arg, /*is_ref=*/false, state, enclosing_fn);
                    } else if (pt->isLValueReferenceType() &&
                               !pt.getNonReferenceType().isConstQualified()) {
                        invalidate_mutable_arg(arg, /*is_ref=*/true, state, enclosing_fn);
                    }
                } else {
                    const QualType t = arg->getType().getCanonicalType();
                    if (is_non_const_pointee_ptr(t)) {
                        invalidate_mutable_arg(arg, /*is_ref=*/false, state, enclosing_fn);
                    }
                }
            }
            return;
        }
        if (isa<CXXMethodDecl>(fn) || !fn->getIdentifier()) {
            const auto* md = dyn_cast<CXXMethodDecl>(fn);
            // Implicit-object and static member CXXOperatorCallExprs both store
            // the object expression at arg 0; explicit-object (deducing-this)
            // member operators include it as parameter 0.
            const unsigned start_idx =
                isa<CXXOperatorCallExpr>(call) && md && !md->isExplicitObjectMemberFunction() ? 1u
                                                                                             : 0u;
            // Invalidate mutable captures when invoking a lambda object directly.
            if (const auto* mcall = dyn_cast<CXXMemberCallExpr>(call)) {
                invalidate_closure_arg(mcall->getImplicitObjectArgument(), state, enclosing_fn);
            } else if (start_idx == 1u && call->getNumArgs() >= 1) {
                invalidate_closure_arg(call->getArg(0), state, enclosing_fn);
            }
            // For member and operator calls, invalidate any non-const pointer,
            // lvalue-reference, or escaping closure argument (including pointers
            // passed through an ellipsis).
            for (unsigned i = start_idx; i < call->getNumArgs(); ++i) {
                invalidate_closure_arg(call->getArg(i), state, enclosing_fn);
                const unsigned param_idx = i - start_idx;
                if (param_idx < fn->getNumParams()) {
                    const QualType pt = fn->getParamDecl(param_idx)->getType().getCanonicalType();
                    if (is_non_const_pointee_ptr(pt)) {
                        invalidate_mutable_arg(call->getArg(i), /*is_ref=*/false, state,
                                               enclosing_fn);
                    } else if (pt->isLValueReferenceType() &&
                               !pt.getNonReferenceType().isConstQualified()) {
                        invalidate_mutable_arg(call->getArg(i), /*is_ref=*/true, state,
                                               enclosing_fn);
                    }
                } else {
                    const QualType arg_t = call->getArg(i)->getType().getCanonicalType();
                    if (is_non_const_pointee_ptr(arg_t)) {
                        invalidate_mutable_arg(call->getArg(i), /*is_ref=*/false, state,
                                               enclosing_fn);
                    }
                }
            }
            return;
        }
        const llvm::StringRef name = fn->getName();

        // 1. Unbounded dangerous C-string write functions.
        if (name == "strcpy" || name == "__builtin_strcpy" || name == "__builtin___strcpy_chk" ||
            name == "strcat" || name == "__builtin_strcat" || name == "__builtin___strcat_chk" ||
            name == "stpcpy" || name == "__builtin_stpcpy" || name == "__builtin___stpcpy_chk" ||
            name == "gets" || name == "sprintf" || name == "__builtin_sprintf" ||
            name == "__builtin___sprintf_chk" || name == "vsprintf" ||
            name == "__builtin_vsprintf" || name == "__builtin___vsprintf_chk") {
            if (diagnose) {
                report(call->getSourceRange(),
                       "unbounded C-string function '" + name.str() +
                           "' risks buffer overflow; use bounded_cstring_writer or snprintf");
            }
            if (diagnose) {
                if (name == "sprintf" || name == "__builtin_sprintf" || name == "vsprintf" ||
                    name == "__builtin_vsprintf") {
                    if (call->getNumArgs() >= 2 && !is_string_literal_expr(call->getArg(1)))
                        report(call->getArg(1)->getSourceRange(),
                               "non-literal format string passed to '" + name.str() + "'");
                } else if (name == "__builtin___sprintf_chk" ||
                           name == "__builtin___vsprintf_chk") {
                    if (call->getNumArgs() >= 4 && !is_string_literal_expr(call->getArg(3)))
                        report(call->getArg(3)->getSourceRange(),
                               "non-literal format string passed to '" + name.str() + "'");
                }
            }
            return;
        }

        auto check_format_call = [&](unsigned fmt_idx, bool is_va_list) {
            if (call->getNumArgs() <= fmt_idx) return;
            const Expr* fmt_arg = call->getArg(fmt_idx);
            if (!is_string_literal_expr(fmt_arg)) {
                if (diagnose) {
                    report(fmt_arg->getSourceRange(),
                           "non-literal format string passed to '" + name.str() + "'");
                }
                if (!is_va_list) {
                    for (unsigned i = fmt_idx + 1; i < call->getNumArgs(); ++i) {
                        const QualType arg_t = call->getArg(i)->getType().getCanonicalType();
                        if (is_non_const_pointee_ptr(arg_t)) {
                            invalidate_mutable_arg(call->getArg(i), /*is_ref=*/false, state,
                                                   enclosing_fn);
                        }
                    }
                }
                return;
            }
            if (is_va_list) return;
            std::vector<const StringLiteral*> lits;
            collect_format_string_literals(fmt_arg, lits);
            std::set<std::tuple<unsigned, bool, unsigned>> reported_specs;
            std::set<unsigned> all_n_args;
            for (const StringLiteral* lit : lits) {
                FlowState lit_state = state;
                for (const FormatEvent& ev : parse_format_events(lit->getString())) {
                    if (ev.kind == FormatEvent::PercentN) {
                        all_n_args.insert(ev.arg_idx);
                        const unsigned n_pos = fmt_idx + 1 + ev.arg_idx;
                        if (n_pos < call->getNumArgs()) {
                            std::set<const VarDecl*> touched;
                            collect_aliased_char_arrays(call->getArg(n_pos), lit_state,
                                                        enclosing_fn, touched);
                            invalidate_arrays(lit_state, touched);
                        }
                        continue;
                    }
                    if (!diagnose) continue;
                    const unsigned arg_pos = fmt_idx + 1 + ev.arg_idx;
                    const unsigned prec_pos =
                        ev.has_dynamic_precision ? (fmt_idx + 1 + ev.prec_arg_idx) : 0u;
                    if (reported_specs.count({arg_pos, ev.has_dynamic_precision, prec_pos}) != 0)
                        continue;
                    if (ev.has_dynamic_precision && prec_pos < call->getNumArgs() &&
                        expr_is_proven_nonnegative(call->getArg(prec_pos), state, enclosing_fn))
                        continue;
                    if (arg_pos < call->getNumArgs() &&
                        !expr_is_proven_nul(call->getArg(arg_pos), lit_state, enclosing_fn)) {
                        reported_specs.emplace(arg_pos, ev.has_dynamic_precision, prec_pos);
                        const std::string why =
                            describe_unproven_nul(call->getArg(arg_pos), lit_state, enclosing_fn);
                        if (ev.has_dynamic_precision) {
                            report(call->getArg(arg_pos)->getSourceRange(),
                                   why + " passed to '%.*s' in '" + name.str() +
                                       "' with precision not proven nonnegative (negative "
                                       "precision makes '%.*s' unbounded); clamp precision to >= "
                                       "0, use c_string_view, or SAFECPP_NUL_TERMINATED");
                        } else {
                            report(call->getArg(arg_pos)->getSourceRange(),
                                   why + " passed to unbounded '%s' in '" + name.str() +
                                       "'; use '%.*s', c_string_view, or "
                                       "SAFECPP_NUL_TERMINATED");
                        }
                    }
                }
            }
            for (unsigned n_idx : all_n_args) {
                const unsigned arg_pos = fmt_idx + 1 + n_idx;
                if (arg_pos < call->getNumArgs()) {
                    invalidate_mutable_arg(call->getArg(arg_pos), /*is_ref=*/false, state,
                                           enclosing_fn);
                }
            }
        };

        const bool is_vsnprintf =
            (name == "vsnprintf" || name == "__builtin_vsnprintf" ||
             name == "__builtin___vsnprintf_chk");
        const bool is_snprintf_chk =
            (name == "__builtin___snprintf_chk" || name == "__builtin___vsnprintf_chk");
        const bool is_snprintf =
            (is_vsnprintf || name == "snprintf" || name == "__builtin_snprintf" ||
             name == "__builtin___snprintf_chk");
        const bool is_strncpy =
            (name == "strncpy" || name == "__builtin_strncpy" ||
             name == "__builtin___strncpy_chk" || name == "stpncpy" ||
             name == "__builtin_stpncpy" || name == "__builtin___stpncpy_chk");
        const bool is_strncat =
            (name == "strncat" || name == "__builtin_strncat" ||
             name == "__builtin___strncat_chk");
        const bool is_strlcpy = (name == "strlcpy");
        const bool is_strlcat = (name == "strlcat");

        const unsigned snprintf_fmt_idx = is_snprintf_chk ? 4u : 2u;
        if (is_snprintf && call->getNumArgs() > snprintf_fmt_idx) {
            if (diagnose) {
                if (const auto* pd = direct_pointer_decl(call->getArg(0));
                    pd && is_sizeof_of_decl(call->getArg(1), pd)) {
                    report(call->getArg(1)->getSourceRange(),
                           "sizeof pointer passed as buffer capacity to '" + name.str() +
                               "'; pass the buffer length instead");
                }
            }
            check_format_call(snprintf_fmt_idx, is_vsnprintf);
            // snprintf NUL-terminates direct unadjusted destination buffer only when n is statically > 0.
            uint64_t nval = 0;
            if (eval_u64(call->getArg(1), nval) && nval > 0) {
                if (const VarDecl* dv =
                        direct_unadjusted_local_var(call->getArg(0), enclosing_fn)) {
                    uint64_t cap = 0;
                    if (is_char_array_var(dv, cap)) {
                        state.proven_nul.insert(dv);
                        state.proven_nul_tail.erase(dv);
                    }
                }
            }
            return;
        }

        if (is_strncpy && call->getNumArgs() >= 3) {
            if (diagnose) {
                if (const auto* pd = direct_pointer_decl(call->getArg(0));
                    pd && is_sizeof_of_decl(call->getArg(2), pd)) {
                    report(call->getArg(2)->getSourceRange(),
                           "sizeof pointer passed as buffer capacity to '" + name.str() +
                               "'; pass the buffer length instead");
                }
            }
            // strncpy does NOT guarantee NUL termination of destination when strlen(src) >= n.
            std::set<const VarDecl*> touched;
            collect_aliased_char_arrays(call->getArg(0), state, enclosing_fn, touched);
            invalidate_arrays(state, touched);
            return;
        }

        if (is_strncat && call->getNumArgs() >= 3) {
            if (diagnose) {
                if (!expr_is_proven_nul(call->getArg(0), state, enclosing_fn)) {
                    const std::string why =
                        describe_unproven_nul(call->getArg(0), state, enclosing_fn);
                    report(call->getArg(0)->getSourceRange(),
                           why + " passed to '" + name.str() + "'");
                }
                if (const auto* pd = direct_pointer_decl(call->getArg(0));
                    pd && is_sizeof_of_decl(call->getArg(2), pd)) {
                    report(call->getArg(2)->getSourceRange(),
                           "sizeof pointer passed as buffer capacity to '" + name.str() +
                               "'; pass the buffer length instead");
                }
                uint64_t dst_cap = 0;
                if (const auto* dst_arr = direct_array_decl(call->getArg(0), dst_cap)) {
                    uint64_t nval = 0;
                    if (eval_u64(call->getArg(2), nval) && nval >= dst_cap) {
                        report(call->getArg(2)->getSourceRange(),
                               "strncat size argument does not reserve space for the trailing NUL "
                               "terminator (off-by-one)");
                    } else if (const auto* sub = dyn_cast<BinaryOperator>(
                                   call->getArg(2)->IgnoreParenImpCasts());
                               sub && sub->getOpcode() == BO_Sub) {
                        uint64_t lhs_val = 0;
                        if (eval_u64(sub->getLHS(), lhs_val) && lhs_val >= dst_cap &&
                            is_strlen_of_decl(sub->getRHS(), dst_arr)) {
                            report(call->getArg(2)->getSourceRange(),
                                   "strncat size omits '- 1' for the trailing NUL terminator "
                                   "(off-by-one)");
                        }
                    }
                }
            }
            return;
        }

        if ((is_strlcpy || is_strlcat) && call->getNumArgs() >= 3) {
            if (diagnose) {
                if (const auto* pd = direct_pointer_decl(call->getArg(0));
                    pd && is_sizeof_of_decl(call->getArg(2), pd)) {
                    report(call->getArg(2)->getSourceRange(),
                           "sizeof pointer passed as buffer capacity to '" + name.str() +
                               "'; pass the buffer length instead");
                }
                if (!expr_is_proven_nul(call->getArg(1), state, enclosing_fn)) {
                    const std::string why =
                        describe_unproven_nul(call->getArg(1), state, enclosing_fn);
                    report(call->getArg(1)->getSourceRange(),
                           why + " passed to '" + name.str() + "'");
                }
            }
            if (is_strlcpy) {
                uint64_t nval = 0;
                if (eval_u64(call->getArg(2), nval) && nval > 0) {
                    if (const VarDecl* dv =
                            direct_unadjusted_local_var(call->getArg(0), enclosing_fn)) {
                        uint64_t cap = 0;
                        if (is_char_array_var(dv, cap)) {
                            state.proven_nul.insert(dv);
                            state.proven_nul_tail.erase(dv);
                        }
                    }
                }
            } else {
                // strlcat does not NUL-terminate when no terminator exists within size;
                // preserve an existing proof, and conservatively clear proven_nul_tail
                // unless size is statically 0.
                uint64_t nval = 0;
                if (!(eval_u64(call->getArg(2), nval) && nval == 0)) {
                    std::set<const VarDecl*> touched;
                    collect_aliased_char_arrays(call->getArg(0), state, enclosing_fn, touched);
                    for (const VarDecl* arr : touched) state.proven_nul_tail.erase(arr);
                }
            }
            return;
        }

        // 3. printf / fprintf / dprintf / syslog format string & unbounded %s checks.
        //    va_list variants (vprintf / vfprintf / vdprintf / vsyslog) only check
        //    the format string because their formatted arguments are not CallExpr varargs.
        int fmt_idx = -1;
        bool is_va_list_fmt = false;
        if (name == "printf" || name == "__builtin_printf") {
            fmt_idx = 0;
        } else if (name == "vprintf" || name == "__builtin_vprintf") {
            fmt_idx = 0;
            is_va_list_fmt = true;
        } else if (name == "fprintf" || name == "__builtin_fprintf" || name == "dprintf" ||
                   name == "syslog") {
            fmt_idx = 1;
        } else if (name == "vfprintf" || name == "__builtin_vfprintf" || name == "vdprintf" ||
                   name == "vsyslog") {
            fmt_idx = 1;
            is_va_list_fmt = true;
        }
        if (fmt_idx >= 0 && call->getNumArgs() > static_cast<unsigned>(fmt_idx)) {
            check_format_call(static_cast<unsigned>(fmt_idx), is_va_list_fmt);
            return;
        }

        // 4. Unbounded C-string read sinks (whitelist proof required!).
        auto check_read_arg = [&](unsigned idx) {
            if (!diagnose || idx >= call->getNumArgs()) return;
            if (!expr_is_proven_nul(call->getArg(idx), state, enclosing_fn)) {
                const std::string why =
                    describe_unproven_nul(call->getArg(idx), state, enclosing_fn);
                report(call->getArg(idx)->getSourceRange(),
                       why + " passed to C-string function '" + name.str() +
                           "'; use bounded_strlen, c_string_view, or SAFECPP_NUL_TERMINATED");
            }
        };
        if (name == "strtol" || name == "strtoul" || name == "strtoll" || name == "strtoull" ||
            name == "strtod" || name == "strtof" || name == "strtold" || name == "strtoimax" ||
            name == "strtoumax") {
            check_read_arg(0);
            if (call->getNumArgs() >= 2) {
                // Collect input-buffer aliases before modifying endptr slots so
                // self-referential calls like strtol(end, &end, 10) keep them.
                std::set<const VarDecl*> src_aliases;
                collect_aliased_char_arrays(call->getArg(0), state, enclosing_fn, src_aliases);
                std::set<const VarDecl*> end_slots;
                collect_aliased_local_ptrs_or_ints(call->getArg(1), state, enclosing_fn,
                                                   end_slots);
                const bool strong_update = [&]() {
                    if (end_slots.size() != 1) return false;
                    bool crossed = false;
                    const Expr* inner = unwrap_byte_casts(call->getArg(1), crossed);
                    const Expr* addr = inner ? addr_of_operand(inner) : nullptr;
                    if (!addr) return false;
                    const auto* ref = dyn_cast<DeclRefExpr>(addr->IgnoreParenImpCasts());
                    if (!ref) return false;
                    const auto* v = dyn_cast<VarDecl>(ref->getDecl());
                    return v && (!enclosing_fn || v->getDeclContext() == enclosing_fn) &&
                           v->hasLocalStorage() && v->getType()->isPointerType();
                }();
                for (const VarDecl* slot : end_slots) {
                    state.proven_nul.erase(slot);
                    state.nonneg_ints.erase(slot);
                    if (strong_update) {
                        state.ptr_aliases.erase(slot);
                        state.ptr_ptr_aliases.erase(slot);
                    }
                    if (slot->getType()->isPointerType() && !src_aliases.empty()) {
                        auto& dst = state.ptr_aliases[slot];
                        dst.insert(src_aliases.begin(), src_aliases.end());
                    }
                }
            }
            return;
        }
        if (name == "strlen" || name == "__builtin_strlen" || name == "strdup" ||
            name == "__builtin_strdup" || name == "atoi" || name == "atol" || name == "atoll" ||
            name == "atof" || name == "puts" || name == "__builtin_puts" || name == "strchr" ||
            name == "__builtin_strchr" || name == "strrchr" || name == "__builtin_strrchr") {
            check_read_arg(0);
            return;
        }
        if (name == "strcmp" || name == "__builtin_strcmp" || name == "strcasecmp" ||
            name == "__builtin_strcasecmp" || name == "strstr" || name == "__builtin_strstr" ||
            name == "strcasestr" || name == "strpbrk" || name == "__builtin_strpbrk" ||
            name == "strspn" || name == "__builtin_strspn" || name == "strcspn" ||
            name == "__builtin_strcspn") {
            check_read_arg(0);
            check_read_arg(1);
            return;
        }

        // 5. Raw byte-populating calls (including via local pointer aliases!).
        if (name == "memcpy" || name == "__builtin_memcpy" || name == "__builtin___memcpy_chk" ||
            name == "memmove" || name == "__builtin_memmove" ||
            name == "__builtin___memmove_chk" || name == "read" || name == "pread" ||
            name == "recv" || name == "recvfrom" || name == "fread") {
            const unsigned dst_idx = (name == "read" || name == "pread" || name == "recv" ||
                                      name == "recvfrom")
                                         ? 1
                                         : 0;
            uint64_t len_val = 0;
            if (name != "fread" && call->getNumArgs() > 2 &&
                eval_u64(call->getArg(2), len_val) && len_val == 0)
                return;
            if (dst_idx < call->getNumArgs()) {
                std::set<const VarDecl*> touched;
                collect_aliased_char_arrays(call->getArg(dst_idx), state, enclosing_fn, touched);
                invalidate_arrays(state, touched);
                std::set<const VarDecl*> touched_slots;
                collect_aliased_local_ptrs_or_ints(call->getArg(dst_idx), state, enclosing_fn,
                                                   touched_slots);
                invalidate_local_vars(state, touched_slots);
            }
            return;
        }
        if (name == "memset" || name == "__builtin_memset" || name == "__builtin___memset_chk") {
            if (call->getNumArgs() >= 3) {
                uint64_t len_val = 0;
                const bool known_len = eval_u64(call->getArg(2), len_val);
                if (known_len && len_val == 0) return;
                std::set<const VarDecl*> touched_slots;
                collect_aliased_local_ptrs_or_ints(call->getArg(0), state, enclosing_fn,
                                                   touched_slots);
                invalidate_local_vars(state, touched_slots);
                uint64_t ch = 1;
                const bool is_zero_fill = eval_u64(call->getArg(1), ch) && ch == 0;
                if (is_zero_fill && known_len && len_val > 0) {
                    if (const VarDecl* dv =
                            direct_unadjusted_local_var(call->getArg(0), enclosing_fn)) {
                        uint64_t cap = 0;
                        if (is_char_array_var(dv, cap)) {
                            state.proven_nul.insert(dv);
                            if (len_val >= cap) state.proven_nul_tail.insert(dv);
                            return;
                        }
                    }
                }
                std::set<const VarDecl*> touched;
                collect_aliased_char_arrays(call->getArg(0), state, enclosing_fn, touched);
                invalidate_arrays(state, touched);
            }
            return;
        }
        if (name == "bzero" || name == "__builtin_bzero" || name == "explicit_bzero") {
            if (call->getNumArgs() >= 2) {
                uint64_t len_val = 0;
                const bool known_len = eval_u64(call->getArg(1), len_val);
                if (known_len && len_val == 0) return;
                std::set<const VarDecl*> touched_slots;
                collect_aliased_local_ptrs_or_ints(call->getArg(0), state, enclosing_fn,
                                                   touched_slots);
                invalidate_local_vars(state, touched_slots);
                if (known_len && len_val > 0) {
                    if (const VarDecl* dv =
                            direct_unadjusted_local_var(call->getArg(0), enclosing_fn)) {
                        uint64_t cap = 0;
                        if (is_char_array_var(dv, cap)) {
                            state.proven_nul.insert(dv);
                            if (len_val >= cap) state.proven_nul_tail.insert(dv);
                        }
                    }
                }
            }
            return;
        }

        // 6. Any other function taking a mutable pointer or lvalue-reference argument
        //    (including mutable pointers passed through an ellipsis) may overwrite aliased
        //    local char arrays or local pointer/integer slots unless annotated
        //    SAFECPP_NUL_TERMINATED on that parameter.
        for (unsigned i = 0; i < call->getNumArgs(); ++i) {
            invalidate_closure_arg(call->getArg(i), state, enclosing_fn);
            if (i < fn->getNumParams()) {
                const ParmVarDecl* param = fn->getParamDecl(i);
                const QualType pt = param->getType().getCanonicalType();
                if (decl_has_annot_any_redecl(param, "safecpp.nul_terminated")) continue;
                if (is_non_const_pointee_ptr(pt)) {
                    invalidate_mutable_arg(call->getArg(i), /*is_ref=*/false, state, enclosing_fn);
                } else if (pt->isLValueReferenceType() &&
                           !pt.getNonReferenceType().isConstQualified()) {
                    invalidate_mutable_arg(call->getArg(i), /*is_ref=*/true, state, enclosing_fn);
                }
            } else {
                const QualType arg_t = call->getArg(i)->getType().getCanonicalType();
                if (is_non_const_pointee_ptr(arg_t)) {
                    invalidate_mutable_arg(call->getArg(i), /*is_ref=*/false, state, enclosing_fn);
                }
            }
        }
    }

    struct StmtFlow : public RecursiveASTVisitor<StmtFlow> {
        CStringSafetyVisitor& owner;
        const FunctionDecl* fn;
        FlowState& state;
        bool diagnose;

        const llvm::DenseSet<const Stmt*>& cfg_stmts;
        const Stmt* root_stmt = nullptr;

        StmtFlow(CStringSafetyVisitor& o, const FunctionDecl* f, FlowState& s, bool d,
                 const llvm::DenseSet<const Stmt*>& c, const Stmt* r)
            : owner(o), fn(f), state(s), diagnose(d), cfg_stmts(c), root_stmt(r) {}

        bool TraverseStmt(Stmt* stmt) {
            if (!stmt) return true;
            if (stmt != root_stmt && cfg_stmts.count(stmt) != 0) return true;
            return RecursiveASTVisitor<StmtFlow>::TraverseStmt(stmt);
        }

        bool TraverseConceptDecl(ConceptDecl*) { return true; }
        bool TraverseUnaryExprOrTypeTraitExpr(UnaryExprOrTypeTraitExpr*) { return true; }
        bool TraverseCXXNoexceptExpr(CXXNoexceptExpr*) { return true; }
        bool TraverseRequiresExpr(RequiresExpr*) { return true; }
        bool TraverseDecltypeTypeLoc(DecltypeTypeLoc, bool = true) { return true; }
        bool TraverseDecltypeType(DecltypeType*, bool = true) { return true; }
        bool TraverseTypeOfExprTypeLoc(TypeOfExprTypeLoc, bool = true) { return true; }
        bool TraverseTypeOfExprType(TypeOfExprType*, bool = true) { return true; }

        bool TraverseCXXTypeidExpr(CXXTypeidExpr* expr) {
            if (!expr || expr->isTypeOperand() || !expr->isPotentiallyEvaluated()) return true;
            return TraverseStmt(expr->getExprOperand());
        }

        bool TraverseCallExpr(CallExpr* call) {
            if (!call) return true;
            if (call->isUnevaluatedBuiltinCall(owner.context)) return true;
            return RecursiveASTVisitor<StmtFlow>::TraverseCallExpr(call);
        }

        bool TraverseLambdaExpr(LambdaExpr*) { return true; }

        bool TraverseIfStmt(IfStmt* stmt) {
            if (!stmt) return true;
            if (stmt->isConsteval()) {
                Stmt* runtime_branch =
                    stmt->isNonNegatedConsteval() ? stmt->getElse() : stmt->getThen();
                return !runtime_branch || TraverseStmt(runtime_branch);
            }
            if (stmt->isConstexpr()) {
                if (auto selected = stmt->getNondiscardedCase(owner.context)) {
                    if (stmt->getInit() && !TraverseStmt(stmt->getInit())) return false;
                    if (stmt->getConditionVariableDeclStmt() &&
                        !TraverseStmt(stmt->getConditionVariableDeclStmt()))
                        return false;
                    return !*selected || TraverseStmt(*selected);
                }
            }
            return RecursiveASTVisitor<StmtFlow>::TraverseIfStmt(stmt);
        }

        bool VisitDeclStmt(const DeclStmt* ds) {
            for (const Decl* d : ds->decls()) {
                const auto* v = dyn_cast<VarDecl>(d);
                if (!v || !v->hasLocalStorage()) continue;
                uint64_t cap = 0;
                if (is_char_array_var(v, cap)) {
                    bool tail = false;
                    if (v->hasInit() && char_array_init_is_nul_terminated(v->getInit(), cap, tail)) {
                        state.proven_nul.insert(v);
                        if (tail) state.proven_nul_tail.insert(v);
                    } else {
                        state.proven_nul.erase(v);
                        state.proven_nul_tail.erase(v);
                    }
                } else if (v->getType()->isPointerType()) {
                    state.ptr_aliases.erase(v);
                    state.ptr_ptr_aliases.erase(v);
                    if (v->hasInit()) {
                        std::set<const VarDecl*> aliases;
                        owner.collect_aliased_char_arrays(v->getInit(), state, fn, aliases);
                        if (!aliases.empty()) state.ptr_aliases[v] = std::move(aliases);
                        if (is_non_const_pointee_ptr(v->getType())) {
                            std::set<const VarDecl*> slot_aliases;
                            owner.collect_aliased_local_ptrs_or_ints(v->getInit(), state, fn,
                                                                     slot_aliases);
                            if (!slot_aliases.empty())
                                state.ptr_ptr_aliases[v] = std::move(slot_aliases);
                        }
                    }
                    if (!decl_has_annot_any_redecl(v, "safecpp.non_nul_bytes") &&
                        (decl_has_annot_any_redecl(v, "safecpp.nul_terminated") ||
                         (v->hasInit() && owner.expr_is_proven_nul(v->getInit(), state, fn)))) {
                        state.proven_nul.insert(v);
                    } else {
                        state.proven_nul.erase(v);
                    }
                } else if (is_lambda_type(v->getType())) {
                    state.ptr_aliases.erase(v);
                    state.ptr_ptr_aliases.erase(v);
                    if (v->hasInit()) {
                        std::set<const VarDecl*> cap_arrays;
                        std::set<const VarDecl*> cap_slots;
                        owner.collect_closure_captures(v->getInit(), state, fn, cap_arrays,
                                                       cap_slots);
                        if (!cap_arrays.empty()) state.ptr_aliases[v] = std::move(cap_arrays);
                        if (!cap_slots.empty()) state.ptr_ptr_aliases[v] = std::move(cap_slots);
                    }
                } else if (v->getType()->isReferenceType()) {
                    state.ptr_aliases.erase(v);
                    state.ptr_ptr_aliases.erase(v);
                    if (v->hasInit()) {
                        const QualType nt = v->getType().getNonReferenceType();
                        if (!nt.isConstQualified()) {
                            std::set<const VarDecl*> slot_aliases;
                            owner.collect_mutable_ref_targets(v->getInit(), state, fn,
                                                              slot_aliases);
                            if (!slot_aliases.empty())
                                state.ptr_ptr_aliases[v] = std::move(slot_aliases);
                            // For pointer references backed by live local slots, resolve
                            // backing arrays dynamically via ptr_ptr_aliases instead of
                            // storing a snapshot that goes stale on reassignment.
                            if (!nt->isPointerType() ||
                                state.ptr_ptr_aliases.find(v) == state.ptr_ptr_aliases.end()) {
                                std::set<const VarDecl*> arr_aliases;
                                owner.collect_ref_array_aliases(v->getInit(), state, fn,
                                                                arr_aliases);
                                if (!arr_aliases.empty())
                                    state.ptr_aliases[v] = std::move(arr_aliases);
                            }
                        } else if (is_non_const_pointee_ptr(nt)) {
                            std::set<const VarDecl*> slot_aliases;
                            owner.collect_mutable_ref_targets(v->getInit(), state, fn,
                                                              slot_aliases);
                            if (!slot_aliases.empty()) {
                                state.ptr_ptr_aliases[v] = std::move(slot_aliases);
                            } else {
                                std::set<const VarDecl*> arr_aliases;
                                owner.collect_ref_array_aliases(v->getInit(), state, fn,
                                                                arr_aliases);
                                if (!arr_aliases.empty())
                                    state.ptr_aliases[v] = std::move(arr_aliases);
                            }
                        }
                    }
                } else if (v->getType()->isIntegerType()) {
                    if (v->hasInit() && owner.expr_is_proven_nonnegative(v->getInit(), state, fn)) {
                        state.nonneg_ints.insert(v);
                    } else {
                        state.nonneg_ints.erase(v);
                    }
                }
            }
            return true;
        }

        void invalidate_lvalue_mutation(const Expr* lhs) {
            if (!lhs) return;
            lhs = lhs->IgnoreParenImpCasts();
            if (const auto* ref = dyn_cast<DeclRefExpr>(lhs)) {
                if (const auto* v = dyn_cast<VarDecl>(ref->getDecl())) {
                    if (v->getType()->isPointerType())
                        state.proven_nul.erase(v);
                    else if (v->getType()->isIntegerType())
                        state.nonneg_ints.erase(v);
                    else if (v->getType()->isReferenceType()) {
                        if (is_plain_char_type(v->getType().getNonReferenceType())) {
                            if (auto it = state.ptr_aliases.find(v); it != state.ptr_aliases.end())
                                invalidate_arrays(state, it->second);
                        }
                        if (auto it = state.ptr_ptr_aliases.find(v);
                            it != state.ptr_ptr_aliases.end())
                            invalidate_local_vars(state, it->second);
                    }
                }
                return;
            }
            if (const auto* sub = dyn_cast<ArraySubscriptExpr>(lhs)) {
                if (const VarDecl* dv = direct_unadjusted_local_var(sub->getBase(), fn)) {
                    uint64_t cap = 0;
                    if (is_char_array_var(dv, cap)) {
                        int64_t idx = 0;
                        const bool const_idx = owner.eval_i64(sub->getIdx(), idx);
                        const bool safe_interior =
                            state.proven_nul_tail.count(dv) != 0 && const_idx && idx >= 0 &&
                            static_cast<uint64_t>(idx) + 1 < cap;
                        if (!safe_interior) {
                            std::set<const VarDecl*> single{dv};
                            invalidate_arrays(state, single);
                        }
                        return;
                    }
                }
                std::set<const VarDecl*> touched_slots;
                owner.collect_aliased_local_ptrs_or_ints(sub->getBase(), state, fn, touched_slots);
                invalidate_local_vars(state, touched_slots);
                std::set<const VarDecl*> touched;
                owner.collect_aliased_char_arrays(sub->getBase(), state, fn, touched);
                invalidate_arrays(state, touched);
                return;
            }
            if (const auto* deref = dyn_cast<UnaryOperator>(lhs);
                deref && deref->getOpcode() == UO_Deref) {
                const Expr* pexpr = deref->getSubExpr()->IgnoreParenImpCasts();
                if (const auto* inc = dyn_cast<UnaryOperator>(pexpr);
                    inc && (inc->getOpcode() == UO_PostInc || inc->getOpcode() == UO_PreInc ||
                            inc->getOpcode() == UO_PostDec || inc->getOpcode() == UO_PreDec)) {
                    pexpr = inc->getSubExpr();
                }
                std::set<const VarDecl*> touched_slots;
                owner.collect_aliased_local_ptrs_or_ints(pexpr, state, fn, touched_slots);
                invalidate_local_vars(state, touched_slots);
                std::set<const VarDecl*> touched;
                owner.collect_aliased_char_arrays(pexpr, state, fn, touched);
                invalidate_arrays(state, touched);
            }
        }

        void assign_indirect_slots(const std::set<const VarDecl*>& touched_slots, const Expr* rhs,
                                   std::set<const VarDecl*>* rhs_char_aliases_out = nullptr) {
            if (touched_slots.empty()) {
                if (rhs_char_aliases_out)
                    owner.collect_aliased_char_arrays(rhs, state, fn, *rhs_char_aliases_out);
                return;
            }
            std::set<const VarDecl*> rhs_char_aliases;
            owner.collect_aliased_char_arrays(rhs, state, fn, rhs_char_aliases);
            std::set<const VarDecl*> rhs_slot_aliases;
            owner.collect_aliased_local_ptrs_or_ints(rhs, state, fn, rhs_slot_aliases);
            const bool unambiguous = (touched_slots.size() == 1);
            for (const VarDecl* slot : touched_slots) {
                state.proven_nul.erase(slot);
                state.nonneg_ints.erase(slot);
                if (unambiguous) {
                    state.ptr_aliases.erase(slot);
                    state.ptr_ptr_aliases.erase(slot);
                }
                if (slot->getType()->isPointerType()) {
                    if (!rhs_char_aliases.empty()) {
                        auto& dst = state.ptr_aliases[slot];
                        dst.insert(rhs_char_aliases.begin(), rhs_char_aliases.end());
                    }
                    if (is_non_const_pointee_ptr(slot->getType()) && !rhs_slot_aliases.empty()) {
                        auto& dst = state.ptr_ptr_aliases[slot];
                        dst.insert(rhs_slot_aliases.begin(), rhs_slot_aliases.end());
                    }
                }
            }
            if (rhs_char_aliases_out) *rhs_char_aliases_out = std::move(rhs_char_aliases);
        }

        bool VisitBinaryOperator(const BinaryOperator* bin) {
            if (bin->getOpcode() == BO_AddAssign) {
                if (diagnose) {
                    if (const auto* call = dyn_cast<CallExpr>(bin->getRHS()->IgnoreParenCasts())) {
                        if (const auto* callee = call->getDirectCallee();
                            callee && !isa<CXXMethodDecl>(callee) && callee->getIdentifier()) {
                            const llvm::StringRef cname = callee->getName();
                            if (cname == "snprintf" || cname == "__builtin_snprintf" ||
                                cname == "__builtin___snprintf_chk" || cname == "vsnprintf" ||
                                cname == "__builtin_vsnprintf" ||
                                cname == "__builtin___vsnprintf_chk") {
                                owner.report(
                                    bin->getSourceRange(),
                                    "unchecked accumulation of '" + cname.str() +
                                        "' return value can overflow on truncation or negative "
                                        "error; check 0 <= ret < remaining");
                            }
                        }
                    }
                }
                invalidate_lvalue_mutation(bin->getLHS());
                return true;
            }
            if (bin->isCompoundAssignmentOp()) {
                invalidate_lvalue_mutation(bin->getLHS());
                return true;
            }
            if (bin->getOpcode() != BO_Assign) return true;
            const Expr* lhs = bin->getLHS()->IgnoreParenImpCasts();
            const Expr* rhs = bin->getRHS();

            // `buf[k] = ...`
            if (const auto* sub = dyn_cast<ArraySubscriptExpr>(lhs)) {
                if (const VarDecl* dv = direct_unadjusted_local_var(sub->getBase(), fn)) {
                    uint64_t cap = 0;
                    if (is_char_array_var(dv, cap)) {
                        int64_t idx = 0;
                        const bool const_idx = owner.eval_i64(sub->getIdx(), idx);
                        const bool oob =
                            const_idx && (idx < 0 || static_cast<uint64_t>(idx) >= cap);
                        if (is_zero_char_expr(rhs)) {
                            if (!oob) {
                                state.proven_nul.insert(dv);
                                if (const_idx && static_cast<uint64_t>(idx) + 1 == cap)
                                    state.proven_nul_tail.insert(dv);
                            }
                        } else {
                            // Writing non-zero into buf[k]: preserves NUL only if
                            // proven_nul_tail holds AND constant 0 <= k < cap - 1.
                            const bool safe_interior =
                                state.proven_nul_tail.count(dv) != 0 && const_idx && idx >= 0 &&
                                static_cast<uint64_t>(idx) + 1 < cap;
                            if (!safe_interior) {
                                std::set<const VarDecl*> single{dv};
                                invalidate_arrays(state, single);
                            }
                        }
                        return true;
                    }
                }
                // Indirect write through pointer subscript `p[k] = ...`.
                // Collect char-array aliases before any slot update can clear them.
                std::set<const VarDecl*> touched;
                owner.collect_aliased_char_arrays(sub->getBase(), state, fn, touched);
                if (!is_zero_char_expr(rhs)) invalidate_arrays(state, touched);
                std::set<const VarDecl*> touched_slots;
                owner.collect_aliased_local_ptrs_or_ints(sub->getBase(), state, fn, touched_slots);
                assign_indirect_slots(touched_slots, rhs);
                return true;
            }

            // `*p = ...` (or `*p++ = ...`): update/invalidate aliased slots and char arrays.
            if (const auto* deref = dyn_cast<UnaryOperator>(lhs);
                deref && deref->getOpcode() == UO_Deref) {
                const Expr* pexpr = deref->getSubExpr()->IgnoreParenImpCasts();
                if (const auto* inc = dyn_cast<UnaryOperator>(pexpr);
                    inc && (inc->getOpcode() == UO_PostInc || inc->getOpcode() == UO_PreInc ||
                            inc->getOpcode() == UO_PostDec || inc->getOpcode() == UO_PreDec))
                    pexpr = inc->getSubExpr();
                std::set<const VarDecl*> touched;
                owner.collect_aliased_char_arrays(pexpr, state, fn, touched);
                if (!is_zero_char_expr(rhs)) invalidate_arrays(state, touched);
                std::set<const VarDecl*> touched_slots;
                owner.collect_aliased_local_ptrs_or_ints(pexpr, state, fn, touched_slots);
                assign_indirect_slots(touched_slots, rhs);
                return true;
            }

            // Pointer or integer assignment `v = rhs`.
            if (const auto* ref = dyn_cast<DeclRefExpr>(lhs)) {
                if (const auto* v = dyn_cast<VarDecl>(ref->getDecl());
                    v && v->hasLocalStorage()) {
                    if (v->getType()->isPointerType()) {
                        // Compute new aliases and proof from the pre-assignment state so
                        // self-referential updates like `p = p + 1` or `pp = pp + 0` retain
                        // their backing targets.
                        std::set<const VarDecl*> aliases;
                        owner.collect_aliased_char_arrays(rhs, state, fn, aliases);
                        std::set<const VarDecl*> slot_aliases;
                        if (is_non_const_pointee_ptr(v->getType())) {
                            owner.collect_aliased_local_ptrs_or_ints(rhs, state, fn, slot_aliases);
                        }
                        const bool rhs_proven_nul =
                            !decl_has_annot_any_redecl(v, "safecpp.non_nul_bytes") &&
                            (decl_has_annot_any_redecl(v, "safecpp.nul_terminated") ||
                             owner.expr_is_proven_nul(rhs, state, fn));
                        state.ptr_aliases.erase(v);
                        state.ptr_ptr_aliases.erase(v);
                        if (!aliases.empty()) state.ptr_aliases[v] = std::move(aliases);
                        if (!slot_aliases.empty())
                            state.ptr_ptr_aliases[v] = std::move(slot_aliases);
                        if (rhs_proven_nul) {
                            state.proven_nul.insert(v);
                        } else {
                            state.proven_nul.erase(v);
                        }
                    } else if (v->getType()->isReferenceType()) {
                        if (is_plain_char_type(v->getType().getNonReferenceType())) {
                            if (auto it = state.ptr_aliases.find(v);
                                it != state.ptr_aliases.end()) {
                                if (!is_zero_char_expr(rhs)) invalidate_arrays(state, it->second);
                            }
                            if (auto it = state.ptr_ptr_aliases.find(v);
                                it != state.ptr_ptr_aliases.end()) {
                                invalidate_local_vars(state, it->second);
                            }
                        } else {
                            std::set<const VarDecl*> touched_slots;
                            if (auto it = state.ptr_ptr_aliases.find(v);
                                it != state.ptr_ptr_aliases.end()) {
                                touched_slots = it->second;
                            }
                            std::set<const VarDecl*> rhs_char_aliases;
                            assign_indirect_slots(touched_slots, rhs, &rhs_char_aliases);
                            if (v->getType().getNonReferenceType()->isPointerType()) {
                                state.ptr_aliases.erase(v);
                                if (touched_slots.empty() && !rhs_char_aliases.empty())
                                    state.ptr_aliases[v] = std::move(rhs_char_aliases);
                            }
                        }
                    } else if (v->getType()->isIntegerType()) {
                        if (owner.expr_is_proven_nonnegative(rhs, state, fn)) {
                            state.nonneg_ints.insert(v);
                        } else {
                            state.nonneg_ints.erase(v);
                        }
                    }
                }
            }
            return true;
        }

        bool VisitUnaryOperator(const UnaryOperator* op) {
            if (op->getOpcode() == UO_PreInc || op->getOpcode() == UO_PostInc ||
                op->getOpcode() == UO_PreDec || op->getOpcode() == UO_PostDec) {
                invalidate_lvalue_mutation(op->getSubExpr());
            }
            return true;
        }

        bool VisitCallExpr(const CallExpr* call) {
            owner.handle_call(call, state, fn, diagnose);
            return true;
        }

        bool VisitCXXConstructExpr(const CXXConstructExpr* ctor) {
            if (!ctor) return true;
            const CXXConstructorDecl* cd = ctor->getConstructor();
            if (cd && cd->isCopyOrMoveConstructor() && is_lambda_type(ctor->getType())) return true;
            for (unsigned i = 0; i < ctor->getNumArgs(); ++i) {
                owner.invalidate_closure_arg(ctor->getArg(i), state, fn);
                if (cd && i < cd->getNumParams()) {
                    const ParmVarDecl* param = cd->getParamDecl(i);
                    if (decl_has_annot_any_redecl(param, "safecpp.nul_terminated")) continue;
                    const QualType pt = param->getType().getCanonicalType();
                    if (is_non_const_pointee_ptr(pt)) {
                        owner.invalidate_mutable_arg(ctor->getArg(i), /*is_ref=*/false, state, fn);
                    } else if (pt->isLValueReferenceType() &&
                               !pt.getNonReferenceType().isConstQualified()) {
                        owner.invalidate_mutable_arg(ctor->getArg(i), /*is_ref=*/true, state, fn);
                    }
                } else {
                    const QualType arg_t = ctor->getArg(i)->getType().getCanonicalType();
                    if (is_non_const_pointee_ptr(arg_t)) {
                        owner.invalidate_mutable_arg(ctor->getArg(i), /*is_ref=*/false, state, fn);
                    }
                }
            }
            return true;
        }
    };

    static bool intersect_sets(std::set<const VarDecl*>& dst,
                               const std::set<const VarDecl*>& src) {
        bool changed = false;
        for (auto it = dst.begin(); it != dst.end();) {
            if (src.count(*it) == 0) {
                it = dst.erase(it);
                changed = true;
            } else {
                ++it;
            }
        }
        return changed;
    }

    static bool merge_state_into(FlowState& dst, const FlowState& src, bool first_visit) {
        if (first_visit) {
            dst = src;
            return true;
        }
        bool changed = false;
        changed |= intersect_sets(dst.proven_nul, src.proven_nul);
        changed |= intersect_sets(dst.proven_nul_tail, src.proven_nul_tail);
        changed |= intersect_sets(dst.nonneg_ints, src.nonneg_ints);
        for (const auto& [ptr, targets] : src.ptr_aliases) {
            auto& d = dst.ptr_aliases[ptr];
            const size_t before = d.size();
            d.insert(targets.begin(), targets.end());
            if (d.size() != before) changed = true;
        }
        for (const auto& [ptr, targets] : src.ptr_ptr_aliases) {
            auto& d = dst.ptr_ptr_aliases[ptr];
            const size_t before = d.size();
            d.insert(targets.begin(), targets.end());
            if (d.size() != before) changed = true;
        }
        return changed;
    }

    class UnevaluatedStmtCollector : public RecursiveASTVisitor<UnevaluatedStmtCollector> {
        const ASTContext& ctx;
        llvm::DenseSet<const Stmt*>& out;
        bool inside_unevaluated = false;

        bool is_unevaluated_node(const Stmt* stmt) const {
            if (isa<UnaryExprOrTypeTraitExpr>(stmt) || isa<CXXNoexceptExpr>(stmt) ||
                isa<RequiresExpr>(stmt))
                return true;
            if (const auto* ti = dyn_cast<CXXTypeidExpr>(stmt))
                return ti->isTypeOperand() || !ti->isPotentiallyEvaluated();
            if (const auto* call = dyn_cast<CallExpr>(stmt))
                return call->isUnevaluatedBuiltinCall(ctx);
            return false;
        }

    public:
        UnevaluatedStmtCollector(const ASTContext& ctx, llvm::DenseSet<const Stmt*>& out)
            : ctx(ctx), out(out) {}

        bool shouldVisitTemplateInstantiations() const { return true; }

        bool TraverseLambdaExpr(LambdaExpr* lambda) {
            if (!lambda || inside_unevaluated) return true;
            for (auto it = lambda->capture_init_begin(), end = lambda->capture_init_end();
                 it != end; ++it) {
                if (*it && !TraverseStmt(*it)) return false;
            }
            return true;
        }

        bool TraverseDecltypeTypeLoc(DecltypeTypeLoc tl, bool = true) {
            if (!tl.isNull() && tl.getTypePtr()->getUnderlyingExpr()) {
                llvm::SaveAndRestore<bool> guard(inside_unevaluated, true);
                return TraverseStmt(tl.getTypePtr()->getUnderlyingExpr());
            }
            return true;
        }

        bool TraverseDecltypeType(DecltypeType* t, bool = true) {
            if (t && t->getUnderlyingExpr()) {
                llvm::SaveAndRestore<bool> guard(inside_unevaluated, true);
                return TraverseStmt(t->getUnderlyingExpr());
            }
            return true;
        }

        bool TraverseTypeOfExprTypeLoc(TypeOfExprTypeLoc tl, bool = true) {
            if (!tl.isNull() && tl.getTypePtr()->getUnderlyingExpr()) {
                llvm::SaveAndRestore<bool> guard(inside_unevaluated, true);
                return TraverseStmt(tl.getTypePtr()->getUnderlyingExpr());
            }
            return true;
        }

        bool TraverseTypeOfExprType(TypeOfExprType* t, bool = true) {
            if (t && t->getUnderlyingExpr()) {
                llvm::SaveAndRestore<bool> guard(inside_unevaluated, true);
                return TraverseStmt(t->getUnderlyingExpr());
            }
            return true;
        }

        bool TraverseStmt(Stmt* stmt) {
            if (!stmt) return true;
            if (inside_unevaluated || is_unevaluated_node(stmt)) {
                out.insert(stmt);
                llvm::SaveAndRestore<bool> guard(inside_unevaluated, true);
                return RecursiveASTVisitor<UnevaluatedStmtCollector>::TraverseStmt(stmt);
            }
            return RecursiveASTVisitor<UnevaluatedStmtCollector>::TraverseStmt(stmt);
        }
    };

    void analyze_function(const FunctionDecl* fn) {
        if (!fn || !fn->hasBody() || fn->isDependentContext()) return;
        if (!in_scope(fn->getLocation())) return;

        // 1. Scan loops & pointer-bound off-by-one patterns.
        LoopScanner scanner(*this);
        scanner.TraverseStmt(fn->getBody());

        // 2. Intraprocedural CFG forward MUST-analysis for proven NUL termination.
        llvm::DenseSet<const Stmt*> unevaluated_stmts;
        UnevaluatedStmtCollector(context, unevaluated_stmts).TraverseStmt(fn->getBody());

        CFG::BuildOptions opts;
        opts.AddImplicitDtors = false;
        opts.AddTemporaryDtors = false;
        std::unique_ptr<CFG> cfg = CFG::buildCFG(fn, fn->getBody(), &context, opts);
        if (!cfg || cfg->size() > 4096) return;

        FlowState entry_state;
        for (const ParmVarDecl* param : fn->parameters()) {
            if (decl_has_annot_any_redecl(param, "safecpp.nul_terminated") &&
                !decl_has_annot_any_redecl(param, "safecpp.non_nul_bytes"))
                entry_state.proven_nul.insert(param);
        }

        llvm::DenseSet<const Stmt*> cfg_stmts;
        for (const CFGBlock* block : *cfg) {
            if (!block) continue;
            for (const CFGElement& elem : *block) {
                if (auto cs = elem.getAs<CFGStmt>()) {
                    if (const Stmt* s = cs->getStmt()) cfg_stmts.insert(s);
                }
            }
        }

        const unsigned nblocks = cfg->getNumBlockIDs();
        std::vector<FlowState> in_states(nblocks);
        std::vector<bool> visited(nblocks, false);
        std::deque<const CFGBlock*> worklist;
        const CFGBlock* entry = &cfg->getEntry();
        in_states[entry->getBlockID()] = entry_state;
        visited[entry->getBlockID()] = true;
        worklist.push_back(entry);

        unsigned steps = 0;
        while (!worklist.empty() && steps < 65536) {
            ++steps;
            const CFGBlock* block = worklist.front();
            worklist.pop_front();
            FlowState state = in_states[block->getBlockID()];
            for (const CFGElement& elem : *block) {
                if (auto cs = elem.getAs<CFGStmt>()) {
                    const Stmt* s = cs->getStmt();
                    if (!s || unevaluated_stmts.count(s) != 0) continue;
                    StmtFlow flow(*this, fn, state, false, cfg_stmts, s);
                    flow.TraverseStmt(const_cast<Stmt*>(s));
                }
            }
            for (const CFGBlock::AdjacentBlock& adj : block->succs()) {
                const CFGBlock* succ = adj.getReachableBlock();
                if (!succ) continue;
                const unsigned sid = succ->getBlockID();
                const bool first = !visited[sid];
                if (merge_state_into(in_states[sid], state, first)) {
                    visited[sid] = true;
                    worklist.push_back(succ);
                }
            }
        }

        for (const CFGBlock* block : *cfg) {
            if (!block || !visited[block->getBlockID()]) continue;
            FlowState state = in_states[block->getBlockID()];
            for (const CFGElement& elem : *block) {
                if (auto cs = elem.getAs<CFGStmt>()) {
                    const Stmt* s = cs->getStmt();
                    if (!s || unevaluated_stmts.count(s) != 0) continue;
                    StmtFlow flow(*this, fn, state, true, cfg_stmts, s);
                    flow.TraverseStmt(const_cast<Stmt*>(s));
                }
            }
        }
    }

public:
    static constexpr llvm::StringLiteral gate_name = "cstring";
    UafWarnings warnings;

    CStringSafetyVisitor(ASTContext& context, std::string checkout)
        : context(context), checkout(std::move(checkout)) {}

    bool shouldVisitTemplateInstantiations() const { return true; }

    bool TraverseConceptDecl(ConceptDecl*) { return true; }
    bool TraverseUnaryExprOrTypeTraitExpr(UnaryExprOrTypeTraitExpr*) { return true; }
    bool TraverseCXXNoexceptExpr(CXXNoexceptExpr*) { return true; }
    bool TraverseRequiresExpr(RequiresExpr*) { return true; }
    bool TraverseDecltypeTypeLoc(DecltypeTypeLoc, bool = true) { return true; }
    bool TraverseDecltypeType(DecltypeType*, bool = true) { return true; }
    bool TraverseTypeOfExprTypeLoc(TypeOfExprTypeLoc, bool = true) { return true; }
    bool TraverseTypeOfExprType(TypeOfExprType*, bool = true) { return true; }

    bool TraverseCXXTypeidExpr(CXXTypeidExpr* expr) {
        if (!expr || expr->isTypeOperand() || !expr->isPotentiallyEvaluated()) return true;
        return TraverseStmt(expr->getExprOperand());
    }

    bool TraverseCallExpr(CallExpr* call) {
        if (!call) return true;
        if (call->isUnevaluatedBuiltinCall(context)) return true;
        return RecursiveASTVisitor<CStringSafetyVisitor>::TraverseCallExpr(call);
    }

    bool TraverseIfStmt(IfStmt* stmt) {
        if (!stmt) return true;
        if (stmt->isConsteval()) {
            Stmt* runtime_branch =
                stmt->isNonNegatedConsteval() ? stmt->getElse() : stmt->getThen();
            return !runtime_branch || TraverseStmt(runtime_branch);
        }
        if (stmt->isConstexpr()) {
            if (auto selected = stmt->getNondiscardedCase(context)) {
                if (stmt->getInit() && !TraverseStmt(stmt->getInit())) return false;
                if (stmt->getConditionVariableDeclStmt() &&
                    !TraverseStmt(stmt->getConditionVariableDeclStmt()))
                    return false;
                return !*selected || TraverseStmt(*selected);
            }
        }
        return RecursiveASTVisitor<CStringSafetyVisitor>::TraverseIfStmt(stmt);
    }

    bool VisitUnaryOperator(const UnaryOperator* op) {
        if (op->getOpcode() == UO_AddrOf) {
            addr_of_subscripts.insert(op->getSubExpr()->IgnoreParens());
        }
        return true;
    }

    bool VisitCallExpr(const CallExpr* call) {
        if (call->getBuiltinCallee() == Builtin::BI__builtin_addressof && call->getNumArgs() == 1)
            addr_of_subscripts.insert(call->getArg(0)->IgnoreParens());
        return true;
    }

    bool VisitArraySubscriptExpr(const ArraySubscriptExpr* sub) {
        if (!in_scope(sub->getExprLoc())) return true;
        if (addr_of_subscripts.count(sub) != 0) return true;
        const QualType bt = sub->getBase()->IgnoreParenImpCasts()->getType().getCanonicalType();
        const auto* cat = dyn_cast<ConstantArrayType>(bt.getTypePtr());
        if (!cat || cat->isDependentType() || cat->getSize().getActiveBits() > 64) return true;
        const uint64_t cap = cat->getSize().getZExtValue();
        int64_t idx = 0;
        if (!eval_i64(sub->getIdx(), idx)) return true;
        if (idx < 0 || static_cast<uint64_t>(idx) >= cap) {
            report(sub->getSourceRange(),
                   "array index " + std::to_string(idx) + " is out of bounds for array of size " +
                       std::to_string(cap) + " (off-by-one)");
        }
        return true;
    }

    bool VisitVarDecl(VarDecl* v) {
        if (!v || v->isLocalVarDeclOrParm() || !v->hasInit() ||
            v->getDeclContext()->isDependentContext() || v->getType()->isDependentType() ||
            v->getInit()->isValueDependent() || v->getInit()->isTypeDependent())
            return true;
        if (!in_scope(v->getLocation())) return true;
        FlowState empty_state;
        llvm::DenseSet<const Stmt*> empty_cfg;
        StmtFlow flow(*this, nullptr, empty_state, /*diagnose=*/true, empty_cfg, v->getInit());
        flow.TraverseStmt(v->getInit());
        return true;
    }

    bool VisitFunctionDecl(FunctionDecl* fn) {
        if (fn->isThisDeclarationADefinition()) analyze_function(fn);
        return true;
    }
};
