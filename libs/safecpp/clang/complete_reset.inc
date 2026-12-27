// Every acquisition starts with an empty set of proven effects. A bit is
// present at a publication only if every reachable path established it.
class CompleteResetVisitor : public RecursiveASTVisitor<CompleteResetVisitor> {
    ASTContext& context;
    std::string checkout;

    enum class Policy { Invalid, Reset, Preserve, Generation, Resource, Callback };
    struct Field {
        const FieldDecl* decl;
        Policy policy;
        llvm::StringRef partner;
    };
    struct Record {
        llvm::SmallVector<Field, 8> fields;
        llvm::DenseMap<const FieldDecl*, unsigned> indices;
        bool valid = true;

        const Field* find(llvm::StringRef name) const {
            for (const auto& f : fields)
                if (f.decl->getName() == name) return &f;
            return nullptr;
        }
    };
    std::map<const CXXRecordDecl*, Record> records;
    llvm::DenseSet<const FunctionDecl*> analyzed;
    std::set<std::pair<unsigned, std::string>> reported;

    static bool has(const Decl* decl, llvm::StringRef tag) {
        for (const auto* attr : decl->specific_attrs<AnnotateAttr>())
            if (attr->getAnnotation() == tag) return true;
        return false;
    }

    bool in_scope(SourceLocation loc) const {
        const auto& source = context.getSourceManager();
        loc = source.getExpansionLoc(loc);
        if (loc.isInvalid() || source.isInSystemHeader(loc)) return false;
        const auto file = source.getFileEntryRefForID(source.getFileID(loc));
        if (!file) return false;
        if (checkout.empty()) return true;
        auto runtime = [&](llvm::StringRef path) {
            return path.consume_front(checkout) && path.consume_front("/") &&
                   (path.starts_with("src/runtime/") || path.starts_with("include/rut/runtime/"));
        };
        return runtime(file->getName()) || runtime(file->getFileEntry().tryGetRealPathName());
    }

    void report(SourceRange range, const std::string& reason) {
        if (!reported.emplace(range.getBegin().getRawEncoding(), reason).second) return;
        const auto& sm = context.getSourceManager();
        warnings.report(context, sm.getExpansionLoc(range.getBegin()),
                        ("[reset] " + reason).c_str(), sm.getExpansionRange(range));
    }

    Record* schema(const CXXRecordDecl* type) {
        const auto* def = type ? type->getDefinition() : nullptr;
        if (!def || !has(def, "safecpp.reusable")) return nullptr;
        auto [it, added] = records.try_emplace(def);
        auto& record = it->second;
        if (!added) return &record;
        if (def->isUnion() || def->getNumBases()) {
            report(def->getLocation(), "reusable records cannot be unions or have base classes");
            record.valid = false;
            return &record;
        }
        for (const auto* field : def->fields()) {
            if (field->isUnnamedBitField()) continue;
            Field f{field, Policy::Invalid, {}};
            unsigned count = 0;
            for (const auto* attr : field->specific_attrs<AnnotateAttr>()) {
                auto name = attr->getAnnotation();
                if (!name.consume_front("safecpp.reset.")) continue;
                ++count;
                if (name == "field")
                    f.policy = Policy::Reset;
                else if (name == "preserve")
                    f.policy = Policy::Preserve;
                else if (name == "generation")
                    f.policy = Policy::Generation;
                else if (name == "resource")
                    f.policy = Policy::Resource;
                else if (name.consume_front("callback.")) {
                    f.policy = Policy::Callback;
                    f.partner = name;
                }
            }
            const auto t = field->getType();
            std::string issue;
            if (!field->getIdentifier() || !t->isScalarType())
                issue = "unsupported non-scalar or anonymous field";
            else if (count != 1 || f.policy == Policy::Invalid)
                issue = "expected exactly one policy for field";
            else if (t.isConstQualified() && f.policy != Policy::Preserve)
                issue = "const field requires SAFECPP_PRESERVE on";
            else if (f.policy == Policy::Generation &&
                     (!t->isUnsignedIntegerType() || t->isBooleanType()))
                issue = "generation must be an unsigned integer field";
            else if (t->isFunctionPointerType() != (f.policy == Policy::Callback))
                issue = "callback must be a paired function pointer field";
            if (!issue.empty()) {
                report(field->getLocation(), issue + " '" + field->getNameAsString() + "'");
                record.valid = false;
                continue;
            }
            record.indices[field] = record.fields.size();
            record.fields.push_back(f);
        }
        llvm::DenseSet<const FieldDecl*> paired;
        for (const auto& f : record.fields) {
            if (f.policy != Policy::Callback) continue;
            const auto* ctx = record.find(f.partner);
            if (!ctx || ctx->policy != Policy::Reset || !ctx->decl->getType()->isPointerType() ||
                !paired.insert(ctx->decl).second) {
                report(f.decl->getLocation(),
                       "callback requires a distinct reset context pointer '" + f.partner.str() +
                           "'");
                record.valid = false;
            }
        }
        return &record;
    }

    // Member contracts describe the receiver. Free functions use parameter 0.
    static bool method(const FunctionDecl* fn) {
        const auto* m = dyn_cast<CXXMethodDecl>(fn);
        return m && !m->isStatic();
    }

    static const CXXRecordDecl* receiver(const FunctionDecl* fn, bool mutating) {
        if (method(fn)) {
            auto* m = cast<CXXMethodDecl>(fn);
            if (mutating && m->isConst()) return nullptr;
            return m->getParent();
        }
        if (!fn->getNumParams()) return nullptr;
        const auto t = fn->getParamDecl(0)->getType();
        if (!t->isLValueReferenceType() || (mutating && t->getPointeeType().isConstQualified()))
            return nullptr;
        return t->getPointeeType()->getAsCXXRecordDecl();
    }

    static Policy effect(llvm::StringRef& tag) {
        if (tag.consume_front("safecpp.resets.")) return Policy::Reset;
        if (tag.consume_front("safecpp.retires.")) return Policy::Resource;
        if (tag.consume_front("safecpp.advances.")) return Policy::Generation;
        return Policy::Invalid;
    }

    static bool matches(const Field* field, Policy policy) {
        return field && (field->policy == policy ||
                         (field->policy == Policy::Callback && policy == Policy::Reset));
    }

    struct Flow {
        CompleteResetVisitor& gate;
        const FunctionDecl* fn;
        const Record& record;
        struct AliasTargets {
            bool receiver = false;
            std::set<const VarDecl*> locals;
            std::set<const Field*> fields;

            bool empty() const { return !receiver && locals.empty() && fields.empty(); }
            bool only_receiver() const {
                return receiver && locals.empty() && fields.empty();
            }
            bool operator==(const AliasTargets& other) const {
                return receiver == other.receiver && locals == other.locals &&
                       fields == other.fields;
            }
            void insert(const AliasTargets& other) {
                receiver = receiver || other.receiver;
                locals.insert(other.locals.begin(), other.locals.end());
                fields.insert(other.fields.begin(), other.fields.end());
            }
        };

        struct State {
            llvm::BitVector fields;
            std::set<const VarDecl*> stale_locals;
            std::map<const VarDecl*, AliasTargets> ptr_targets;
            std::set<const VarDecl*> ptr_unknown;
            std::map<const VarDecl*, AliasTargets> ref_targets;
            std::set<const VarDecl*> ref_unknown;

            explicit State(unsigned count) : fields(count) {}
            bool operator==(const State& other) const {
                return fields == other.fields && stale_locals == other.stale_locals &&
                       ptr_targets == other.ptr_targets && ptr_unknown == other.ptr_unknown &&
                       ref_targets == other.ref_targets && ref_unknown == other.ref_unknown;
            }
            void join(const State& other) {
                fields &= other.fields;
                stale_locals.insert(other.stale_locals.begin(), other.stale_locals.end());
                for (const auto& [var, targets] : other.ptr_targets)
                    ptr_targets[var].insert(targets);
                ptr_unknown.insert(other.ptr_unknown.begin(), other.ptr_unknown.end());
                for (const auto& [var, targets] : other.ref_targets)
                    ref_targets[var].insert(targets);
                ref_unknown.insert(other.ref_unknown.begin(), other.ref_unknown.end());
            }
            void set_ptr_targets(const VarDecl* var, const AliasTargets& targets,
                                 bool all_resolved) {
                if (targets.empty())
                    ptr_targets.erase(var);
                else
                    ptr_targets[var] = targets;
                if (all_resolved)
                    ptr_unknown.erase(var);
                else
                    ptr_unknown.insert(var);
            }
            void add_ptr_targets(const VarDecl* var, const AliasTargets& targets,
                                 bool all_resolved) {
                if (!targets.empty()) ptr_targets[var].insert(targets);
                if (!all_resolved) ptr_unknown.insert(var);
            }
            void erase_ref_targets(const VarDecl* var) {
                ref_targets.erase(var);
                ref_unknown.erase(var);
            }
            void set_ref_targets(const VarDecl* var, const AliasTargets& targets,
                                 bool all_resolved) {
                if (targets.empty())
                    ref_targets.erase(var);
                else
                    ref_targets[var] = targets;
                if (all_resolved)
                    ref_unknown.erase(var);
                else
                    ref_unknown.insert(var);
            }
        };

        bool owner(const Expr* expr, unsigned depth = 0) const {
            if (!expr || depth > 32) return false;
            expr = expr->IgnoreParenImpCasts();
            if (isa<CXXThisExpr>(expr)) return method(fn);
            if (const auto* op = dyn_cast<UnaryOperator>(expr); op && op->getOpcode() == UO_Deref)
                return owner(op->getSubExpr(), depth + 1);
            const auto* v = variable(expr);
            if (!v) return false;
            if (!method(fn) && v == fn->getParamDecl(0)) return true;
            return v->getDeclContext() == fn && v->getType()->isReferenceType() &&
                   v->hasLocalStorage() && owner(v->getInit(), depth + 1);
        }

        // Partition on a stable success flag so a joined failure path
        // cannot erase writes that are mandatory only on success.
        const VarDecl* flag = nullptr;
        bool choice = false;

        static const VarDecl* boolean(const Expr* expr, bool& inverted) {
            expr = expr->IgnoreParenImpCasts();
            if (const auto* op = dyn_cast<UnaryOperator>(expr); op && op->getOpcode() == UO_LNot) {
                inverted = true;
                expr = op->getSubExpr();
            }
            const auto* v = variable(expr);
            return v && v->getType()->isBooleanType() ? v : nullptr;
        }

        bool stable(const Stmt* stmt, const VarDecl* v) const {
            if (!stmt) return true;
            if (const auto* ref = dyn_cast<DeclRefExpr>(stmt); ref && ref->getDecl() == v) {
                const Expr* current = ref;
                for (;;) {
                    const auto parents = gate.context.getParents(*current);
                    if (parents.size() != 1) return false;
                    if (const auto* paren = parents[0].get<ParenExpr>()) {
                        current = paren;
                        continue;
                    }
                    const auto* cast = parents[0].get<ImplicitCastExpr>();
                    if (!cast) return false;
                    if (cast->getCastKind() != CK_NoOp)
                        return cast->getCastKind() == CK_LValueToRValue;
                    current = cast;
                }
            }
            if (isa<LambdaExpr, AsmStmt, GotoStmt, IndirectGotoStmt>(stmt)) return false;
            for (const auto* child : stmt->children())
                if (!stable(child, v)) return false;
            return true;
        }

        void select_flag(const CFG& graph) {
            if (!fn->getReturnType()->isBooleanType()) return;
            for (const auto* block : graph) {
                for (const auto& element : *block) {
                    auto item = element.getAs<CFGStmt>();
                    const auto* ret = item ? dyn_cast<ReturnStmt>(item->getStmt()) : nullptr;
                    if (!ret || !ret->getRetValue()) continue;
                    bool inverted = false;
                    const auto* v = boolean(ret->getRetValue(), inverted);
                    if (!v || v->getDeclContext() != fn || v->getType().isVolatileQualified())
                        continue;
                    if (!isa<ParmVarDecl>(v)) {
                        const auto parents = gate.context.getParents(*v);
                        const auto* decl =
                            parents.size() == 1 ? parents[0].get<DeclStmt>() : nullptr;
                        if (!decl || !v->hasLocalStorage() || !v->hasInit()) continue;
                        const auto outer = gate.context.getParents(*decl);
                        if (outer.size() != 1 || outer[0].get<Stmt>() != fn->getBody()) continue;
                    }
                    if (stable(fn->getBody(), v)) {
                        flag = v;
                        return;
                    }
                }
            }
        }

        const Field* field_for_member_decl(const MemberExpr* mem) const {
            if (!mem) return nullptr;
            auto* f = dyn_cast<FieldDecl>(mem->getMemberDecl());
            if (!f) return nullptr;
            auto it = record.indices.find(f);
            return it == record.indices.end() ? nullptr : &record.fields[it->second];
        }

        const Field* member(const Expr* expr, unsigned depth = 0) const {
            if (depth > 32) return nullptr;
            if (const auto* v = variable(expr); v && v->getDeclContext() == fn &&
                                                v->getType()->isReferenceType() &&
                                                v->hasLocalStorage() && v->hasInit())
                return member(v->getInit(), depth + 1);
            const auto* m = dyn_cast<MemberExpr>(expr->IgnoreParenImpCasts());
            if (!m || !owner(m->getBase())) return nullptr;
            return field_for_member_decl(m);
        }

        struct LocalWriteTarget {
            const VarDecl* var = nullptr;
            bool is_weak = false;
        };

        static bool is_compound_assign_op(OverloadedOperatorKind op) {
            switch (op) {
                case OO_PlusEqual:
                case OO_MinusEqual:
                case OO_StarEqual:
                case OO_SlashEqual:
                case OO_PercentEqual:
                case OO_CaretEqual:
                case OO_AmpEqual:
                case OO_PipeEqual:
                case OO_LessLessEqual:
                case OO_GreaterGreaterEqual:
                    return true;
                default:
                    return false;
            }
        }

        const Expr* lvalue_local_ref_target(const VarDecl* v, unsigned depth = 0) const {
            if (!v || depth > 16 || v->getDeclContext() != fn || !v->hasLocalStorage() ||
                !v->getType()->isReferenceType() || !v->hasInit())
                return nullptr;
            const Expr* init = v->getInit()->IgnoreParenImpCasts();
            if (!init || !init->isLValue()) return nullptr;
            if (isa<ExprWithCleanups, MaterializeTemporaryExpr, CXXBindTemporaryExpr>(init))
                return nullptr;
            const Expr* base = init;
            for (unsigned step = 0; base && step < 16; ++step) {
                base = base->IgnoreParenImpCasts();
                if (isa<ExprWithCleanups, MaterializeTemporaryExpr, CXXBindTemporaryExpr>(base))
                    return nullptr;
                if (const auto* mem = dyn_cast<MemberExpr>(base)) {
                    if (mem->isArrow()) break;
                    base = mem->getBase();
                } else if (const auto* sub = dyn_cast<ArraySubscriptExpr>(base)) {
                    base = sub->getBase();
                } else {
                    break;
                }
            }
            if (member(init, depth + 1)) return init;
            llvm::SmallVector<const Field*, 2> member_probe;
            bool dummy_cond = false;
            if (collect_member_targets(init, member_probe, dummy_cond, depth + 1)) return init;
            llvm::SmallVector<LocalWriteTarget, 2> probe;
            bool all_ok = true;
            if (!collect_local_write_targets(init, probe, false, depth + 1, nullptr, &all_ok) ||
                !all_ok)
                return nullptr;
            return init;
        }

        const VarDecl* value_local(const Expr* expr, unsigned depth = 0) const {
            if (!expr || depth > 32) return nullptr;
            const auto* v = variable(expr);
            if (!v || v->getDeclContext() != fn || !v->hasLocalStorage()) return nullptr;
            if (v->getType()->isReferenceType()) {
                if (const Expr* target = lvalue_local_ref_target(v, depth + 1))
                    return value_local(target, depth + 1);
                return v;
            }
            return v;
        }

        static bool is_null_ptr_expr(const Expr* expr) {
            if (!expr) return false;
            expr = expr->IgnoreParenImpCasts();
            if (const auto* cast = dyn_cast<ExplicitCastExpr>(expr))
                return is_null_ptr_expr(cast->getSubExpr());
            if (const auto* list = dyn_cast<InitListExpr>(expr)) {
                const InitListExpr* sem = list->isSemanticForm() ? list : list->getSemanticForm();
                const InitListExpr* target = sem ? sem : list;
                if (target->getNumInits() == 0 && expr->getType()->isPointerType()) return true;
            }
            if (isa<CXXNullPtrLiteralExpr, GNUNullExpr>(expr)) return true;
            if (const auto* lit = dyn_cast<IntegerLiteral>(expr)) return lit->getValue() == 0;
            return false;
        }

        static void add_unique_local(llvm::SmallVectorImpl<LocalWriteTarget>& out,
                                     const VarDecl* var, bool is_weak) {
            if (!var) return;
            for (LocalWriteTarget& existing : out) {
                if (existing.var == var) {
                    existing.is_weak = existing.is_weak || is_weak;
                    return;
                }
            }
            if (out.size() < 64) out.push_back({var, is_weak});
        }

        static const Expr* unwrap_ptr_arith_base(const Expr* expr) {
            expr = expr->IgnoreParenImpCasts();
            if (const auto* bin = dyn_cast<BinaryOperator>(expr);
                bin && (bin->getOpcode() == BO_Add || bin->getOpcode() == BO_Sub)) {
                if (bin->getLHS()->getType()->isPointerType())
                    return bin->getLHS()->IgnoreParenImpCasts();
                if (bin->getRHS()->getType()->isPointerType())
                    return bin->getRHS()->IgnoreParenImpCasts();
            }
            return expr;
        }

        bool collect_addr_of_targets(const Expr* sub, const State& state, AliasTargets& out,
                                     unsigned depth) const {
            if (!sub || depth > 16) return false;
            sub = sub->IgnoreParenImpCasts();
            if (const auto* cond = dyn_cast<ConditionalOperator>(sub)) {
                AliasTargets t_out, f_out;
                const bool t_ok =
                    collect_addr_of_targets(cond->getTrueExpr(), state, t_out, depth + 1);
                const bool f_ok =
                    collect_addr_of_targets(cond->getFalseExpr(), state, f_out, depth + 1);
                out.insert(t_out);
                out.insert(f_out);
                return t_ok && f_ok;
            }
            if (const auto* bcond = dyn_cast<BinaryConditionalOperator>(sub)) {
                AliasTargets t_out, f_out;
                const bool t_ok =
                    collect_addr_of_targets(bcond->getCommon(), state, t_out, depth + 1);
                const bool f_ok =
                    collect_addr_of_targets(bcond->getFalseExpr(), state, f_out, depth + 1);
                out.insert(t_out);
                out.insert(f_out);
                return t_ok && f_ok;
            }
            if (const auto* bin = dyn_cast<BinaryOperator>(sub);
                bin && bin->getOpcode() == BO_Comma)
                return collect_addr_of_targets(bin->getRHS(), state, out, depth + 1);
            if (owner(sub, depth + 1)) {
                out.receiver = true;
                return true;
            }
            if (const auto* f = member(sub)) {
                out.fields.insert(f);
                return true;
            }
            if (const auto* uop = dyn_cast<UnaryOperator>(sub);
                uop && uop->getOpcode() == UO_Deref) {
                return collect_pointer_expr_targets(uop->getSubExpr(), state, out, depth + 1);
            }
            if (const auto* ref = dyn_cast<DeclRefExpr>(sub)) {
                if (const auto* v = dyn_cast<VarDecl>(ref->getDecl());
                    v && v->getType()->isReferenceType() && v->getDeclContext() == fn &&
                    v->hasLocalStorage() && !lvalue_local_ref_target(v, depth + 1)) {
                    if (auto it = state.ref_targets.find(v);
                        it != state.ref_targets.end() && !it->second.empty()) {
                        out.insert(it->second);
                        return state.ref_unknown.count(v) == 0;
                    }
                }
            }
            llvm::SmallVector<LocalWriteTarget, 4> direct_locals;
            llvm::SmallVector<const Field*, 4> direct_fields;
            bool local_ok = true;
            bool member_ok = true;
            bool dummy_cond = false;
            collect_local_write_targets(sub, direct_locals, false, depth + 1, &state, &local_ok);
            collect_member_targets(sub, direct_fields, dummy_cond, depth + 1, &state, &member_ok);
            for (const LocalWriteTarget& t : direct_locals) out.locals.insert(t.var);
            for (const Field* f : direct_fields) out.fields.insert(f);
            return (local_ok || member_ok) && !out.empty();
        }

        void classify_receiver_base(const Expr* base, bool is_arrow, const State& state,
                                    bool& may_owner, bool& must_owner, unsigned depth = 0) const {
            may_owner = false;
            must_owner = false;
            if (!base || depth > 16) return;
            if (owner(base, depth)) {
                may_owner = true;
                must_owner = true;
                return;
            }
            AliasTargets targets;
            const bool ok = is_arrow
                                ? collect_pointer_expr_targets(base, state, targets, depth + 1)
                                : collect_addr_of_targets(base, state, targets, depth + 1);
            if (targets.receiver) {
                may_owner = true;
                must_owner = ok && targets.only_receiver();
            }
        }

        bool may_be_owner(const Expr* expr, const State& state, unsigned depth = 0) const {
            bool may_owner = false;
            bool must_owner = false;
            classify_receiver_base(expr, expr && expr->getType()->isPointerType(), state, may_owner,
                                   must_owner, depth);
            return may_owner;
        }

        bool collect_pointer_expr_targets(const Expr* expr, const State& state, AliasTargets& out,
                                          unsigned depth = 0) const {
            if (!expr || depth > 16) return false;
            expr = expr->IgnoreParenImpCasts();
            if (is_null_ptr_expr(expr)) return true;
            if (isa<CXXThisExpr>(expr) && method(fn)) {
                out.receiver = true;
                return true;
            }
            if (const auto* cast = dyn_cast<ExplicitCastExpr>(expr))
                return collect_pointer_expr_targets(cast->getSubExpr(), state, out, depth + 1);
            if (const auto* list = dyn_cast<InitListExpr>(expr)) {
                const InitListExpr* sem = list->isSemanticForm() ? list : list->getSemanticForm();
                const InitListExpr* target = sem ? sem : list;
                if (target->getNumInits() == 1)
                    return collect_pointer_expr_targets(target->getInit(0), state, out, depth + 1);
                return false;
            }
            if (const auto* cond = dyn_cast<ConditionalOperator>(expr)) {
                AliasTargets t_out, f_out;
                const bool t_ok =
                    collect_pointer_expr_targets(cond->getTrueExpr(), state, t_out, depth + 1);
                const bool f_ok =
                    collect_pointer_expr_targets(cond->getFalseExpr(), state, f_out, depth + 1);
                out.insert(t_out);
                out.insert(f_out);
                return t_ok && f_ok;
            }
            if (const auto* bcond = dyn_cast<BinaryConditionalOperator>(expr)) {
                AliasTargets t_out, f_out;
                const bool t_ok =
                    collect_pointer_expr_targets(bcond->getCommon(), state, t_out, depth + 1);
                const bool f_ok =
                    collect_pointer_expr_targets(bcond->getFalseExpr(), state, f_out, depth + 1);
                out.insert(t_out);
                out.insert(f_out);
                return t_ok && f_ok;
            }
            if (const auto* bin = dyn_cast<BinaryOperator>(expr)) {
                if (bin->getOpcode() == BO_Comma)
                    return collect_pointer_expr_targets(bin->getRHS(), state, out, depth + 1);
                if (bin->getOpcode() == BO_Add || bin->getOpcode() == BO_Sub) {
                    const Expr* ptr = bin->getLHS()->getType()->isPointerType()
                                          ? bin->getLHS()->IgnoreParenImpCasts()
                                          : (bin->getRHS()->getType()->isPointerType()
                                                 ? bin->getRHS()->IgnoreParenImpCasts()
                                                 : nullptr);
                    if (!ptr) return false;
                    AliasTargets base_out;
                    const bool ok = collect_pointer_expr_targets(ptr, state, base_out, depth + 1);
                    out.insert(base_out);
                    return ok && !base_out.empty();
                }
                return false;
            }
            if (const Expr* addr_sub = safecpp_addr_of_operand(expr))
                return collect_addr_of_targets(addr_sub, state, out, depth + 1);
            if (const auto* uop = dyn_cast<UnaryOperator>(expr)) {
                if (uop->getOpcode() == UO_Deref) {
                    AliasTargets mid;
                    bool all_resolved =
                        collect_pointer_expr_targets(uop->getSubExpr(), state, mid, depth + 1);
                    if (mid.empty()) return false;
                    if (!mid.fields.empty()) all_resolved = false;
                    for (const VarDecl* target : mid.locals) {
                        if (auto it = state.ptr_targets.find(target);
                            it != state.ptr_targets.end() && !it->second.empty()) {
                            out.insert(it->second);
                            if (state.ptr_unknown.count(target) != 0) all_resolved = false;
                        } else {
                            all_resolved = false;
                        }
                    }
                    return all_resolved;
                }
                return false;
            }
            if (const auto* ref = dyn_cast<DeclRefExpr>(expr)) {
                if (const auto* bd = dyn_cast<BindingDecl>(ref->getDecl()); bd && bd->getBinding())
                    return collect_pointer_expr_targets(bd->getBinding(), state, out, depth + 1);
                if (const auto* v = dyn_cast<VarDecl>(ref->getDecl());
                    v && v->getDeclContext() == fn && v->hasLocalStorage()) {
                    if (v->getType()->isReferenceType()) {
                        if (const Expr* ref_target = lvalue_local_ref_target(v, depth + 1))
                            return collect_pointer_expr_targets(ref_target, state, out, depth + 1);
                        auto it = state.ref_targets.find(v);
                        if (it == state.ref_targets.end() || it->second.empty()) return false;
                        bool all_resolved = state.ref_unknown.count(v) == 0;
                        if (!it->second.fields.empty()) all_resolved = false;
                        for (const VarDecl* target : it->second.locals) {
                            if (target->getType()->isArrayType()) {
                                out.locals.insert(target);
                            } else if (target->getType()->isPointerType()) {
                                if (auto pit = state.ptr_targets.find(target);
                                    pit != state.ptr_targets.end() && !pit->second.empty()) {
                                    out.insert(pit->second);
                                    if (state.ptr_unknown.count(target) != 0) all_resolved = false;
                                } else {
                                    all_resolved = false;
                                }
                            } else {
                                all_resolved = false;
                            }
                        }
                        return all_resolved;
                    }
                    if (v->getType()->isArrayType()) {
                        out.locals.insert(v);
                        return true;
                    }
                    if (v->getType()->isPointerType()) {
                        if (auto it = state.ptr_targets.find(v); it != state.ptr_targets.end())
                            out.insert(it->second);
                        return state.ptr_unknown.count(v) == 0;
                    }
                }
                return false;
            }
            if (const auto* mem = dyn_cast<MemberExpr>(expr)) {
                if (!mem->getType()->isArrayType()) return false;
                if (mem->isArrow()) {
                    if (owner(mem->getBase())) return false;
                    AliasTargets ptrs;
                    const bool ok =
                        collect_pointer_expr_targets(mem->getBase(), state, ptrs, depth + 1);
                    out.insert(ptrs);
                    return ok && !out.empty();
                }
                llvm::SmallVector<LocalWriteTarget, 4> base;
                bool ok = true;
                collect_local_write_targets(mem->getBase(), base, true, depth + 1, &state, &ok);
                for (const LocalWriteTarget& t : base) out.locals.insert(t.var);
                return ok && !out.empty();
            }
            return false;
        }

        bool alias_targets_stale(const AliasTargets& targets, const State& state) const {
            if (targets.receiver) {
                for (const auto& f : record.fields) {
                    if (f.policy == Policy::Reset &&
                        !state.fields.test(record.indices.lookup(f.decl)))
                        return true;
                }
            }
            for (const VarDecl* local : targets.locals) {
                if (state.stale_locals.count(local) != 0) return true;
            }
            for (const Field* f : targets.fields) {
                if (matches(f, Policy::Reset) &&
                    !state.fields.test(record.indices.lookup(f->decl)))
                    return true;
            }
            return false;
        }

        bool collect_local_address_targets(const Expr* expr,
                                           llvm::SmallVectorImpl<LocalWriteTarget>& out,
                                           bool force_weak = false, unsigned depth = 0,
                                           const State* state = nullptr,
                                           bool* all_resolved = nullptr) const {
            if (!expr || depth > 16 || out.size() >= 64) {
                if (all_resolved) *all_resolved = false;
                return false;
            }
            expr = expr->IgnoreParenImpCasts();
            if (const auto* cond = dyn_cast<ConditionalOperator>(expr)) {
                const size_t before = out.size();
                collect_local_address_targets(cond->getTrueExpr(), out, true, depth + 1, state,
                                              all_resolved);
                collect_local_address_targets(cond->getFalseExpr(), out, true, depth + 1, state,
                                              all_resolved);
                return out.size() > before;
            }
            if (const auto* bcond = dyn_cast<BinaryConditionalOperator>(expr)) {
                const size_t before = out.size();
                collect_local_address_targets(bcond->getCommon(), out, true, depth + 1, state,
                                              all_resolved);
                collect_local_address_targets(bcond->getFalseExpr(), out, true, depth + 1, state,
                                              all_resolved);
                return out.size() > before;
            }
            if (const auto* bin = dyn_cast<BinaryOperator>(expr);
                bin && bin->getOpcode() == BO_Comma) {
                return collect_local_address_targets(bin->getRHS(), out, force_weak, depth + 1,
                                                     state, all_resolved);
            }
            const Expr* sub = safecpp_addr_of_operand(expr);
            if (!sub) {
                if (all_resolved) *all_resolved = false;
                return false;
            }
            return collect_local_write_targets(sub, out, force_weak, depth + 1, state,
                                               all_resolved);
        }

        bool collect_local_write_targets(const Expr* expr,
                                         llvm::SmallVectorImpl<LocalWriteTarget>& out,
                                         bool force_weak = false, unsigned depth = 0,
                                         const State* state = nullptr,
                                         bool* all_resolved = nullptr) const {
            if (!expr || depth > 16 || out.size() >= 64) {
                if (all_resolved) *all_resolved = false;
                return false;
            }
            expr = expr->IgnoreParenImpCasts();
            if (const auto* cond = dyn_cast<ConditionalOperator>(expr)) {
                const size_t before = out.size();
                collect_local_write_targets(cond->getTrueExpr(), out, true, depth + 1, state,
                                            all_resolved);
                collect_local_write_targets(cond->getFalseExpr(), out, true, depth + 1, state,
                                            all_resolved);
                return out.size() > before;
            }
            if (const auto* bcond = dyn_cast<BinaryConditionalOperator>(expr)) {
                const size_t before = out.size();
                collect_local_write_targets(bcond->getCommon(), out, true, depth + 1, state,
                                            all_resolved);
                collect_local_write_targets(bcond->getFalseExpr(), out, true, depth + 1, state,
                                            all_resolved);
                return out.size() > before;
            }
            if (const auto* bin = dyn_cast<BinaryOperator>(expr);
                bin && bin->getOpcode() == BO_Comma) {
                return collect_local_write_targets(bin->getRHS(), out, force_weak, depth + 1, state,
                                                   all_resolved);
            }
            if (const auto* ref = dyn_cast<DeclRefExpr>(expr)) {
                if (const auto* bd = dyn_cast<BindingDecl>(ref->getDecl());
                    bd && bd->getBinding()) {
                    return collect_local_write_targets(bd->getBinding(), out, force_weak, depth + 1,
                                                       state, all_resolved);
                }
                if (const auto* v = dyn_cast<VarDecl>(ref->getDecl());
                    v && v->getDeclContext() == fn && v->hasLocalStorage()) {
                    if (v->getType()->isReferenceType()) {
                        if (const Expr* target = lvalue_local_ref_target(v, depth + 1)) {
                            return collect_local_write_targets(target, out, force_weak, depth + 1,
                                                               state, all_resolved);
                        }
                        if (state) {
                            const size_t before = out.size();
                            auto it = state->ref_targets.find(v);
                            if (it != state->ref_targets.end()) {
                                for (const VarDecl* target : it->second.locals)
                                    add_unique_local(out, target, true);
                            }
                            if (it == state->ref_targets.end() || it->second.empty() ||
                                state->ref_unknown.count(v) != 0) {
                                if (all_resolved) *all_resolved = false;
                                add_unique_local(out, v, true);
                            }
                            return out.size() > before;
                        }
                        if (all_resolved) *all_resolved = false;
                        return false;
                    }
                    add_unique_local(out, v, force_weak);
                    return true;
                }
                if (all_resolved) *all_resolved = false;
                return false;
            }
            if (const auto* sub = dyn_cast<ArraySubscriptExpr>(expr)) {
                const Expr* base = sub->getBase()->IgnoreParenImpCasts();
                if (state) {
                    const size_t before = out.size();
                    AliasTargets ptr_targets;
                    const bool ptr_ok =
                        collect_pointer_expr_targets(base, *state, ptr_targets, depth + 1);
                    for (const VarDecl* target : ptr_targets.locals)
                        add_unique_local(out, target, true);
                    if (!ptr_ok || ptr_targets.empty()) {
                        if (all_resolved) *all_resolved = false;
                        collect_local_write_targets(base, out, true, depth + 1, state, nullptr);
                    }
                    return out.size() > before;
                }
                if (base->getType()->isArrayType())
                    return collect_local_write_targets(base, out, true, depth + 1, nullptr,
                                                       all_resolved);
                if (all_resolved) *all_resolved = false;
                return false;
            }
            if (const auto* op = dyn_cast<CXXOperatorCallExpr>(expr);
                op && op->getNumArgs() >= 1 &&
                (op->getOperator() == OO_Subscript || op->getOperator() == OO_Arrow ||
                 (op->getOperator() == OO_Star && op->getNumArgs() == 1))) {
                return collect_local_write_targets(op->getArg(0), out, true, depth + 1, state,
                                                   all_resolved);
            }
            if (const auto* mem = dyn_cast<MemberExpr>(expr)) {
                if (mem->isArrow()) {
                    if (owner(mem->getBase())) {
                        if (all_resolved) *all_resolved = false;
                        return false;
                    }
                    if (state) {
                        const size_t before = out.size();
                        AliasTargets ptr_targets;
                        const bool ptr_ok = collect_pointer_expr_targets(mem->getBase(), *state,
                                                                         ptr_targets, depth + 1);
                        for (const VarDecl* target : ptr_targets.locals)
                            add_unique_local(out, target, true);
                        if (!ptr_ok || ptr_targets.empty()) {
                            if (all_resolved) *all_resolved = false;
                            collect_local_write_targets(mem->getBase(), out, true, depth + 1, state,
                                                        nullptr);
                        }
                        return out.size() > before;
                    }
                    if (all_resolved) *all_resolved = false;
                    return false;
                }
                return collect_local_write_targets(mem->getBase(), out, true, depth + 1, state,
                                                   all_resolved);
            }
            if (const auto* uop = dyn_cast<UnaryOperator>(expr);
                uop && uop->getOpcode() == UO_Deref) {
                const Expr* sub = unwrap_ptr_arith_base(uop->getSubExpr());
                if (state) {
                    const size_t before = out.size();
                    AliasTargets ptr_targets;
                    const bool ptr_ok =
                        collect_pointer_expr_targets(sub, *state, ptr_targets, depth + 1);
                    for (const VarDecl* target : ptr_targets.locals)
                        add_unique_local(out, target, true);
                    if (!ptr_ok || ptr_targets.empty()) {
                        if (all_resolved) *all_resolved = false;
                        collect_local_address_targets(sub, out, true, depth + 1, state, nullptr);
                        collect_local_write_targets(sub, out, true, depth + 1, state, nullptr);
                    }
                    return out.size() > before;
                }
                return collect_local_address_targets(sub, out, true, depth + 1, nullptr,
                                                     all_resolved);
            }
            if (all_resolved) *all_resolved = false;
            return false;
        }

        bool stale(const Stmt* stmt, const State& state, unsigned depth = 0) const {
            if (!stmt || depth > 24 || isa<UnaryExprOrTypeTraitExpr>(stmt)) return false;
            if (const auto* ove = dyn_cast<OpaqueValueExpr>(stmt))
                return stale(ove->getSourceExpr(), state, depth + 1);
            if (const auto* loop = dyn_cast<ArrayInitLoopExpr>(stmt))
                return stale(loop->getCommonExpr(), state, depth + 1) ||
                       stale(loop->getSubExpr(), state, depth + 1);
            if (const auto* list = dyn_cast<InitListExpr>(stmt)) {
                const InitListExpr* sem = list->isSemanticForm() ? list : list->getSemanticForm();
                const InitListExpr* target = sem ? sem : list;
                for (const Expr* init : target->inits())
                    if (stale(init, state, depth + 1)) return true;
                if (target->hasArrayFiller() && stale(target->getArrayFiller(), state, depth + 1))
                    return true;
                return false;
            }
            if (const auto* uop = dyn_cast<UnaryOperator>(stmt);
                uop && uop->getOpcode() == UO_Deref) {
                AliasTargets targets;
                const bool all_resolved =
                    collect_pointer_expr_targets(uop->getSubExpr(), state, targets);
                if (alias_targets_stale(targets, state)) return true;
                if (all_resolved && !targets.empty()) return false;
                return stale(uop->getSubExpr(), state, depth + 1);
            }
            if (const auto* sub = dyn_cast<ArraySubscriptExpr>(stmt)) {
                AliasTargets targets;
                const bool all_resolved =
                    collect_pointer_expr_targets(sub->getBase(), state, targets);
                if (alias_targets_stale(targets, state)) return true;
                if (stale(sub->getIdx(), state, depth + 1)) return true;
                if (all_resolved && !targets.empty()) return false;
                return stale(sub->getBase(), state, depth + 1);
            }
            if (const auto* ref = dyn_cast<DeclRefExpr>(stmt)) {
                if (const auto* bd = dyn_cast<BindingDecl>(ref->getDecl())) {
                    if (const Expr* binding = bd->getBinding())
                        return stale(binding, state, depth + 1);
                    if (const auto* holding = bd->getHoldingVar())
                        return state.stale_locals.count(holding) != 0;
                    if (const auto* decomp = dyn_cast_or_null<VarDecl>(bd->getDecomposedDecl()))
                        return state.stale_locals.count(decomp) != 0;
                    return false;
                }
                if (const auto* v = dyn_cast<VarDecl>(ref->getDecl())) {
                    if (const Expr* target = lvalue_local_ref_target(v, depth + 1))
                        return stale(target, state, depth + 1);
                    if (v->getType()->isReferenceType() && v->getDeclContext() == fn &&
                        v->hasLocalStorage()) {
                        if (auto it = state.ref_targets.find(v); it != state.ref_targets.end()) {
                            if (alias_targets_stale(it->second, state)) return true;
                            if (state.ref_unknown.count(v) == 0 && !it->second.empty())
                                return false;
                        }
                        return state.stale_locals.count(v) != 0;
                    }
                }
            }
            if (const auto* expr = dyn_cast<Expr>(stmt);
                expr && isa<MemberExpr, DeclRefExpr>(expr)) {
                const auto* f = member(expr);
                if (f)
                    return matches(f, Policy::Reset) &&
                           !state.fields.test(record.indices.lookup(f->decl));
                if (const auto* v = value_local(expr)) return state.stale_locals.count(v) != 0;
                if (const auto* mem = dyn_cast<MemberExpr>(expr); mem && !owner(mem->getBase())) {
                    if (const Field* f = field_for_member_decl(mem)) {
                        bool may_owner = false;
                        bool must_owner = false;
                        classify_receiver_base(mem->getBase(), mem->isArrow(), state, may_owner,
                                               must_owner, depth + 1);
                        if (may_owner) {
                            if (matches(f, Policy::Reset) &&
                                !state.fields.test(record.indices.lookup(f->decl)))
                                return true;
                            if (must_owner) return false;
                        }
                    }
                    if (mem->isArrow()) {
                        AliasTargets targets;
                        const bool all_resolved =
                            collect_pointer_expr_targets(mem->getBase(), state, targets);
                        if (alias_targets_stale(targets, state)) return true;
                        if (all_resolved && !targets.empty()) return false;
                    } else {
                        const Expr* base = mem->getBase()->IgnoreParenImpCasts();
                        for (unsigned step = 0; base && step < 16; ++step) {
                            base = base->IgnoreParenImpCasts();
                            if (const auto* ref = dyn_cast<DeclRefExpr>(base)) {
                                if (const auto* bd = dyn_cast<BindingDecl>(ref->getDecl());
                                    bd && bd->getBinding()) {
                                    base = bd->getBinding();
                                    continue;
                                }
                                if (const auto* v = dyn_cast<VarDecl>(ref->getDecl())) {
                                    if (const Expr* ref_target =
                                            lvalue_local_ref_target(v, depth + 1)) {
                                        base = ref_target;
                                        continue;
                                    }
                                }
                            }
                            if (const auto* inner = dyn_cast<MemberExpr>(base);
                                inner && !inner->isArrow()) {
                                base = inner->getBase();
                                continue;
                            }
                            break;
                        }
                        if (base &&
                            isa<MemberExpr, UnaryOperator, ArraySubscriptExpr, DeclRefExpr>(base))
                            return stale(base, state, depth + 1);
                    }
                }
            }
            for (const auto* child : stmt->children())
                if (stale(child, state, depth + 1)) return true;
            return false;
        }

        void publish(SourceLocation where, const State& state) {
            for (unsigned i = 0; i < record.fields.size(); ++i) {
                const auto& field = record.fields[i];
                if (field.policy == Policy::Preserve || state.fields.test(i)) continue;
                const char* action = field.policy == Policy::Resource     ? "retire"
                                     : field.policy == Policy::Generation ? "advance"
                                                                          : "reset";
                gate.report(where, std::string("publication may not ") + action + " field '" +
                                       field.decl->getNameAsString() + "'");
            }
        }

        void add_unique_field(llvm::SmallVectorImpl<const Field*>& out, const Field* f) const {
            if (!f || out.size() >= 64) return;
            for (const Field* existing : out) {
                if (existing == f) return;
            }
            out.push_back(f);
        }

        bool collect_member_address_targets(const Expr* expr,
                                            llvm::SmallVectorImpl<const Field*>& out,
                                            bool& is_conditional, unsigned depth = 0,
                                            const State* state = nullptr,
                                            bool* all_resolved = nullptr) const {
            if (!expr || depth > 16 || out.size() >= 64) {
                if (all_resolved) *all_resolved = false;
                return false;
            }
            expr = expr->IgnoreParenImpCasts();
            if (const auto* cond = dyn_cast<ConditionalOperator>(expr)) {
                is_conditional = true;
                const size_t before = out.size();
                collect_member_address_targets(cond->getTrueExpr(), out, is_conditional, depth + 1,
                                               state, all_resolved);
                collect_member_address_targets(cond->getFalseExpr(), out, is_conditional, depth + 1,
                                               state, all_resolved);
                return out.size() > before;
            }
            if (const auto* bcond = dyn_cast<BinaryConditionalOperator>(expr)) {
                is_conditional = true;
                const size_t before = out.size();
                collect_member_address_targets(bcond->getCommon(), out, is_conditional, depth + 1,
                                               state, all_resolved);
                collect_member_address_targets(bcond->getFalseExpr(), out, is_conditional,
                                               depth + 1, state, all_resolved);
                return out.size() > before;
            }
            if (const auto* bin = dyn_cast<BinaryOperator>(expr);
                bin && bin->getOpcode() == BO_Comma) {
                return collect_member_address_targets(bin->getRHS(), out, is_conditional, depth + 1,
                                                      state, all_resolved);
            }
            const Expr* sub = safecpp_addr_of_operand(expr);
            if (!sub) {
                if (all_resolved) *all_resolved = false;
                return false;
            }
            return collect_member_targets(sub, out, is_conditional, depth + 1, state,
                                          all_resolved);
        }

        bool collect_member_targets(const Expr* expr, llvm::SmallVectorImpl<const Field*>& out,
                                    bool& is_conditional, unsigned depth = 0,
                                    const State* state = nullptr,
                                    bool* all_resolved = nullptr) const {
            if (!expr || depth > 16 || out.size() >= 64) {
                if (all_resolved) *all_resolved = false;
                return false;
            }
            expr = expr->IgnoreParenImpCasts();
            if (const auto* f = member(expr)) {
                add_unique_field(out, f);
                return true;
            }
            if (const auto* mem = dyn_cast<MemberExpr>(expr); mem && state) {
                if (const Field* f = field_for_member_decl(mem)) {
                    bool may_owner = false;
                    bool must_owner = false;
                    classify_receiver_base(mem->getBase(), mem->isArrow(), *state, may_owner,
                                           must_owner, depth + 1);
                    if (may_owner) {
                        if (!must_owner) {
                            is_conditional = true;
                            if (all_resolved) *all_resolved = false;
                        }
                        add_unique_field(out, f);
                        return true;
                    }
                }
            }
            if (const auto* cond = dyn_cast<ConditionalOperator>(expr)) {
                is_conditional = true;
                const size_t before = out.size();
                collect_member_targets(cond->getTrueExpr(), out, is_conditional, depth + 1, state,
                                       all_resolved);
                collect_member_targets(cond->getFalseExpr(), out, is_conditional, depth + 1, state,
                                       all_resolved);
                return out.size() > before;
            }
            if (const auto* bcond = dyn_cast<BinaryConditionalOperator>(expr)) {
                is_conditional = true;
                const size_t before = out.size();
                collect_member_targets(bcond->getCommon(), out, is_conditional, depth + 1, state,
                                       all_resolved);
                collect_member_targets(bcond->getFalseExpr(), out, is_conditional, depth + 1, state,
                                       all_resolved);
                return out.size() > before;
            }
            if (const auto* bin = dyn_cast<BinaryOperator>(expr);
                bin && bin->getOpcode() == BO_Comma) {
                return collect_member_targets(bin->getRHS(), out, is_conditional, depth + 1, state,
                                              all_resolved);
            }
            if (const auto* ref = dyn_cast<DeclRefExpr>(expr)) {
                if (const auto* v = dyn_cast<VarDecl>(ref->getDecl())) {
                    if (const Expr* target = lvalue_local_ref_target(v, depth + 1))
                        return collect_member_targets(target, out, is_conditional, depth + 1, state,
                                                      all_resolved);
                    if (state && v->getType()->isReferenceType() && v->getDeclContext() == fn &&
                        v->hasLocalStorage()) {
                        const size_t before = out.size();
                        auto it = state->ref_targets.find(v);
                        if (it != state->ref_targets.end() && !it->second.fields.empty()) {
                            is_conditional = true;
                            for (const Field* f : it->second.fields) add_unique_field(out, f);
                        }
                        if (all_resolved &&
                            (it == state->ref_targets.end() || it->second.empty() ||
                             state->ref_unknown.count(v) != 0))
                            *all_resolved = false;
                        return out.size() > before;
                    }
                }
            }
            if (const auto* sub = dyn_cast<ArraySubscriptExpr>(expr); sub && state) {
                const size_t before = out.size();
                AliasTargets ptr_targets;
                const bool ptr_ok = collect_pointer_expr_targets(
                    sub->getBase()->IgnoreParenImpCasts(), *state, ptr_targets, depth + 1);
                if (!ptr_targets.fields.empty()) {
                    is_conditional = true;
                    for (const Field* f : ptr_targets.fields) add_unique_field(out, f);
                }
                if (all_resolved && (!ptr_ok || ptr_targets.empty())) *all_resolved = false;
                return out.size() > before;
            }
            if (const auto* mem = dyn_cast<MemberExpr>(expr);
                mem && mem->isArrow() && !owner(mem->getBase()) && state) {
                const size_t before = out.size();
                AliasTargets ptr_targets;
                const bool ptr_ok = collect_pointer_expr_targets(mem->getBase(), *state,
                                                                 ptr_targets, depth + 1);
                if (!ptr_targets.fields.empty()) {
                    is_conditional = true;
                    for (const Field* f : ptr_targets.fields) add_unique_field(out, f);
                }
                if (all_resolved && (!ptr_ok || ptr_targets.empty())) *all_resolved = false;
                return out.size() > before;
            }
            if (const auto* uop = dyn_cast<UnaryOperator>(expr);
                uop && uop->getOpcode() == UO_Deref) {
                const Expr* sub = unwrap_ptr_arith_base(uop->getSubExpr());
                if (state) {
                    const size_t before = out.size();
                    AliasTargets ptr_targets;
                    const bool ptr_ok =
                        collect_pointer_expr_targets(sub, *state, ptr_targets, depth + 1);
                    if (!ptr_targets.fields.empty()) {
                        is_conditional = true;
                        for (const Field* f : ptr_targets.fields) add_unique_field(out, f);
                    }
                    if (!ptr_ok || ptr_targets.empty()) {
                        if (all_resolved) *all_resolved = false;
                        collect_member_address_targets(sub, out, is_conditional, depth + 1, state,
                                                       nullptr);
                    }
                    return out.size() > before;
                }
                return collect_member_address_targets(sub, out, is_conditional, depth + 1, nullptr,
                                                      all_resolved);
            }
            if (all_resolved) *all_resolved = false;
            return false;
        }

        void apply_member_store(const Field* f, const Expr* dst, const Expr* rhs, bool compound,
                                bool increment, bool is_conditional, bool rhs_stale, State& state,
                                bool diagnose) {
            const auto bit = record.indices.lookup(f->decl);
            if (f->policy == Policy::Preserve ||
                (f->policy == Policy::Resource && !state.fields.test(bit))) {
                if (diagnose)
                    gate.report(dst->getSourceRange(),
                                std::string(f->policy == Policy::Preserve
                                                ? "write to preserved field '"
                                                : "overwrite before retirement of field '") +
                                    f->decl->getNameAsString() + "'");
            } else if (f->policy == Policy::Generation) {
                if (increment) {
                    if (!is_conditional) state.fields.set(bit);
                } else {
                    state.fields.reset(bit);
                    if (diagnose)
                        gate.report(dst->getSourceRange(), "generation requires an increment");
                }
            } else if (matches(f, Policy::Reset) && rhs) {
                if (rhs_stale || (compound && !state.fields.test(bit)))
                    state.fields.reset(bit);
                else if (!is_conditional)
                    state.fields.set(bit);
            }
        }

        void store(const Expr* dst, const Expr* rhs, bool compound, bool increment, State& state,
                   bool diagnose) {
            const bool rhs_stale = rhs ? stale(rhs, state) : false;
            if (const auto* f = member(dst)) {
                apply_member_store(f, dst, rhs, compound, increment, false, rhs_stale, state,
                                   diagnose);
                return;
            }
            llvm::SmallVector<const Field*, 4> member_targets;
            bool is_conditional = false;
            collect_member_targets(dst, member_targets, is_conditional, 0, &state);
            llvm::SmallVector<LocalWriteTarget, 4> local_targets;
            if (rhs) collect_local_write_targets(dst, local_targets, false, 0, &state);
            const bool cond_member =
                is_conditional || member_targets.size() > 1 || !local_targets.empty();
            for (const Field* f : member_targets) {
                apply_member_store(f, dst, rhs, compound, increment, cond_member, rhs_stale, state,
                                   diagnose);
            }
            if (!rhs || local_targets.empty()) return;
            const bool multi_local = local_targets.size() > 1 || !member_targets.empty();
            bool has_ptr_target = false;
            for (const LocalWriteTarget& target : local_targets) {
                if (target.var->getType()->isPointerType()) {
                    has_ptr_target = true;
                    break;
                }
            }
            AliasTargets rhs_ptr_targets;
            bool rhs_ptr_ok = false;
            if (has_ptr_target && !compound)
                rhs_ptr_ok = collect_pointer_expr_targets(rhs, state, rhs_ptr_targets);
            for (const LocalWriteTarget& target : local_targets) {
                const bool weak = target.is_weak || multi_local;
                if (rhs_stale || (compound && state.stale_locals.count(target.var) != 0))
                    state.stale_locals.insert(target.var);
                else if (!weak)
                    state.stale_locals.erase(target.var);
                if (target.var->getType()->isPointerType() && !compound) {
                    if (weak)
                        state.add_ptr_targets(target.var, rhs_ptr_targets, rhs_ptr_ok);
                    else
                        state.set_ptr_targets(target.var, rhs_ptr_targets, rhs_ptr_ok);
                }
            }
        }

        std::optional<uint64_t> byte_write_length(const ByteWriteOp& byte_op) const {
            if (!byte_op.count || byte_op.count->isValueDependent() ||
                byte_op.count->isTypeDependent())
                return std::nullopt;
            Expr::EvalResult result;
            if (!byte_op.count->EvaluateAsInt(result, gate.context, Expr::SE_NoSideEffects) ||
                result.HasSideEffects || !result.Val.isInt())
                return std::nullopt;
            const llvm::APSInt& value = result.Val.getInt();
            if (value.isNegative() || value.getActiveBits() > 64) return std::nullopt;
            const uint64_t count = value.getZExtValue();
            if (!byte_op.is_wide) return count;
            const int64_t elem_bytes =
                gate.context.getTypeSizeInChars(gate.context.getWCharType()).getQuantity();
            if (elem_bytes <= 0) return std::nullopt;
            const uint64_t elem_size = static_cast<uint64_t>(elem_bytes);
            if (count > std::numeric_limits<uint64_t>::max() / elem_size) return std::nullopt;
            return count * elem_size;
        }

        const VarDecl* direct_lvalue_local(const Expr* expr, unsigned depth = 0) const {
            if (!expr || depth > 16) return nullptr;
            expr = expr->IgnoreParenImpCasts();
            if (const auto* bin = dyn_cast<BinaryOperator>(expr);
                bin && bin->getOpcode() == BO_Comma)
                return direct_lvalue_local(bin->getRHS(), depth + 1);
            if (const auto* ref = dyn_cast<DeclRefExpr>(expr)) {
                if (const auto* v = dyn_cast<VarDecl>(ref->getDecl());
                    v && v->getDeclContext() == fn && v->hasLocalStorage()) {
                    if (v->getType()->isReferenceType()) {
                        if (const Expr* ref_target = lvalue_local_ref_target(v, depth + 1))
                            return direct_lvalue_local(ref_target, depth + 1);
                        return nullptr;
                    }
                    return v;
                }
            }
            return nullptr;
        }

        const VarDecl* direct_addr_of_local(const Expr* expr, unsigned depth = 0) const {
            if (!expr || depth > 16) return nullptr;
            expr = expr->IgnoreParenImpCasts();
            if (const auto* cast = dyn_cast<ExplicitCastExpr>(expr))
                return direct_addr_of_local(cast->getSubExpr(), depth + 1);
            if (const auto* list = dyn_cast<InitListExpr>(expr)) {
                const InitListExpr* sem = list->isSemanticForm() ? list : list->getSemanticForm();
                const InitListExpr* target = sem ? sem : list;
                if (target->getNumInits() == 1)
                    return direct_addr_of_local(target->getInit(0), depth + 1);
                return nullptr;
            }
            if (const auto* bin = dyn_cast<BinaryOperator>(expr);
                bin && bin->getOpcode() == BO_Comma)
                return direct_addr_of_local(bin->getRHS(), depth + 1);
            if (const Expr* addr_sub = safecpp_addr_of_operand(expr))
                return direct_lvalue_local(addr_sub, depth + 1);
            return nullptr;
        }

        void apply(const CallExpr* call, State& state, bool diagnose) {
            ByteWriteOp byte_op;
            if (match_byte_write_op(call, byte_op) && byte_op.dst) {
                const std::optional<uint64_t> byte_len = byte_write_length(byte_op);
                if (byte_len && *byte_len == 0) return;
                bool src_stale = false;
                AliasTargets src_targets;
                bool src_targets_resolved = false;
                if (byte_op.src) {
                    src_stale = stale(byte_op.src, state);
                    if (byte_op.src->getType()->isPointerType() ||
                        byte_op.src->getType()->isArrayType()) {
                        src_targets_resolved =
                            collect_pointer_expr_targets(byte_op.src, state, src_targets);
                        if (!src_stale) src_stale = alias_targets_stale(src_targets, state);
                    }
                }
                AliasTargets dst_targets;
                const bool all_resolved =
                    collect_pointer_expr_targets(byte_op.dst, state, dst_targets);
                if (dst_targets.receiver) {
                    for (const auto& f : record.fields) {
                        apply_member_store(&f, call, byte_op.src, /*compound=*/false,
                                           /*increment=*/false, /*is_conditional=*/true, src_stale,
                                           state, diagnose);
                    }
                }
                for (const Field* f : dst_targets.fields) {
                    apply_member_store(f, call, byte_op.src, /*compound=*/false,
                                       /*increment=*/false, /*is_conditional=*/true, src_stale,
                                       state, diagnose);
                }
                llvm::SmallVector<LocalWriteTarget, 4> fallback_locals;
                if (!all_resolved || dst_targets.empty())
                    collect_local_write_targets(byte_op.dst, fallback_locals, true, 0, &state);
                if (src_stale) {
                    for (const VarDecl* v : dst_targets.locals) state.stale_locals.insert(v);
                    for (const LocalWriteTarget& t : fallback_locals)
                        state.stale_locals.insert(t.var);
                }
                // Update tracked pointer aliases when a byte copy/fill overwrites a pointer local.
                AliasTargets copied_ptr_targets;
                bool copied_ptr_ok = false;
                if (byte_op.src && src_targets_resolved && !src_targets.receiver &&
                    src_targets.fields.empty() && !src_targets.locals.empty()) {
                    copied_ptr_ok = true;
                    for (const VarDecl* src_var : src_targets.locals) {
                        if (!src_var->getType()->isPointerType()) {
                            copied_ptr_ok = false;
                            break;
                        }
                        if (auto it = state.ptr_targets.find(src_var);
                            it != state.ptr_targets.end())
                            copied_ptr_targets.insert(it->second);
                        if (state.ptr_unknown.count(src_var) != 0) copied_ptr_ok = false;
                    }
                }
                const VarDecl* direct_dst = direct_addr_of_local(byte_op.dst);
                const VarDecl* direct_src = direct_addr_of_local(byte_op.src);
                bool complete_ptr_copy = false;
                if (byte_op.is_raw_copy && byte_len && direct_dst && direct_src &&
                    direct_dst->getType()->isPointerType() &&
                    direct_src->getType()->isPointerType() && all_resolved && copied_ptr_ok &&
                    !dst_targets.receiver && dst_targets.fields.empty() &&
                    dst_targets.locals.size() == 1 && *dst_targets.locals.begin() == direct_dst &&
                    src_targets.locals.size() == 1 && *src_targets.locals.begin() == direct_src) {
                    const int64_t dst_bytes =
                        gate.context.getTypeSizeInChars(direct_dst->getType()).getQuantity();
                    const int64_t src_bytes =
                        gate.context.getTypeSizeInChars(direct_src->getType()).getQuantity();
                    complete_ptr_copy = dst_bytes > 0 && dst_bytes == src_bytes &&
                                        *byte_len == static_cast<uint64_t>(dst_bytes);
                }
                for (const VarDecl* v : dst_targets.locals) {
                    if (!v->getType()->isPointerType()) continue;
                    if (complete_ptr_copy)
                        state.set_ptr_targets(v, copied_ptr_targets, true);
                    else
                        state.add_ptr_targets(v, copied_ptr_targets, false);
                }
                for (const LocalWriteTarget& t : fallback_locals) {
                    if (!t.var->getType()->isPointerType()) continue;
                    state.add_ptr_targets(t.var, copied_ptr_targets, false);
                }
                return;
            }
            const auto* target = call->getDirectCallee();
            if (!target) return;
            if (const auto* op = dyn_cast<CXXOperatorCallExpr>(call);
                op && op->getOperator() == OO_Equal && may_be_owner(op->getArg(0), state)) {
                if (diagnose)
                    gate.report(call->getSourceRange(),
                                "whole-object overwrite bypasses field policies");
                return;
            }
            if (const auto* op = dyn_cast<CXXOperatorCallExpr>(call);
                op && op->getNumArgs() == 2 && !may_be_owner(op->getArg(0), state) &&
                (op->getOperator() == OO_Equal || is_compound_assign_op(op->getOperator()))) {
                store(op->getArg(0), op->getArg(1), op->getOperator() != OO_Equal, false, state,
                      diagnose);
                return;
            }
            bool may_recv = false;
            bool must_recv = false;
            if (method(target)) {
                const auto* m = dyn_cast<CXXMemberCallExpr>(call);
                if (!m) return;
                const Expr* recv = m->getImplicitObjectArgument();
                classify_receiver_base(recv, recv && recv->getType()->isPointerType(), state,
                                       may_recv, must_recv);
                if (!may_recv) return;
            } else if (!call->getNumArgs()) {
                return;
            } else {
                const Expr* recv = call->getArg(0);
                classify_receiver_base(recv, recv && recv->getType()->isPointerType(), state,
                                       may_recv, must_recv);
                if (!may_recv) return;
            }
            if (has(target, "safecpp.publish") && diagnose) publish(call->getExprLoc(), state);
            if (!must_recv || !target->getReturnType()->isVoidType()) return;
            for (const auto* attr : target->specific_attrs<AnnotateAttr>()) {
                auto name = attr->getAnnotation();
                const auto policy = effect(name);
                if (policy == Policy::Invalid) continue;
                const auto* field = record.find(name);
                if (matches(field, policy)) state.fields.set(record.indices.lookup(field->decl));
            }
        }

        void transfer(const CFGBlock* block, State& state, bool diagnose, State* pre_eh = nullptr) {
            size_t index = 0;
            for (const auto& element : *block) {
                if (pre_eh && index + 1 == block->size()) *pre_eh = state;
                ++index;
                auto item = element.getAs<CFGStmt>();
                if (!item) continue;
                const auto* stmt = item->getStmt();
                if (const auto* decl = dyn_cast<DeclStmt>(stmt)) {
                    for (const auto* d : decl->decls()) {
                        const auto* v = dyn_cast<VarDecl>(d);
                        if (!v || v->getDeclContext() != fn || !v->hasLocalStorage()) continue;
                        if (!v->hasInit()) {
                            if (v->getType()->isPointerType()) state.ptr_unknown.insert(v);
                            continue;
                        }
                        if (v->getType()->isReferenceType()) {
                            if (lvalue_local_ref_target(v)) {
                                // Live syntactic alias: reads and writes follow the target.
                                state.erase_ref_targets(v);
                                state.stale_locals.erase(v);
                            } else {
                                const Expr* init = v->getInit()->IgnoreParenImpCasts();
                                if (init && init->isLValue() &&
                                    !isa<ExprWithCleanups, MaterializeTemporaryExpr,
                                         CXXBindTemporaryExpr>(init)) {
                                    AliasTargets targets;
                                    const bool ok =
                                        collect_addr_of_targets(init, state, targets, 0);
                                    state.set_ref_targets(v, targets, ok && !targets.empty());
                                } else {
                                    state.erase_ref_targets(v);
                                }
                                if (stale(v->getInit(), state))
                                    state.stale_locals.insert(v);
                                else
                                    state.stale_locals.erase(v);
                            }
                        } else {
                            if (v->getType()->isPointerType()) {
                                AliasTargets ptr_targets;
                                const bool ok =
                                    collect_pointer_expr_targets(v->getInit(), state, ptr_targets);
                                state.set_ptr_targets(v, ptr_targets, ok);
                            }
                            if (stale(v->getInit(), state))
                                state.stale_locals.insert(v);
                            else
                                state.stale_locals.erase(v);
                        }
                        if (const auto* decomp = dyn_cast<DecompositionDecl>(v)) {
                            for (const auto* bd : decomp->bindings()) {
                                if (!bd) continue;
                                const auto* holding = bd->getHoldingVar();
                                if (!holding || !holding->hasInit()) continue;
                                if (holding->getType()->isPointerType()) {
                                    AliasTargets ptr_targets;
                                    const bool ok = collect_pointer_expr_targets(
                                        holding->getInit(), state, ptr_targets);
                                    state.set_ptr_targets(holding, ptr_targets, ok);
                                }
                                if (stale(holding->getInit(), state))
                                    state.stale_locals.insert(holding);
                                else
                                    state.stale_locals.erase(holding);
                            }
                        }
                    }
                } else if (const auto* op = dyn_cast<BinaryOperator>(stmt);
                           op && op->isAssignmentOp()) {
                    bool increment = false;
                    if (op->getOpcode() == BO_AddAssign) {
                        auto value = op->getRHS()->getIntegerConstantExpr(gate.context);
                        increment = value && *value == 1;
                    }
                    store(op->getLHS(), op->getRHS(), op->isCompoundAssignmentOp(), increment, state,
                          diagnose);
                } else if (const auto* op = dyn_cast<UnaryOperator>(stmt);
                           op && op->isIncrementDecrementOp()) {
                    store(op->getSubExpr(), nullptr, false, op->isIncrementOp(), state, diagnose);
                } else if (const auto* call = dyn_cast<CallExpr>(stmt)) {
                    apply(call, state, diagnose);
                } else if (const auto* ret = dyn_cast<ReturnStmt>(stmt);
                           diagnose && ret && ret->getRetValue() &&
                           fn->getReturnType()->isBooleanType()) {
                    bool inverted = false;
                    if (flag && boolean(ret->getRetValue(), inverted) == flag && choice == inverted)
                        continue;
                    bool value;
                    if (!ret->getRetValue()->EvaluateAsBooleanCondition(value, gate.context) ||
                        value)
                        publish(ret->getReturnLoc(), state);
                }
            }
        }

        enum class TailEhKind { None, NonThrowing, PotentiallyThrowing };

        static bool is_nonthrowing_spec(ExceptionSpecificationType spec) {
            return spec == EST_BasicNoexcept || spec == EST_NoexceptTrue ||
                   spec == EST_DynamicNone;
        }

        bool potentially_throwing_call(const CallExpr* call) const {
            const FunctionDecl* callee = call->getDirectCallee();
            QualType type = callee ? callee->getType() : call->getCallee()->getType();
            while (type->isPointerType() || type->isReferenceType()) type = type->getPointeeType();
            const auto* proto = type->getAs<FunctionProtoType>();
            return !proto || !is_nonthrowing_spec(proto->getExceptionSpecType());
        }

        bool potentially_throwing_constructor(const CXXConstructExpr* ctor) const {
            return !is_nonthrowing_spec(ctor->getConstructor()->getExceptionSpecType());
        }

        bool potentially_throwing_new(const CXXNewExpr* expr) const {
            const auto* alloc = expr->getOperatorNew();
            return !alloc || !is_nonthrowing_spec(alloc->getExceptionSpecType());
        }

        bool potentially_throwing_delete(const CXXDeleteExpr* expr) const {
            const auto destroyed = expr->getDestroyedType();
            if (destroyed.isNull()) return false;
            const auto* record = destroyed->getAsCXXRecordDecl();
            if (!record || !record->hasDefinition()) return false;
            const auto* destructor = record->getDestructor();
            if (!destructor || destructor->isTrivial()) return false;
            return !is_nonthrowing_spec(destructor->getExceptionSpecType());
        }

        bool potentially_throwing_typeid(const CXXTypeidExpr* expr) const {
            const auto* operand = expr->getExprOperand()->IgnoreParenImpCasts();
            const auto* dereference = dyn_cast<UnaryOperator>(operand);
            if (!dereference || dereference->getOpcode() != UO_Deref) return false;
            const auto* record = dereference->getType().getNonReferenceType()->getAsCXXRecordDecl();
            if (!record || !record->isPolymorphic()) return false;
            const auto* pointer = dereference->getSubExpr()->IgnoreParenImpCasts();
            if (const auto* unary = dyn_cast<UnaryOperator>(pointer);
                unary && unary->getOpcode() == UO_AddrOf)
                return false;
            return !isa<CXXThisExpr>(pointer);
        }

        bool expr_may_throw(const Expr* expr, unsigned depth = 0) const {
            if (!expr) return false;
            if (depth > 32) return true;
            if (isa<CXXThrowExpr>(expr)) return true;
            if (isa<CXXNoexceptExpr>(expr) || isa<UnaryExprOrTypeTraitExpr>(expr)) return false;
            if (const auto* dc = dyn_cast<CXXDynamicCastExpr>(expr);
                dc && dc->getTypeAsWritten()->isReferenceType())
                return true;
            if (const auto* call = dyn_cast<CallExpr>(expr)) {
                if (call->isUnevaluatedBuiltinCall(gate.context)) return false;
                if (potentially_throwing_call(call)) return true;
            } else if (const auto* ctor = dyn_cast<CXXConstructExpr>(expr)) {
                if (potentially_throwing_constructor(ctor)) return true;
            } else if (const auto* alloc = dyn_cast<CXXNewExpr>(expr)) {
                if (potentially_throwing_new(alloc)) return true;
            } else if (const auto* del = dyn_cast<CXXDeleteExpr>(expr)) {
                if (potentially_throwing_delete(del)) return true;
            } else if (const auto* ti = dyn_cast<CXXTypeidExpr>(expr);
                       ti && !ti->isTypeOperand() && ti->isPotentiallyEvaluated()) {
                if (potentially_throwing_typeid(ti)) return true;
            } else if (const auto* bind = dyn_cast<CXXBindTemporaryExpr>(expr)) {
                if (const auto* dtor = bind->getTemporary()->getDestructor();
                    dtor && !is_nonthrowing_spec(dtor->getExceptionSpecType()))
                    return true;
            } else if (const auto* default_arg = dyn_cast<CXXDefaultArgExpr>(expr)) {
                return expr_may_throw(default_arg->getExpr(), depth + 1);
            } else if (const auto* default_init = dyn_cast<CXXDefaultInitExpr>(expr)) {
                return expr_may_throw(default_init->getExpr(), depth + 1);
            }
            for (const auto* child : expr->children())
                if (const auto* child_expr = dyn_cast_or_null<Expr>(child);
                    child_expr && expr_may_throw(child_expr, depth + 1))
                    return true;
            return false;
        }

        TailEhKind tail_eh_kind(const CFGBlock* block) const {
            if (block->succ_size() <= 1 || block->getTerminator().isValid() || block->empty())
                return TailEhKind::None;
            auto item = block->back().getAs<CFGStmt>();
            if (!item) return TailEhKind::None;
            const auto* expr = dyn_cast<Expr>(item->getStmt());
            if (!expr) return TailEhKind::None;
            expr = expr->IgnoreParenImpCasts();
            if (const auto* cleanups = dyn_cast<ExprWithCleanups>(expr))
                expr = cleanups->getSubExpr()->IgnoreParenImpCasts();
            if (isa<CallExpr, CXXConstructExpr>(expr)) {
                if (const auto* call = dyn_cast<CallExpr>(expr);
                    call && potentially_throwing_call(call))
                    return TailEhKind::PotentiallyThrowing;
                if (const auto* ctor = dyn_cast<CXXConstructExpr>(expr);
                    ctor && potentially_throwing_constructor(ctor))
                    return TailEhKind::PotentiallyThrowing;
                for (const auto* child : expr->children())
                    if (const auto* child_expr = dyn_cast_or_null<Expr>(child);
                        child_expr && expr_may_throw(child_expr))
                        return TailEhKind::PotentiallyThrowing;
                return TailEhKind::NonThrowing;
            }
            return TailEhKind::None;
        }

        void run() {
            CFG::BuildOptions options;
            options.setAllAlwaysAdd();
            options.AddEHEdges = true;
            auto graph = CFG::buildCFG(fn, fn->getBody(), &gate.context, options);
            if (!graph || graph->getNumBlockIDs() > 4096) {
                gate.report(fn->getLocation(), "cannot build bounded acquisition CFG");
                return;
            }
            select_flag(*graph);
            solve(*graph);
            if (flag) {
                choice = true;
                solve(*graph);
            }
        }

        void solve(const CFG& graph) {
            std::map<const CFGBlock*, State> incoming;
            State entry(record.fields.size());
            for (const auto* param : fn->parameters()) {
                if (param->getType()->isPointerType()) entry.ptr_unknown.insert(param);
            }
            incoming.emplace(&graph.getEntry(), std::move(entry));
            std::deque<const CFGBlock*> work{&graph.getEntry()};
            while (!work.empty()) {
                auto* block = work.front();
                work.pop_front();
                auto out = incoming.at(block);
                const TailEhKind tail_kind = tail_eh_kind(block);
                const bool nonthrowing_eh_tail = tail_kind == TailEhKind::NonThrowing;
                const bool throwing_eh_tail = tail_kind == TailEhKind::PotentiallyThrowing;
                State pre_eh(record.fields.size());
                transfer(block, out, false, throwing_eh_tail ? &pre_eh : nullptr);
                // Exceptional edges from a throwing call must exclude successful-return
                // helper postconditions while preserving possible stale writes and
                // reset-proof invalidations (e.g., from throwing overloaded assignments).
                State eh_out = pre_eh;
                if (throwing_eh_tail) eh_out.join(out);
                const auto* branch = dyn_cast_or_null<IfStmt>(block->getTerminatorStmt());
                bool inverted = false;
                const bool known = flag && branch && block->succ_size() == 2 &&
                                   boolean(branch->getCond(), inverted) == flag;
                unsigned successor = 0;
                for (const auto& edge : block->succs()) {
                    const unsigned index = successor++;
                    const bool first = index == 0;
                    if (known && first != (choice != inverted)) continue;
                    // Prune unreachable exceptional edges from nonthrowing tail calls.
                    if (nonthrowing_eh_tail && index > 0) continue;
                    const auto* next = edge.getReachableBlock();
                    if (!next) continue;
                    // Skip exceptional exits to EXIT (throws, noreturn, and call EH edges)
                    // because abnormal termination does not publish the acquired slot.
                    if (next == &graph.getExit() &&
                        (block->hasNoReturnElement() || (throwing_eh_tail && index > 0) ||
                         (!block->empty() && block->back().getAs<CFGStmt>() &&
                          isa<CXXThrowExpr>(block->back().castAs<CFGStmt>().getStmt()))))
                        continue;
                    const State& propagated = (throwing_eh_tail && index > 0) ? eh_out : out;
                    auto [it, fresh] = incoming.try_emplace(next, propagated);
                    if (!fresh) {
                        auto joined = it->second;
                        joined.join(propagated);
                        if (joined == it->second) continue;
                        it->second = std::move(joined);
                    }
                    work.push_back(next);
                }
            }
            for (const auto& [block, start] : incoming) {
                auto state = start;
                transfer(block, state, true);
            }
            auto exit = incoming.find(&graph.getExit());
            if (exit != incoming.end() && fn->getReturnType()->isVoidType())
                publish(fn->getBody()->getEndLoc(), exit->second);
        }
    };

public:
    static constexpr llvm::StringLiteral gate_name = "reset";
    UafWarnings warnings;
    CompleteResetVisitor(ASTContext& context, std::string checkout)
        : context(context), checkout(std::move(checkout)) {}

    bool shouldVisitTemplateInstantiations() const { return true; }

    bool VisitCXXRecordDecl(const CXXRecordDecl* decl) {
        if (decl->isThisDeclarationADefinition() && !decl->isDependentContext() &&
            in_scope(decl->getLocation()))
            schema(decl);
        return true;
    }

    bool VisitFunctionDecl(const FunctionDecl* fn) {
        if (!fn->hasAttrs() || fn->isDependentContext() || !in_scope(fn->getLocation()))
            return true;
        const bool acquire = has(fn, "safecpp.acquire");
        const bool publish = has(fn, "safecpp.publish");
        bool helper = false;
        for (const auto* attr : fn->specific_attrs<AnnotateAttr>()) {
            auto name = attr->getAnnotation();
            if (effect(name) != Policy::Invalid) helper = true;
        }
        if (!acquire && !publish && !helper) return true;
        auto* record = schema(receiver(fn, acquire || helper));
        if (!record || unsigned(acquire) + publish + helper != 1 ||
            (helper && !fn->getReturnType()->isVoidType()) ||
            (acquire && !fn->getReturnType()->isBooleanType() &&
             !fn->getReturnType()->isVoidType())) {
            report(fn->getLocation(), "invalid reset contract or receiver");
            return true;
        }
        if (!record->valid) return true;
        for (const auto* attr : fn->specific_attrs<AnnotateAttr>()) {
            auto name = attr->getAnnotation();
            auto policy = effect(name);
            if (policy != Policy::Invalid && !matches(record->find(name), policy))
                report(fn->getLocation(),
                       "helper effect does not match field '" + name.str() + "'");
        }
        if (acquire && fn->doesThisDeclarationHaveABody() && analyzed.insert(fn).second)
            Flow{*this, fn, *record}.run();
        return true;
    }
};
