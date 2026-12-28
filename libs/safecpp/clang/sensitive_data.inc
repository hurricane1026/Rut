// Sensitive data and log-redaction gate (roadmap #12):
// - Intraprocedural CFG may-taint dataflow over local variables and parameters
//   initialized or assigned from `SAFECPP_SENSITIVE` values, fields, or out-params
//   of sensitive receivers (e.g. `sensitive_value::try_forward`).
// - Flags unredacted sensitive expressions passed to `SAFECPP_LOG_SINK` functions,
//   member methods, or parameters, assigned to `SAFECPP_LOG_SINK` fields, or used
//   in aggregate initializers targeting `SAFECPP_LOG_SINK` fields.
// - Propagates taint into nested lambda captures and clears taint when a plain
//   local variable is overwritten with non-sensitive data.
class SensitiveDataVisitor : public RecursiveASTVisitor<SensitiveDataVisitor> {
    ASTContext& context;
    std::string checkout;
    struct RefCapture {
        const VarDecl* captured;
        const BindingDecl* binding;
        const Expr* init;
    };

    using FieldPath = std::pair<const VarDecl*, std::vector<const FieldDecl*>>;

    struct WriteTarget {
        FieldPath field;
        const VarDecl* var = nullptr;
        bool is_field = false;
        bool is_weak = false;
        bool via_indirection = false;

        bool operator<(const WriteTarget& other) const {
            if (is_field != other.is_field) return is_field < other.is_field;
            if (is_weak != other.is_weak) return is_weak < other.is_weak;
            if (via_indirection != other.via_indirection)
                return via_indirection < other.via_indirection;
            if (var != other.var) return var < other.var;
            return field < other.field;
        }
    };

    struct TaintState {
        std::set<const VarDecl*> vars;
        std::set<FieldPath> fields;
        // Flow-sensitive may-point-to map keyed by FieldPath (empty second = whole VarDecl*).
        std::map<FieldPath, std::set<WriteTarget>> ptr_targets;
        // Pointer locations that may also point to an unresolved/unknown target.
        std::set<FieldPath> ptr_unknown;
        // Snapshot of lvalue targets bound by non-syntactic local references at DeclStmt time.
        std::map<const VarDecl*, std::set<WriteTarget>> ref_targets;
        // Local reference declarations whose bound target could not be fully resolved.
        std::set<const VarDecl*> ref_unknown;

        bool merge_from(const TaintState& other) {
            const size_t vars_before = vars.size();
            vars.insert(other.vars.begin(), other.vars.end());
            const size_t fields_before = fields.size();
            fields.insert(other.fields.begin(), other.fields.end());
            bool ptr_changed = false;
            for (const auto& [key, targets] : other.ptr_targets) {
                if (targets.empty()) continue;
                auto& dst = ptr_targets[key];
                const size_t before = dst.size();
                dst.insert(targets.begin(), targets.end());
                if (dst.size() != before) ptr_changed = true;
            }
            const size_t unknown_before = ptr_unknown.size();
            ptr_unknown.insert(other.ptr_unknown.begin(), other.ptr_unknown.end());
            bool ref_changed = false;
            for (const auto& [key, targets] : other.ref_targets) {
                if (targets.empty()) continue;
                auto& dst = ref_targets[key];
                const size_t before = dst.size();
                dst.insert(targets.begin(), targets.end());
                if (dst.size() != before) ref_changed = true;
            }
            const size_t ref_unknown_before = ref_unknown.size();
            ref_unknown.insert(other.ref_unknown.begin(), other.ref_unknown.end());
            return vars.size() != vars_before || fields.size() != fields_before || ptr_changed ||
                   ptr_unknown.size() != unknown_before || ref_changed ||
                   ref_unknown.size() != ref_unknown_before;
        }

        bool has_any_field_for(const VarDecl* var) const {
            if (!var) return false;
            auto it = fields.lower_bound({var, {}});
            return it != fields.end() && it->first == var;
        }

        void erase_all_fields_for(const VarDecl* var) {
            if (!var) return;
            auto begin = fields.lower_bound({var, {}});
            auto end = begin;
            while (end != fields.end() && end->first == var) ++end;
            fields.erase(begin, end);
        }

        void erase_all_ptr_targets_for(const VarDecl* var) {
            if (!var) return;
            auto begin = ptr_targets.lower_bound({var, {}});
            auto end = begin;
            while (end != ptr_targets.end() && end->first.first == var) ++end;
            ptr_targets.erase(begin, end);
            auto ubegin = ptr_unknown.lower_bound({var, {}});
            auto uend = ubegin;
            while (uend != ptr_unknown.end() && uend->first == var) ++uend;
            ptr_unknown.erase(ubegin, uend);
        }

        static bool is_prefix(const std::vector<const FieldDecl*>& prefix,
                              const std::vector<const FieldDecl*>& full) {
            if (prefix.size() > full.size()) return false;
            for (size_t i = 0; i < prefix.size(); ++i)
                if (prefix[i] != full[i]) return false;
            return true;
        }

        void erase_field_subtree(const FieldPath& path) {
            auto it = fields.lower_bound({path.first, {}});
            while (it != fields.end() && it->first == path.first) {
                if (is_prefix(path.second, it->second))
                    it = fields.erase(it);
                else
                    ++it;
            }
        }

        void erase_ptr_targets_subtree(const FieldPath& path) {
            auto it = ptr_targets.lower_bound({path.first, {}});
            while (it != ptr_targets.end() && it->first.first == path.first) {
                if (is_prefix(path.second, it->first.second))
                    it = ptr_targets.erase(it);
                else
                    ++it;
            }
            auto uit = ptr_unknown.lower_bound({path.first, {}});
            while (uit != ptr_unknown.end() && uit->first == path.first) {
                if (is_prefix(path.second, uit->second))
                    uit = ptr_unknown.erase(uit);
                else
                    ++uit;
            }
        }

        void set_ptr_targets(const FieldPath& key, const std::set<WriteTarget>& targets,
                             bool all_resolved) {
            if (targets.empty())
                ptr_targets.erase(key);
            else
                ptr_targets[key] = targets;
            if (all_resolved)
                ptr_unknown.erase(key);
            else
                ptr_unknown.insert(key);
        }

        void add_ptr_targets(const FieldPath& key, const std::set<WriteTarget>& targets,
                             bool all_resolved) {
            if (!targets.empty()) ptr_targets[key].insert(targets.begin(), targets.end());
            if (!all_resolved) ptr_unknown.insert(key);
        }

        void erase_ref_targets(const VarDecl* var) {
            if (!var) return;
            ref_targets.erase(var);
            ref_unknown.erase(var);
        }

        void set_ref_targets(const VarDecl* var, const std::set<WriteTarget>& targets,
                             bool all_resolved) {
            if (!var) return;
            if (targets.empty())
                ref_targets.erase(var);
            else
                ref_targets[var] = targets;
            if (all_resolved)
                ref_unknown.erase(var);
            else
                ref_unknown.insert(var);
        }

        bool copy_var_taint_from(const TaintState& source, const VarDecl* from_var,
                                 const VarDecl* to_var) {
            if (!from_var || !to_var) return false;
            bool changed = false;
            if (source.vars.count(from_var) && vars.insert(to_var).second) changed = true;
            for (auto it = source.fields.lower_bound({from_var, {}});
                 it != source.fields.end() && it->first == from_var; ++it) {
                if (fields.emplace(to_var, it->second).second) changed = true;
            }
            for (auto it = source.ptr_targets.lower_bound({from_var, {}});
                 it != source.ptr_targets.end() && it->first.first == from_var; ++it) {
                auto& dst = ptr_targets[{to_var, it->first.second}];
                const size_t before = dst.size();
                dst.insert(it->second.begin(), it->second.end());
                if (dst.size() != before) changed = true;
            }
            for (auto it = source.ptr_unknown.lower_bound({from_var, {}});
                 it != source.ptr_unknown.end() && it->first == from_var; ++it) {
                if (ptr_unknown.emplace(to_var, it->second).second) changed = true;
            }
            if (auto it = source.ref_targets.find(from_var);
                it != source.ref_targets.end() && !it->second.empty()) {
                auto& dst = ref_targets[to_var];
                const size_t before = dst.size();
                dst.insert(it->second.begin(), it->second.end());
                if (dst.size() != before) changed = true;
            }
            if (source.ref_unknown.count(from_var) && ref_unknown.insert(to_var).second)
                changed = true;
            return changed;
        }
    };

    std::set<std::pair<unsigned, std::string>> reported;
    std::map<const FunctionDecl*, TaintState> analyzed_entry_taint;
    std::map<const CXXRecordDecl*, TaintState> lambda_captured_taint;
    std::map<const CXXRecordDecl*, llvm::SmallVector<RefCapture, 4>> lambda_ref_captures;
    std::set<const CXXRecordDecl*> lambda_captures_this;
    SourceRange active_diag_range;

    static bool has_annot(const Decl* decl, llvm::StringRef tag) {
        if (!decl) return false;
        for (const auto* attr : decl->specific_attrs<AnnotateAttr>())
            if (attr->getAnnotation() == tag) return true;
        return false;
    }

    static bool record_has_annot(const CXXRecordDecl* rec, llvm::StringRef tag) {
        if (!rec) return false;
        const auto* def = rec->getDefinition();
        const auto* target = def ? def : rec;
        if (has_annot(target, tag)) return true;
        if (const auto* spec = dyn_cast<ClassTemplateSpecializationDecl>(target)) {
            if (const auto* tmpl = spec->getSpecializedTemplate())
                if (has_annot(tmpl->getTemplatedDecl(), tag)) return true;
        }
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
        if (active_diag_range.isValid()) range = active_diag_range;
        const auto& sm = context.getSourceManager();
        const SourceLocation loc = sm.getExpansionLoc(range.getBegin());
        if (!in_scope(loc)) return;
        if (!reported.emplace(loc.getRawEncoding(), reason).second) return;
        warnings.report(context, loc, ("[sensitive] " + reason).c_str(),
                        sm.getExpansionRange(range));
    }

    static bool is_sensitive_type(QualType type) {
        type = type.getNonReferenceType().getCanonicalType();
        if (type->isPointerType()) type = type->getPointeeType();
        return record_has_annot(type->getAsCXXRecordDecl(), "safecpp.sensitive");
    }

    static bool is_intrinsically_sensitive_decl(const ValueDecl* decl) {
        if (!decl) return false;
        return has_annot(decl, "safecpp.sensitive") || is_sensitive_type(decl->getType());
    }

    static const VarDecl* canonical_local_var(const VarDecl* var) {
        if (!var) return nullptr;
        llvm::SmallPtrSet<const VarDecl*, 8> seen;
        const VarDecl* cur = var;
        for (unsigned depth = 0; cur && depth < 16; ++depth) {
            if (!seen.insert(cur).second) return cur;
            if (!cur->getType()->isReferenceType() || !cur->hasLocalStorage() || !cur->hasInit())
                return cur;
            const Expr* init = cur->getInit()->IgnoreParenImpCasts();
            const auto* ref = dyn_cast<DeclRefExpr>(init);
            if (!ref) return cur;
            const auto* target = dyn_cast<VarDecl>(ref->getDecl());
            if (!target) return cur;
            cur = target;
        }
        return cur;
    }

    static const VarDecl* direct_var(const Expr* expr) {
        if (!expr) return nullptr;
        expr = expr->IgnoreParenImpCasts();
        if (const auto* ref = dyn_cast<DeclRefExpr>(expr))
            return canonical_local_var(dyn_cast<VarDecl>(ref->getDecl()));
        return nullptr;
    }

    static bool is_non_temp_lvalue_init(const Expr* init) {
        if (!init) return false;
        init = init->IgnoreParenImpCasts();
        if (!init || !init->isLValue()) return false;
        if (isa<ExprWithCleanups, MaterializeTemporaryExpr, CXXBindTemporaryExpr>(init))
            return false;
        // Skip member/subscript chains rooted at a materialized temporary
        // (e.g., `const FieldBox& r = Outer{}.inner;`).
        const Expr* base = init;
        for (unsigned step = 0; base && step < 16; ++step) {
            base = base->IgnoreParenImpCasts();
            if (isa<ExprWithCleanups, MaterializeTemporaryExpr, CXXBindTemporaryExpr>(base))
                return false;
            if (const auto* mem = dyn_cast<MemberExpr>(base)) {
                if (mem->isArrow()) break;
                base = mem->getBase();
            } else if (const auto* sub = dyn_cast<ArraySubscriptExpr>(base)) {
                base = sub->getBase();
            } else {
                break;
            }
        }
        return true;
    }

    static bool expr_has_pointer_indirection(const Expr* expr, unsigned depth = 0) {
        if (!expr || depth > 16) return true;
        expr = expr->IgnoreParenImpCasts();
        if (const auto* cond = dyn_cast<ConditionalOperator>(expr)) {
            return expr_has_pointer_indirection(cond->getTrueExpr(), depth + 1) ||
                   expr_has_pointer_indirection(cond->getFalseExpr(), depth + 1);
        }
        if (const auto* bcond = dyn_cast<BinaryConditionalOperator>(expr)) {
            return expr_has_pointer_indirection(bcond->getCommon(), depth + 1) ||
                   expr_has_pointer_indirection(bcond->getFalseExpr(), depth + 1);
        }
        if (const auto* bin = dyn_cast<BinaryOperator>(expr);
            bin && bin->getOpcode() == BO_Comma)
            return expr_has_pointer_indirection(bin->getRHS(), depth + 1);
        if (const auto* uop = dyn_cast<UnaryOperator>(expr); uop && uop->getOpcode() == UO_Deref)
            return true;
        if (const auto* sub = dyn_cast<ArraySubscriptExpr>(expr)) {
            const Expr* base = sub->getBase()->IgnoreParenImpCasts();
            if (!base->getType()->isArrayType()) return true;
            return expr_has_pointer_indirection(base, depth + 1);
        }
        if (const auto* mem = dyn_cast<MemberExpr>(expr)) {
            const Expr* base = mem->getBase()->IgnoreParenImpCasts();
            if (mem->isArrow() && !isa<CXXThisExpr>(base)) return true;
            return expr_has_pointer_indirection(base, depth + 1);
        }
        if (const auto* ref = dyn_cast<DeclRefExpr>(expr)) {
            if (const auto* bd = dyn_cast<BindingDecl>(ref->getDecl()); bd && bd->getBinding())
                return expr_has_pointer_indirection(bd->getBinding(), depth + 1);
            if (const auto* var = dyn_cast<VarDecl>(ref->getDecl());
                var && var->getType()->isReferenceType() && var->hasLocalStorage() &&
                var->hasInit())
                return !local_ref_target_expr(var, depth + 1);
        }
        return false;
    }

    static const Expr* local_ref_target_expr(const VarDecl* var, unsigned depth = 0) {
        if (!var || depth > 16 || !var->getType()->isReferenceType() || !var->hasLocalStorage() ||
            !var->hasInit())
            return nullptr;
        const Expr* init = var->getInit()->IgnoreParenImpCasts();
        if (!is_non_temp_lvalue_init(init) || expr_has_pointer_indirection(init, depth + 1))
            return nullptr;
        FieldPath dummy_field;
        const VarDecl* dummy_var = nullptr;
        bool is_field = false;
        bool is_weak = false;
        if (!resolve_write_target(init, dummy_field, dummy_var, is_field, is_weak, depth + 1))
            return nullptr;
        return init;
    }

    static bool member_path(const Expr* expr, FieldPath& out, unsigned depth = 0) {
        if (!expr || depth > 16) return false;
        std::vector<const FieldDecl*> reversed;
        const Expr* cur = expr->IgnoreParenImpCasts();
        for (unsigned step = 0; cur && step < 16; ++step) {
            if (const auto* mem = dyn_cast<MemberExpr>(cur)) {
                if (reversed.size() >= 16) return false;
                const auto* field = dyn_cast<FieldDecl>(mem->getMemberDecl());
                if (!field) return false;
                const Expr* base = mem->getBase()->IgnoreParenImpCasts();
                if (mem->isArrow() && !isa<CXXThisExpr>(base)) return false;
                reversed.push_back(field->getCanonicalDecl());
                cur = base;
                continue;
            }
            if (const auto* ref = dyn_cast<DeclRefExpr>(cur)) {
                if (const auto* bd = dyn_cast<BindingDecl>(ref->getDecl());
                    bd && bd->getBinding()) {
                    cur = bd->getBinding()->IgnoreParenImpCasts();
                    continue;
                }
                if (const auto* var = dyn_cast<VarDecl>(ref->getDecl())) {
                    if (const Expr* target = local_ref_target_expr(var, depth + 1)) {
                        cur = target->IgnoreParenImpCasts();
                        continue;
                    }
                }
            }
            break;
        }
        if (reversed.empty()) return false;
        if (isa<CXXThisExpr>(cur)) {
            out.first = nullptr;
            out.second.assign(reversed.rbegin(), reversed.rend());
            return true;
        }
        const auto* var = direct_var(cur);
        if (!var) return false;
        out.first = var;
        out.second.assign(reversed.rbegin(), reversed.rend());
        return true;
    }

    static bool resolve_write_target(const Expr* expr, FieldPath& out_field,
                                     const VarDecl*& out_var, bool& is_field, bool& is_weak,
                                     unsigned depth = 0) {
        out_var = nullptr;
        is_field = false;
        is_weak = false;
        if (!expr || depth > 16) return false;
        expr = expr->IgnoreParenImpCasts();
        if (const auto* ref = dyn_cast<DeclRefExpr>(expr)) {
            if (const auto* bd = dyn_cast<BindingDecl>(ref->getDecl()); bd && bd->getBinding()) {
                return resolve_write_target(bd->getBinding(), out_field, out_var, is_field, is_weak,
                                            depth + 1);
            }
            if (const auto* var = dyn_cast<VarDecl>(ref->getDecl())) {
                const auto* canonical = canonical_local_var(var);
                if (canonical && canonical != var) {
                    out_var = canonical;
                    return true;
                }
                if (const Expr* target = local_ref_target_expr(var, depth + 1)) {
                    return resolve_write_target(target, out_field, out_var, is_field, is_weak,
                                                depth + 1);
                }
            }
        }

        if (member_path(expr, out_field, depth + 1)) {
            is_field = true;
            return true;
        }
        if (const auto* var = direct_var(expr)) {
            out_var = var;
            return true;
        }

        // Peel subscripts, arrow member accesses, and dereferences (plus outer dot accesses
        // like `boxes[0].ptr` or `(*box).ptr`) to find the backing local variable or member
        // path for a conservative weak update.
        const Expr* cur = expr->IgnoreParenImpCasts();
        bool saw_indirection = false;
        for (unsigned step = 0; cur && step < 16; ++step) {
            if (const auto* ref = dyn_cast<DeclRefExpr>(cur)) {
                if (const auto* bd = dyn_cast<BindingDecl>(ref->getDecl());
                    bd && bd->getBinding()) {
                    cur = bd->getBinding()->IgnoreParenImpCasts();
                    continue;
                }
                if (const auto* var = dyn_cast<VarDecl>(ref->getDecl())) {
                    if (const Expr* target = local_ref_target_expr(var, depth + 1)) {
                        cur = target->IgnoreParenImpCasts();
                        continue;
                    }
                }
            }
            if (const auto* sub = dyn_cast<ArraySubscriptExpr>(cur)) {
                saw_indirection = true;
                cur = sub->getBase()->IgnoreParenImpCasts();
                continue;
            }
            if (const auto* uop = dyn_cast<UnaryOperator>(cur);
                uop && uop->getOpcode() == UO_Deref) {
                saw_indirection = true;
                cur = uop->getSubExpr()->IgnoreParenImpCasts();
                if (const auto* bin = dyn_cast<BinaryOperator>(cur);
                    bin && (bin->getOpcode() == BO_Add || bin->getOpcode() == BO_Sub)) {
                    if (bin->getLHS()->getType()->isPointerType())
                        cur = bin->getLHS()->IgnoreParenImpCasts();
                    else if (bin->getRHS()->getType()->isPointerType())
                        cur = bin->getRHS()->IgnoreParenImpCasts();
                }
                continue;
            }
            if (const auto* op_call = dyn_cast<CXXOperatorCallExpr>(cur);
                op_call && op_call->getNumArgs() >= 1 &&
                (op_call->getOperator() == OO_Subscript || op_call->getOperator() == OO_Arrow ||
                 (op_call->getOperator() == OO_Star && op_call->getNumArgs() == 1))) {
                saw_indirection = true;
                cur = op_call->getArg(0)->IgnoreParenImpCasts();
                continue;
            }
            if (const auto* mem = dyn_cast<MemberExpr>(cur)) {
                if (mem->isArrow()) {
                    saw_indirection = true;
                    cur = mem->getBase()->IgnoreParenImpCasts();
                    continue;
                }
                if (saw_indirection) {
                    if (member_path(cur, out_field, depth + 1)) {
                        is_field = true;
                        is_weak = true;
                        return true;
                    }
                    if (const auto* var = direct_var(cur)) {
                        out_var = var;
                        is_weak = true;
                        return true;
                    }
                }
                cur = mem->getBase()->IgnoreParenImpCasts();
                continue;
            }
            break;
        }
        if (!saw_indirection) return false;
        if (member_path(cur, out_field, depth + 1)) {
            is_field = true;
            is_weak = true;
            return true;
        }
        if (const auto* var = direct_var(cur)) {
            out_var = var;
            is_weak = true;
            return true;
        }
        return false;
    }

    static void insert_weak_targets(std::set<WriteTarget>& dst,
                                    const std::set<WriteTarget>& src,
                                    bool via_indirection = false) {
        for (WriteTarget t : src) {
            t.is_weak = true;
            if (via_indirection) t.via_indirection = true;
            dst.insert(std::move(t));
        }
    }

    static bool is_null_ptr_expr(const Expr* expr) {
        expr = unwrap_value_wrappers(expr);
        if (!expr) return false;
        if (const auto* cast = dyn_cast<ExplicitCastExpr>(expr))
            return is_null_ptr_expr(cast->getSubExpr());
        if (isa<CXXNullPtrLiteralExpr, GNUNullExpr>(expr)) return true;
        if (const auto* il = dyn_cast<IntegerLiteral>(expr)) return il->getValue() == 0;
        return false;
    }

    static bool collect_pointer_expr_targets(const Expr* expr, const TaintState& state,
                                             std::set<WriteTarget>& out, unsigned depth = 0) {
        if (!expr || depth > 16) return false;
        expr = unwrap_value_wrappers(expr);
        if (!expr) return false;
        if (is_null_ptr_expr(expr)) return true;
        if (const auto* cast = dyn_cast<ExplicitCastExpr>(expr))
            return collect_pointer_expr_targets(cast->getSubExpr(), state, out, depth + 1);
        if (const auto* cond = dyn_cast<ConditionalOperator>(expr)) {
            std::set<WriteTarget> t_out;
            std::set<WriteTarget> f_out;
            const bool t = collect_pointer_expr_targets(cond->getTrueExpr(), state, t_out,
                                                        depth + 1);
            const bool f = collect_pointer_expr_targets(cond->getFalseExpr(), state, f_out,
                                                        depth + 1);
            insert_weak_targets(out, t_out);
            insert_weak_targets(out, f_out);
            return t && f;
        }
        if (const auto* bcond = dyn_cast<BinaryConditionalOperator>(expr)) {
            std::set<WriteTarget> t_out;
            std::set<WriteTarget> f_out;
            const bool t =
                collect_pointer_expr_targets(bcond->getCommon(), state, t_out, depth + 1);
            const bool f = collect_pointer_expr_targets(bcond->getFalseExpr(), state, f_out,
                                                        depth + 1);
            insert_weak_targets(out, t_out);
            insert_weak_targets(out, f_out);
            return t && f;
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
                std::set<WriteTarget> base_out;
                const bool ok = collect_pointer_expr_targets(ptr, state, base_out, depth + 1);
                insert_weak_targets(out, base_out, true);
                return ok && !base_out.empty();
            }
            return false;
        }
        if (const Expr* addr_sub = safecpp_addr_of_operand(expr)) {
            llvm::SmallVector<WriteTarget, 4> direct;
            if (!collect_write_targets(addr_sub, state, direct, depth + 1)) return false;
            for (WriteTarget& t : direct) out.insert(std::move(t));
            return !out.empty();
        }
        if (const auto* uop = dyn_cast<UnaryOperator>(expr)) {
            if (uop->getOpcode() == UO_Deref) {
                std::set<WriteTarget> mid;
                bool all_resolved =
                    collect_pointer_expr_targets(uop->getSubExpr(), state, mid, depth + 1);
                if (mid.empty()) return false;
                for (const WriteTarget& t : mid) {
                    const FieldPath key = t.is_field ? t.field : FieldPath{t.var, {}};
                    if (auto it = state.ptr_targets.find(key);
                        it != state.ptr_targets.end() && !it->second.empty()) {
                        insert_weak_targets(out, it->second);
                        if (state.ptr_unknown.count(key) != 0) all_resolved = false;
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
            if (const auto* var = dyn_cast<VarDecl>(ref->getDecl())) {
                if (const Expr* ref_target = local_ref_target_expr(var, depth + 1))
                    return collect_pointer_expr_targets(ref_target, state, out, depth + 1);
                if (var->getType()->isReferenceType() && var->hasLocalStorage()) {
                    auto it = state.ref_targets.find(var);
                    if (it == state.ref_targets.end() || it->second.empty()) return false;
                    bool all_resolved = state.ref_unknown.count(var) == 0;
                    for (const WriteTarget& t : it->second) {
                        const FieldPath key = t.is_field ? t.field : FieldPath{t.var, {}};
                        if (auto pit = state.ptr_targets.find(key);
                            pit != state.ptr_targets.end() && !pit->second.empty()) {
                            insert_weak_targets(out, pit->second, t.via_indirection);
                            if (state.ptr_unknown.count(key) != 0) all_resolved = false;
                        } else if (!t.is_field && t.var && t.var->getType()->isArrayType()) {
                            out.insert(t);
                        } else {
                            all_resolved = false;
                        }
                    }
                    return all_resolved;
                }
                const auto* canonical = canonical_local_var(var);
                if (canonical) {
                    const FieldPath key{canonical, {}};
                    if (auto it = state.ptr_targets.find(key);
                        it != state.ptr_targets.end() && !it->second.empty()) {
                        out.insert(it->second.begin(), it->second.end());
                        return state.ptr_unknown.count(key) == 0;
                    }
                    if (canonical->getType()->isArrayType()) {
                        out.insert({{}, canonical, false, true, true});
                        return true;
                    }
                }
            }
            return false;
        }
        if (const auto* mem = dyn_cast<MemberExpr>(expr)) {
            FieldPath path;
            if (member_path(mem, path, depth + 1)) {
                if (auto it = state.ptr_targets.find(path);
                    it != state.ptr_targets.end() && !it->second.empty()) {
                    out.insert(it->second.begin(), it->second.end());
                    return state.ptr_unknown.count(path) == 0;
                }
                if (mem->getType()->isArrayType()) {
                    out.insert({path, nullptr, true, true, true});
                    return true;
                }
                return false;
            }
            const Expr* ptr_base = nullptr;
            llvm::SmallVector<const FieldDecl*, 4> suffix;
            if (mem->isArrow()) {
                if (const auto* field = dyn_cast<FieldDecl>(mem->getMemberDecl())) {
                    suffix.push_back(field->getCanonicalDecl());
                    ptr_base = mem->getBase();
                }
            } else {
                const Expr* cur = mem;
                bool ok = true;
                for (unsigned step = 0; step < 16; ++step) {
                    cur = cur->IgnoreParenImpCasts();
                    if (const auto* ref = dyn_cast<DeclRefExpr>(cur)) {
                        if (const auto* bd = dyn_cast<BindingDecl>(ref->getDecl());
                            bd && bd->getBinding()) {
                            cur = bd->getBinding();
                            continue;
                        }
                        if (const auto* var = dyn_cast<VarDecl>(ref->getDecl())) {
                            if (const Expr* target = local_ref_target_expr(var, depth + 1)) {
                                cur = target;
                                continue;
                            }
                        }
                    }
                    if (const auto* m = dyn_cast<MemberExpr>(cur); m && !m->isArrow()) {
                        const auto* f = dyn_cast<FieldDecl>(m->getMemberDecl());
                        if (!f || suffix.size() >= 16) {
                            ok = false;
                            break;
                        }
                        suffix.push_back(f->getCanonicalDecl());
                        cur = m->getBase();
                        continue;
                    }
                    if (const auto* sub = dyn_cast<ArraySubscriptExpr>(cur)) {
                        ptr_base = sub->getBase();
                        while (const auto* inner =
                                   dyn_cast<ArraySubscriptExpr>(ptr_base->IgnoreParenImpCasts()))
                            ptr_base = inner->getBase();
                    } else if (const auto* uo = dyn_cast<UnaryOperator>(cur);
                               uo && uo->getOpcode() == UO_Deref) {
                        ptr_base = uo->getSubExpr();
                    }
                    break;
                }
                if (!ok) ptr_base = nullptr;
            }
            if (ptr_base && !suffix.empty()) {
                std::set<WriteTarget> base_targets;
                const bool base_ok =
                    collect_pointer_expr_targets(ptr_base, state, base_targets, depth + 1);
                if (!base_targets.empty()) {
                    std::set<WriteTarget> adjusted;
                    for (WriteTarget t : base_targets) {
                        const bool is_arr =
                            (t.is_field && !t.field.second.empty() &&
                             t.field.second.back()->getType()->isArrayType()) ||
                            (!t.is_field && t.var && t.var->getType()->isArrayType());
                        if (is_arr) t.via_indirection = false;
                        adjusted.insert(std::move(t));
                    }
                    base_targets = std::move(adjusted);
                    llvm::SmallVector<WriteTarget, 4> resolved;
                    append_field_suffix(base_targets, suffix, resolved, true, true);
                    bool all_resolved = base_ok;
                    for (const WriteTarget& t : resolved) {
                        const FieldPath key = t.is_field ? t.field : FieldPath{t.var, {}};
                        if (auto it = state.ptr_targets.find(key);
                            it != state.ptr_targets.end() && !it->second.empty()) {
                            insert_weak_targets(out, it->second);
                            if (state.ptr_unknown.count(key) != 0) all_resolved = false;
                        } else if (mem->getType()->isArrayType()) {
                            out.insert(t);
                        } else {
                            all_resolved = false;
                        }
                    }
                    return all_resolved;
                }
            }
            return false;
        }
        return false;
    }

    static bool collect_address_targets(const Expr* expr, const TaintState& state,
                                        llvm::SmallVectorImpl<WriteTarget>& out,
                                        QualType& out_pointee_type, unsigned depth = 0) {
        if (!expr || depth > 16) return false;
        expr = expr->IgnoreParenImpCasts();
        if (const auto* cond = dyn_cast<ConditionalOperator>(expr)) {
            const size_t before = out.size();
            QualType true_type;
            QualType false_type;
            const bool t =
                collect_address_targets(cond->getTrueExpr(), state, out, true_type, depth + 1);
            const bool f =
                collect_address_targets(cond->getFalseExpr(), state, out, false_type, depth + 1);
            for (size_t i = before; i < out.size(); ++i) out[i].is_weak = true;
            if (t && !true_type.isNull())
                out_pointee_type = true_type;
            else if (f && !false_type.isNull())
                out_pointee_type = false_type;
            return out.size() > before;
        }
        if (const auto* bcond = dyn_cast<BinaryConditionalOperator>(expr)) {
            const size_t before = out.size();
            QualType true_type;
            QualType false_type;
            const bool t =
                collect_address_targets(bcond->getCommon(), state, out, true_type, depth + 1);
            const bool f =
                collect_address_targets(bcond->getFalseExpr(), state, out, false_type, depth + 1);
            for (size_t i = before; i < out.size(); ++i) out[i].is_weak = true;
            if (t && !true_type.isNull())
                out_pointee_type = true_type;
            else if (f && !false_type.isNull())
                out_pointee_type = false_type;
            return out.size() > before;
        }
        if (const auto* bin = dyn_cast<BinaryOperator>(expr);
            bin && bin->getOpcode() == BO_Comma) {
            return collect_address_targets(bin->getRHS(), state, out, out_pointee_type, depth + 1);
        }
        const Expr* sub = safecpp_addr_of_operand(expr);
        if (!sub) return false;
        const size_t before = out.size();
        if (!collect_write_targets(sub, state, out, depth + 1)) return false;
        out_pointee_type = sub->getType().getNonReferenceType().getCanonicalType();
        return out.size() > before;
    }

    static bool append_field_suffix(const std::set<WriteTarget>& bases,
                                    llvm::ArrayRef<const FieldDecl*> suffix_reversed,
                                    llvm::SmallVectorImpl<WriteTarget>& out,
                                    bool mark_weak, bool mark_indirection) {
        const size_t before = out.size();
        for (WriteTarget t : bases) {
            if (t.is_field) {
                if (!t.via_indirection) {
                    for (auto it = suffix_reversed.rbegin(); it != suffix_reversed.rend(); ++it) {
                        if (t.field.second.size() >= 16) break;
                        t.field.second.push_back(*it);
                    }
                }
            } else if (t.var) {
                if (!t.via_indirection) {
                    t.field.first = t.var;
                    t.field.second.clear();
                    for (auto it = suffix_reversed.rbegin(); it != suffix_reversed.rend(); ++it) {
                        if (t.field.second.size() >= 16) break;
                        t.field.second.push_back(*it);
                    }
                    t.var = nullptr;
                    t.is_field = true;
                }
            } else {
                continue;
            }
            if (mark_weak) t.is_weak = true;
            if (mark_indirection) t.via_indirection = true;
            out.push_back(std::move(t));
        }
        return out.size() > before;
    }

    static bool collect_write_targets(const Expr* expr, const TaintState& state,
                                      llvm::SmallVectorImpl<WriteTarget>& out,
                                      unsigned depth = 0, bool* all_resolved = nullptr) {
        if (!expr || depth > 16) {
            if (all_resolved) *all_resolved = false;
            return false;
        }
        expr = expr->IgnoreParenImpCasts();
        if (const auto* cond = dyn_cast<ConditionalOperator>(expr)) {
            const size_t before = out.size();
            collect_write_targets(cond->getTrueExpr(), state, out, depth + 1, all_resolved);
            collect_write_targets(cond->getFalseExpr(), state, out, depth + 1, all_resolved);
            for (size_t i = before; i < out.size(); ++i) out[i].is_weak = true;
            return out.size() > before;
        }
        if (const auto* bcond = dyn_cast<BinaryConditionalOperator>(expr)) {
            const size_t before = out.size();
            collect_write_targets(bcond->getCommon(), state, out, depth + 1, all_resolved);
            collect_write_targets(bcond->getFalseExpr(), state, out, depth + 1, all_resolved);
            for (size_t i = before; i < out.size(); ++i) out[i].is_weak = true;
            return out.size() > before;
        }
        if (const auto* bin = dyn_cast<BinaryOperator>(expr);
            bin && bin->getOpcode() == BO_Comma) {
            return collect_write_targets(bin->getRHS(), state, out, depth + 1, all_resolved);
        }
        if (const auto* ref = dyn_cast<DeclRefExpr>(expr)) {
            if (const auto* bd = dyn_cast<BindingDecl>(ref->getDecl()); bd && bd->getBinding())
                return collect_write_targets(bd->getBinding(), state, out, depth + 1, all_resolved);
            if (const auto* var = dyn_cast<VarDecl>(ref->getDecl())) {
                const auto* canonical = canonical_local_var(var);
                if (canonical && canonical != var && !state.ref_targets.count(canonical) &&
                    !state.ref_unknown.count(canonical)) {
                    out.push_back({{}, canonical, false, false, false});
                    return true;
                }
                if (const Expr* target = local_ref_target_expr(var, depth + 1))
                    return collect_write_targets(target, state, out, depth + 1, all_resolved);
                if (var->getType()->isReferenceType() && var->hasLocalStorage()) {
                    const size_t before = out.size();
                    auto it = state.ref_targets.find(var);
                    if (it != state.ref_targets.end()) {
                        for (WriteTarget t : it->second) {
                            t.is_weak = true;
                            out.push_back(std::move(t));
                        }
                    }
                    if (it == state.ref_targets.end() || it->second.empty() ||
                        state.ref_unknown.count(var) != 0) {
                        if (all_resolved) *all_resolved = false;
                        out.push_back({{}, var, false, true, true});
                    }
                    return out.size() > before;
                }
            }
        }
        if (const auto* uop = dyn_cast<UnaryOperator>(expr);
            uop && uop->getOpcode() == UO_Deref) {
            const Expr* sub = uop->getSubExpr()->IgnoreParenImpCasts();
            std::set<WriteTarget> ptr_targets;
            const bool ptr_all_resolved =
                collect_pointer_expr_targets(sub, state, ptr_targets, depth + 1);
            const size_t before = out.size();
            for (WriteTarget t : ptr_targets) {
                t.is_weak = true;
                out.push_back(std::move(t));
            }
            if (ptr_all_resolved && out.size() > before) return true;
            if (all_resolved) *all_resolved = false;
            if (const auto* bin = dyn_cast<BinaryOperator>(sub);
                bin && (bin->getOpcode() == BO_Add || bin->getOpcode() == BO_Sub)) {
                if (bin->getLHS()->getType()->isPointerType())
                    sub = bin->getLHS()->IgnoreParenImpCasts();
                else if (bin->getRHS()->getType()->isPointerType())
                    sub = bin->getRHS()->IgnoreParenImpCasts();
            }
            const size_t fallback_before = out.size();
            QualType dummy_type;
            if (!collect_address_targets(sub, state, out, dummy_type, depth + 1))
                collect_write_targets(sub, state, out, depth + 1);
            for (size_t i = fallback_before; i < out.size(); ++i) {
                out[i].is_weak = true;
                out[i].via_indirection = true;
            }
            return out.size() > before;
        }
        if (const auto* sub = dyn_cast<ArraySubscriptExpr>(expr)) {
            const size_t before = out.size();
            std::set<WriteTarget> ptr_targets;
            const bool ptr_all_resolved =
                collect_pointer_expr_targets(sub->getBase(), state, ptr_targets, depth + 1);
            for (WriteTarget t : ptr_targets) {
                t.is_weak = true;
                t.via_indirection = true;
                out.push_back(std::move(t));
            }
            if (ptr_all_resolved && out.size() > before) return true;
            if (all_resolved) *all_resolved = false;
            const size_t fallback_before = out.size();
            collect_write_targets(sub->getBase(), state, out, depth + 1);
            for (size_t i = fallback_before; i < out.size(); ++i) {
                out[i].is_weak = true;
                out[i].via_indirection = true;
            }
            return out.size() > before;
        }
        if (const auto* op_call = dyn_cast<CXXOperatorCallExpr>(expr);
            op_call && op_call->getNumArgs() >= 1 &&
            (op_call->getOperator() == OO_Subscript || op_call->getOperator() == OO_Arrow ||
             (op_call->getOperator() == OO_Star && op_call->getNumArgs() == 1))) {
            if (all_resolved) *all_resolved = false;
            const size_t before = out.size();
            collect_write_targets(op_call->getArg(0), state, out, depth + 1);
            for (size_t i = before; i < out.size(); ++i) {
                out[i].is_weak = true;
                out[i].via_indirection = true;
            }
            return out.size() > before;
        }
        if (const auto* mem = dyn_cast<MemberExpr>(expr)) {
            if (mem->isArrow() && !isa<CXXThisExpr>(mem->getBase()->IgnoreParenImpCasts())) {
                const size_t before = out.size();
                if (const auto* field = dyn_cast<FieldDecl>(mem->getMemberDecl())) {
                    std::set<WriteTarget> ptr_targets;
                    const bool ptr_all_resolved = collect_pointer_expr_targets(
                        mem->getBase(), state, ptr_targets, depth + 1);
                    if (!ptr_targets.empty()) {
                        const FieldDecl* suffix[1] = {field->getCanonicalDecl()};
                        append_field_suffix(ptr_targets, suffix, out, true, false);
                    }
                    if (ptr_all_resolved && out.size() > before) return true;
                }
                if (all_resolved) *all_resolved = false;
                const size_t fallback_before = out.size();
                QualType dummy_type;
                if (!collect_address_targets(mem->getBase(), state, out, dummy_type, depth + 1))
                    collect_write_targets(mem->getBase(), state, out, depth + 1);
                for (size_t i = fallback_before; i < out.size(); ++i) {
                    out[i].is_weak = true;
                    out[i].via_indirection = true;
                }
                return out.size() > before;
            }
            llvm::SmallVector<const FieldDecl*, 4> suffix;
            const Expr* base = expr;
            bool ok = true;
            for (unsigned step = 0; step < 16; ++step) {
                const Expr* cur = base->IgnoreParenImpCasts();
                if (const auto* ref = dyn_cast<DeclRefExpr>(cur)) {
                    if (const auto* bd = dyn_cast<BindingDecl>(ref->getDecl());
                        bd && bd->getBinding()) {
                        base = bd->getBinding();
                        continue;
                    }
                    if (const auto* var = dyn_cast<VarDecl>(ref->getDecl())) {
                        if (const Expr* target = local_ref_target_expr(var, depth + 1)) {
                            base = target;
                            continue;
                        }
                    }
                }
                const auto* m = dyn_cast<MemberExpr>(cur);
                if (!m) break;
                if (m->isArrow()) {
                    if (isa<CXXThisExpr>(m->getBase()->IgnoreParenImpCasts())) {
                        ok = false;
                        break;
                    }
                    const auto* f = dyn_cast<FieldDecl>(m->getMemberDecl());
                    if (!f || suffix.size() >= 16) {
                        ok = false;
                        break;
                    }
                    suffix.push_back(f->getCanonicalDecl());
                    std::set<WriteTarget> ptr_targets;
                    const bool ptr_all_resolved =
                        collect_pointer_expr_targets(m->getBase(), state, ptr_targets, depth + 1);
                    const size_t before = out.size();
                    if (!ptr_targets.empty())
                        append_field_suffix(ptr_targets, suffix, out, true, false);
                    if (ptr_all_resolved && out.size() > before) return true;
                    if (all_resolved) *all_resolved = false;
                    const size_t fallback_before = out.size();
                    QualType dummy_type;
                    if (!collect_address_targets(m->getBase(), state, out, dummy_type, depth + 1))
                        collect_write_targets(m->getBase(), state, out, depth + 1);
                    for (size_t i = fallback_before; i < out.size(); ++i) {
                        out[i].is_weak = true;
                        out[i].via_indirection = true;
                    }
                    return out.size() > before;
                }
                const auto* f = dyn_cast<FieldDecl>(m->getMemberDecl());
                if (!f || suffix.size() >= 16) {
                    ok = false;
                    break;
                }
                suffix.push_back(f->getCanonicalDecl());
                base = m->getBase();
            }
            if (ok && !suffix.empty()) {
                const Expr* peeled = base->IgnoreParenImpCasts();
                if (const auto* ref = dyn_cast<DeclRefExpr>(peeled)) {
                    if (const auto* var = dyn_cast<VarDecl>(ref->getDecl());
                        var && var->getType()->isReferenceType() && var->hasLocalStorage() &&
                        !local_ref_target_expr(var, depth + 1)) {
                        if (auto it = state.ref_targets.find(var);
                            it != state.ref_targets.end() || state.ref_unknown.count(var) != 0) {
                            const size_t before = out.size();
                            if (it != state.ref_targets.end() && !it->second.empty())
                                append_field_suffix(it->second, suffix, out, true, false);
                            if (it == state.ref_targets.end() || it->second.empty() ||
                                state.ref_unknown.count(var) != 0) {
                                if (all_resolved) *all_resolved = false;
                                out.push_back({{}, var, false, true, true});
                            }
                            return out.size() > before;
                        }
                    }
                }
                if (const auto* uo = dyn_cast<UnaryOperator>(peeled);
                    uo && uo->getOpcode() == UO_Deref) {
                    std::set<WriteTarget> ptr_targets;
                    const bool ptr_all_resolved = collect_pointer_expr_targets(
                        uo->getSubExpr(), state, ptr_targets, depth + 1);
                    const size_t before = out.size();
                    if (!ptr_targets.empty())
                        append_field_suffix(ptr_targets, suffix, out, true, false);
                    if (ptr_all_resolved && out.size() > before) return true;
                    if (all_resolved) *all_resolved = false;
                    const size_t fallback_before = out.size();
                    QualType dummy_type;
                    if (!collect_address_targets(uo->getSubExpr(), state, out, dummy_type,
                                                 depth + 1))
                        collect_write_targets(uo->getSubExpr(), state, out, depth + 1);
                    for (size_t i = fallback_before; i < out.size(); ++i) {
                        out[i].is_weak = true;
                        out[i].via_indirection = true;
                    }
                    return out.size() > before;
                }
                if (isa<AbstractConditionalOperator>(peeled) ||
                    (isa<BinaryOperator>(peeled) &&
                     cast<BinaryOperator>(peeled)->getOpcode() == BO_Comma)) {
                    llvm::SmallVector<WriteTarget, 4> bases;
                    if (collect_write_targets(peeled, state, bases, depth + 1, all_resolved)) {
                        const size_t before = out.size();
                        for (WriteTarget t : bases) {
                            if (t.is_field) {
                                if (!t.via_indirection) {
                                    for (auto it = suffix.rbegin(); it != suffix.rend(); ++it) {
                                        if (t.field.second.size() >= 16) break;
                                        t.field.second.push_back(*it);
                                    }
                                }
                                out.push_back(std::move(t));
                            } else if (t.var) {
                                if (!t.via_indirection) {
                                    t.field.first = t.var;
                                    t.field.second.clear();
                                    for (auto it = suffix.rbegin(); it != suffix.rend(); ++it) {
                                        if (t.field.second.size() >= 16) break;
                                        t.field.second.push_back(*it);
                                    }
                                    t.var = nullptr;
                                    t.is_field = true;
                                }
                                out.push_back(std::move(t));
                            }
                        }
                        return out.size() > before;
                    }
                }
            }
        }
        WriteTarget single;
        if (!resolve_write_target(expr, single.field, single.var, single.is_field, single.is_weak,
                                  depth + 1)) {
            if (all_resolved) *all_resolved = false;
            return false;
        }
        single.via_indirection = single.is_weak;
        if (single.is_weak && all_resolved) *all_resolved = false;
        out.push_back(std::move(single));
        return true;
    }

    static bool target_has_log_sink(const WriteTarget& target) {
        if (target.is_field) {
            return !target.field.second.empty() &&
                   has_annot(target.field.second.back(), "safecpp.log_sink");
        }
        return target.var && has_annot(target.var, "safecpp.log_sink");
    }

    static bool lhs_has_log_sink(const Expr* expr, const TaintState& state, unsigned depth = 0) {
        if (!expr || depth > 16) return false;
        expr = expr->IgnoreParenImpCasts();
        if (const auto* cond = dyn_cast<ConditionalOperator>(expr)) {
            return lhs_has_log_sink(cond->getTrueExpr(), state, depth + 1) ||
                   lhs_has_log_sink(cond->getFalseExpr(), state, depth + 1);
        }
        if (const auto* bcond = dyn_cast<BinaryConditionalOperator>(expr)) {
            return lhs_has_log_sink(bcond->getCommon(), state, depth + 1) ||
                   lhs_has_log_sink(bcond->getFalseExpr(), state, depth + 1);
        }
        if (const auto* bin = dyn_cast<BinaryOperator>(expr);
            bin && bin->getOpcode() == BO_Comma) {
            return lhs_has_log_sink(bin->getRHS(), state, depth + 1);
        }
        if (const auto* uop = dyn_cast<UnaryOperator>(expr);
            uop && uop->getOpcode() == UO_Deref) {
            std::set<WriteTarget> targets;
            collect_pointer_expr_targets(uop->getSubExpr(), state, targets, depth + 1);
            for (const WriteTarget& target : targets) {
                if (target_has_log_sink(target)) return true;
            }
            return false;
        }
        if (const auto* mem = dyn_cast<MemberExpr>(expr))
            return has_annot(mem->getMemberDecl(), "safecpp.log_sink");
        if (const auto* ref = dyn_cast<DeclRefExpr>(expr)) {
            if (has_annot(ref->getDecl(), "safecpp.log_sink")) return true;
            if (const auto* bd = dyn_cast<BindingDecl>(ref->getDecl()); bd && bd->getBinding())
                return lhs_has_log_sink(bd->getBinding(), state, depth + 1);
            if (const auto* var = dyn_cast<VarDecl>(ref->getDecl())) {
                if (const Expr* ref_target = local_ref_target_expr(var, depth + 1))
                    return lhs_has_log_sink(ref_target, state, depth + 1);
                if (auto it = state.ref_targets.find(var); it != state.ref_targets.end()) {
                    for (const WriteTarget& t : it->second) {
                        if (target_has_log_sink(t)) return true;
                    }
                }
            }
        }
        return false;
    }

    static void taint_write_targets(llvm::ArrayRef<WriteTarget> targets, TaintState& state) {
        for (const WriteTarget& target : targets) {
            if (target.is_field)
                state.fields.insert(target.field);
            else if (target.var)
                state.vars.insert(target.var);
        }
    }

    static bool is_field_tainted(const FieldPath& path, const TaintState& tainted) {
        if (path.first && tainted.vars.count(path.first)) return true;
        for (auto it = tainted.fields.lower_bound({path.first, {}});
             it != tainted.fields.end() && it->first == path.first; ++it) {
            if (TaintState::is_prefix(it->second, path.second) ||
                TaintState::is_prefix(path.second, it->second))
                return true;
        }
        return false;
    }

    static const Expr* unwrap_value_wrappers(const Expr* expr) {
        while (expr) {
            expr = expr->IgnoreParenImpCasts();
            if (const auto* cleanups = dyn_cast<ExprWithCleanups>(expr)) {
                expr = cleanups->getSubExpr();
            } else if (const auto* bind = dyn_cast<CXXBindTemporaryExpr>(expr)) {
                expr = bind->getSubExpr();
            } else if (const auto* mat = dyn_cast<MaterializeTemporaryExpr>(expr)) {
                expr = mat->getSubExpr();
            } else if (const auto* constant = dyn_cast<ConstantExpr>(expr)) {
                expr = constant->getSubExpr();
            } else if (const auto* subst = dyn_cast<SubstNonTypeTemplateParmExpr>(expr)) {
                expr = subst->getReplacement();
            } else {
                break;
            }
        }
        return expr;
    }

    static const VarDecl* unwrap_capture_init_var(const Expr* init) {
        while (init) {
            init = unwrap_value_wrappers(init);
            if (const auto* ctor = dyn_cast_or_null<CXXConstructExpr>(init);
                ctor && ctor->getNumArgs() == 1) {
                init = ctor->getArg(0);
                continue;
            }
            return direct_var(init);
        }
        return nullptr;
    }

    static bool target_is_tainted(const WriteTarget& t, const TaintState& tainted) {
        if (t.is_field) {
            if (is_field_tainted(t.field, tainted)) return true;
            if (is_intrinsically_sensitive_decl(t.field.first)) return true;
            for (const auto* f : t.field.second)
                if (is_intrinsically_sensitive_decl(f)) return true;
            return false;
        }
        if (t.var) {
            return tainted.vars.count(t.var) != 0 || tainted.has_any_field_for(t.var) ||
                   is_intrinsically_sensitive_decl(t.var);
        }
        return false;
    }

    static bool base_has_tainted_ptr_target(const VarDecl* base, const TaintState& tainted) {
        for (auto it = tainted.ptr_targets.lower_bound({base, {}});
             it != tainted.ptr_targets.end() && it->first.first == base; ++it) {
            for (const WriteTarget& t : it->second) {
                if (target_is_tainted(t, tainted)) return true;
            }
        }
        return false;
    }

    static bool this_has_tainted_field(const TaintState& tainted) {
        auto it = tainted.fields.lower_bound({nullptr, {}});
        if (it != tainted.fields.end() && it->first == nullptr) return true;
        return base_has_tainted_ptr_target(nullptr, tainted);
    }

    static bool enclosing_this_is_sensitive_type(const CXXRecordDecl* closure) {
        const DeclContext* dc = closure ? closure->getDeclContext() : nullptr;
        for (unsigned step = 0; dc && step < 16; ++step) {
            if (const auto* m = dyn_cast<CXXMethodDecl>(dc)) {
                if (m->getParent() && m->getParent()->isLambda()) {
                    dc = m->getParent()->getDeclContext();
                    continue;
                }
                return m->isImplicitObjectMemberFunction() &&
                       record_has_annot(m->getParent(), "safecpp.sensitive");
            }
            dc = dc->getParent();
        }
        return false;
    }

    bool binding_is_sensitive(const BindingDecl* bd, const TaintState& tainted,
                              unsigned depth) const {
        if (!bd || depth > 24) return false;
        if (const Expr* binding = bd->getBinding())
            return expr_is_sensitive(binding, tainted, depth + 1);
        if (const auto* holding = bd->getHoldingVar())
            return var_is_sensitive_capture(holding, tainted, depth + 1);
        if (const auto* decomp = dyn_cast_or_null<VarDecl>(bd->getDecomposedDecl()))
            return var_is_sensitive_capture(decomp, tainted, depth + 1);
        return false;
    }

    bool var_is_sensitive_capture(const VarDecl* var, const TaintState& tainted,
                                  unsigned depth) const {
        if (!var || depth > 24) return false;
        if (is_intrinsically_sensitive_decl(var)) return true;
        if (tainted.vars.count(var) || tainted.has_any_field_for(var) ||
            base_has_tainted_ptr_target(var, tainted))
            return true;
        const auto* canonical = canonical_local_var(var);
        if (canonical && canonical != var &&
            (tainted.vars.count(canonical) || tainted.has_any_field_for(canonical) ||
             base_has_tainted_ptr_target(canonical, tainted)))
            return true;
        if (const Expr* ref_target = local_ref_target_expr(var, depth + 1)) {
            if (expr_is_sensitive(ref_target, tainted, depth + 1)) return true;
        } else if (auto it = tainted.ref_targets.find(var); it != tainted.ref_targets.end()) {
            for (const WriteTarget& t : it->second) {
                if (target_is_tainted(t, tainted)) return true;
            }
        }
        if (const auto* rec = var->getType().getNonReferenceType()->getAsCXXRecordDecl();
            rec && rec->isLambda() &&
            lambda_has_tainted_ref_or_this_capture(rec, tainted, depth + 1))
            return true;
        return false;
    }

    bool lambda_has_tainted_ref_or_this_capture(const CXXRecordDecl* closure,
                                                const TaintState& tainted,
                                                unsigned depth) const {
        if (!closure || !closure->isLambda() || depth > 24) return false;
        if (lambda_captures_this.count(closure) != 0 &&
            (this_has_tainted_field(tainted) || enclosing_this_is_sensitive_type(closure)))
            return true;
        auto ref_it = lambda_ref_captures.find(closure);
        if (ref_it == lambda_ref_captures.end()) return false;
        for (const auto& rc : ref_it->second) {
            if (rc.binding) {
                if (binding_is_sensitive(rc.binding, tainted, depth + 1)) return true;
                continue;
            }
            if (var_is_sensitive_capture(rc.captured, tainted, depth + 1)) return true;
            if (rc.init) {
                const auto* canonical = canonical_local_var(rc.captured);
                const auto* init_var = unwrap_capture_init_var(rc.init);
                if ((!init_var || (init_var != rc.captured && init_var != canonical)) &&
                    expr_is_sensitive(rc.init, tainted, depth + 1))
                    return true;
            }
        }
        return false;
    }

    bool expr_is_sensitive(const Expr* expr, const TaintState& tainted, unsigned depth = 0,
                           bool check_pointees = true) const {
        if (!expr || depth > 24) return false;
        expr = unwrap_value_wrappers(expr);
        if (!expr) return false;
        if (const auto* def_arg = dyn_cast<CXXDefaultArgExpr>(expr))
            return expr_is_sensitive(def_arg->getExpr(), tainted, depth + 1);
        if (const auto* def_init = dyn_cast<CXXDefaultInitExpr>(expr))
            return expr_is_sensitive(def_init->getExpr(), tainted, depth + 1);
        if (const auto* opaque = dyn_cast<OpaqueValueExpr>(expr))
            return expr_is_sensitive(opaque->getSourceExpr(), tainted, depth + 1);
        if (const auto* loop = dyn_cast<ArrayInitLoopExpr>(expr))
            return expr_is_sensitive(loop->getCommonExpr(), tainted, depth + 1) ||
                   expr_is_sensitive(loop->getSubExpr(), tainted, depth + 1);

        // An explicit SAFECPP_REDACTED call sanitizes its subexpressions for logging.
        if (const auto* call = dyn_cast<CallExpr>(expr)) {
            if (const auto* callee = call->getDirectCallee()) {
                if (has_annot(callee, "safecpp.redacted")) return false;
                if (has_annot(callee, "safecpp.sensitive")) return true;
            }
            if (is_sensitive_type(call->getType())) return true;
            if (const auto* mcall = dyn_cast<CXXMemberCallExpr>(call)) {
                if (expr_is_sensitive(mcall->getImplicitObjectArgument(), tainted, depth + 1))
                    return true;
            }
            for (const Expr* arg : call->arguments()) {
                if (expr_is_sensitive(arg, tainted, depth + 1)) return true;
            }
            return false;
        }

        if (is_sensitive_type(expr->getType())) return true;
        if (const auto* rec = expr->getType().getNonReferenceType()->getAsCXXRecordDecl();
            rec && rec->isLambda() &&
            lambda_has_tainted_ref_or_this_capture(rec, tainted, depth + 1))
            return true;
        if (check_pointees && expr->getType()->isPointerType()) {
            std::set<WriteTarget> ptr_targets;
            collect_pointer_expr_targets(expr, tainted, ptr_targets, depth + 1);
            for (const WriteTarget& t : ptr_targets) {
                if (target_is_tainted(t, tainted)) return true;
            }
        }

        if (const auto* ref = dyn_cast<DeclRefExpr>(expr)) {
            if (has_annot(ref->getDecl(), "safecpp.sensitive")) return true;
            if (const auto* bd = dyn_cast<BindingDecl>(ref->getDecl())) {
                if (const Expr* binding = bd->getBinding())
                    return expr_is_sensitive(binding, tainted, depth + 1);
                if (const auto* holding = bd->getHoldingVar()) {
                    const auto* canonical = canonical_local_var(holding);
                    if (tainted.vars.count(holding) || tainted.has_any_field_for(holding) ||
                        (canonical && (tainted.vars.count(canonical) ||
                                       tainted.has_any_field_for(canonical))))
                        return true;
                }
                if (const auto* decomp = dyn_cast_or_null<VarDecl>(bd->getDecomposedDecl())) {
                    const auto* canonical = canonical_local_var(decomp);
                    if (tainted.vars.count(decomp) || tainted.has_any_field_for(decomp) ||
                        (canonical && (tainted.vars.count(canonical) ||
                                       tainted.has_any_field_for(canonical))))
                        return true;
                }
                return false;
            }
            if (const auto* var = dyn_cast<VarDecl>(ref->getDecl())) {
                if (const Expr* ref_target = local_ref_target_expr(var)) {
                    if (expr_is_sensitive(ref_target, tainted, depth + 1)) return true;
                } else if (var->getType()->isReferenceType() && var->hasLocalStorage()) {
                    if (auto it = tainted.ref_targets.find(var); it != tainted.ref_targets.end()) {
                        for (const WriteTarget& t : it->second) {
                            if (target_is_tainted(t, tainted)) return true;
                        }
                        if (tainted.ref_unknown.count(var) == 0 && !it->second.empty())
                            return tainted.vars.count(var) != 0;
                    }
                }
                const auto* canonical = canonical_local_var(var);
                if (tainted.vars.count(var) || tainted.has_any_field_for(var) ||
                    (canonical &&
                     (tainted.vars.count(canonical) || tainted.has_any_field_for(canonical))))
                    return true;
            }
            return false;
        }
        if (const auto* mem = dyn_cast<MemberExpr>(expr)) {
            if (has_annot(mem->getMemberDecl(), "safecpp.sensitive")) return true;
            if (FieldPath path; member_path(mem, path)) {
                if (is_field_tainted(path, tainted)) return true;
                if (is_intrinsically_sensitive_decl(path.first)) return true;
                for (const auto* field : path.second) {
                    if (is_intrinsically_sensitive_decl(field)) return true;
                }
                return false;
            }
            llvm::SmallVector<const FieldDecl*, 4> suffix;
            const Expr* base = mem;
            const Expr* ptr_base = nullptr;
            bool ok = true;
            for (unsigned step = 0; step < 16; ++step) {
                const Expr* cur = base->IgnoreParenImpCasts();
                if (const auto* ref = dyn_cast<DeclRefExpr>(cur)) {
                    if (const auto* bd = dyn_cast<BindingDecl>(ref->getDecl());
                        bd && bd->getBinding()) {
                        base = bd->getBinding();
                        continue;
                    }
                    if (const auto* var = dyn_cast<VarDecl>(ref->getDecl())) {
                        if (const Expr* target = local_ref_target_expr(var, depth + 1)) {
                            base = target;
                            continue;
                        }
                    }
                }
                if (const auto* m = dyn_cast<MemberExpr>(cur)) {
                    const auto* f = dyn_cast<FieldDecl>(m->getMemberDecl());
                    if (!f || suffix.size() >= 16) {
                        ok = false;
                        break;
                    }
                    suffix.push_back(f->getCanonicalDecl());
                    if (m->isArrow()) {
                        if (!isa<CXXThisExpr>(m->getBase()->IgnoreParenImpCasts()))
                            ptr_base = m->getBase();
                        break;
                    }
                    base = m->getBase();
                    continue;
                }
                if (const auto* uo = dyn_cast<UnaryOperator>(cur);
                    uo && uo->getOpcode() == UO_Deref) {
                    ptr_base = uo->getSubExpr();
                }
                break;
            }
            if (ok && !ptr_base && !suffix.empty()) {
                if (const auto* ref = dyn_cast<DeclRefExpr>(base->IgnoreParenImpCasts())) {
                    if (const auto* var = dyn_cast<VarDecl>(ref->getDecl());
                        var && var->getType()->isReferenceType() && var->hasLocalStorage() &&
                        !local_ref_target_expr(var, depth + 1)) {
                        if (auto it = tainted.ref_targets.find(var);
                            it != tainted.ref_targets.end() && !it->second.empty()) {
                            llvm::SmallVector<WriteTarget, 4> resolved;
                            append_field_suffix(it->second, suffix, resolved, true, false);
                            for (const WriteTarget& t : resolved) {
                                if (target_is_tainted(t, tainted)) return true;
                            }
                            if (tainted.ref_unknown.count(var) == 0 &&
                                !tainted.vars.count(var))
                                return false;
                        }
                    }
                }
            }
            if (ok && ptr_base && !suffix.empty()) {
                std::set<WriteTarget> ptr_targets;
                const bool all_resolved =
                    collect_pointer_expr_targets(ptr_base, tainted, ptr_targets, depth + 1);
                if (!ptr_targets.empty()) {
                    llvm::SmallVector<WriteTarget, 4> resolved;
                    append_field_suffix(ptr_targets, suffix, resolved, true, true);
                    for (const WriteTarget& t : resolved) {
                        if (target_is_tainted(t, tainted)) return true;
                    }
                    if (all_resolved &&
                        !expr_is_sensitive(ptr_base, tainted, depth + 1,
                                           /*check_pointees=*/false))
                        return false;
                }
            }
            return expr_is_sensitive(mem->getBase(), tainted, depth + 1);
        }
        if (const auto* cast = dyn_cast<ExplicitCastExpr>(expr))
            return expr_is_sensitive(cast->getSubExpr(), tainted, depth + 1);
        if (const auto* cond = dyn_cast<AbstractConditionalOperator>(expr))
            return expr_is_sensitive(cond->getTrueExpr(), tainted, depth + 1) ||
                   expr_is_sensitive(cond->getFalseExpr(), tainted, depth + 1);
        if (const auto* uop = dyn_cast<UnaryOperator>(expr)) {
            if (uop->getOpcode() == UO_Deref) {
                std::set<WriteTarget> ptr_targets;
                collect_pointer_expr_targets(uop->getSubExpr(), tainted, ptr_targets, depth + 1);
                for (const WriteTarget& t : ptr_targets) {
                    if (target_is_tainted(t, tainted)) return true;
                }
            }
            return expr_is_sensitive(uop->getSubExpr(), tainted, depth + 1);
        }
        if (const auto* sub = dyn_cast<ArraySubscriptExpr>(expr)) {
            std::set<WriteTarget> ptr_targets;
            collect_pointer_expr_targets(sub->getBase(), tainted, ptr_targets, depth + 1);
            for (const WriteTarget& t : ptr_targets) {
                if (target_is_tainted(t, tainted)) return true;
            }
            return expr_is_sensitive(sub->getBase(), tainted, depth + 1);
        }
        if (const auto* bin = dyn_cast<BinaryOperator>(expr)) {
            if (bin->getOpcode() == BO_Comma)
                return expr_is_sensitive(bin->getRHS(), tainted, depth + 1);
            return expr_is_sensitive(bin->getLHS(), tainted, depth + 1) ||
                   expr_is_sensitive(bin->getRHS(), tainted, depth + 1);
        }
        if (const auto* ctor = dyn_cast<CXXConstructExpr>(expr)) {
            for (const Expr* arg : ctor->arguments())
                if (expr_is_sensitive(arg, tainted, depth + 1)) return true;
            return false;
        }
        if (const auto* list = dyn_cast<InitListExpr>(expr)) {
            const InitListExpr* sem = list->isSemanticForm() ? list : list->getSemanticForm();
            const InitListExpr* target = sem ? sem : list;
            for (const Expr* init : target->inits())
                if (expr_is_sensitive(init, tainted, depth + 1)) return true;
            if (const Expr* filler = target->getArrayFiller())
                if (expr_is_sensitive(filler, tainted, depth + 1)) return true;
            return false;
        }
        if (const auto* paren = dyn_cast<CXXParenListInitExpr>(expr)) {
            for (const Expr* init : paren->getInitExprs())
                if (expr_is_sensitive(init, tainted, depth + 1)) return true;
            if (const Expr* filler = paren->getArrayFiller())
                if (expr_is_sensitive(filler, tainted, depth + 1)) return true;
            return false;
        }
        if (const auto* std_il = dyn_cast<CXXStdInitializerListExpr>(expr))
            return expr_is_sensitive(std_il->getSubExpr(), tainted, depth + 1);
        if (const auto* lambda = dyn_cast<LambdaExpr>(expr)) {
            auto init_it = lambda->capture_init_begin();
            for (const auto& cap : lambda->captures()) {
                const Expr* init = init_it != lambda->capture_init_end() ? *init_it++ : nullptr;
                if (cap.capturesThis()) {
                    if (this_has_tainted_field(tainted) ||
                        enclosing_this_is_sensitive_type(lambda->getLambdaClass()))
                        return true;
                    continue;
                }
                if (init && expr_is_sensitive(init, tainted, depth + 1)) return true;
                if (!cap.capturesVariable()) continue;
                if (const auto* bd = dyn_cast<BindingDecl>(cap.getCapturedVar())) {
                    if (binding_is_sensitive(bd, tainted, depth + 1)) return true;
                    continue;
                }
                if (const auto* captured = dyn_cast<VarDecl>(cap.getCapturedVar())) {
                    if (var_is_sensitive_capture(captured, tainted, depth + 1)) return true;
                }
            }
            return false;
        }
        if (const auto* new_expr = dyn_cast<CXXNewExpr>(expr))
            return expr_is_sensitive(new_expr->getInitializer(), tainted, depth + 1);
        return false;
    }

    static const Expr* unwrap_agg_init_expr(const Expr* expr) {
        while (expr) {
            expr = unwrap_value_wrappers(expr);
            if (const auto* def_init = dyn_cast_or_null<CXXDefaultInitExpr>(expr)) {
                expr = def_init->getExpr();
                continue;
            }
            if (const auto* cast = dyn_cast_or_null<CXXFunctionalCastExpr>(expr)) {
                expr = cast->getSubExpr();
                continue;
            }
            if (const auto* ctor = dyn_cast_or_null<CXXConstructExpr>(expr);
                ctor && ctor->getNumArgs() == 1 && ctor->getConstructor() &&
                ctor->getConstructor()->isCopyOrMoveConstructor()) {
                expr = ctor->getArg(0);
                continue;
            }
            if (isa_and_nonnull<InitListExpr, CXXParenListInitExpr>(expr)) return expr;
            return nullptr;
        }
        return nullptr;
    }

    static bool agg_init_view(const Expr* expr, QualType& out_type,
                              llvm::SmallVectorImpl<const Expr*>& out_inits,
                              const FieldDecl*& out_union_field, SourceRange& out_range) {
        out_inits.clear();
        out_union_field = nullptr;
        if (!expr) return false;
        if (const auto* list = dyn_cast<InitListExpr>(expr)) {
            const InitListExpr* sem = list->isSemanticForm() ? list : list->getSemanticForm();
            const InitListExpr* target = sem ? sem : list;
            out_type = target->getType();
            for (const Expr* init : target->inits()) out_inits.push_back(init);
            if (out_type->isArrayType()) {
                if (const Expr* filler = target->getArrayFiller()) out_inits.push_back(filler);
            }
            out_union_field = target->getInitializedFieldInUnion();
            out_range = target->getBeginLoc().isValid() ? target->getSourceRange()
                                                        : list->getSourceRange();
            return true;
        }
        if (const auto* paren = dyn_cast<CXXParenListInitExpr>(expr)) {
            out_type = paren->getType();
            for (const Expr* init : paren->getInitExprs()) out_inits.push_back(init);
            if (out_type->isArrayType()) {
                if (const Expr* filler = paren->getArrayFiller()) out_inits.push_back(filler);
            }
            if (const auto* rec = out_type->getAsCXXRecordDecl();
                rec && rec->hasDefinition() && rec->getDefinition()->isUnion()) {
                for (const auto* f : rec->getDefinition()->fields()) {
                    if (!f->isUnnamedBitField()) {
                        out_union_field = f;
                        break;
                    }
                }
            }
            out_range = paren->getSourceRange();
            return true;
        }
        return false;
    }

    void check_init_list(const Expr* expr, const TaintState& state, bool diagnose,
                         SourceRange fallback_range = SourceRange(), unsigned depth = 0) {
        if (!diagnose || !expr || depth > 16) return;
        QualType agg_type;
        llvm::SmallVector<const Expr*, 8> inits;
        const FieldDecl* union_field = nullptr;
        SourceRange target_range;
        if (!agg_init_view(expr, agg_type, inits, union_field, target_range)) return;
        const SourceRange base_fallback =
            target_range.isValid() ? target_range : fallback_range;
        auto report_range = [&](const Expr* init) {
            return (init && init->getBeginLoc().isValid()) ? init->getSourceRange() : base_fallback;
        };

        if (agg_type->isArrayType()) {
            for (const Expr* elem : inits) {
                if (const auto* nested = unwrap_agg_init_expr(elem))
                    check_init_list(nested, state, diagnose, base_fallback, depth + 1);
            }
            return;
        }

        const auto* rec = agg_type->getAsCXXRecordDecl();
        if (!rec || !rec->hasDefinition()) return;
        const auto* def = rec->getDefinition();

        if (def->isUnion()) {
            if (union_field && !inits.empty()) {
                const Expr* init = inits[0];
                if (has_annot(union_field, "safecpp.log_sink") && expr_is_sensitive(init, state)) {
                    report(report_range(init),
                           "unredacted sensitive value assigned to log sink field");
                }
                if (const auto* nested = unwrap_agg_init_expr(init))
                    check_init_list(nested, state, diagnose, base_fallback, depth + 1);
            }
            return;
        }

        unsigned idx = 0;
        for (const auto& base : def->bases()) {
            (void)base;
            if (idx >= inits.size()) return;
            const Expr* base_init = inits[idx++];
            if (const auto* nested = unwrap_agg_init_expr(base_init))
                check_init_list(nested, state, diagnose, base_fallback, depth + 1);
        }
        for (const auto* field : def->fields()) {
            if (field->isUnnamedBitField()) continue;
            if (idx >= inits.size()) break;
            const Expr* init = inits[idx++];
            if (has_annot(field, "safecpp.log_sink") && expr_is_sensitive(init, state)) {
                report(report_range(init),
                       "unredacted sensitive value assigned to log sink field");
            }
            if (const auto* nested = unwrap_agg_init_expr(init))
                check_init_list(nested, state, diagnose, base_fallback, depth + 1);
        }
    }

    static const LambdaExpr* unwrap_lambda(const Expr* expr) {
        while (expr) {
            expr = unwrap_value_wrappers(expr);
            if (const auto* ctor = dyn_cast_or_null<CXXConstructExpr>(expr);
                ctor && ctor->getNumArgs() == 1) {
                expr = ctor->getArg(0);
                continue;
            }
            return dyn_cast_or_null<LambdaExpr>(expr);
        }
        return nullptr;
    }

    void analyze_lambda_call_operator(const CXXRecordDecl* closure,
                                      const FunctionDecl* specific_op = nullptr) {
        if (!closure || !closure->isLambda()) return;
        auto analyze_one = [&](const FunctionDecl* fn) {
            if (!fn) return;
            if (const auto* ft = fn->getDescribedFunctionTemplate()) {
                for (FunctionDecl* spec : ft->specializations()) analyze_function(spec);
            } else if (!fn->isDependentContext()) {
                analyze_function(fn);
            }
        };
        if (specific_op) {
            analyze_one(specific_op);
            return;
        }
        analyze_one(closure->getLambdaCallOperator());
    }

    static bool copy_this_fields_taint(const TaintState& state, TaintState& dst) {
        bool changed = false;
        for (auto it = state.fields.begin(); it != state.fields.end() && it->first == nullptr;
             ++it) {
            if (dst.fields.insert(*it).second) changed = true;
        }
        for (auto it = state.ptr_targets.begin();
             it != state.ptr_targets.end() && it->first.first == nullptr; ++it) {
            auto& dst_targets = dst.ptr_targets[it->first];
            const size_t before = dst_targets.size();
            dst_targets.insert(it->second.begin(), it->second.end());
            if (dst_targets.size() != before) changed = true;
        }
        for (auto it = state.ptr_unknown.begin();
             it != state.ptr_unknown.end() && it->first == nullptr; ++it) {
            if (dst.ptr_unknown.insert(*it).second) changed = true;
        }
        return changed;
    }

    static bool copy_field_subtree_taint(const FieldPath& path, const TaintState& state,
                                         TaintState& dst) {
        if (path.first && state.vars.count(path.first)) return dst.fields.insert(path).second;
        bool changed = false;
        for (auto it = state.fields.lower_bound({path.first, {}});
             it != state.fields.end() && it->first == path.first; ++it) {
            if (TaintState::is_prefix(it->second, path.second)) {
                if (dst.fields.insert(path).second) changed = true;
            } else if (TaintState::is_prefix(path.second, it->second)) {
                if (dst.fields.insert(*it).second) changed = true;
            }
        }
        return changed;
    }

    static bool copy_target_expr_taint(const Expr* expr, const TaintState& state,
                                       TaintState& dst) {
        if (!expr) return false;
        FieldPath path;
        if (member_path(expr, path)) return copy_field_subtree_taint(path, state, dst);
        const VarDecl* target = nullptr;
        FieldPath dummy_field;
        bool is_field = false;
        bool is_weak = false;
        if (resolve_write_target(expr, dummy_field, target, is_field, is_weak)) {
            if (is_field) return copy_field_subtree_taint(dummy_field, state, dst);
            if (target) return dst.copy_var_taint_from(state, target, target);
        }
        return false;
    }

    static bool copy_binding_taint(const BindingDecl* bd, const TaintState& state,
                                   TaintState& dst) {
        if (!bd) return false;
        if (const Expr* expr = bd->getBinding())
            return copy_target_expr_taint(expr, state, dst);
        if (const auto* holding = bd->getHoldingVar())
            return dst.copy_var_taint_from(state, holding, holding);
        if (const auto* decomp = dyn_cast_or_null<VarDecl>(bd->getDecomposedDecl())) {
            const auto* canonical = canonical_local_var(decomp);
            bool changed = dst.copy_var_taint_from(state, decomp, decomp);
            if (canonical && canonical != decomp &&
                dst.copy_var_taint_from(state, canonical, canonical))
                changed = true;
            return changed;
        }
        return false;
    }

    static bool copy_ref_targets_taint(const VarDecl* var, const TaintState& state,
                                       TaintState& taint) {
        if (!var) return false;
        auto it = state.ref_targets.find(var);
        if (it == state.ref_targets.end()) return false;
        bool changed = false;
        for (const WriteTarget& t : it->second) {
            if (t.is_field) {
                if (is_field_tainted(t.field, state) && taint.fields.insert(t.field).second)
                    changed = true;
                if (auto pit = state.ptr_targets.find(t.field);
                    pit != state.ptr_targets.end() && !pit->second.empty()) {
                    auto& dst = taint.ptr_targets[t.field];
                    const size_t before = dst.size();
                    dst.insert(pit->second.begin(), pit->second.end());
                    if (dst.size() != before) changed = true;
                }
                if (state.ptr_unknown.count(t.field) && taint.ptr_unknown.insert(t.field).second)
                    changed = true;
            } else if (t.var) {
                if (taint.copy_var_taint_from(state, t.var, t.var)) changed = true;
            }
        }
        return changed;
    }

    void process_lambda(const LambdaExpr* lambda, const TaintState& state) {
        if (!lambda) return;
        const auto* closure = lambda->getLambdaClass();
        if (!closure) return;
        auto [ref_it, record_refs] = lambda_ref_captures.try_emplace(closure);
        auto& taint = lambda_captured_taint[closure];
        auto init_it = lambda->capture_init_begin();
        for (const auto& cap : lambda->captures()) {
            const Expr* init = init_it != lambda->capture_init_end() ? *init_it++ : nullptr;
            if (cap.capturesThis()) {
                if (cap.getCaptureKind() == LCK_This) lambda_captures_this.insert(closure);
                copy_this_fields_taint(state, taint);
                continue;
            }
            if (!cap.capturesVariable()) continue;
            if (const auto* bd = dyn_cast<BindingDecl>(cap.getCapturedVar())) {
                if (record_refs && cap.getCaptureKind() == LCK_ByRef)
                    ref_it->second.push_back({nullptr, bd, init});
                copy_binding_taint(bd, state, taint);
                continue;
            }
            const auto* captured = dyn_cast<VarDecl>(cap.getCapturedVar());
            if (!captured) continue;
            if (record_refs && cap.getCaptureKind() == LCK_ByRef) {
                ref_it->second.push_back({captured, nullptr, init});
            }
            const auto* canonical = canonical_local_var(captured);
            taint.copy_var_taint_from(state, captured, captured);
            if (canonical && canonical != captured)
                taint.copy_var_taint_from(state, canonical, canonical);
            if (const Expr* ref_target = local_ref_target_expr(captured))
                copy_target_expr_taint(ref_target, state, taint);
            else
                copy_ref_targets_taint(captured, state, taint);
            if (is_intrinsically_sensitive_decl(captured)) {
                taint.vars.insert(captured);
                if (canonical) taint.vars.insert(canonical);
            }
            if (init) {
                const auto* init_var = unwrap_capture_init_var(init);
                if (init_var && (init_var == captured || init_var == canonical)) {
                    taint.copy_var_taint_from(state, init_var, canonical ? canonical : captured);
                } else if (expr_is_sensitive(init, state)) {
                    taint.vars.insert(captured);
                    if (canonical) taint.vars.insert(canonical);
                }
            }
        }
        analyze_lambda_call_operator(closure, lambda->getCallOperator());
    }

    void refresh_lambda_ref_taint(const CXXRecordDecl* closure, const TaintState& state,
                                  const FunctionDecl* call_op = nullptr) {
        if (!closure || !closure->isLambda()) return;
        auto ref_it = lambda_ref_captures.find(closure);
        const bool has_this_capture = lambda_captures_this.count(closure) != 0;
        if (ref_it == lambda_ref_captures.end() && !has_this_capture) return;
        bool changed = false;
        auto& taint = lambda_captured_taint[closure];
        if (has_this_capture && copy_this_fields_taint(state, taint)) changed = true;
        if (ref_it != lambda_ref_captures.end()) {
            for (const auto& rc : ref_it->second) {
                if (rc.binding) {
                    if (copy_binding_taint(rc.binding, state, taint)) changed = true;
                    continue;
                }
                const auto* canonical = canonical_local_var(rc.captured);
                if (taint.copy_var_taint_from(state, rc.captured, rc.captured)) changed = true;
                if (canonical && canonical != rc.captured &&
                    taint.copy_var_taint_from(state, canonical, canonical))
                    changed = true;
                if (const Expr* ref_target = local_ref_target_expr(rc.captured)) {
                    if (copy_target_expr_taint(ref_target, state, taint)) changed = true;
                } else if (copy_ref_targets_taint(rc.captured, state, taint)) {
                    changed = true;
                }
                if (rc.init) {
                    const auto* init_var = unwrap_capture_init_var(rc.init);
                    if (init_var && (init_var == rc.captured || init_var == canonical)) {
                        if (taint.copy_var_taint_from(state, init_var,
                                                      canonical ? canonical : rc.captured))
                            changed = true;
                    } else if (expr_is_sensitive(rc.init, state)) {
                        if (taint.vars.insert(rc.captured).second) changed = true;
                        if (canonical && taint.vars.insert(canonical).second) changed = true;
                    }
                }
            }
        }
        if (!changed) return;
        analyze_lambda_call_operator(closure, call_op);
    }

    void refresh_lambda_calls_in_stmt(const Stmt* stmt, const TaintState& state,
                                      unsigned depth = 0) {
        if (!stmt || depth > 24 || isa<LambdaExpr>(stmt)) return;
        if (const auto* call = dyn_cast<CallExpr>(stmt)) {
            if (const auto* callee = call->getDirectCallee()) {
                if (const auto* m = dyn_cast<CXXMethodDecl>(callee);
                    m && m->getParent() && m->getParent()->isLambda()) {
                    refresh_lambda_ref_taint(m->getParent(), state, m);
                }
            }
            for (const Expr* arg : call->arguments()) {
                const QualType t = arg->getType().getNonReferenceType().getCanonicalType();
                if (const auto* rec = t->getAsCXXRecordDecl(); rec && rec->isLambda()) {
                    refresh_lambda_ref_taint(rec, state);
                }
            }
        }
        for (const Stmt* child : stmt->children())
            refresh_lambda_calls_in_stmt(child, state, depth + 1);
    }

    static bool is_array_ptr_or_record_type(QualType t) {
        return t->isPointerType() || t->isArrayType() || t->isRecordType();
    }

    void copy_ptr_subtree(const FieldPath& src, const FieldPath& dst, const TaintState& src_state,
                          TaintState& dst_state, bool strong) const {
        if (strong) dst_state.erase_ptr_targets_subtree(dst);
        for (auto it = src_state.ptr_targets.lower_bound({src.first, {}});
             it != src_state.ptr_targets.end() && it->first.first == src.first; ++it) {
            if (!TaintState::is_prefix(src.second, it->first.second)) continue;
            std::vector<const FieldDecl*> mapped = dst.second;
            for (size_t i = src.second.size(); i < it->first.second.size(); ++i) {
                if (mapped.size() >= 16) break;
                mapped.push_back(it->first.second[i]);
            }
            if (mapped.size() >= 16 && it->first.second.size() - src.second.size() +
                                               dst.second.size() >
                                           16) {
                dst_state.ptr_unknown.emplace(dst.first, mapped);
                continue;
            }
            auto& target_set = dst_state.ptr_targets[{dst.first, mapped}];
            target_set.insert(it->second.begin(), it->second.end());
        }
        for (auto it = src_state.ptr_unknown.lower_bound({src.first, {}});
             it != src_state.ptr_unknown.end() && it->first == src.first; ++it) {
            if (!TaintState::is_prefix(src.second, it->second)) continue;
            std::vector<const FieldDecl*> mapped = dst.second;
            for (size_t i = src.second.size(); i < it->second.size(); ++i) {
                if (mapped.size() >= 16) break;
                mapped.push_back(it->second[i]);
            }
            dst_state.ptr_unknown.emplace(dst.first, std::move(mapped));
        }
    }

    void mark_record_ptr_fields_unknown(const CXXRecordDecl* rec, const FieldPath& dst,
                                        TaintState& dst_state,
                                        llvm::SmallPtrSetImpl<const CXXRecordDecl*>& seen,
                                        unsigned depth = 0) const {
        if (!rec || depth > 16 || dst.second.size() >= 16) return;
        const auto* def = rec->getDefinition();
        if (!def || !seen.insert(def).second) return;
        for (const auto& base : def->bases())
            mark_record_ptr_fields_unknown(base.getType()->getAsCXXRecordDecl(), dst, dst_state,
                                           seen, depth + 1);
        for (const auto* field : def->fields()) {
            if (field->isUnnamedBitField()) continue;
            const FieldDecl* canon = field->getCanonicalDecl();
            FieldPath child = dst;
            child.second.push_back(canon);
            if (canon->getType()->isPointerType() || canon->getType()->isArrayType()) {
                dst_state.ptr_unknown.insert(std::move(child));
            } else if (const auto* frec = canon->getType()->getAsCXXRecordDecl()) {
                mark_record_ptr_fields_unknown(frec, child, dst_state, seen, depth + 1);
            }
        }
        seen.erase(def);
    }

    bool collect_record_copy_sources(const Expr* expr, const TaintState& state,
                                     llvm::SmallVectorImpl<FieldPath>& out, bool& all_resolved,
                                     unsigned depth = 0) const {
        if (!expr || depth > 16) {
            all_resolved = false;
            return false;
        }
        expr = unwrap_value_wrappers(expr);
        if (!expr) {
            all_resolved = false;
            return false;
        }
        if (const auto* def_arg = dyn_cast<CXXDefaultArgExpr>(expr))
            return collect_record_copy_sources(def_arg->getExpr(), state, out, all_resolved,
                                               depth + 1);
        if (const auto* def_init = dyn_cast<CXXDefaultInitExpr>(expr))
            return collect_record_copy_sources(def_init->getExpr(), state, out, all_resolved,
                                               depth + 1);
        if (const auto* opaque = dyn_cast<OpaqueValueExpr>(expr))
            return collect_record_copy_sources(opaque->getSourceExpr(), state, out, all_resolved,
                                               depth + 1);
        if (const auto* ctor = dyn_cast<CXXConstructExpr>(expr);
            ctor && ctor->getNumArgs() == 1 && ctor->getConstructor() &&
            ctor->getConstructor()->isCopyOrMoveConstructor()) {
            return collect_record_copy_sources(ctor->getArg(0), state, out, all_resolved,
                                               depth + 1);
        }
        if (const auto* cond = dyn_cast<ConditionalOperator>(expr)) {
            const size_t before = out.size();
            const bool t = collect_record_copy_sources(cond->getTrueExpr(), state, out,
                                                       all_resolved, depth + 1);
            const bool f = collect_record_copy_sources(cond->getFalseExpr(), state, out,
                                                       all_resolved, depth + 1);
            if (!t || !f) all_resolved = false;
            return out.size() > before;
        }
        if (const auto* bcond = dyn_cast<BinaryConditionalOperator>(expr)) {
            const size_t before = out.size();
            const bool t = collect_record_copy_sources(bcond->getCommon(), state, out, all_resolved,
                                                       depth + 1);
            const bool f = collect_record_copy_sources(bcond->getFalseExpr(), state, out,
                                                       all_resolved, depth + 1);
            if (!t || !f) all_resolved = false;
            return out.size() > before;
        }
        if (const auto* bin = dyn_cast<BinaryOperator>(expr);
            bin && bin->getOpcode() == BO_Comma) {
            return collect_record_copy_sources(bin->getRHS(), state, out, all_resolved, depth + 1);
        }
        if (FieldPath path; member_path(expr, path, depth + 1)) {
            out.push_back(std::move(path));
            return true;
        }
        llvm::SmallVector<WriteTarget, 4> targets;
        bool wt_ok = true;
        if (!collect_write_targets(expr, state, targets, depth + 1, &wt_ok) || targets.empty()) {
            all_resolved = false;
            return false;
        }
        if (!wt_ok) all_resolved = false;
        for (const WriteTarget& t : targets) {
            if (t.is_field)
                out.push_back(t.field);
            else if (t.var)
                out.push_back({t.var, {}});
            else
                all_resolved = false;
        }
        return !out.empty();
    }

    void apply_default_field_ptr_targets(const FieldDecl* field, const FieldPath& dst,
                                         const TaintState& src_state, TaintState& dst_state,
                                         llvm::SmallPtrSetImpl<const CXXRecordDecl*>& seen,
                                         unsigned depth) const {
        if (!field || field->isUnnamedBitField() || depth > 16 || dst.second.size() >= 16) return;
        const FieldDecl* canon = field->getCanonicalDecl();
        FieldPath child = dst;
        child.second.push_back(canon);
        if (field->hasInClassInitializer()) {
            const Expr* in_class = field->getInClassInitializer();
            if (canon->getType()->isPointerType()) {
                std::set<WriteTarget> pt;
                const bool ok = collect_pointer_expr_targets(in_class, src_state, pt, depth + 1);
                dst_state.set_ptr_targets(child, pt, ok);
            } else if (is_array_ptr_or_record_type(canon->getType())) {
                apply_record_ptr_targets(in_class, child, src_state, dst_state, /*strong=*/false,
                                         depth + 1);
            }
        } else {
            const QualType elem = context.getBaseElementType(canon->getType());
            if (const auto* frec = elem->getAsCXXRecordDecl();
                frec && has_defaulted_default_ctor(frec)) {
                apply_default_record_ptr_targets(frec, child, src_state, dst_state, seen,
                                                 depth + 1);
            }
        }
    }

    void apply_default_record_ptr_targets(const CXXRecordDecl* rec, const FieldPath& dst,
                                          const TaintState& src_state, TaintState& dst_state,
                                          llvm::SmallPtrSetImpl<const CXXRecordDecl*>& seen,
                                          unsigned depth = 0) const {
        if (!rec || depth > 16 || dst.second.size() >= 16) return;
        const auto* def = rec->getDefinition();
        if (!def || !seen.insert(def).second) return;
        for (const auto& base : def->bases()) {
            const auto* brec = base.getType()->getAsCXXRecordDecl();
            if (has_defaulted_default_ctor(brec))
                apply_default_record_ptr_targets(brec, dst, src_state, dst_state, seen, depth + 1);
        }
        for (const auto* field : def->fields())
            apply_default_field_ptr_targets(field, dst, src_state, dst_state, seen, depth + 1);
        seen.erase(def);
    }

    void apply_record_ptr_targets(const Expr* expr, const FieldPath& dst,
                                  const TaintState& src_state, TaintState& dst_state, bool strong,
                                  unsigned depth = 0) const {
        if (!expr || depth > 16 || dst.second.size() >= 16) return;
        expr = unwrap_value_wrappers(expr);
        if (!expr) return;
        if (const auto* def_arg = dyn_cast<CXXDefaultArgExpr>(expr)) {
            apply_record_ptr_targets(def_arg->getExpr(), dst, src_state, dst_state, strong,
                                     depth + 1);
            return;
        }
        if (const auto* def_init = dyn_cast<CXXDefaultInitExpr>(expr)) {
            apply_record_ptr_targets(def_init->getExpr(), dst, src_state, dst_state, strong,
                                     depth + 1);
            return;
        }
        if (const auto* opaque = dyn_cast<OpaqueValueExpr>(expr)) {
            apply_record_ptr_targets(opaque->getSourceExpr(), dst, src_state, dst_state, strong,
                                     depth + 1);
            return;
        }
        if (const auto* bin = dyn_cast<BinaryOperator>(expr);
            bin && bin->getOpcode() == BO_Comma) {
            apply_record_ptr_targets(bin->getRHS(), dst, src_state, dst_state, strong, depth + 1);
            return;
        }
        if (strong) dst_state.erase_ptr_targets_subtree(dst);
        if (isa<ImplicitValueInitExpr>(expr)) return;
        if (const auto* cond = dyn_cast<ConditionalOperator>(expr)) {
            apply_record_ptr_targets(cond->getTrueExpr(), dst, src_state, dst_state,
                                     /*strong=*/false, depth + 1);
            apply_record_ptr_targets(cond->getFalseExpr(), dst, src_state, dst_state,
                                     /*strong=*/false, depth + 1);
            return;
        }
        if (const auto* bcond = dyn_cast<BinaryConditionalOperator>(expr)) {
            apply_record_ptr_targets(bcond->getCommon(), dst, src_state, dst_state,
                                     /*strong=*/false, depth + 1);
            apply_record_ptr_targets(bcond->getFalseExpr(), dst, src_state, dst_state,
                                     /*strong=*/false, depth + 1);
            return;
        }
        if (const auto* ctor = dyn_cast<CXXConstructExpr>(expr);
            ctor && ctor->getNumArgs() == 1 && ctor->getConstructor() &&
            ctor->getConstructor()->isCopyOrMoveConstructor()) {
            apply_record_ptr_targets(ctor->getArg(0), dst, src_state, dst_state, /*strong=*/false,
                                     depth + 1);
            return;
        }
        if (const Expr* agg = unwrap_agg_init_expr(expr)) {
            QualType agg_type;
            llvm::SmallVector<const Expr*, 8> inits;
            const FieldDecl* union_field = nullptr;
            SourceRange target_range;
            if (!agg_init_view(agg, agg_type, inits, union_field, target_range)) return;
            if (agg_type->isArrayType()) {
                for (const Expr* elem : inits) {
                    if (!elem) continue;
                    const QualType et = elem->getType();
                    if (et->isPointerType() || et->isArrayType() || et->isRecordType())
                        apply_record_ptr_targets(elem, dst, src_state, dst_state, /*strong=*/false,
                                                 depth + 1);
                }
                return;
            }
            const auto* rec = agg_type->getAsCXXRecordDecl();
            const auto* def = rec ? rec->getDefinition() : nullptr;
            if (!def) return;
            if (def->isUnion()) {
                if (union_field && !inits.empty()) {
                    FieldPath child = dst;
                    child.second.push_back(union_field->getCanonicalDecl());
                    if (child.second.size() < 16)
                        apply_record_ptr_targets(inits[0], child, src_state, dst_state,
                                                 /*strong=*/false, depth + 1);
                }
                return;
            }
            unsigned idx = 0;
            llvm::SmallPtrSet<const CXXRecordDecl*, 8> seen;
            for (const auto& base : def->bases()) {
                const auto* brec = base.getType()->getAsCXXRecordDecl();
                if (idx >= inits.size()) {
                    if (has_defaulted_default_ctor(brec))
                        apply_default_record_ptr_targets(brec, dst, src_state, dst_state, seen,
                                                         depth + 1);
                    continue;
                }
                const Expr* bi = inits[idx++];
                if (brec)
                    apply_record_ptr_targets(bi, dst, src_state, dst_state, /*strong=*/false,
                                             depth + 1);
            }
            for (const auto* field : def->fields()) {
                if (field->isUnnamedBitField()) continue;
                if (idx >= inits.size()) {
                    apply_default_field_ptr_targets(field, dst, src_state, dst_state, seen,
                                                    depth + 1);
                    continue;
                }
                const Expr* fi = inits[idx++];
                const FieldDecl* canon = field->getCanonicalDecl();
                if (!is_array_ptr_or_record_type(canon->getType())) continue;
                FieldPath child = dst;
                child.second.push_back(canon);
                if (child.second.size() < 16)
                    apply_record_ptr_targets(fi, child, src_state, dst_state, /*strong=*/false,
                                             depth + 1);
            }
            return;
        }
        if (is_defaulted_default_ctor_expr(expr)) {
            if (const auto* rec = expr->getType()->getAsCXXRecordDecl()) {
                llvm::SmallPtrSet<const CXXRecordDecl*, 8> seen;
                apply_default_record_ptr_targets(rec, dst, src_state, dst_state, seen, depth + 1);
            }
            return;
        }
        if (expr->getType()->isPointerType() || expr->getType()->isArrayType()) {
            std::set<WriteTarget> pt;
            const bool ok = collect_pointer_expr_targets(expr, src_state, pt, depth + 1);
            if (strong)
                dst_state.set_ptr_targets(dst, pt, ok);
            else
                dst_state.add_ptr_targets(dst, pt, ok);
            return;
        }
        if (expr->getType()->isRecordType()) {
            llvm::SmallVector<FieldPath, 4> sources;
            bool all_ok = true;
            collect_record_copy_sources(expr, src_state, sources, all_ok, depth + 1);
            for (const FieldPath& src : sources)
                copy_ptr_subtree(src, dst, src_state, dst_state, /*strong=*/false);
            if (!all_ok) {
                llvm::SmallPtrSet<const CXXRecordDecl*, 8> seen;
                mark_record_ptr_fields_unknown(expr->getType()->getAsCXXRecordDecl(), dst,
                                               dst_state, seen, depth + 1);
            }
        }
    }

    void apply_assignment(const Expr* lhs_expr, const Expr* rhs_expr, bool is_plain_assign,
                          TaintState& state, bool diagnose) {
        if (!lhs_expr || !rhs_expr) return;
        const Expr* lhs = lhs_expr->IgnoreParenImpCasts();
        const bool rhs_sensitive = expr_is_sensitive(rhs_expr, state);
        if (diagnose && lhs_has_log_sink(lhs, state) && rhs_sensitive) {
            report(rhs_expr->getSourceRange(),
                   "unredacted sensitive value assigned to log sink field");
        }
        llvm::SmallVector<WriteTarget, 4> targets;
        if (!collect_write_targets(lhs, state, targets)) return;
        std::set<WriteTarget> rhs_ptr_targets;
        const bool rhs_is_ptr = rhs_expr->getType()->isPointerType() ||
                                rhs_expr->getType()->isArrayType();
        const bool rhs_is_record_or_agg =
            !rhs_is_ptr &&
            (rhs_expr->getType()->isRecordType() || unwrap_agg_init_expr(rhs_expr) != nullptr);
        const bool rhs_ptr_ok =
            rhs_is_ptr ? collect_pointer_expr_targets(rhs_expr, state, rhs_ptr_targets) : true;
        TaintState src_state;
        if (rhs_is_record_or_agg) src_state = state;
        const bool multi_target = targets.size() > 1;
        for (WriteTarget& target : targets) {
            const bool weak = target.is_weak || multi_target;
            if (target.is_field) {
                const FieldDecl* leaf = target.field.second.back();
                if (rhs_is_ptr) {
                    if (is_plain_assign && !weak)
                        state.set_ptr_targets(target.field, rhs_ptr_targets, rhs_ptr_ok);
                    else
                        state.add_ptr_targets(target.field, rhs_ptr_targets, rhs_ptr_ok);
                } else if (rhs_is_record_or_agg) {
                    apply_record_ptr_targets(rhs_expr, target.field, src_state, state,
                                             is_plain_assign && !weak);
                } else if (is_plain_assign && !weak) {
                    state.erase_ptr_targets_subtree(target.field);
                }
                if (rhs_sensitive || is_intrinsically_sensitive_decl(leaf)) {
                    state.fields.insert(std::move(target.field));
                } else if (is_plain_assign && !weak) {
                    state.erase_field_subtree(target.field);
                }
            } else if (target.var) {
                if (rhs_is_ptr) {
                    if (is_plain_assign && !weak)
                        state.set_ptr_targets({target.var, {}}, rhs_ptr_targets, rhs_ptr_ok);
                    else
                        state.add_ptr_targets({target.var, {}}, rhs_ptr_targets, rhs_ptr_ok);
                } else if (rhs_is_record_or_agg) {
                    apply_record_ptr_targets(rhs_expr, {target.var, {}}, src_state, state,
                                             is_plain_assign && !weak);
                } else if (is_plain_assign && !weak) {
                    state.erase_all_ptr_targets_for(target.var);
                }
                if (rhs_sensitive || is_intrinsically_sensitive_decl(target.var)) {
                    state.vars.insert(target.var);
                } else if (is_plain_assign && !weak) {
                    state.vars.erase(target.var);
                    state.erase_all_fields_for(target.var);
                }
            }
        }
    }

    void check_callee_arg_sinks(const FunctionDecl* callee, llvm::ArrayRef<const Expr*> args,
                                unsigned arg_offset, SourceRange fallback_range,
                                const TaintState& state, bool diagnose) {
        if (!diagnose || !callee) return;
        const bool whole_sink = has_annot(callee, "safecpp.log_sink");
        const unsigned num_params = callee->getNumParams();
        for (unsigned i = arg_offset; i < args.size(); ++i) {
            const unsigned param_idx = i - arg_offset;
            const bool param_sink =
                whole_sink ||
                (param_idx < num_params &&
                 has_annot(callee->getParamDecl(param_idx), "safecpp.log_sink"));
            if (!param_sink) continue;
            if (expr_is_sensitive(args[i], state)) {
                const SourceRange range =
                    args[i]->getBeginLoc().isValid() ? args[i]->getSourceRange() : fallback_range;
                report(range, "unredacted sensitive value passed to log sink");
            }
        }
    }

    void handle_new_expr(const CXXNewExpr* new_expr, TaintState& state, bool diagnose,
                         SourceRange fallback_range) {
        if (!new_expr) return;
        const Expr* init = new_expr->getInitializer();
        if (!init) return;
        const SourceRange range =
            new_expr->getBeginLoc().isValid() ? new_expr->getSourceRange() : fallback_range;
        if (const auto* agg = unwrap_agg_init_expr(init))
            check_init_list(agg, state, diagnose, range);
        if (new_expr->getNumPlacementArgs() >= 1 && expr_is_sensitive(init, state)) {
            const Expr* place = new_expr->getPlacementArg(0);
            llvm::SmallVector<WriteTarget, 4> targets;
            QualType pointee_type;
            if (collect_address_targets(place, state, targets, pointee_type) ||
                collect_write_targets(place, state, targets)) {
                taint_write_targets(targets, state);
            }
        }
    }

    void handle_new_exprs_in_stmt(const Stmt* stmt, TaintState& state, bool diagnose,
                                  SourceRange fallback_range, unsigned depth = 0) {
        if (!stmt || depth > 24) return;
        if (isa<LambdaExpr>(stmt) || isa<UnaryExprOrTypeTraitExpr>(stmt) ||
            isa<CXXNoexceptExpr>(stmt) || isa<RequiresExpr>(stmt))
            return;
        if (const auto* new_expr = dyn_cast<CXXNewExpr>(stmt))
            handle_new_expr(new_expr, state, diagnose, fallback_range);
        for (const Stmt* child : stmt->children())
            handle_new_exprs_in_stmt(child, state, diagnose, fallback_range, depth + 1);
    }

    void check_ctor_sinks_in_stmt(const Stmt* stmt, const TaintState& state, bool diagnose,
                                  unsigned depth = 0) {
        if (!diagnose || !stmt || depth > 24) return;
        if (isa<LambdaExpr>(stmt) || isa<UnaryExprOrTypeTraitExpr>(stmt) ||
            isa<CXXNoexceptExpr>(stmt) || isa<RequiresExpr>(stmt))
            return;
        if (const auto* ctor = dyn_cast<CXXConstructExpr>(stmt)) {
            check_callee_arg_sinks(ctor->getConstructor(), {ctor->getArgs(), ctor->getNumArgs()},
                                   0, ctor->getSourceRange(), state, diagnose);
        }
        if (const auto* std_il = dyn_cast<CXXStdInitializerListExpr>(stmt)) {
            if (const auto* agg = unwrap_agg_init_expr(std_il->getSubExpr()))
                check_init_list(agg, state, diagnose, std_il->getSourceRange());
        }
        for (const Stmt* child : stmt->children())
            check_ctor_sinks_in_stmt(child, state, diagnose, depth + 1);
    }

    void propagate_call_out_params(const CallExpr* call, const FunctionDecl* callee,
                                   TaintState& state) {
        // Extracting raw pointers from a sensitive receiver (e.g. try_forward(&out, &len)
        // or read(out)) taints the pointer out-parameter variable or field.
        const auto* mcall = dyn_cast<CXXMemberCallExpr>(call);
        if (!mcall) return;
        const bool recv_sensitive = expr_is_sensitive(mcall->getImplicitObjectArgument(), state);
        const bool redacted = callee && has_annot(callee, "safecpp.redacted");
        if (!recv_sensitive || redacted) return;
        const unsigned num_params = callee ? callee->getNumParams() : 0;
        const unsigned num_args = mcall->getNumArgs();
        for (unsigned i = 0; i < num_args; ++i) {
            const Expr* arg = mcall->getArg(i);
            llvm::SmallVector<WriteTarget, 4> targets;
            QualType pointee_type;
            if (collect_address_targets(arg, state, targets, pointee_type)) {
                if (pointee_type.isNull() || !pointee_type->isPointerType()) continue;
                taint_write_targets(targets, state);
                continue;
            }
            if (arg->getType()->isPointerType() &&
                !arg->getType()->getPointeeType().isConstQualified() &&
                arg->getType()->getPointeeType()->isPointerType()) {
                std::set<WriteTarget> ptr_targets;
                const bool all_resolved = collect_pointer_expr_targets(arg, state, ptr_targets);
                for (const WriteTarget& t : ptr_targets) targets.push_back(t);
                if (!all_resolved) collect_write_targets(arg, state, targets);
                if (!targets.empty()) {
                    taint_write_targets(targets, state);
                    continue;
                }
            }
            if (!callee || i >= num_params) continue;
            const QualType param_type = callee->getParamDecl(i)->getType();
            if (!param_type->isLValueReferenceType()) continue;
            const QualType ref_type = param_type.getNonReferenceType();
            if (ref_type.isConstQualified() || !ref_type->isPointerType()) continue;
            if (!collect_write_targets(arg, state, targets)) continue;
            taint_write_targets(targets, state);
        }
    }

    void propagate_mutating_method_args(const CallExpr* call, const FunctionDecl* callee,
                                        SourceRange range, TaintState& state, bool diagnose) {
        const auto* mcall = dyn_cast<CXXMemberCallExpr>(call);
        if (!mcall) return;
        const auto* method = dyn_cast_or_null<CXXMethodDecl>(callee);
        if (!method || method->isStatic() || method->isConst()) return;
        if (has_annot(method, "safecpp.redacted") || has_annot(method, "safecpp.log_sink")) return;

        bool has_sensitive_arg = false;
        const unsigned num_params = method->getNumParams();
        const unsigned num_args = mcall->getNumArgs();
        for (unsigned i = 0; i < num_args; ++i) {
            if (i < num_params && has_annot(method->getParamDecl(i), "safecpp.log_sink")) continue;
            if (expr_is_sensitive(mcall->getArg(i), state)) {
                has_sensitive_arg = true;
                break;
            }
        }
        if (!has_sensitive_arg) return;

        // Peel fluent chained calls returning a reference to the same record type
        // (e.g., `text.append(pub).append(token)` or `sp->append(pub).append(token)`).
        const CXXMemberCallExpr* cur_mcall = mcall;
        const Expr* recv = mcall->getImplicitObjectArgument();
        for (unsigned step = 0; recv && step < 16; ++step) {
            const Expr* peeled = unwrap_value_wrappers(recv);
            const auto* inner_call = dyn_cast_or_null<CXXMemberCallExpr>(peeled);
            if (!inner_call) break;
            const auto* inner_method = inner_call->getMethodDecl();
            if (!inner_method || inner_method->isStatic() || inner_method->isConst()) break;
            const QualType ret = inner_method->getReturnType().getCanonicalType();
            const QualType obj =
                inner_call->getObjectType().getCanonicalType().getUnqualifiedType();
            const CXXRecordDecl* ret_rec =
                ret->isLValueReferenceType() ? ret->getPointeeType()
                                                   .getCanonicalType()
                                                   .getUnqualifiedType()
                                                   ->getAsCXXRecordDecl()
                                             : nullptr;
            const CXXRecordDecl* obj_rec = obj->getAsCXXRecordDecl();
            if (!ret_rec || !obj_rec || ret_rec->getCanonicalDecl() != obj_rec->getCanonicalDecl())
                break;
            cur_mcall = inner_call;
            recv = inner_call->getImplicitObjectArgument();
        }
        if (!recv) return;

        llvm::SmallVector<WriteTarget, 4> targets;
        const auto* mem = dyn_cast_or_null<MemberExpr>(cur_mcall->getCallee()->IgnoreParenImpCasts());
        if (mem && mem->isArrow() && !isa<CXXThisExpr>(recv->IgnoreParenImpCasts())) {
            std::set<WriteTarget> ptr_targets;
            const bool all_resolved = collect_pointer_expr_targets(recv, state, ptr_targets);
            for (const WriteTarget& t : ptr_targets) targets.push_back(t);
            if (!all_resolved || targets.empty()) collect_write_targets(recv, state, targets);
        } else {
            collect_write_targets(recv, state, targets);
        }
        if (diagnose) {
            bool is_sink = lhs_has_log_sink(recv, state);
            if (!is_sink) {
                for (const WriteTarget& t : targets) {
                    if (target_has_log_sink(t)) {
                        is_sink = true;
                        break;
                    }
                }
            }
            if (is_sink) report(range, "unredacted sensitive value assigned to log sink field");
        }
        taint_write_targets(targets, state);
    }

    void propagate_byte_copy_taint(const CallExpr* call, SourceRange range, TaintState& state,
                                   bool diagnose) {
        ByteWriteOp byte_op;
        if (!match_byte_write_op(call, byte_op) || !byte_op.dst || !byte_op.src) return;
        if (!expr_is_sensitive(byte_op.src, state)) return;
        llvm::SmallVector<WriteTarget, 4> targets;
        std::set<WriteTarget> ptr_targets;
        const bool all_resolved = collect_pointer_expr_targets(byte_op.dst, state, ptr_targets);
        for (const WriteTarget& t : ptr_targets) targets.push_back(t);
        if (!all_resolved || targets.empty()) collect_write_targets(byte_op.dst, state, targets);
        if (diagnose) {
            bool is_sink = lhs_has_log_sink(byte_op.dst, state);
            if (!is_sink) {
                for (const WriteTarget& t : targets) {
                    if (target_has_log_sink(t)) {
                        is_sink = true;
                        break;
                    }
                }
            }
            if (is_sink) report(range, "unredacted sensitive value assigned to log sink field");
        }
        taint_write_targets(targets, state);
    }

    void taint_and_diagnose_targets(const Expr* dst_expr, llvm::ArrayRef<WriteTarget> targets,
                                    SourceRange range, TaintState& state, bool diagnose) {
        if (diagnose) {
            bool is_sink = dst_expr && lhs_has_log_sink(dst_expr, state);
            if (!is_sink) {
                for (const WriteTarget& t : targets) {
                    if (target_has_log_sink(t)) {
                        is_sink = true;
                        break;
                    }
                }
            }
            if (is_sink) report(range, "unredacted sensitive value assigned to log sink field");
        }
        taint_write_targets(targets, state);
    }

    void resolve_lvalue_targets(const Expr* expr, const TaintState& state,
                                llvm::SmallVectorImpl<WriteTarget>& out,
                                bool is_arrow_recv = false) const {
        if (!expr) return;
        if (is_arrow_recv && !isa<CXXThisExpr>(expr->IgnoreParenImpCasts())) {
            std::set<WriteTarget> ptr_targets;
            const bool all_resolved = collect_pointer_expr_targets(expr, state, ptr_targets);
            for (const WriteTarget& t : ptr_targets) out.push_back(t);
            if (!all_resolved || out.empty()) collect_write_targets(expr, state, out);
            return;
        }
        collect_write_targets(expr, state, out);
    }

    void resolve_ptr_dst_targets(const Expr* dst, const TaintState& state,
                                 llvm::SmallVectorImpl<WriteTarget>& out) const {
        if (!dst) return;
        std::set<WriteTarget> ptr_targets;
        const bool all_resolved = collect_pointer_expr_targets(dst, state, ptr_targets);
        for (const WriteTarget& t : ptr_targets) out.push_back(t);
        if (!all_resolved || out.empty()) collect_write_targets(dst, state, out);
    }

    void copy_alias_targets_weak(const Expr* src_expr, llvm::ArrayRef<WriteTarget> dst_targets,
                                 const TaintState& src_state, TaintState& dst_state) const {
        if (!src_expr || dst_targets.empty()) return;
        const bool src_is_ptr =
            src_expr->getType()->isPointerType() || src_expr->getType()->isArrayType();
        const bool src_is_record = !src_is_ptr && src_expr->getType()->isRecordType();
        if (!src_is_ptr && !src_is_record) return;
        if (src_is_ptr) {
            std::set<WriteTarget> ptr_targets;
            const bool ok = collect_pointer_expr_targets(src_expr, src_state, ptr_targets);
            for (const WriteTarget& t : dst_targets) {
                const FieldPath key = t.is_field ? t.field : FieldPath{t.var, {}};
                if (!key.first && !t.is_field) continue;
                dst_state.add_ptr_targets(key, ptr_targets, ok);
            }
        } else {
            for (const WriteTarget& t : dst_targets) {
                const FieldPath key = t.is_field ? t.field : FieldPath{t.var, {}};
                if (!key.first && !t.is_field) continue;
                apply_record_ptr_targets(src_expr, key, src_state, dst_state, /*strong=*/false);
            }
        }
    }

    static bool is_non_const_lvalue_ref_param(const ParmVarDecl* param) {
        if (!param) return false;
        const QualType t = param->getType();
        return t->isLValueReferenceType() && !t.getNonReferenceType().isConstQualified();
    }

    void propagate_swap_and_exchange_taint(const CallExpr* call, const FunctionDecl* callee,
                                           SourceRange range, TaintState& state, bool diagnose) {
        if (!call || !callee || !callee->getIdentifier()) return;
        if (has_annot(callee, "safecpp.redacted")) return;
        const llvm::StringRef name = callee->getName();

        if (const auto* mcall = dyn_cast<CXXMemberCallExpr>(call)) {
            const auto* method = dyn_cast_or_null<CXXMethodDecl>(callee);
            if (!method || method->isStatic()) return;
            const Expr* recv = mcall->getImplicitObjectArgument();
            if (!recv) return;
            const auto* mem = dyn_cast_or_null<MemberExpr>(mcall->getCallee()->IgnoreParenImpCasts());
            const bool is_arrow = mem && mem->isArrow();

            if (!method->isConst() && name == "swap" && mcall->getNumArgs() == 1 &&
                method->getNumParams() == 1 &&
                is_non_const_lvalue_ref_param(method->getParamDecl(0))) {
                const Expr* arg0 = mcall->getArg(0);
                const TaintState src_state = state;
                const bool recv_sens = expr_is_sensitive(recv, src_state);
                const bool arg_sens = expr_is_sensitive(arg0, src_state);
                llvm::SmallVector<WriteTarget, 4> recv_targets;
                llvm::SmallVector<WriteTarget, 4> arg_targets;
                resolve_lvalue_targets(recv, src_state, recv_targets, is_arrow);
                resolve_lvalue_targets(arg0, src_state, arg_targets);
                if (recv_sens)
                    taint_and_diagnose_targets(arg0, arg_targets, range, state, diagnose);
                // `propagate_mutating_method_args` already diagnoses arg0 -> recv log sinks.
                if (arg_sens)
                    taint_and_diagnose_targets(recv, recv_targets, range, state, false);
                if (is_arrow) {
                    if (isa<CXXThisExpr>(recv->IgnoreParenImpCasts())) {
                        for (const WriteTarget& d : arg_targets) {
                            const FieldPath dst_key = d.is_field ? d.field : FieldPath{d.var, {}};
                            if (!dst_key.first && !d.is_field) continue;
                            copy_ptr_subtree({nullptr, {}}, dst_key, src_state, state,
                                             /*strong=*/false);
                        }
                        WriteTarget this_target{{nullptr, {}}, nullptr, true, true, false};
                        copy_alias_targets_weak(arg0, llvm::ArrayRef<WriteTarget>(&this_target, 1),
                                                src_state, state);
                    } else {
                        std::set<WriteTarget> recv_ptr_targets;
                        collect_pointer_expr_targets(recv, src_state, recv_ptr_targets);
                        llvm::SmallVector<WriteTarget, 4> exact_recv_targets;
                        for (const WriteTarget& s : recv_ptr_targets) {
                            exact_recv_targets.push_back(s);
                            const FieldPath src_key = s.is_field ? s.field : FieldPath{s.var, {}};
                            if (!src_key.first && !s.is_field) continue;
                            for (const WriteTarget& d : arg_targets) {
                                const FieldPath dst_key =
                                    d.is_field ? d.field : FieldPath{d.var, {}};
                                if (!dst_key.first && !d.is_field) continue;
                                copy_ptr_subtree(src_key, dst_key, src_state, state,
                                                 /*strong=*/false);
                            }
                        }
                        copy_alias_targets_weak(arg0, exact_recv_targets, src_state, state);
                    }
                } else {
                    copy_alias_targets_weak(recv, arg_targets, src_state, state);
                    copy_alias_targets_weak(arg0, recv_targets, src_state, state);
                }
                return;
            }
            if (name == "copy" && mcall->getNumArgs() >= 2 && method->getNumParams() >= 2) {
                const QualType dst_pt = method->getParamDecl(0)->getType();
                if (dst_pt->isPointerType() && !dst_pt->getPointeeType().isConstQualified() &&
                    dst_pt->getPointeeType()->isAnyCharacterType() &&
                    expr_is_sensitive(recv, state)) {
                    llvm::SmallVector<WriteTarget, 4> dst_targets;
                    resolve_ptr_dst_targets(mcall->getArg(0), state, dst_targets);
                    taint_and_diagnose_targets(mcall->getArg(0), dst_targets, range, state,
                                               diagnose);
                }
                return;
            }
            return;
        }

        if (name == "swap" && call->getNumArgs() == 2 && callee->getNumParams() == 2 &&
            is_non_const_lvalue_ref_param(callee->getParamDecl(0)) &&
            is_non_const_lvalue_ref_param(callee->getParamDecl(1))) {
            const Expr* a = call->getArg(0);
            const Expr* b = call->getArg(1);
            const TaintState src_state = state;
            const bool a_sens = expr_is_sensitive(a, src_state);
            const bool b_sens = expr_is_sensitive(b, src_state);
            llvm::SmallVector<WriteTarget, 4> a_targets;
            llvm::SmallVector<WriteTarget, 4> b_targets;
            resolve_lvalue_targets(a, src_state, a_targets);
            resolve_lvalue_targets(b, src_state, b_targets);
            if (a_sens) taint_and_diagnose_targets(b, b_targets, range, state, diagnose);
            if (b_sens) taint_and_diagnose_targets(a, a_targets, range, state, diagnose);
            copy_alias_targets_weak(a, b_targets, src_state, state);
            copy_alias_targets_weak(b, a_targets, src_state, state);
            return;
        }

        if (name == "exchange" && call->getNumArgs() == 2 && callee->getNumParams() == 2 &&
            is_non_const_lvalue_ref_param(callee->getParamDecl(0))) {
            const Expr* obj = call->getArg(0);
            const Expr* new_val = call->getArg(1);
            const TaintState src_state = state;
            llvm::SmallVector<WriteTarget, 4> obj_targets;
            resolve_lvalue_targets(obj, src_state, obj_targets);
            if (expr_is_sensitive(new_val, src_state))
                taint_and_diagnose_targets(obj, obj_targets, range, state, diagnose);
            copy_alias_targets_weak(new_val, obj_targets, src_state, state);
            return;
        }

        if (name == "iter_swap" && call->getNumArgs() == 2) {
            const Expr* p1 = call->getArg(0);
            const Expr* p2 = call->getArg(1);
            if (!p1->getType()->isPointerType() || !p2->getType()->isPointerType()) return;
            const TaintState src_state = state;
            std::set<WriteTarget> pt1;
            std::set<WriteTarget> pt2;
            const bool ok1 = collect_pointer_expr_targets(p1, src_state, pt1);
            const bool ok2 = collect_pointer_expr_targets(p2, src_state, pt2);
            llvm::SmallVector<WriteTarget, 4> t1(pt1.begin(), pt1.end());
            llvm::SmallVector<WriteTarget, 4> t2(pt2.begin(), pt2.end());
            if (!ok1 || t1.empty()) collect_write_targets(p1, src_state, t1);
            if (!ok2 || t2.empty()) collect_write_targets(p2, src_state, t2);
            const bool s1 = expr_is_sensitive(p1, src_state);
            const bool s2 = expr_is_sensitive(p2, src_state);
            if (s1) taint_and_diagnose_targets(p2, t2, range, state, diagnose);
            if (s2) taint_and_diagnose_targets(p1, t1, range, state, diagnose);
            const bool copy_pt1 =
                is_array_ptr_or_record_type(p1->getType()->getPointeeType());
            const bool copy_pt2 =
                is_array_ptr_or_record_type(p2->getType()->getPointeeType());
            if (copy_pt1 || copy_pt2) {
                auto copy_between = [&](const std::set<WriteTarget>& srcs,
                                        const std::set<WriteTarget>& dsts) {
                    for (const WriteTarget& s : srcs) {
                        const FieldPath src_key = s.is_field ? s.field : FieldPath{s.var, {}};
                        if (!src_key.first && !s.is_field) continue;
                        for (const WriteTarget& d : dsts) {
                            const FieldPath dst_key = d.is_field ? d.field : FieldPath{d.var, {}};
                            if (!dst_key.first && !d.is_field) continue;
                            copy_ptr_subtree(src_key, dst_key, src_state, state,
                                             /*strong=*/false);
                        }
                    }
                };
                if (copy_pt1) copy_between(pt1, pt2);
                if (copy_pt2) copy_between(pt2, pt1);
            }
            return;
        }
    }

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

    bool handle_overloaded_assign(const CXXOperatorCallExpr* op_call, SourceRange fallback_range,
                                  TaintState& state, bool diagnose) {
        if (!op_call || op_call->getNumArgs() != 2) return false;
        const auto kind = op_call->getOperator();
        const bool is_plain = kind == OO_Equal;
        if (!is_plain && !is_compound_assign_op(kind)) return false;
        refresh_lambda_calls_in_stmt(op_call, state);
        if (const auto* callee = op_call->getDirectCallee()) {
            const unsigned offset =
                isa<CXXMethodDecl>(callee) && !cast<CXXMethodDecl>(callee)->isStatic() ? 1 : 0;
            check_callee_arg_sinks(callee, {op_call->getArgs(), op_call->getNumArgs()}, offset,
                                   fallback_range, state, diagnose);
        }
        apply_assignment(op_call->getArg(0), op_call->getArg(1), is_plain, state, diagnose);
        return true;
    }

    void eval_default_subexpr(const Stmt* stmt, TaintState& state, bool diagnose,
                              llvm::SmallPtrSetImpl<const Expr*>& active, unsigned depth) {
        if (!stmt || depth > 24) return;
        if (isa<UnaryExprOrTypeTraitExpr>(stmt) || isa<CXXNoexceptExpr>(stmt) ||
            isa<RequiresExpr>(stmt))
            return;
        if (const auto* lambda = dyn_cast<LambdaExpr>(stmt)) {
            for (const Expr* init : lambda->capture_inits())
                eval_default_subexpr(init, state, diagnose, active, depth + 1);
            process_lambda(lambda, state);
            return;
        }
        if (const auto* def_arg = dyn_cast<CXXDefaultArgExpr>(stmt)) {
            if (const Expr* inner = def_arg->getExpr(); inner && active.insert(inner).second) {
                eval_default_subexpr(inner, state, diagnose, active, depth + 1);
                active.erase(inner);
            }
            return;
        }
        if (const auto* def_init = dyn_cast<CXXDefaultInitExpr>(stmt)) {
            if (const Expr* inner = def_init->getExpr(); inner && active.insert(inner).second) {
                eval_default_subexpr(inner, state, diagnose, active, depth + 1);
                active.erase(inner);
            }
            return;
        }
        if (const auto* list = dyn_cast<InitListExpr>(stmt)) {
            const InitListExpr* sem = list->isSemanticForm() ? list : list->getSemanticForm();
            const InitListExpr* target = sem ? sem : list;
            for (const Expr* init : target->inits())
                eval_default_subexpr(init, state, diagnose, active, depth + 1);
            if (const Expr* filler = target->getArrayFiller())
                eval_default_subexpr(filler, state, diagnose, active, depth + 1);
            check_init_list(target, state, diagnose, active_diag_range);
            return;
        }
        if (const auto* paren = dyn_cast<CXXParenListInitExpr>(stmt)) {
            for (const Expr* init : paren->getInitExprs())
                eval_default_subexpr(init, state, diagnose, active, depth + 1);
            if (const Expr* filler = paren->getArrayFiller())
                eval_default_subexpr(filler, state, diagnose, active, depth + 1);
            check_init_list(paren, state, diagnose, active_diag_range);
            return;
        }
        for (const Stmt* child : stmt->children())
            eval_default_subexpr(child, state, diagnose, active, depth + 1);

        if (const auto* ctor = dyn_cast<CXXConstructExpr>(stmt)) {
            check_callee_arg_sinks(ctor->getConstructor(), {ctor->getArgs(), ctor->getNumArgs()},
                                   0, active_diag_range, state, diagnose);
        } else if (const auto* new_expr = dyn_cast<CXXNewExpr>(stmt)) {
            handle_new_expr(new_expr, state, diagnose, active_diag_range);
        } else if (const auto* op = dyn_cast<BinaryOperator>(stmt); op && op->isAssignmentOp()) {
            apply_assignment(op->getLHS(), op->getRHS(), op->getOpcode() == BO_Assign, state,
                             diagnose);
        } else if (const auto* op_call = dyn_cast<CXXOperatorCallExpr>(stmt);
                   op_call && handle_overloaded_assign(op_call, active_diag_range, state,
                                                       diagnose)) {
        } else if (const auto* call = dyn_cast<CallExpr>(stmt)) {
            refresh_lambda_calls_in_stmt(call, state);
            const auto* callee = call->getDirectCallee();
            propagate_call_out_params(call, callee, state);
            propagate_mutating_method_args(call, callee, active_diag_range, state, diagnose);
            propagate_byte_copy_taint(call, active_diag_range, state, diagnose);
            propagate_swap_and_exchange_taint(call, callee, active_diag_range, state, diagnose);
            if (diagnose && callee) {
                const unsigned offset = isa<CXXOperatorCallExpr>(call) &&
                                                isa<CXXMethodDecl>(callee) &&
                                                !cast<CXXMethodDecl>(callee)->isStatic()
                                            ? 1
                                            : 0;
                check_callee_arg_sinks(callee, {call->getArgs(), call->getNumArgs()}, offset,
                                       active_diag_range, state, diagnose);
            }
        }
    }

    void process_default_exprs_in_stmt(const Stmt* stmt, TaintState& state, bool diagnose,
                                       SourceRange fallback_range, unsigned depth = 0) {
        if (!stmt || depth > 24) return;
        if (isa<UnaryExprOrTypeTraitExpr>(stmt) || isa<CXXNoexceptExpr>(stmt) ||
            isa<RequiresExpr>(stmt))
            return;
        if (const auto* lambda = dyn_cast<LambdaExpr>(stmt)) {
            for (const Expr* init : lambda->capture_inits())
                process_default_exprs_in_stmt(init, state, diagnose, fallback_range, depth + 1);
            return;
        }
        SourceRange next_fallback = fallback_range;
        if (isa<CallExpr, CXXConstructExpr, InitListExpr, CXXParenListInitExpr>(stmt) &&
            stmt->getBeginLoc().isValid())
            next_fallback = stmt->getSourceRange();

        const Expr* inner = nullptr;
        SourceRange use_range = next_fallback;
        if (const auto* def_arg = dyn_cast<CXXDefaultArgExpr>(stmt)) {
            inner = def_arg->getExpr();
            if (def_arg->getUsedLocation().isValid())
                use_range = SourceRange(def_arg->getUsedLocation());
            else if (def_arg->getBeginLoc().isValid())
                use_range = def_arg->getSourceRange();
        } else if (const auto* def_init = dyn_cast<CXXDefaultInitExpr>(stmt)) {
            inner = def_init->getExpr();
            if (def_init->getUsedLocation().isValid())
                use_range = SourceRange(def_init->getUsedLocation());
            else if (def_init->getBeginLoc().isValid())
                use_range = def_init->getSourceRange();
        }
        if (inner) {
            llvm::SaveAndRestore<SourceRange> range_guard(active_diag_range, use_range);
            llvm::SmallPtrSet<const Expr*, 8> active;
            active.insert(inner);
            eval_default_subexpr(inner, state, diagnose, active, depth + 1);
            return;
        }
        if (const auto* list = dyn_cast<InitListExpr>(stmt)) {
            const InitListExpr* sem = list->isSemanticForm() ? list : list->getSemanticForm();
            const InitListExpr* target = sem ? sem : list;
            for (const Expr* init : target->inits())
                process_default_exprs_in_stmt(init, state, diagnose, next_fallback, depth + 1);
            if (const Expr* filler = target->getArrayFiller())
                process_default_exprs_in_stmt(filler, state, diagnose, next_fallback, depth + 1);
            return;
        }
        if (const auto* paren = dyn_cast<CXXParenListInitExpr>(stmt)) {
            for (const Expr* init : paren->getInitExprs())
                process_default_exprs_in_stmt(init, state, diagnose, next_fallback, depth + 1);
            if (const Expr* filler = paren->getArrayFiller())
                process_default_exprs_in_stmt(filler, state, diagnose, next_fallback, depth + 1);
            return;
        }
        for (const Stmt* child : stmt->children())
            process_default_exprs_in_stmt(child, state, diagnose, next_fallback, depth + 1);
    }

    void transfer_stmt(const Stmt* stmt, TaintState& state, bool diagnose) {
        if (!stmt) return;
        if (const auto* decl_stmt = dyn_cast<DeclStmt>(stmt)) {
            for (const Decl* d : decl_stmt->decls()) {
                const auto* var = dyn_cast<VarDecl>(d);
                if (!var) continue;
                if (const Expr* init = var->getInit()) {
                    if (const auto* lambda = unwrap_lambda(init))
                        process_lambda(lambda, state);
                    else
                        refresh_lambda_calls_in_stmt(init, state);
                    process_default_exprs_in_stmt(init, state, diagnose, var->getSourceRange());
                    handle_new_exprs_in_stmt(init, state, diagnose, var->getSourceRange());
                    check_ctor_sinks_in_stmt(init, state, diagnose);
                    if (diagnose && has_annot(var, "safecpp.log_sink") &&
                        expr_is_sensitive(init, state)) {
                        const SourceRange range = init->getBeginLoc().isValid()
                                                      ? init->getSourceRange()
                                                      : var->getSourceRange();
                        report(range, "unredacted sensitive value assigned to log sink field");
                    }
                    if (var->getType()->isReferenceType()) {
                        const auto* base = canonical_local_var(var);
                        if (base && base != var && !state.ref_targets.count(base) &&
                            !state.ref_unknown.count(base)) {
                            // Reference alias shares its referent's taint; do not overwrite base.
                            state.erase_ref_targets(var);
                            if (is_intrinsically_sensitive_decl(var)) state.vars.insert(base);
                        } else if (const Expr* ref_target = local_ref_target_expr(var)) {
                            // Field/element reference shares its target's live syntactic taint.
                            state.erase_ref_targets(var);
                            if (is_intrinsically_sensitive_decl(var)) {
                                FieldPath path;
                                const VarDecl* target_var = nullptr;
                                bool is_field = false;
                                bool is_weak = false;
                                if (resolve_write_target(ref_target, path, target_var, is_field,
                                                         is_weak)) {
                                    if (is_field)
                                        state.fields.insert(std::move(path));
                                    else if (target_var)
                                        state.vars.insert(target_var);
                                }
                            }
                        } else if (is_non_temp_lvalue_init(init)) {
                            // Snapshot pointer-backed lvalue references at declaration time so
                            // subsequent pointer rebinds do not redirect earlier references.
                            llvm::SmallVector<WriteTarget, 4> snap;
                            bool all_ok = true;
                            collect_write_targets(init, state, snap, 0, &all_ok);
                            std::set<WriteTarget> targets(snap.begin(), snap.end());
                            state.set_ref_targets(var, targets, all_ok && !targets.empty());
                            if (is_intrinsically_sensitive_decl(var)) {
                                taint_write_targets(snap, state);
                                state.vars.insert(var);
                            } else if (all_ok && !targets.empty()) {
                                state.vars.erase(var);
                                state.erase_all_fields_for(var);
                            } else if (expr_is_sensitive(init, state)) {
                                state.vars.insert(var);
                            } else {
                                state.vars.erase(var);
                                state.erase_all_fields_for(var);
                            }
                        } else if (is_intrinsically_sensitive_decl(var) ||
                                   expr_is_sensitive(init, state)) {
                            state.erase_ref_targets(var);
                            state.vars.insert(var);
                        } else {
                            state.erase_ref_targets(var);
                            state.vars.erase(var);
                            state.erase_all_fields_for(var);
                        }
                    } else if (isa<DecompositionDecl>(var)) {
                        state.vars.erase(var);
                        state.erase_all_fields_for(var);
                        if (is_intrinsically_sensitive_decl(var)) {
                            state.vars.insert(var);
                        } else if (const auto* init_var = unwrap_capture_init_var(init)) {
                            state.copy_var_taint_from(state, init_var, var);
                        } else if (expr_is_sensitive(init, state)) {
                            state.vars.insert(var);
                        }
                    } else if (is_intrinsically_sensitive_decl(var)) {
                        state.vars.insert(var);
                    } else if (expr_is_sensitive(init, state)) {
                        state.vars.insert(var);
                        state.erase_all_fields_for(var);
                    } else {
                        state.vars.erase(var);
                        state.erase_all_fields_for(var);
                    }
                    if (!var->getType()->isReferenceType() && var->getType()->isPointerType()) {
                        std::set<WriteTarget> init_ptr_targets;
                        const bool init_ptr_ok =
                            collect_pointer_expr_targets(init, state, init_ptr_targets);
                        state.set_ptr_targets({var, {}}, init_ptr_targets, init_ptr_ok);
                    } else if (!var->getType()->isReferenceType() &&
                               (var->getType()->isRecordType() ||
                                var->getType()->isArrayType() ||
                                unwrap_agg_init_expr(init) != nullptr)) {
                        const TaintState src_state = state;
                        apply_record_ptr_targets(init, {var, {}}, src_state, state,
                                                 /*strong=*/true);
                    } else if (!var->getType()->isReferenceType()) {
                        state.erase_all_ptr_targets_for(var);
                    }
                    if (const auto* decomp = dyn_cast<DecompositionDecl>(var)) {
                        for (const auto* bd : decomp->bindings()) {
                            if (!bd) continue;
                            const auto* holding = bd->getHoldingVar();
                            if (!holding || !holding->getInit()) continue;
                            const Expr* h_init = holding->getInit();
                            refresh_lambda_calls_in_stmt(h_init, state);
                            process_default_exprs_in_stmt(h_init, state, diagnose,
                                                          var->getSourceRange());
                            check_ctor_sinks_in_stmt(h_init, state, diagnose);
                            if (is_intrinsically_sensitive_decl(holding) ||
                                expr_is_sensitive(h_init, state))
                                state.vars.insert(holding);
                            else
                                state.vars.erase(holding);
                        }
                    }
                    if (const auto* agg = unwrap_agg_init_expr(init))
                        check_init_list(agg, state, diagnose);
                } else if (is_intrinsically_sensitive_decl(var)) {
                    state.vars.insert(var);
                }
            }
            return;
        }

        if (const auto* lambda = dyn_cast<LambdaExpr>(stmt)) {
            process_lambda(lambda, state);
            return;
        }

        process_default_exprs_in_stmt(stmt, state, diagnose, stmt->getSourceRange());
        handle_new_exprs_in_stmt(stmt, state, diagnose, stmt->getSourceRange());
        check_ctor_sinks_in_stmt(stmt, state, diagnose);

        if (const auto* agg = dyn_cast<InitListExpr>(stmt)) {
            refresh_lambda_calls_in_stmt(agg, state);
            check_init_list(agg, state, diagnose);
            return;
        }
        if (const auto* paren = dyn_cast<CXXParenListInitExpr>(stmt)) {
            refresh_lambda_calls_in_stmt(paren, state);
            check_init_list(paren, state, diagnose);
            return;
        }

        if (const auto* op = dyn_cast<BinaryOperator>(stmt); op && op->isAssignmentOp()) {
            refresh_lambda_calls_in_stmt(op, state);
            apply_assignment(op->getLHS(), op->getRHS(), op->getOpcode() == BO_Assign, state,
                             diagnose);
            return;
        }

        if (const auto* op_call = dyn_cast<CXXOperatorCallExpr>(stmt);
            op_call &&
            handle_overloaded_assign(op_call, op_call->getSourceRange(), state, diagnose)) {
            return;
        }

        if (const auto* call = dyn_cast<CallExpr>(stmt)) {
            refresh_lambda_calls_in_stmt(call, state);
            const auto* callee = call->getDirectCallee();
            propagate_call_out_params(call, callee, state);
            propagate_mutating_method_args(call, callee, call->getSourceRange(), state, diagnose);
            propagate_byte_copy_taint(call, call->getSourceRange(), state, diagnose);
            propagate_swap_and_exchange_taint(call, callee, call->getSourceRange(), state, diagnose);

            if (diagnose && callee) {
                const unsigned offset = isa<CXXOperatorCallExpr>(call) &&
                                                isa<CXXMethodDecl>(callee) &&
                                                !cast<CXXMethodDecl>(callee)->isStatic()
                                            ? 1
                                            : 0;
                check_callee_arg_sinks(callee, {call->getArgs(), call->getNumArgs()}, offset,
                                       call->getSourceRange(), state, diagnose);
            }
            return;
        }
        refresh_lambda_calls_in_stmt(stmt, state);
    }

    static bool has_defaulted_default_ctor(const CXXRecordDecl* rec) {
        const auto* def = rec ? rec->getDefinition() : nullptr;
        if (!def) return false;
        for (const auto* ctor : def->ctors()) {
            if (ctor->isDefaultConstructor()) return ctor->isDefaulted();
        }
        return def->needsImplicitDefaultConstructor();
    }

    static bool is_defaulted_default_ctor_expr(const Expr* expr) {
        const auto* ctor_expr = dyn_cast_or_null<CXXConstructExpr>(unwrap_value_wrappers(expr));
        return ctor_expr && ctor_expr->getConstructor() &&
               ctor_expr->getConstructor()->isDefaultConstructor() &&
               ctor_expr->getConstructor()->isDefaulted();
    }

    void taint_default_field_init(const FieldDecl* field, const TaintState& src_state,
                                  TaintState& dst_state,
                                  llvm::SmallVectorImpl<const FieldDecl*>& prefix,
                                  llvm::SmallPtrSetImpl<const CXXRecordDecl*>& seen,
                                  unsigned depth) const {
        if (!field || field->isUnnamedBitField() || depth > 16) return;
        const FieldDecl* canon = field->getCanonicalDecl();
        prefix.push_back(canon);
        if (is_intrinsically_sensitive_decl(canon)) {
            dst_state.fields.emplace(nullptr, std::vector<const FieldDecl*>(prefix.begin(), prefix.end()));
        } else if (field->hasInClassInitializer()) {
            const Expr* in_class = field->getInClassInitializer();
            if (const Expr* nested = unwrap_agg_init_expr(in_class)) {
                if (const auto* nested_rec = nested->getType()->getAsCXXRecordDecl()) {
                    taint_agg_record_fields(nested, nested_rec, src_state, dst_state, prefix,
                                            depth + 1);
                } else if (expr_is_sensitive(nested, src_state)) {
                    dst_state.fields.emplace(
                        nullptr, std::vector<const FieldDecl*>(prefix.begin(), prefix.end()));
                }
            } else if (is_defaulted_default_ctor_expr(in_class)) {
                const QualType base_type = context.getBaseElementType(canon->getType());
                taint_default_record_fields(base_type->getAsCXXRecordDecl(), src_state, dst_state,
                                            prefix, seen, depth + 1);
            } else if (expr_is_sensitive(in_class, src_state)) {
                dst_state.fields.emplace(nullptr,
                                         std::vector<const FieldDecl*>(prefix.begin(), prefix.end()));
            }
        } else {
            const QualType base_type = context.getBaseElementType(canon->getType());
            if (const auto* field_rec = base_type->getAsCXXRecordDecl();
                field_rec && has_defaulted_default_ctor(field_rec)) {
                taint_default_record_fields(field_rec, src_state, dst_state, prefix, seen,
                                            depth + 1);
            }
        }
        prefix.pop_back();
    }

    void taint_default_record_fields(const CXXRecordDecl* rec, const TaintState& src_state,
                                     TaintState& dst_state,
                                     llvm::SmallVectorImpl<const FieldDecl*>& prefix,
                                     llvm::SmallPtrSetImpl<const CXXRecordDecl*>& seen,
                                     unsigned depth = 0) const {
        if (!rec || depth > 16) return;
        const auto* def = rec->getDefinition();
        if (!def || !seen.insert(def).second) return;
        for (const auto& base : def->bases()) {
            const auto* base_rec = base.getType()->getAsCXXRecordDecl();
            if (has_defaulted_default_ctor(base_rec)) {
                taint_default_record_fields(base_rec, src_state, dst_state, prefix, seen,
                                            depth + 1);
            }
        }
        for (const auto* field : def->fields()) {
            taint_default_field_init(field, src_state, dst_state, prefix, seen, depth + 1);
        }
        seen.erase(def);
    }

    static void taint_all_record_fields(const CXXRecordDecl* rec, TaintState& state,
                                        llvm::SmallPtrSetImpl<const CXXRecordDecl*>& seen) {
        const auto* def = rec ? rec->getDefinition() : nullptr;
        if (!def || !seen.insert(def).second) return;
        for (const auto& base : def->bases()) {
            taint_all_record_fields(base.getType()->getAsCXXRecordDecl(), state, seen);
        }
        for (const auto* field : def->fields()) {
            if (field->isUnnamedBitField()) continue;
            state.fields.insert({nullptr, {field->getCanonicalDecl()}});
        }
    }

    void taint_agg_record_fields(const Expr* expr, const CXXRecordDecl* rec,
                                 const TaintState& src_state, TaintState& dst_state,
                                 llvm::SmallVectorImpl<const FieldDecl*>& prefix,
                                 unsigned depth = 0) const {
        if (!expr || !rec || depth > 16) return;
        const auto* def = rec->getDefinition();
        if (!def) return;
        QualType agg_type;
        llvm::SmallVector<const Expr*, 8> inits;
        const FieldDecl* union_field = nullptr;
        SourceRange target_range;
        if (!agg_init_view(expr, agg_type, inits, union_field, target_range)) {
            if (expr_is_sensitive(expr, src_state)) {
                if (prefix.empty()) {
                    llvm::SmallPtrSet<const CXXRecordDecl*, 8> seen;
                    taint_all_record_fields(def, dst_state, seen);
                } else {
                    std::vector<const FieldDecl*> path(prefix.begin(), prefix.end());
                    dst_state.fields.emplace(nullptr, std::move(path));
                }
            }
            return;
        }
        if (def->isUnion()) {
            if (union_field && !inits.empty()) {
                const FieldDecl* canon = union_field->getCanonicalDecl();
                prefix.push_back(canon);
                if (const Expr* nested = unwrap_agg_init_expr(inits[0])) {
                    if (const auto* nested_rec = nested->getType()->getAsCXXRecordDecl()) {
                        taint_agg_record_fields(nested, nested_rec, src_state, dst_state, prefix,
                                                depth + 1);
                    } else if (expr_is_sensitive(nested, src_state)) {
                        std::vector<const FieldDecl*> path(prefix.begin(), prefix.end());
                        dst_state.fields.emplace(nullptr, std::move(path));
                    }
                } else if (is_intrinsically_sensitive_decl(canon) ||
                           expr_is_sensitive(inits[0], src_state)) {
                    std::vector<const FieldDecl*> path(prefix.begin(), prefix.end());
                    dst_state.fields.emplace(nullptr, std::move(path));
                }
                prefix.pop_back();
            }
            return;
        }
        unsigned idx = 0;
        llvm::SmallPtrSet<const CXXRecordDecl*, 8> seen;
        for (const auto& base : def->bases()) {
            const auto* base_rec = base.getType()->getAsCXXRecordDecl();
            if (idx >= inits.size()) {
                if (has_defaulted_default_ctor(base_rec)) {
                    taint_default_record_fields(base_rec, src_state, dst_state, prefix, seen,
                                                depth + 1);
                }
                continue;
            }
            const Expr* base_init = inits[idx++];
            if (!base_rec) continue;
            if (const Expr* nested = unwrap_agg_init_expr(base_init)) {
                taint_agg_record_fields(nested, base_rec, src_state, dst_state, prefix, depth + 1);
            } else if (is_defaulted_default_ctor_expr(base_init)) {
                taint_default_record_fields(base_rec, src_state, dst_state, prefix, seen,
                                            depth + 1);
            } else if (expr_is_sensitive(base_init, src_state)) {
                if (prefix.empty()) {
                    llvm::SmallPtrSet<const CXXRecordDecl*, 8> all_seen;
                    taint_all_record_fields(base_rec, dst_state, all_seen);
                } else {
                    std::vector<const FieldDecl*> path(prefix.begin(), prefix.end());
                    dst_state.fields.emplace(nullptr, std::move(path));
                }
            }
        }
        for (const auto* field : def->fields()) {
            if (field->isUnnamedBitField()) continue;
            if (idx >= inits.size()) {
                taint_default_field_init(field, src_state, dst_state, prefix, seen, depth + 1);
                continue;
            }
            const Expr* field_init = inits[idx++];
            const FieldDecl* canon = field->getCanonicalDecl();
            prefix.push_back(canon);
            if (const Expr* nested = unwrap_agg_init_expr(field_init)) {
                if (const auto* nested_rec = nested->getType()->getAsCXXRecordDecl()) {
                    taint_agg_record_fields(nested, nested_rec, src_state, dst_state, prefix,
                                            depth + 1);
                } else if (expr_is_sensitive(nested, src_state)) {
                    std::vector<const FieldDecl*> path(prefix.begin(), prefix.end());
                    dst_state.fields.emplace(nullptr, std::move(path));
                }
            } else if (is_defaulted_default_ctor_expr(field_init)) {
                const QualType base_type = context.getBaseElementType(canon->getType());
                taint_default_record_fields(base_type->getAsCXXRecordDecl(), src_state, dst_state,
                                            prefix, seen, depth + 1);
            } else if (is_intrinsically_sensitive_decl(canon) ||
                       expr_is_sensitive(field_init, src_state)) {
                std::vector<const FieldDecl*> path(prefix.begin(), prefix.end());
                dst_state.fields.emplace(nullptr, std::move(path));
            }
            prefix.pop_back();
        }
    }

    void transfer_initializer(const CFGInitializer& cfg_init, const FunctionDecl* fn,
                              TaintState& state, bool diagnose) {
        const CXXCtorInitializer* init = cfg_init.getInitializer();
        if (!init) return;
        const Expr* expr = init->getInit();
        if (!expr) return;
        const SourceRange fallback =
            init->getSourceRange().isValid() ? init->getSourceRange() : fn->getSourceRange();
        refresh_lambda_calls_in_stmt(expr, state);
        process_default_exprs_in_stmt(expr, state, diagnose, fallback);
        handle_new_exprs_in_stmt(expr, state, diagnose, fallback);
        const FieldDecl* field = init->getAnyMember();
        const bool expr_sensitive = field ? expr_is_sensitive(expr, state) : false;
        if (diagnose) {
            const SourceRange expr_range =
                expr->getBeginLoc().isValid() ? expr->getSourceRange() : fallback;
            if (field && has_annot(field, "safecpp.log_sink") && expr_sensitive) {
                report(expr_range, "unredacted sensitive value assigned to log sink field");
            }
            if (const auto* agg = unwrap_agg_init_expr(expr))
                check_init_list(agg, state, diagnose, fallback);
            check_ctor_sinks_in_stmt(expr, state, diagnose);
        }
        if (field) {
            const FieldDecl* canon = field->getCanonicalDecl();
            FieldPath dst_path{nullptr, {canon}};
            if (is_intrinsically_sensitive_decl(canon)) {
                state.fields.insert(std::move(dst_path));
            } else if (const VarDecl* src_var = unwrap_capture_init_var(expr);
                       src_var && state.has_any_field_for(src_var) &&
                       !state.vars.count(src_var)) {
                state.erase_field_subtree(dst_path);
                for (auto it = state.fields.lower_bound({src_var, {}});
                     it != state.fields.end() && it->first == src_var; ++it) {
                    std::vector<const FieldDecl*> mapped{canon};
                    mapped.insert(mapped.end(), it->second.begin(), it->second.end());
                    state.fields.emplace(nullptr, std::move(mapped));
                }
            } else if (expr_sensitive) {
                state.fields.insert(std::move(dst_path));
            } else {
                state.erase_field_subtree(dst_path);
            }
            if (canon->getType()->isPointerType()) {
                std::set<WriteTarget> init_ptr_targets;
                const bool init_ptr_ok =
                    collect_pointer_expr_targets(expr, state, init_ptr_targets);
                state.set_ptr_targets(dst_path, init_ptr_targets, init_ptr_ok);
            } else if (is_array_ptr_or_record_type(canon->getType()) ||
                       unwrap_agg_init_expr(expr) != nullptr) {
                const TaintState src_state = state;
                apply_record_ptr_targets(expr, dst_path, src_state, state, /*strong=*/true);
            } else {
                state.erase_ptr_targets_subtree(dst_path);
            }
        } else if (init->isBaseInitializer()) {
            const Type* base_type = init->getBaseClass();
            const CXXRecordDecl* base_rec = base_type ? base_type->getAsCXXRecordDecl() : nullptr;
            if (base_rec) {
                const TaintState src_state = state;
                if (const Expr* agg = unwrap_agg_init_expr(expr)) {
                    llvm::SmallVector<const FieldDecl*, 4> prefix;
                    taint_agg_record_fields(agg, base_rec, src_state, state, prefix);
                    apply_record_ptr_targets(agg, {nullptr, {}}, src_state, state,
                                             /*strong=*/false);
                } else if (is_defaulted_default_ctor_expr(expr)) {
                    llvm::SmallVector<const FieldDecl*, 4> prefix;
                    llvm::SmallPtrSet<const CXXRecordDecl*, 8> seen;
                    taint_default_record_fields(base_rec, src_state, state, prefix, seen);
                    llvm::SmallPtrSet<const CXXRecordDecl*, 8> pseen;
                    apply_default_record_ptr_targets(base_rec, {nullptr, {}}, src_state, state,
                                                     pseen);
                } else if (expr_is_sensitive(expr, src_state)) {
                    llvm::SmallPtrSet<const CXXRecordDecl*, 8> seen;
                    taint_all_record_fields(base_rec, state, seen);
                }
            }
        } else if (init->isDelegatingInitializer()) {
            const auto* ctor = dyn_cast<CXXConstructorDecl>(fn);
            const CXXRecordDecl* self_rec = ctor ? ctor->getParent() : nullptr;
            if (self_rec) {
                const TaintState src_state = state;
                if (is_defaulted_default_ctor_expr(expr)) {
                    llvm::SmallVector<const FieldDecl*, 4> prefix;
                    llvm::SmallPtrSet<const CXXRecordDecl*, 8> seen;
                    taint_default_record_fields(self_rec, src_state, state, prefix, seen);
                } else if (expr_is_sensitive(expr, src_state)) {
                    llvm::SmallPtrSet<const CXXRecordDecl*, 8> seen;
                    taint_all_record_fields(self_rec, state, seen);
                }
            }
        }
    }

    void analyze_function(const FunctionDecl* fn) {
        if (!fn || !fn->doesThisDeclarationHaveABody() || fn->isDependentContext()) return;
        if (!in_scope(fn->getLocation())) return;

        CFG::BuildOptions opts;
        opts.AddImplicitDtors = false;
        opts.AddTemporaryDtors = false;
        opts.AddInitializers = true;
        opts.AddEHEdges = true;
        auto graph = CFG::buildCFG(fn, fn->getBody(), &context, opts);
        if (!graph || graph->getNumBlockIDs() > 4096) return;

        TaintState entry_taint;
        for (const auto* param : fn->parameters()) {
            if (is_intrinsically_sensitive_decl(param)) entry_taint.vars.insert(param);
        }
        if (const auto* method = dyn_cast<CXXMethodDecl>(fn)) {
            if (const auto* parent = method->getParent(); parent && parent->isLambda()) {
                if (auto it = lambda_captured_taint.find(parent);
                    it != lambda_captured_taint.end()) {
                    entry_taint.merge_from(it->second);
                }
            }
        }

        // Re-analyze only when a function's merged entry taint strictly grows
        // (e.g. a lambda's by-reference capture becomes tainted before invocation).
        auto [entry_it, fresh_fn] = analyzed_entry_taint.try_emplace(fn, entry_taint);
        if (!fresh_fn) {
            if (!entry_it->second.merge_from(entry_taint)) return;
            entry_taint = entry_it->second;
        }

        std::map<const CFGBlock*, TaintState> incoming;
        incoming.emplace(&graph->getEntry(), entry_taint);
        std::deque<const CFGBlock*> work{&graph->getEntry()};
        unsigned steps = 0;
        const unsigned max_steps = graph->getNumBlockIDs() * 16 + 64;

        while (!work.empty() && steps++ < max_steps) {
            const auto* block = work.front();
            work.pop_front();
            TaintState out = incoming.at(block);
            const bool has_eh_edges =
                !block->getTerminator().isValid() && block->succ_size() > 1 && !block->empty();
            TaintState eh_state = out;
            const size_t n = block->size();
            for (size_t i = 0; i < n; ++i) {
                const bool is_tail = has_eh_edges && i + 1 == n;
                if (is_tail) eh_state = out;
                const auto& elem = (*block)[i];
                if (auto item = elem.getAs<CFGStmt>())
                    transfer_stmt(item->getStmt(), out, false);
                else if (auto cfg_init = elem.getAs<CFGInitializer>())
                    transfer_initializer(*cfg_init, fn, out, false);
                // Preserve both pre-call taint (cleared on normal return) and taint
                // added by side effects such as out-parameter writes before throwing.
                if (is_tail) eh_state.merge_from(out);
            }
            size_t succ_idx = 0;
            for (const auto& edge : block->succs()) {
                const auto* next = edge.getReachableBlock();
                const size_t idx = succ_idx++;
                if (!next) continue;
                const TaintState& propagated = (has_eh_edges && idx > 0) ? eh_state : out;
                auto [it, fresh] = incoming.try_emplace(next, propagated);
                if (fresh) {
                    work.push_back(next);
                } else if (it->second.merge_from(propagated)) {
                    work.push_back(next);
                }
            }
        }

        for (const auto& [block, start] : incoming) {
            TaintState state = start;
            for (const auto& elem : *block) {
                if (auto item = elem.getAs<CFGStmt>())
                    transfer_stmt(item->getStmt(), state, true);
                else if (auto cfg_init = elem.getAs<CFGInitializer>())
                    transfer_initializer(*cfg_init, fn, state, true);
            }
        }
    }

public:
    static constexpr llvm::StringLiteral gate_name = "sensitive";
    UafWarnings warnings;

    SensitiveDataVisitor(ASTContext& context, std::string checkout)
        : context(context), checkout(std::move(checkout)) {}

    bool shouldVisitTemplateInstantiations() const { return true; }

    bool VisitFunctionDecl(const FunctionDecl* fn) {
        // Defer lambda call operators until the enclosing LambdaExpr propagates captures.
        if (const auto* m = dyn_cast<CXXMethodDecl>(fn); m && m->getParent()->isLambda())
            return true;
        analyze_function(fn);
        return true;
    }
};
