// Definite assignment of scalar subobjects in a single function. A path
// names an object and the sequence of fields from that object to a leaf.
class DefiniteInitVisitor : public RecursiveASTVisitor<DefiniteInitVisitor> {
    ASTContext& context;
    std::string checkout;
    llvm::DenseSet<const FunctionDecl*> visited;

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

    struct Path {
        const ValueDecl* root = nullptr;
        llvm::SmallVector<const FieldDecl*, 3> fields;

        bool includes(const Path& leaf) const {
            return root == leaf.root && fields.size() <= leaf.fields.size() &&
                   std::equal(fields.begin(), fields.end(), leaf.fields.begin());
        }

        std::string name() const {
            std::string result = isa<FunctionDecl>(root) ? "this" : root->getNameAsString();
            for (auto* field : fields)
                result += "." + field->getNameAsString();
            return result;
        }
    };

    struct CommonTarget {
        Path path;
        bool seen = false;

        void add(const Path& next) {
            if (!seen) {
                path = next;
                seen = true;
            } else if (path.root != next.root || path.fields != next.fields) {
                path = {};
            }
        }
    };

    static const FieldDecl* aggregate_field(const CXXRecordDecl* record, unsigned index) {
        if (!record || !record->hasDefinition()) return nullptr;
        unsigned field_index = record->getNumBases();
        for (const auto* field : record->getDefinition()->fields()) {
            if (field->isUnnamedBitField()) continue;
            if (field_index++ == index) return field;
        }
        return nullptr;
    }

    struct Analysis {
        Analysis(DefiniteInitVisitor& visitor, const FunctionDecl* fn) : visitor(visitor), fn(fn) {}
        DefiniteInitVisitor& visitor;
        const FunctionDecl* fn;
        struct Leaf {
            Path path;
            bool has_default;
        };
        llvm::SmallVector<Leaf, 16> leaves;
        // Leaves of each object occupy consecutive bits.
        llvm::DenseMap<const ValueDecl*, std::pair<unsigned, unsigned>> slots;
        llvm::DenseSet<const Stmt*> diagnosed;
        llvm::DenseMap<const Expr*, llvm::SmallVector<const FieldDecl*, 4>> branch_reads;
        llvm::SmallPtrSet<const Expr*, 32> pointer_read_arms;
        llvm::DenseMap<const ValueDecl*, std::pair<unsigned, unsigned>>
            conditional_pointer_indices;

        const Expr* normalize_pointer_arm(const Expr* expr) const {
            expr = expr ? expr->IgnoreParenImpCasts() : nullptr;
            if (const auto* cast = dyn_cast_or_null<ExplicitCastExpr>(expr);
                cast && cast->getCastKind() == CK_NoOp)
                return normalize_pointer_arm(cast->getSubExpr());
            return expr;
        }

        const Expr* pointer_base(const Expr* expr) const {
            expr = normalize_pointer_arm(expr);
            while (const auto* comma = dyn_cast_or_null<BinaryOperator>(expr)) {
                if (comma->getOpcode() != BO_Comma) break;
                expr = normalize_pointer_arm(comma->getRHS());
            }
            return expr;
        }

        void mark_pointer_arm(const Expr* expr) {
            const auto* normalized = normalize_pointer_arm(expr);
            if (!normalized) return;
            if (const auto* comma = dyn_cast<BinaryOperator>(normalized);
                comma && comma->getOpcode() == BO_Comma) {
                mark_pointer_arm(comma->getRHS());
                return;
            }
            if (const auto* cond = dyn_cast<ConditionalOperator>(normalized)) {
                mark_pointer_arm(cond->getTrueExpr());
                mark_pointer_arm(cond->getFalseExpr());
                return;
            }
            if (const auto* cond = dyn_cast<BinaryConditionalOperator>(normalized)) {
                mark_pointer_arm(cond->getCommon());
                mark_pointer_arm(cond->getFalseExpr());
                return;
            }
            if (const auto* choose = dyn_cast<ChooseExpr>(normalized);
                choose && !choose->isConditionDependent()) {
                mark_pointer_arm(choose->getChosenSubExpr());
                return;
            }
            pointer_read_arms.insert(normalized);
        }
        struct CopyRead {
            bool move;
            bool assignment;
            llvm::SmallVector<const FieldDecl*, 4> suffix;
        };
        struct AggregateInit {
            Path path;
            unsigned index;
        };
        llvm::DenseMap<const Expr*, CopyRead> copy_branch_reads;
        llvm::DenseMap<const Expr*, AggregateInit> aggregate_inits;
        llvm::DenseMap<const CXXDefaultInitExpr*, Path> default_member_inits;
        llvm::DenseSet<const VarDecl*> unstable;
        unsigned objects = 0;
        static constexpr unsigned object_limit = 16384;

        void report(SourceRange range, const std::string& message) {
            auto& context = visitor.context;
            const auto& sm = context.getSourceManager();
            visitor.warnings.report(context, sm.getExpansionLoc(range.getBegin()), message.c_str(),
                                    sm.getExpansionRange(range));
        }

        void add_leaves(QualType type, Path& path, bool initialized) {
            if (++objects > object_limit) return;
            if (type->isScalarType()) {
                leaves.push_back({path, initialized});
                return;
            }
            const auto* record = type->getAsCXXRecordDecl();
            if (!record || !record->hasDefinition() || record->isUnion() || record->isLambda() ||
                !visitor.in_scope(record->getLocation()))
                return;
            for (const auto* field : record->getDefinition()->fields()) {
                if (objects > object_limit) break;
                if (!field->getIdentifier()) continue;
                path.fields.push_back(field);
                const auto* nested = field->getType()->getAsCXXRecordDecl();
                add_leaves(field->getType(), path,
                           initialized || field->hasInClassInitializer() ||
                               (nested && nested->hasDefinition() &&
                                nested->getDefinition()->hasUserProvidedDefaultConstructor()));
                path.fields.pop_back();
            }
        }

        void track(const ValueDecl* root, QualType type) {
            if (slots.count(root)) return;
            unsigned begin = leaves.size();
            Path path{root, {}};
            add_leaves(type, path, false);
            slots[root] = {begin, leaves.size()};
        }

        Path location(const Expr* e, unsigned depth = 0) const {
            if (!e || depth > 64) return {};
            e = e->IgnoreParenImpCasts();
            if (isa<CXXThisExpr>(e)) return {fn, {}};
            if (const auto* op = dyn_cast<BinaryOperator>(e); op && op->getOpcode() == BO_Comma)
                return location(op->getRHS(), depth + 1);
            if (const auto* cast = dyn_cast<ExplicitCastExpr>(e);
                cast && cast->getCastKind() == CK_NoOp)
                return location(cast->getSubExpr(), depth + 1);
            if (const auto* choose = dyn_cast<ChooseExpr>(e);
                choose && !choose->isConditionDependent())
                return location(choose->getChosenSubExpr(), depth + 1);
            if (const auto* ref = dyn_cast<DeclRefExpr>(e))
                if (const auto* binding = dyn_cast<BindingDecl>(ref->getDecl());
                    binding && binding->getBinding())
                    return location(binding->getBinding(), depth + 1);
            if (const auto* v = variable(e)) {
                if (v->getType()->isReferenceType() && v->hasLocalStorage())
                    return location(v->getInit(), depth + 1);
                return {v, {}};
            }
            if (const auto* field = dyn_cast<MemberExpr>(e)) {
                const auto* f = dyn_cast<FieldDecl>(field->getMemberDecl());
                if (!f) return {};
                auto p = field->isArrow() ? pointee(field->getBase(), depth + 1)
                                          : location(field->getBase(), depth + 1);
                p.fields.push_back(f);
                return p;
            }
            if (const auto* op = dyn_cast<UnaryOperator>(e); op && op->getOpcode() == UO_Deref)
                return pointee(op->getSubExpr(), depth + 1);
            return {};
        }

        Path pointee(const Expr* e, unsigned depth) const {
            if (depth > 64) return {};
            e = e->IgnoreParenImpCasts();
            if (const auto* opaque = dyn_cast<OpaqueValueExpr>(e))
                return pointee(opaque->getSourceExpr(), depth + 1);
            if (isa<CXXThisExpr>(e)) return {fn, {}};
            if (const auto* op = dyn_cast<UnaryOperator>(e); op && op->getOpcode() == UO_AddrOf)
                return location(op->getSubExpr(), depth + 1);
            if (const auto* comma = dyn_cast<BinaryOperator>(e);
                comma && comma->getOpcode() == BO_Comma)
                return pointee(comma->getRHS(), depth + 1);
            if (const auto* v = variable(e);
                v && v->hasLocalStorage() && !unstable.contains(v) && v->hasInit())
                return pointee(v->getInit(), depth + 1);
            return {};
        }

        // Default initialization calls an implicit/defaulted constructor
        // without zeroing its scalar fields. Value initialization may zero them.
        static bool defaults_only(const Expr* init) {
            if (!init) return true;
            const auto* ctor = dyn_cast<CXXConstructExpr>(init->IgnoreParenImpCasts());
            return ctor && ctor->getConstructor()->isDefaultConstructor() &&
                   !ctor->getConstructor()->isUserProvided() && !ctor->requiresZeroInitialization();
        }

        void write(llvm::BitVector& facts, const Path& path, bool defaults = false) const {
            auto [begin, end] = slots.lookup(path.root);
            for (unsigned i = begin; i < end; ++i) {
                if (!path.includes(leaves[i].path)) continue;
                if (defaults && !leaves[i].has_default)
                    facts.reset(i);
                else
                    facts.set(i);
            }
        }

        template <typename Leaf>
        void visit_lvalue_targets(llvm::BitVector& facts, const Expr* expr, Leaf&& leaf) const {
            expr = expr->IgnoreParenImpCasts();
            if (const auto* cast = dyn_cast<ExplicitCastExpr>(expr);
                cast && cast->getCastKind() == CK_NoOp) {
                visit_lvalue_targets(facts, cast->getSubExpr(), leaf);
                return;
            }
            if (const auto* conditional = dyn_cast<ConditionalOperator>(expr)) {
                bool condition;
                if (conditional->getCond()->EvaluateAsBooleanCondition(condition, visitor.context)) {
                    visit_lvalue_targets(facts, condition ? conditional->getTrueExpr()
                                                          : conditional->getFalseExpr(),
                                         leaf);
                } else {
                    auto on_true = facts;
                    auto on_false = facts;
                    visit_lvalue_targets(on_true, conditional->getTrueExpr(), leaf);
                    visit_lvalue_targets(on_false, conditional->getFalseExpr(), leaf);
                    const bool true_terminates =
                        cannot_complete_normally(conditional->getTrueExpr());
                    const bool false_terminates =
                        cannot_complete_normally(conditional->getFalseExpr());
                    if (true_terminates && false_terminates) return;
                    if (true_terminates)
                        facts = std::move(on_false);
                    else if (false_terminates)
                        facts = std::move(on_true);
                    else {
                        on_true &= on_false;
                        facts = std::move(on_true);
                    }
                }
                return;
            }
            if (const auto* conditional = dyn_cast<BinaryConditionalOperator>(expr)) {
                bool condition;
                if (conditional->getCommon()->EvaluateAsBooleanCondition(condition,
                                                                         visitor.context)) {
                    visit_lvalue_targets(facts,
                                         condition ? conditional->getCommon()
                                                   : conditional->getFalseExpr(),
                                         leaf);
                } else {
                    auto on_true = facts;
                    auto on_false = facts;
                    visit_lvalue_targets(on_true, conditional->getCommon(), leaf);
                    visit_lvalue_targets(on_false, conditional->getFalseExpr(), leaf);
                    if (cannot_complete_normally(conditional->getFalseExpr()))
                        facts = std::move(on_true);
                    else {
                        on_true &= on_false;
                        facts = std::move(on_true);
                    }
                }
                return;
            }
            if (const auto* comma = dyn_cast<BinaryOperator>(expr);
                comma && comma->getOpcode() == BO_Comma) {
                if (cannot_complete_normally(comma->getLHS())) return;
                visit_lvalue_targets(facts, comma->getRHS(), leaf);
                return;
            }
            leaf(facts, expr);
        }

        template <typename Leaf>
        void visit_projected_lvalue_targets_impl(
            llvm::BitVector& facts, const Expr* expr,
            llvm::ArrayRef<const FieldDecl*> suffix, Leaf& leaf) const {
            expr = expr->IgnoreParenImpCasts();
            if (const auto* cast = dyn_cast<ExplicitCastExpr>(expr);
                cast && cast->getCastKind() == CK_NoOp) {
                visit_projected_lvalue_targets_impl(facts, cast->getSubExpr(), suffix, leaf);
                return;
            }
            if (const auto* comma = dyn_cast<BinaryOperator>(expr);
                comma && comma->getOpcode() == BO_Comma) {
                if (cannot_complete_normally(comma->getLHS())) return;
                visit_projected_lvalue_targets_impl(facts, comma->getRHS(), suffix, leaf);
                return;
            }
            if (const auto* choose = dyn_cast<ChooseExpr>(expr);
                choose && !choose->isConditionDependent()) {
                visit_projected_lvalue_targets_impl(facts, choose->getChosenSubExpr(), suffix,
                                                    leaf);
                return;
            }
            if (const auto* unary = dyn_cast<UnaryOperator>(expr);
                unary && unary->getOpcode() == UO_Deref) {
                visit_lvalue_targets(
                    facts, unary->getSubExpr(), [&](llvm::BitVector& state, const Expr* arm) {
                        auto path = pointee(arm, 0);
                        path.fields.append(suffix.begin(), suffix.end());
                        leaf(state, path, expr);
                    });
                return;
            }
            if (const auto* conditional = dyn_cast<ConditionalOperator>(expr)) {
                bool condition;
                if (conditional->getCond()->EvaluateAsBooleanCondition(condition, visitor.context)) {
                    visit_projected_lvalue_targets_impl(
                        facts, condition ? conditional->getTrueExpr() : conditional->getFalseExpr(),
                        suffix, leaf);
                } else {
                    auto on_true = facts;
                    auto on_false = facts;
                    visit_projected_lvalue_targets_impl(on_true, conditional->getTrueExpr(), suffix,
                                                        leaf);
                    visit_projected_lvalue_targets_impl(on_false, conditional->getFalseExpr(), suffix,
                                                        leaf);
                    const bool true_terminates =
                        cannot_complete_normally(conditional->getTrueExpr());
                    const bool false_terminates =
                        cannot_complete_normally(conditional->getFalseExpr());
                    if (true_terminates && false_terminates) return;
                    if (true_terminates)
                        facts = std::move(on_false);
                    else if (false_terminates)
                        facts = std::move(on_true);
                    else {
                        on_true &= on_false;
                        facts = std::move(on_true);
                    }
                }
                return;
            }
            if (const auto* conditional = dyn_cast<BinaryConditionalOperator>(expr)) {
                bool condition;
                if (conditional->getCommon()->EvaluateAsBooleanCondition(condition,
                                                                         visitor.context)) {
                    visit_projected_lvalue_targets_impl(
                        facts, condition ? conditional->getCommon()
                                         : conditional->getFalseExpr(), suffix, leaf);
                } else {
                    auto on_true = facts;
                    auto on_false = facts;
                    visit_projected_lvalue_targets_impl(on_true, conditional->getCommon(), suffix,
                                                        leaf);
                    visit_projected_lvalue_targets_impl(on_false, conditional->getFalseExpr(), suffix,
                                                        leaf);
                    if (cannot_complete_normally(conditional->getFalseExpr()))
                        facts = std::move(on_true);
                    else {
                        on_true &= on_false;
                        facts = std::move(on_true);
                    }
                }
                return;
            }
            if (const auto* member = dyn_cast<MemberExpr>(expr); member && !member->isArrow()) {
                if (const auto* field = dyn_cast<FieldDecl>(member->getMemberDecl())) {
                    llvm::SmallVector<const FieldDecl*, 4> next(suffix.begin(), suffix.end());
                    next.insert(next.begin(), field);
                    visit_projected_lvalue_targets_impl(facts, member->getBase(), next, leaf);
                    return;
                }
            }
            if (const auto* member = dyn_cast<MemberExpr>(expr); member && member->isArrow()) {
                if (const auto* field = dyn_cast<FieldDecl>(member->getMemberDecl())) {
                    llvm::SmallVector<const FieldDecl*, 4> next(suffix.begin(), suffix.end());
                    next.insert(next.begin(), field);
                    visit_lvalue_targets(
                        facts, member->getBase(), [&](llvm::BitVector& state, const Expr* arm) {
                            auto path = pointee(arm, 0);
                            path.fields.append(next.begin(), next.end());
                            leaf(state, path, expr);
                        });
                    return;
                }
            }
            auto path = location(expr);
            path.fields.append(suffix.begin(), suffix.end());
            leaf(facts, path, expr);
        }

        template <typename Leaf>
        void visit_projected_lvalue_targets(llvm::BitVector& facts, const Expr* expr,
                                            Leaf&& leaf) const {
            auto callback = std::forward<Leaf>(leaf);
            visit_projected_lvalue_targets_impl(facts, expr, {}, callback);
        }

        void write_lvalue(llvm::BitVector& facts, const Expr* expr) {
            CommonTarget common;
            if (visit_addressed_read(
                    facts, expr,
                    [&](const ValueDecl* pointer, const Path& path, const Path& relative,
                        const Expr*) {
                        const auto pointer_fact = conditional_pointer_indices.find(pointer);
                        if (pointer_fact != conditional_pointer_indices.end())
                            for (unsigned i = pointer_fact->second.first;
                                 i < pointer_fact->second.second; ++i)
                                if (relative.fields.empty() || relative.includes(leaves[i].path))
                                    facts.set(i);
                        common.add(path);
                    })) {
                if (common.path.root) write(facts, common.path);
                return;
            }
            visit_projected_lvalue_targets(
                facts, expr,
                [&](llvm::BitVector& state, const Path& path, const Expr*) { write(state, path); });
        }

        void read_path(const llvm::BitVector& facts, Path path, const Expr* expr, bool diagnose) {
            if (!diagnose) return;
            auto [begin, end] = slots.lookup(path.root);
            for (unsigned i = begin; i < end; ++i) {
                const auto& leaf = leaves[i].path;
                if (facts.test(i) || !path.includes(leaf)) continue;
                if (diagnosed.insert(expr).second)
                    report(expr->getSourceRange(),
                           "read before definite initialization of '" + leaf.name() + "'");
                break;
            }
        }

        template <typename Callback>
        bool visit_addressed_read(const llvm::BitVector& facts, const Expr* expr,
                                  Callback&& callback) const {
            const auto* value = expr ? expr->IgnoreParenImpCasts() : nullptr;
            const Expr* pointer = nullptr;
            llvm::SmallVector<const FieldDecl*, 4> suffix;
            if (const auto* dereference = dyn_cast_or_null<UnaryOperator>(value);
                dereference && dereference->getOpcode() == UO_Deref) {
                pointer = dereference->getSubExpr()->IgnoreParenImpCasts();
            } else if (const auto* member = dyn_cast_or_null<MemberExpr>(value)) {
                const Expr* base = member;
                while (const auto* projected = dyn_cast<MemberExpr>(base)) {
                    const auto* field = dyn_cast<FieldDecl>(projected->getMemberDecl());
                    if (!field) break;
                    suffix.insert(suffix.begin(), field);
                    base = projected->getBase()->IgnoreParenImpCasts();
                    if (projected->isArrow()) {
                        pointer = base;
                        break;
                    }
                }
                if (!pointer) {
                    if (const auto* dereference = dyn_cast<UnaryOperator>(base);
                        dereference && dereference->getOpcode() == UO_Deref)
                        pointer = dereference->getSubExpr()->IgnoreParenImpCasts();
                }
            }
            if (!pointer) return false;
            const auto* pointer_var = variable(pointer);
            if (!pointer_var || !pointer_var->hasLocalStorage() ||
                unstable.contains(pointer_var) || !pointer_var->hasInit() ||
                conditional_pointer_indices.find(pointer_var) == conditional_pointer_indices.end())
                return false;
            const auto* address =
                dyn_cast<UnaryOperator>(pointer_var->getInit()->IgnoreParenImpCasts());
            if (!address || address->getOpcode() != UO_AddrOf) return false;
            const auto* addressed = address->getSubExpr()->IgnoreParenImpCasts();
            if (!isa<ConditionalOperator>(addressed) &&
                !isa<BinaryConditionalOperator>(addressed))
                return false;
            auto target_facts = facts;
            auto visit_target = [&](llvm::BitVector&, const Path& path, const Expr* target) {
                Path relative{pointer_var, {}};
                relative.fields.append(suffix.begin(), suffix.end());
                callback(pointer_var, path, relative, target);
            };
            visit_projected_lvalue_targets_impl(target_facts, addressed, suffix, visit_target);
            return true;
        }

        void read(const llvm::BitVector& facts, const Expr* expr, bool diagnose) {
            if (visit_addressed_read(
                    facts, expr,
                    [&](const ValueDecl* pointer, const Path& path, const Path& relative,
                        const Expr*) {
                        const auto range = conditional_pointer_indices.lookup(pointer);
                        bool initialized = true;
                        bool matched = false;
                        for (unsigned i = range.first; i < range.second; ++i)
                            if (relative.fields.empty() || relative.includes(leaves[i].path)) {
                                matched = true;
                                if (!facts.test(i)) initialized = false;
                            }
                        if (matched && !initialized) read_path(facts, path, expr, diagnose);
                    }))
                return;
            read_path(facts, location(expr), expr, diagnose);
        }

        static bool has_user_special(QualType type, bool move, bool assignment) {
            const auto* record = type->getAsCXXRecordDecl();
            if (!record || !record->hasDefinition()) return false;
            if (assignment) {
                bool has_move = false;
                for (const auto* method : record->methods())
                    if (method->isMoveAssignmentOperator()) {
                        has_move = true;
                        if (move && method->isUserProvided()) return true;
                    } else if (!move && method->isCopyAssignmentOperator() &&
                               method->isUserProvided())
                        return true;
                if (move && has_move) return false;
                if (move)
                    for (const auto* method : record->methods())
                        if (method->isCopyAssignmentOperator() && method->isUserProvided())
                            return true;
            } else {
                bool has_move = false;
                for (const auto* ctor : record->ctors())
                    if (ctor->isMoveConstructor()) {
                        has_move = true;
                        if (move && ctor->isUserProvided()) return true;
                    } else if (!move && ctor->isCopyConstructor() && ctor->isUserProvided())
                        return true;
                if (move && has_move) return false;
                if (move)
                    for (const auto* ctor : record->ctors())
                        if (ctor->isCopyConstructor() && ctor->isUserProvided()) return true;
            }
            return false;
        }

        bool delegated(const Path& path, const Path& leaf, QualType type, bool move,
                       bool assignment) const {
            bool first = true;
            for (unsigned i = path.fields.size(); i < leaf.fields.size(); ++i) {
                if (!first && has_user_special(type, move, assignment)) return true;
                first = false;
                type = leaf.fields[i]->getType().getNonReferenceType();
            }
            return false;
        }

        void read_defaulted_copy_path(const llvm::BitVector& facts, const Path& path,
                                      const Expr* expr, QualType type, bool diagnose, bool move,
                                      bool assignment) {
            if (!diagnose || !path.root) return;
            auto [begin, end] = slots.lookup(path.root);
            for (unsigned i = begin; i < end; ++i) {
                const auto& leaf = leaves[i].path;
                if (facts.test(i) || !path.includes(leaf)) continue;
                if (delegated(path, leaf, type, move, assignment))
                    continue;
                if (diagnosed.insert(expr).second)
                    report(expr->getSourceRange(),
                           "read before definite initialization of '" + leaf.name() + "'");
                break;
            }
        }

        void read_defaulted_copy(const llvm::BitVector& facts, const Expr* expr, bool diagnose,
                                 bool move, bool assignment) {
            if (!diagnose) return;
            if (visit_addressed_read(
                    facts, expr,
                    [&](const ValueDecl* pointer, const Path& path, const Path& relative,
                        const Expr*) {
                        const auto range = conditional_pointer_indices.lookup(pointer);
                        bool initialized = true;
                        bool matched = false;
                        for (unsigned i = range.first; i < range.second; ++i)
                            if (relative.fields.empty() || relative.includes(leaves[i].path)) {
                                matched = true;
                                if (!facts.test(i)) initialized = false;
                            }
                        if (matched && !initialized)
                            read_defaulted_copy_path(facts, path, expr,
                                                     expr->getType().getNonReferenceType(), diagnose,
                                                     move, assignment);
                    }))
                return;
            const auto path = location(expr);
            read_defaulted_copy_path(facts, path, expr, expr->getType().getNonReferenceType(),
                                     diagnose, move, assignment);
        }

        void write_defaulted_assignment_path(llvm::BitVector& facts, const Path& path, bool move,
                                             QualType type) const {
            auto [begin, end] = slots.lookup(path.root);
            for (unsigned i = begin; i < end; ++i) {
                const auto& leaf = leaves[i].path;
                if (!path.includes(leaf)) continue;
                if (!delegated(path, leaf, type, move, true))
                    facts.set(i);
            }
        }

        void write_defaulted_assignment(llvm::BitVector& facts, const Expr* expr, bool move) const {
            CommonTarget common;
            if (visit_addressed_read(
                    facts, expr,
                    [&](const ValueDecl* pointer, const Path& path, const Path& relative,
                        const Expr*) {
                        const auto range = conditional_pointer_indices.lookup(pointer);
                        const auto type = expr->getType().getNonReferenceType();
                        for (unsigned i = range.first; i < range.second; ++i)
                            if ((relative.fields.empty() || relative.includes(leaves[i].path)) &&
                                !delegated(relative, leaves[i].path, type, move, true))
                                facts.set(i);
                        common.add(path);
                    })) {
                if (common.path.root)
                    write_defaulted_assignment_path(
                        facts, common.path, move, expr->getType().getNonReferenceType());
                return;
            }
            visit_projected_lvalue_targets(
                facts, expr,
                [&](llvm::BitVector& state, const Path& path, const Expr*) {
                    if (path.root)
                        write_defaulted_assignment_path(state, path, move,
                                                        expr->getType().getNonReferenceType());
                });
        }

        void write_aggregate_prefix(llvm::BitVector& facts, const Expr* expr) const {
            const auto it = aggregate_inits.find(expr);
            if (it == aggregate_inits.end()) return;
            Path prefix{it->second.path.root, {}};
            for (unsigned level = 0; level < it->second.path.fields.size(); ++level) {
                if (level == 0 && prefix.root == fn) {
                    prefix.fields.push_back(it->second.path.fields.front());
                    continue;
                }
                QualType type = prefix.fields.empty()
                                    ? prefix.root->getType()
                                    : prefix.fields.back()->getType();
                const auto* outer = type->getAsCXXRecordDecl();
                if (!outer || !outer->hasDefinition() || !outer->isAggregate()) break;
                const auto* target = it->second.path.fields[level];
                for (const auto* field : outer->getDefinition()->fields()) {
                    if (field->isUnnamedBitField()) continue;
                    if (field == target) break;
                    if (field->getIdentifier()) {
                        auto path = prefix;
                        path.fields.push_back(field);
                        write(facts, path, false);
                    }
                }
                prefix.fields.push_back(target);
            }
            QualType type = it->second.path.fields.empty()
                                ? it->second.path.root->getType()
                                : it->second.path.fields.back()->getType();
            const auto* record = type->getAsCXXRecordDecl();
            if (!record || !record->hasDefinition() || !record->isAggregate()) return;
            unsigned index = record->getNumBases();
            for (const auto* field : record->getDefinition()->fields()) {
                if (field->isUnnamedBitField()) continue;
                if (index >= it->second.index) break;
                if (field->getIdentifier()) {
                    auto path = it->second.path;
                    path.fields.push_back(field);
                    write(facts, path, false);
                }
                ++index;
            }
        }

        void write_default_member_prefix(llvm::BitVector& facts,
                                         const CXXDefaultInitExpr* expr) const {
            const auto it = default_member_inits.find(expr);
            if (it == default_member_inits.end()) return;
            QualType type = it->second.fields.empty()
                                ? it->second.root->getType()
                                : it->second.fields.back()->getType();
            const auto* record = type->getAsCXXRecordDecl();
            if (!record || !record->hasDefinition() || !record->isAggregate()) return;
            for (const auto* field : record->getDefinition()->fields()) {
                if (field->isUnnamedBitField()) continue;
                if (field == expr->getField()) break;
                if (field->getIdentifier()) {
                    auto path = it->second;
                    path.fields.push_back(field);
                    write(facts, path, false);
                }
            }
        }

        enum class InitExecution { Never, Maybe, Always };

        InitExecution init_execution(const CXXNewExpr* allocation, const Expr* init) const {
            if (!init) return InitExecution::Never;
            if (const auto* list = dyn_cast<InitListExpr>(init))
                if (list->getNumInits()) return InitExecution::Always;
            if (const auto* list = dyn_cast<CXXParenListInitExpr>(init))
                if (!list->getUserSpecifiedInitExprs().empty()) return InitExecution::Always;
            const auto size = allocation->getArraySize();
            if (!size) return InitExecution::Always;
            Expr::EvalResult result;
            if (!(*size)->EvaluateAsRValue(result, visitor.context) || !result.Val.isInt())
                return InitExecution::Maybe;
            return result.Val.getInt().isZero() ? InitExecution::Never : InitExecution::Always;
        }

        bool gnu_condition(const BinaryConditionalOperator* conditional, bool& result) const {
            if (conditional->getCond()->EvaluateAsBooleanCondition(result, visitor.context))
                return true;
            if (conditional->getCommon()->getType()->isScalarType() &&
                conditional->getCommon()->EvaluateAsBooleanCondition(result, visitor.context))
                return true;
            const auto* call = dyn_cast<CXXMemberCallExpr>(
                conditional->getCond()->IgnoreParenImpCasts());
            const auto* conversion =
                call ? dyn_cast_or_null<CXXConversionDecl>(call->getDirectCallee()) : nullptr;
            if (!conversion || conversion->getNumParams() != 0 || conversion->isVirtual() ||
                !conversion->isConstexpr() || !conversion->getReturnType()->isBooleanType())
                return false;
            const auto* compound = dyn_cast_or_null<CompoundStmt>(conversion->getBody());
            if (!compound || compound->size() != 1) return false;
            const auto* ret = dyn_cast<ReturnStmt>(*compound->body_begin());
            const auto* literal = ret ? dyn_cast_or_null<CXXBoolLiteralExpr>(
                                               ret->getRetValue()->IgnoreParenImpCasts())
                                      : nullptr;
            if (!literal) return false;
            result = literal->getValue();
            return true;
        }

        bool cannot_complete_normally(const Expr* expr) const {
            expr = expr ? expr->IgnoreParenImpCasts() : nullptr;
            if (!expr) return false;
            if (const auto* cast = dyn_cast<ExplicitCastExpr>(expr))
                return cannot_complete_normally(cast->getSubExpr());
            if (const auto* cleanup = dyn_cast<ExprWithCleanups>(expr))
                return cannot_complete_normally(cleanup->getSubExpr());
            if (isa<CXXThrowExpr>(expr)) return true;
            if (const auto* default_init = dyn_cast<CXXDefaultInitExpr>(expr))
                return cannot_complete_normally(default_init->getExpr());
            if (const auto* default_arg = dyn_cast<CXXDefaultArgExpr>(expr))
                return cannot_complete_normally(default_arg->getExpr());
            if (const auto* temporary = dyn_cast<CXXBindTemporaryExpr>(expr))
                return cannot_complete_normally(temporary->getSubExpr());
            if (const auto* typeid_expr = dyn_cast<CXXTypeidExpr>(expr);
                typeid_expr && !typeid_expr->isTypeOperand() &&
                typeid_expr->isPotentiallyEvaluated()) {
                const auto* dereference =
                    dyn_cast<UnaryOperator>(typeid_expr->getExprOperand()->IgnoreParenImpCasts());
                if (cannot_complete_normally(typeid_expr->getExprOperand())) return true;
                if (!dereference || dereference->getOpcode() != UO_Deref) return false;
                const auto* pointer = dereference->getSubExpr()->IgnoreParenImpCasts();
                while (const auto* cast = dyn_cast<CastExpr>(pointer))
                    pointer = cast->getSubExpr()->IgnoreParenImpCasts();
                return known_null_pointer(pointer);
            }
            if (const auto* unary = dyn_cast<UnaryOperator>(expr))
                return cannot_complete_normally(unary->getSubExpr());
            if (const auto* member = dyn_cast<MemberExpr>(expr))
                return cannot_complete_normally(member->getBase());
            if (const auto* deletion = dyn_cast<CXXDeleteExpr>(expr))
                return cannot_complete_normally(deletion->getArgument()) ||
                       mandatory_noreturn_delete(deletion);
            if (const auto* subscript = dyn_cast<ArraySubscriptExpr>(expr)) {
                if (cannot_complete_normally(subscript->getLHS())) return true;
                return cannot_complete_normally(subscript->getRHS());
            }
            if (const auto* allocation = dyn_cast<CXXNewExpr>(expr)) {
                for (const auto* arg : allocation->placement_arguments())
                    if (cannot_complete_normally(arg)) return true;
                if (const auto size = allocation->getArraySize())
                    if (cannot_complete_normally(*size)) return true;
                if (const auto* alloc = allocation->getOperatorNew(); alloc && alloc->isNoReturn())
                    return true;
                const auto* init = allocation->getInitializer();
                return init && !allocation->shouldNullCheckAllocation() &&
                       init_execution(allocation, init) == InitExecution::Always &&
                       cannot_complete_normally(init);
            }
            if (const auto* ctor = dyn_cast<CXXConstructExpr>(expr)) {
                if (ctor->getConstructor()->isNoReturn()) return true;
                for (const auto* arg : ctor->arguments())
                    if (cannot_complete_normally(arg)) return true;
            }
            if (isa<InitListExpr>(expr) || isa<CXXParenListInitExpr>(expr)) {
                for (const auto* child : expr->children())
                    if (const auto* child_expr = dyn_cast_or_null<Expr>(child);
                        child_expr && cannot_complete_normally(child_expr))
                        return true;
                return false;
            }
            if (const auto* call = dyn_cast<CallExpr>(expr)) {
                if (!call->isUnevaluatedBuiltinCall(visitor.context)) {
                    if (cannot_complete_normally(call->getCallee())) return true;
                    for (const auto* arg : call->arguments())
                        if (cannot_complete_normally(arg)) return true;
                }
                if (const auto* callee = call->getDirectCallee()) return callee->isNoReturn();
            }
            if (const auto* choose = dyn_cast<ChooseExpr>(expr);
                choose && !choose->isConditionDependent())
                return cannot_complete_normally(choose->getChosenSubExpr());
            if (const auto* comma = dyn_cast<BinaryOperator>(expr);
                comma && comma->getOpcode() == BO_Comma)
                return cannot_complete_normally(comma->getLHS()) ||
                       cannot_complete_normally(comma->getRHS());
            if (const auto* binary = dyn_cast<BinaryOperator>(expr)) {
                if (binary->isAssignmentOp())
                    return cannot_complete_normally(binary->getLHS()) ||
                           cannot_complete_normally(binary->getRHS());
                if (binary->getOpcode() == BO_LAnd || binary->getOpcode() == BO_LOr) {
                    if (cannot_complete_normally(binary->getLHS())) return true;
                    bool lhs;
                    if (binary->getLHS()->EvaluateAsBooleanCondition(lhs, visitor.context) &&
                        ((binary->getOpcode() == BO_LAnd && !lhs) ||
                         (binary->getOpcode() == BO_LOr && lhs)))
                        return false;
                    if (!binary->getLHS()->EvaluateAsBooleanCondition(lhs, visitor.context))
                        return false;
                    return cannot_complete_normally(binary->getRHS());
                }
                return cannot_complete_normally(binary->getLHS()) ||
                       cannot_complete_normally(binary->getRHS());
            }
            if (const auto* conditional = dyn_cast<ConditionalOperator>(expr)) {
                if (cannot_complete_normally(conditional->getCond())) return true;
                bool condition;
                if (conditional->getCond()->EvaluateAsBooleanCondition(condition,
                                                                       visitor.context))
                    return cannot_complete_normally(condition ? conditional->getTrueExpr()
                                                              : conditional->getFalseExpr());
                return cannot_complete_normally(conditional->getTrueExpr()) &&
                       cannot_complete_normally(conditional->getFalseExpr());
            }
            if (const auto* conditional = dyn_cast<BinaryConditionalOperator>(expr)) {
                if (cannot_complete_normally(conditional->getCommon())) return true;
                if (cannot_complete_normally(conditional->getCond())) return true;
                bool condition;
                if (gnu_condition(conditional, condition))
                    return condition ? false
                                     : cannot_complete_normally(conditional->getFalseExpr());
            }
            return false;
        }

        bool flows_to_initializer(const Expr* value, const Expr* root) const {
            if (value == root) return true;
            const auto parents = visitor.context.getParents(*value);
            if (parents.size() != 1) return false;
            const auto* parent = parents[0].get<Expr>();
            if (!parent) return false;
            if (isa<ExprWithCleanups>(parent) || isa<ParenExpr>(parent) ||
                isa<ImplicitCastExpr>(parent) || isa<ExplicitCastExpr>(parent) ||
                isa<CXXBindTemporaryExpr>(parent))
                return flows_to_initializer(parent, root);
            if (const auto* comma = dyn_cast<BinaryOperator>(parent);
                comma && comma->getOpcode() == BO_Comma && comma->getRHS() == value)
                return flows_to_initializer(parent, root);
            if (const auto* conditional = dyn_cast<ConditionalOperator>(parent);
                conditional && (conditional->getTrueExpr() == value ||
                                conditional->getFalseExpr() == value))
                return flows_to_initializer(parent, root);
            if (const auto* choose = dyn_cast<ChooseExpr>(parent);
                choose && !choose->isConditionDependent() && choose->getChosenSubExpr() == value)
                return flows_to_initializer(parent, root);
            return false;
        }

        void read_default_member(
            llvm::BitVector& facts, const CXXDefaultInitExpr* expr, bool diagnose,
            const Path* context = nullptr,
            llvm::function_ref<void(const llvm::BitVector&)> on_throw = {},
            bool* stops = nullptr) {
            const auto it = default_member_inits.find(expr);
            const Path base = context ? *context
                                      : (it == default_member_inits.end() ? Path{} : it->second);
            Path expression_base = base;
            Path destination_base = base;
            const Expr* destination_root = expr->getExpr();
            struct Cleanup {
                bool may_throw = false;
                bool stops = false;
                llvm::BitVector normal;
                llvm::BitVector exceptional;
                bool nested_stop = false;
            };
            Cleanup pending_temporary_cleanup;
            // Cleanup occurs after the remaining operands. Keep outcome-specific
            // facts separate until then so earlier reads still see both arms.
            auto merge_cleanup = [](const Cleanup& a, const Cleanup& b,
                                    const llvm::BitVector& left, const llvm::BitVector& right) {
                auto combine = [&](bool x, bool y, const llvm::BitVector& u,
                                   const llvm::BitVector& v) -> llvm::BitVector {
                    if ((!x && !y) || (x && y && u.empty() && v.empty())) return {};
                    auto result = x ? left : right;
                    if (x && !u.empty()) result |= u;
                    if (!x && !v.empty()) result |= v;
                    if (x && y) {
                        auto other = right;
                        if (!v.empty()) other |= v;
                        result &= other;
                    }
                    return result;
                };
                return Cleanup{a.may_throw || b.may_throw, a.stops && b.stops,
                               combine(!a.stops, !b.stops, a.normal, b.normal),
                               combine(a.may_throw, b.may_throw, a.exceptional, b.exceptional),
                               a.nested_stop && b.nested_stop};
            };
            auto contextualize = [&](const Expr* value,
                                     llvm::ArrayRef<const FieldDecl*> suffix = {}) {
                auto path = location(value);
                if (path.root != fn || (path.fields.empty() && suffix.empty())) return Path{};
                auto aggregate = expression_base;
                aggregate.fields.append(path.fields.begin(), path.fields.end());
                aggregate.fields.append(suffix.begin(), suffix.end());
                return aggregate;
            };
            auto eval = [&](const Expr* current, llvm::BitVector& state, bool need_value,
                            auto&& self) -> void {
                if (pending_temporary_cleanup.nested_stop) return;
                if (const auto* default_init = dyn_cast<CXXDefaultInitExpr>(current)) {
                    const Path untracked{};
                    bool nested_stops = false;
                    read_default_member(
                        state, default_init, diagnose, &untracked, on_throw, &nested_stops);
                    if (nested_stops) {
                        pending_temporary_cleanup = {false, true, {}, {}, true};
                    }
                    return;
                }
                if (const auto* cleanups = dyn_cast<ExprWithCleanups>(current)) {
                    self(cleanups->getSubExpr(), state, need_value, self);
                    return;
                }
                if (const auto* materialized = dyn_cast<MaterializeTemporaryExpr>(current)) {
                    self(materialized->getSubExpr(), state, need_value, self);
                    return;
                }
                if (const auto* temporary = dyn_cast<CXXBindTemporaryExpr>(current)) {
                    self(temporary->getSubExpr(), state, need_value, self);
                    if (pending_temporary_cleanup.nested_stop) return;
                    const auto* destructor = temporary->getTemporary()->getDestructor();
                    if (destructor && !flows_to_initializer(temporary, destination_root)) {
                        if (destructor->isNoReturn())
                            pending_temporary_cleanup = {false, true, {}, {}, false};
                        if (on_throw) {
                            const auto spec = destructor->getExceptionSpecType();
                            if (spec != EST_BasicNoexcept && spec != EST_NoexceptTrue &&
                                spec != EST_DynamicNone) {
                                pending_temporary_cleanup.may_throw = true;
                                pending_temporary_cleanup.exceptional.clear();
                            }
                        }
                    }
                    return;
                }
                if (const auto* paren = dyn_cast<ParenExpr>(current)) {
                    self(paren->getSubExpr(), state, need_value, self);
                    return;
                }
                auto eval_pointer = [&](const Expr* pointer, llvm::BitVector& target_facts,
                                        llvm::ArrayRef<const FieldDecl*> suffix, auto&& leaf,
                                        auto&& recurse) -> void {
                    pointer = pointer->IgnoreParenImpCasts();
                    auto emit = [&](llvm::BitVector& facts, const Expr* resolved) {
                        auto path = pointee(resolved, 0);
                        if (path.root != fn) {
                            leaf(facts, Path{}, resolved);
                            return;
                        }
                        auto aggregate = expression_base;
                        aggregate.fields.append(path.fields.begin(), path.fields.end());
                        aggregate.fields.append(suffix.begin(), suffix.end());
                        leaf(facts, aggregate, resolved);
                    };
                    if (const auto* cast = dyn_cast<ExplicitCastExpr>(pointer);
                        cast && cast->getCastKind() == CK_NoOp) {
                        recurse(cast->getSubExpr(), target_facts, suffix, leaf, recurse);
                        return;
                    }
                    if (const auto* comma = dyn_cast<BinaryOperator>(pointer);
                        comma && comma->getOpcode() == BO_Comma) {
                        self(comma->getLHS(), target_facts, false, self);
                        if (cannot_complete_normally(comma->getLHS())) return;
                        recurse(comma->getRHS(), target_facts, suffix, leaf, recurse);
                        return;
                    }
                    if (const auto* choose = dyn_cast<ChooseExpr>(pointer);
                        choose && !choose->isConditionDependent()) {
                        recurse(choose->getChosenSubExpr(), target_facts, suffix, leaf, recurse);
                        return;
                    }
                    if (const auto* conditional = dyn_cast<ConditionalOperator>(pointer)) {
                        const auto pending_before = pending_temporary_cleanup;
                        self(conditional->getCond(), target_facts, true, self);
                        if (cannot_complete_normally(conditional->getCond())) return;
                        const auto pending_condition = pending_temporary_cleanup;
                        bool condition;
                        if (conditional->getCond()->EvaluateAsBooleanCondition(condition,
                                                                              visitor.context)) {
                            pending_temporary_cleanup = pending_condition;
                            recurse(condition ? conditional->getTrueExpr()
                                              : conditional->getFalseExpr(),
                                     target_facts, suffix, leaf, recurse);
                        } else {
                            auto on_true = target_facts;
                            auto on_false = target_facts;
                            pending_temporary_cleanup = pending_condition;
                            recurse(conditional->getTrueExpr(), on_true, suffix, leaf, recurse);
                            const auto pending_true = pending_temporary_cleanup;
                            pending_temporary_cleanup = pending_condition;
                            recurse(conditional->getFalseExpr(), on_false, suffix, leaf, recurse);
                            const auto pending_false = pending_temporary_cleanup;
                            const bool true_terminates =
                                cannot_complete_normally(conditional->getTrueExpr());
                            const bool false_terminates =
                                cannot_complete_normally(conditional->getFalseExpr());
                            if (true_terminates && false_terminates) {
                                target_facts.reset();
                                pending_temporary_cleanup = pending_before;
                            } else if (true_terminates) {
                                target_facts = std::move(on_false);
                                pending_temporary_cleanup = pending_false;
                            } else if (false_terminates) {
                                target_facts = std::move(on_true);
                                pending_temporary_cleanup = pending_true;
                            } else {
                                pending_temporary_cleanup = merge_cleanup(
                                    pending_true, pending_false, on_true, on_false);
                                on_true &= on_false;
                                target_facts = std::move(on_true);
                            }
                        }
                        return;
                    }
                    if (const auto* conditional = dyn_cast<BinaryConditionalOperator>(pointer)) {
                        self(conditional->getCommon(), target_facts, true, self);
                        if (cannot_complete_normally(conditional->getCommon())) return;
                        const auto pending_common = pending_temporary_cleanup;
                        bool condition;
                        if (conditional->getCommon()->EvaluateAsBooleanCondition(condition,
                                                                                 visitor.context)) {
                            if (!condition) {
                                pending_temporary_cleanup = pending_common;
                                recurse(conditional->getFalseExpr(), target_facts, suffix, leaf,
                                        recurse);
                            } else
                                emit(target_facts, conditional->getCommon());
                        } else {
                            auto on_true = target_facts;
                            auto on_false = target_facts;
                            pending_temporary_cleanup = pending_common;
                            emit(on_true, conditional->getCommon());
                            const auto pending_true = pending_temporary_cleanup;
                            pending_temporary_cleanup = pending_common;
                            recurse(conditional->getFalseExpr(), on_false, suffix, leaf, recurse);
                            const auto pending_false = pending_temporary_cleanup;
                            if (cannot_complete_normally(conditional->getFalseExpr())) {
                                target_facts = std::move(on_true);
                                pending_temporary_cleanup = pending_true;
                            } else {
                                pending_temporary_cleanup = merge_cleanup(
                                    pending_true, pending_false, on_true, on_false);
                                on_true &= on_false;
                                target_facts = std::move(on_true);
                            }
                        }
                        return;
                    }
                    self(pointer, target_facts, true, self);
                    if (!cannot_complete_normally(pointer)) emit(target_facts, pointer);
                };
                auto eval_lvalue_target = [&](const Expr* target, llvm::BitVector& facts,
                                              bool read_before_write,
                                              llvm::ArrayRef<const FieldDecl*> suffix,
                                              auto&& leaf,
                                              auto&& recurse) -> void {
                    target = target->IgnoreParenImpCasts();
                    if (const auto* cast = dyn_cast<ExplicitCastExpr>(target);
                        cast && cast->getCastKind() == CK_NoOp) {
                        recurse(cast->getSubExpr(), facts, read_before_write, suffix, leaf, recurse);
                        return;
                    }
                    if (const auto* conditional = dyn_cast<ConditionalOperator>(target)) {
                        const auto pending_before = pending_temporary_cleanup;
                        self(conditional->getCond(), facts, true, self);
                        if (cannot_complete_normally(conditional->getCond())) return;
                        const auto pending_condition = pending_temporary_cleanup;
                        bool condition;
                        if (conditional->getCond()->EvaluateAsBooleanCondition(condition,
                                                                              visitor.context)) {
                            pending_temporary_cleanup = pending_condition;
                            recurse(condition ? conditional->getTrueExpr()
                                              : conditional->getFalseExpr(), facts,
                                     read_before_write, suffix, leaf, recurse);
                        } else {
                            auto on_true = facts;
                            auto on_false = facts;
                            pending_temporary_cleanup = pending_condition;
                            recurse(conditional->getTrueExpr(), on_true, read_before_write, suffix,
                                    leaf, recurse);
                            const auto pending_true = pending_temporary_cleanup;
                            pending_temporary_cleanup = pending_condition;
                            recurse(conditional->getFalseExpr(), on_false, read_before_write,
                                    suffix, leaf, recurse);
                            const auto pending_false = pending_temporary_cleanup;
                            const bool true_terminates =
                                cannot_complete_normally(conditional->getTrueExpr());
                            const bool false_terminates =
                                cannot_complete_normally(conditional->getFalseExpr());
                            if (true_terminates && false_terminates) {
                                pending_temporary_cleanup = pending_before;
                                return;
                            }
                            if (true_terminates) {
                                facts = std::move(on_false);
                                pending_temporary_cleanup = pending_false;
                            } else if (false_terminates) {
                                facts = std::move(on_true);
                                pending_temporary_cleanup = pending_true;
                            } else {
                                pending_temporary_cleanup = merge_cleanup(
                                    pending_true, pending_false, on_true, on_false);
                                on_true &= on_false;
                                facts = std::move(on_true);
                            }
                        }
                        return;
                    }
                    if (const auto* choose = dyn_cast<ChooseExpr>(target);
                        choose && !choose->isConditionDependent()) {
                        recurse(choose->getChosenSubExpr(), facts, read_before_write, suffix, leaf,
                                recurse);
                        return;
                    }
                    if (const auto* conditional = dyn_cast<BinaryConditionalOperator>(target)) {
                        self(conditional->getCommon(), facts, false, self);
                        if (cannot_complete_normally(conditional->getCommon())) return;
                        self(conditional->getCond(), facts, true, self);
                        if (cannot_complete_normally(conditional->getCond())) return;
                        const auto pending_condition = pending_temporary_cleanup;
                        bool condition;
                        if (gnu_condition(conditional, condition)) {
                            if (condition) {
                                auto path = contextualize(conditional->getCommon(), suffix);
                                leaf(facts, path, conditional->getCommon(), read_before_write);
                            } else {
                                pending_temporary_cleanup = pending_condition;
                                recurse(conditional->getFalseExpr(), facts, read_before_write,
                                         suffix, leaf, recurse);
                            }
                            return;
                        }
                        auto on_true = facts;
                        auto on_false = facts;
                        pending_temporary_cleanup = pending_condition;
                        auto path = contextualize(conditional->getCommon(), suffix);
                        leaf(on_true, path, conditional->getCommon(), read_before_write);
                        const auto pending_true = pending_temporary_cleanup;
                        pending_temporary_cleanup = pending_condition;
                        recurse(conditional->getFalseExpr(), on_false, read_before_write, suffix,
                                 leaf, recurse);
                        const auto pending_false = pending_temporary_cleanup;
                        if (cannot_complete_normally(conditional->getFalseExpr())) {
                            facts = std::move(on_true);
                            pending_temporary_cleanup = pending_true;
                        } else {
                            pending_temporary_cleanup = merge_cleanup(
                                pending_true, pending_false, on_true, on_false);
                            on_true &= on_false;
                            facts = std::move(on_true);
                        }
                        return;
                    }
                    if (const auto* comma = dyn_cast<BinaryOperator>(target);
                        comma && comma->getOpcode() == BO_Comma) {
                        self(comma->getLHS(), facts, false, self);
                        if (cannot_complete_normally(comma->getLHS())) return;
                        recurse(comma->getRHS(), facts, read_before_write, suffix, leaf, recurse);
                        return;
                    }
                    if (const auto* unary = dyn_cast<UnaryOperator>(target);
                        unary && unary->getOpcode() == UO_Deref) {
                        eval_pointer(
                            unary->getSubExpr(), facts, suffix,
                            [&](llvm::BitVector& target_facts, const Path& path, const Expr*) {
                                leaf(target_facts, path, target, read_before_write);
                            },
                            eval_pointer);
                        return;
                    }
                    if (const auto* member = dyn_cast<MemberExpr>(target);
                        member && member->isArrow()) {
                        if (const auto* field = dyn_cast<FieldDecl>(member->getMemberDecl())) {
                            llvm::SmallVector<const FieldDecl*, 4> next(suffix.begin(), suffix.end());
                            next.insert(next.begin(), field);
                            eval_pointer(
                                member->getBase(), facts, next,
                                [&](llvm::BitVector& target_facts, const Path& path, const Expr*) {
                                    leaf(target_facts, path, target, read_before_write);
                                },
                                eval_pointer);
                            return;
                        }
                    }
                    if (const auto* member = dyn_cast<MemberExpr>(target);
                        member && !member->isArrow()) {
                        if (const auto* field = dyn_cast<FieldDecl>(member->getMemberDecl())) {
                            llvm::SmallVector<const FieldDecl*, 4> next(suffix.begin(), suffix.end());
                            next.insert(next.begin(), field);
                            recurse(member->getBase(), facts, read_before_write, next, leaf,
                                    recurse);
                            return;
                        }
                    }
                    self(target, facts, false, self);
                    if (cannot_complete_normally(target)) return;
                    auto path = contextualize(target, suffix);
                    leaf(facts, path, target, read_before_write);
                };
                auto eval_copy_source = [&](const Expr* source, llvm::BitVector& target, bool move,
                                            bool assignment, llvm::ArrayRef<const FieldDecl*> suffix,
                                            auto&& recurse) -> void {
                    source = source->IgnoreParenImpCasts();
                    auto emit_copy = [&](llvm::BitVector& facts, const Expr* value) {
                        auto path = contextualize(value, suffix);
                        if (path.root)
                            read_defaulted_copy_path(facts, path, value,
                                                     value->getType().getNonReferenceType(), diagnose,
                                                     move, assignment);
                    };
                    if (const auto* cast = dyn_cast<ImplicitCastExpr>(source)) {
                        recurse(cast->getSubExpr(), target, move, assignment, suffix, recurse);
                        return;
                    }
                    if (const auto* cast = dyn_cast<ExplicitCastExpr>(source);
                        cast && cast->getCastKind() == CK_NoOp) {
                        recurse(cast->getSubExpr(), target, move, assignment, suffix, recurse);
                        return;
                    }
                    if (const auto* unary = dyn_cast<UnaryOperator>(source);
                        unary && unary->getOpcode() == UO_Deref) {
                        eval_pointer(
                            unary->getSubExpr(), target, suffix,
                            [&](llvm::BitVector& facts, const Path& path, const Expr*) {
                                read_defaulted_copy_path(
                                    facts, path, unary,
                                    unary->getType().getNonReferenceType(), diagnose, move,
                                    assignment);
                            },
                            eval_pointer);
                        return;
                    }
                    if (const auto* member = dyn_cast<MemberExpr>(source); member && !member->isArrow()) {
                        if (const auto* field = dyn_cast<FieldDecl>(member->getMemberDecl())) {
                            llvm::SmallVector<const FieldDecl*, 4> next(suffix.begin(), suffix.end());
                            next.insert(next.begin(), field);
                            recurse(member->getBase(), target, move, assignment, next, recurse);
                            return;
                        }
                    }
                    if (const auto* member = dyn_cast<MemberExpr>(source); member && member->isArrow()) {
                        if (const auto* field = dyn_cast<FieldDecl>(member->getMemberDecl())) {
                            llvm::SmallVector<const FieldDecl*, 4> next(suffix.begin(), suffix.end());
                            next.insert(next.begin(), field);
                            eval_pointer(
                                member->getBase(), target, next,
                                [&](llvm::BitVector& facts, const Path& path, const Expr* value) {
                                    read_defaulted_copy_path(
                                        facts, path, value, source->getType().getNonReferenceType(),
                                        diagnose, move, assignment);
                                },
                                eval_pointer);
                            return;
                        }
                    }
                    if (const auto* comma = dyn_cast<BinaryOperator>(source);
                        comma && comma->getOpcode() == BO_Comma) {
                        self(comma->getLHS(), target, false, self);
                        if (cannot_complete_normally(comma->getLHS())) return;
                        recurse(comma->getRHS(), target, move, assignment, suffix, recurse);
                        return;
                    }
                    if (const auto* conditional = dyn_cast<ConditionalOperator>(source)) {
                        const auto pending_before = pending_temporary_cleanup;
                        self(conditional->getCond(), target, true, self);
                        if (cannot_complete_normally(conditional->getCond())) return;
                        const auto pending_condition = pending_temporary_cleanup;
                        bool condition;
                        if (conditional->getCond()->EvaluateAsBooleanCondition(condition,
                                                                              visitor.context)) {
                            pending_temporary_cleanup = pending_condition;
                            recurse(condition ? conditional->getTrueExpr()
                                              : conditional->getFalseExpr(), target, move,
                                     assignment, suffix, recurse);
                        } else {
                            auto on_true = target;
                            auto on_false = target;
                            pending_temporary_cleanup = pending_condition;
                            recurse(conditional->getTrueExpr(), on_true, move, assignment, suffix,
                                    recurse);
                            const auto pending_true = pending_temporary_cleanup;
                            pending_temporary_cleanup = pending_condition;
                            recurse(conditional->getFalseExpr(), on_false, move, assignment,
                                    suffix, recurse);
                            const auto pending_false = pending_temporary_cleanup;
                            const bool true_terminates =
                                cannot_complete_normally(conditional->getTrueExpr());
                            const bool false_terminates =
                                cannot_complete_normally(conditional->getFalseExpr());
                            if (true_terminates && false_terminates) {
                                pending_temporary_cleanup = pending_before;
                                return;
                            }
                            if (true_terminates) {
                                target = std::move(on_false);
                                pending_temporary_cleanup = pending_false;
                            } else if (false_terminates) {
                                target = std::move(on_true);
                                pending_temporary_cleanup = pending_true;
                            } else {
                                pending_temporary_cleanup = merge_cleanup(
                                    pending_true, pending_false, on_true, on_false);
                                on_true &= on_false;
                                target = std::move(on_true);
                            }
                        }
                        return;
                    }
                    if (const auto* conditional = dyn_cast<BinaryConditionalOperator>(source)) {
                        self(conditional->getCommon(), target, false, self);
                        if (cannot_complete_normally(conditional->getCommon())) return;
                        self(conditional->getCond(), target, true, self);
                        if (cannot_complete_normally(conditional->getCond())) return;
                        const auto pending_condition = pending_temporary_cleanup;
                        bool condition;
                        if (gnu_condition(conditional, condition)) {
                            if (condition) {
                                emit_copy(target, conditional->getCommon());
                            } else {
                                pending_temporary_cleanup = pending_condition;
                                recurse(conditional->getFalseExpr(), target, move, assignment,
                                         suffix, recurse);
                            }
                        } else {
                            auto on_true = target;
                            auto on_false = target;
                            pending_temporary_cleanup = pending_condition;
                            emit_copy(on_true, conditional->getCommon());
                            const auto pending_true = pending_temporary_cleanup;
                            pending_temporary_cleanup = pending_condition;
                            recurse(conditional->getFalseExpr(), on_false, move, assignment,
                                     suffix, recurse);
                            const auto pending_false = pending_temporary_cleanup;
                            if (cannot_complete_normally(conditional->getFalseExpr())) {
                                target = std::move(on_true);
                                pending_temporary_cleanup = pending_true;
                            } else {
                                pending_temporary_cleanup = merge_cleanup(
                                    pending_true, pending_false, on_true, on_false);
                                on_true &= on_false;
                                target = std::move(on_true);
                            }
                        }
                        return;
                    }
                    if (const auto* choose = dyn_cast<ChooseExpr>(source);
                        choose && !choose->isConditionDependent()) {
                        recurse(choose->getChosenSubExpr(), target, move, assignment, suffix,
                                recurse);
                        return;
                    }
                    self(source, target, false, self);
                    emit_copy(target, source);
                };
                auto eval_member_projection = [&](const Expr* target, llvm::BitVector& target_facts,
                                                  llvm::ArrayRef<const FieldDecl*> suffix,
                                                  auto&& recurse) -> void {
                    target = target->IgnoreParenImpCasts();
                    if (const auto* cast = dyn_cast<ExplicitCastExpr>(target);
                        cast && cast->getCastKind() == CK_NoOp) {
                        recurse(cast->getSubExpr(), target_facts, suffix, recurse);
                        return;
                    }
                    if (const auto* comma = dyn_cast<BinaryOperator>(target);
                        comma && comma->getOpcode() == BO_Comma) {
                        self(comma->getLHS(), target_facts, false, self);
                        if (cannot_complete_normally(comma->getLHS())) return;
                        recurse(comma->getRHS(), target_facts, suffix, recurse);
                        return;
                    }
                    if (const auto* conditional = dyn_cast<ConditionalOperator>(target)) {
                        const auto pending_before = pending_temporary_cleanup;
                        self(conditional->getCond(), target_facts, true, self);
                        if (cannot_complete_normally(conditional->getCond())) return;
                        const auto pending_condition = pending_temporary_cleanup;
                        bool condition;
                        if (conditional->getCond()->EvaluateAsBooleanCondition(condition,
                                                                              visitor.context)) {
                            pending_temporary_cleanup = pending_condition;
                            recurse(condition ? conditional->getTrueExpr()
                                              : conditional->getFalseExpr(),
                                     target_facts, suffix, recurse);
                        } else {
                            auto on_true = target_facts;
                            auto on_false = target_facts;
                            pending_temporary_cleanup = pending_condition;
                            recurse(conditional->getTrueExpr(), on_true, suffix, recurse);
                            const auto pending_true = pending_temporary_cleanup;
                            pending_temporary_cleanup = pending_condition;
                            recurse(conditional->getFalseExpr(), on_false, suffix, recurse);
                            const auto pending_false = pending_temporary_cleanup;
                            const bool true_terminates =
                                cannot_complete_normally(conditional->getTrueExpr());
                            const bool false_terminates =
                                cannot_complete_normally(conditional->getFalseExpr());
                            if (true_terminates && false_terminates) {
                                target_facts.reset();
                                pending_temporary_cleanup = pending_before;
                            } else if (true_terminates) {
                                target_facts = std::move(on_false);
                                pending_temporary_cleanup = pending_false;
                            } else if (false_terminates) {
                                target_facts = std::move(on_true);
                                pending_temporary_cleanup = pending_true;
                            } else {
                                pending_temporary_cleanup = merge_cleanup(
                                    pending_true, pending_false, on_true, on_false);
                                on_true &= on_false;
                                target_facts = std::move(on_true);
                            }
                        }
                        return;
                    }
                    if (const auto* unary = dyn_cast<UnaryOperator>(target);
                        unary && unary->getOpcode() == UO_Deref) {
                        eval_pointer(
                            unary->getSubExpr(), target_facts, suffix,
                            [&](llvm::BitVector& facts, const Path& path, const Expr* value) {
                                read_path(facts, path, value, diagnose);
                            },
                            eval_pointer);
                        return;
                    }
                    if (const auto* member = dyn_cast<MemberExpr>(target);
                        member && member->isArrow()) {
                        if (const auto* field = dyn_cast<FieldDecl>(member->getMemberDecl())) {
                            llvm::SmallVector<const FieldDecl*, 4> next(suffix.begin(), suffix.end());
                            next.insert(next.begin(), field);
                            eval_pointer(
                                member->getBase(), target_facts, next,
                                [&](llvm::BitVector& facts, const Path& path, const Expr* value) {
                                    read_path(facts, path, value, diagnose);
                                },
                                eval_pointer);
                            return;
                        }
                    }
                    if (const auto* member = dyn_cast<MemberExpr>(target);
                        member && !member->isArrow()) {
                        if (const auto* field = dyn_cast<FieldDecl>(member->getMemberDecl())) {
                            llvm::SmallVector<const FieldDecl*, 4> next(suffix.begin(), suffix.end());
                            next.insert(next.begin(), field);
                            recurse(member->getBase(), target_facts, next, recurse);
                            return;
                        }
                    }
                    if (const auto* conditional = dyn_cast<BinaryConditionalOperator>(target)) {
                        self(conditional->getCommon(), target_facts, false, self);
                        if (cannot_complete_normally(conditional->getCommon())) return;
                        self(conditional->getCond(), target_facts, true, self);
                        if (cannot_complete_normally(conditional->getCond())) return;
                        const auto pending_condition = pending_temporary_cleanup;
                        bool condition;
                        const bool known_condition = gnu_condition(conditional, condition);
                        if (known_condition) {
                            pending_temporary_cleanup = pending_condition;
                            if (condition) {
                                auto path = contextualize(conditional->getCommon(), suffix);
                                if (path.root)
                                    read_path(target_facts, path, conditional->getCommon(), diagnose);
                            } else {
                                recurse(conditional->getFalseExpr(), target_facts, suffix, recurse);
                            }
                            return;
                        }
                        auto on_true = target_facts;
                        auto on_false = target_facts;
                        pending_temporary_cleanup = pending_condition;
                        auto common_path = contextualize(conditional->getCommon(), suffix);
                        if (common_path.root)
                            read_path(on_true, common_path, conditional->getCommon(), diagnose);
                        const auto pending_true = pending_temporary_cleanup;
                        pending_temporary_cleanup = pending_condition;
                        recurse(conditional->getFalseExpr(), on_false, suffix, recurse);
                        const auto pending_false = pending_temporary_cleanup;
                        if (cannot_complete_normally(conditional->getFalseExpr())) {
                            target_facts = std::move(on_true);
                            pending_temporary_cleanup = pending_true;
                        } else {
                            pending_temporary_cleanup = merge_cleanup(
                                pending_true, pending_false, on_true, on_false);
                            on_true &= on_false;
                            target_facts = std::move(on_true);
                        }
                        return;
                    }
                    self(target, target_facts, false, self);
                    auto path = contextualize(target, suffix);
                    if (path.root) {
                        read_path(target_facts, path, target, diagnose);
                    }
                };
                if (const auto* cast = dyn_cast<ImplicitCastExpr>(current)) {
                    self(cast->getSubExpr(), state,
                         need_value || cast->getCastKind() == CK_LValueToRValue, self);
                    return;
                }
                if (const auto* cast = dyn_cast<ExplicitCastExpr>(current)) {
                    if (cast->getCastKind() == CK_LValueToRValueBitCast) {
                        self(cast->getSubExpr(), state, true, self);
                        return;
                    }
                    self(cast->getSubExpr(), state, need_value, self);
                    if (cannot_complete_normally(cast->getSubExpr())) return;
                    if (on_throw && cast->getCastKind() == CK_Dynamic &&
                        !cast->getType()->isPointerType())
                        on_throw(state);
                    return;
                }
                if (const auto* choose = dyn_cast<ChooseExpr>(current);
                    choose && !choose->isConditionDependent()) {
                    self(choose->getChosenSubExpr(), state, need_value, self);
                    return;
                }
                current = current->IgnoreParenImpCasts();
                if (const auto* throwing = dyn_cast<CXXThrowExpr>(current)) {
                    if (const auto* operand = throwing->getSubExpr())
                        self(operand, state, true, self);
                    if (on_throw) on_throw(state);
                    return;
                }
                if (isa<CXXNoexceptExpr>(current)) return;
                if (const auto* trait = dyn_cast<UnaryExprOrTypeTraitExpr>(current);
                    trait && (trait->getKind() == UETT_SizeOf || trait->getKind() == UETT_AlignOf ||
                              trait->getKind() == UETT_PreferredAlignOf))
                    return;
                if (const auto* typeid_expr = dyn_cast<CXXTypeidExpr>(current);
                    typeid_expr && !typeid_expr->isTypeOperand() &&
                    !typeid_expr->isPotentiallyEvaluated())
                    return;
                if (const auto* typeid_expr = dyn_cast<CXXTypeidExpr>(current);
                    typeid_expr && !typeid_expr->isTypeOperand() &&
                    typeid_expr->isPotentiallyEvaluated()) {
                    const auto* operand = typeid_expr->getExprOperand();
                    self(operand, state, true, self);
                    if (cannot_complete_normally(operand)) return;
                    if (on_throw && potentially_throwing_typeid(typeid_expr)) {
                        on_throw(state);
                    }
                    return;
                }
                {
                    const auto* record = current->getType().getNonReferenceType()
                                             ->getAsCXXRecordDecl();
                    if (need_value &&
                        (flows_to_initializer(current, destination_root) ||
                         destination_aggregate(destination_root) == current) &&
                        record &&
                        record->isAggregate() &&
                        (isa<InitListExpr>(current) || isa<CXXParenListInitExpr>(current))) {
                        auto eval_aggregate = [&](const Expr* aggregate, Path base,
                                                  llvm::BitVector& facts, auto&& recurse) -> void {
                            const auto* aggregate_record = aggregate->getType().getNonReferenceType()
                                                               ->getAsCXXRecordDecl();
                            if (!aggregate_record || !aggregate_record->hasDefinition()) return;
                            unsigned index = 0;
                            for (const auto* child : aggregate->children()) {
                                const auto* child_expr = dyn_cast_or_null<Expr>(child);
                                if (!child_expr) continue;
                                const FieldDecl* field = aggregate_field(aggregate_record, index);
                                ++index;
                                const Expr* completion_expr = child_expr;
                                if (const auto* default_init = dyn_cast<CXXDefaultInitExpr>(child_expr))
                                    completion_expr = default_init->getExpr();
                                const bool terminates = cannot_complete_normally(completion_expr);
                                auto child_path = base;
                                if (!field) {
                                    for (const auto* nested : child_expr->children())
                                        if (const auto* nested_expr = dyn_cast_or_null<Expr>(nested))
                                            self(nested_expr, facts, true, self);
                                    continue;
                                }
                                if (field->getIdentifier()) child_path.fields.push_back(field);
                                if (const auto* nested_default =
                                        dyn_cast<CXXDefaultInitExpr>(child_expr);
                                    field && field->getIdentifier() && nested_default) {
                                    bool nested_stops = false;
                                    read_default_member(facts, nested_default, diagnose, &base,
                                                        on_throw, &nested_stops);
                                    if (nested_stops) {
                                        pending_temporary_cleanup = {false, true, {}, {}, true};
                                        break;
                                    }
                                    if (terminates) break;
                                    write(facts, child_path);
                                    continue;
                                }
                                const auto* child_record = field
                                                               ? field->getType()
                                                                     .getNonReferenceType()
                                                                     ->getAsCXXRecordDecl()
                                                               : nullptr;
                                if (field && child_record && child_record->hasDefinition() &&
                                    child_record->isAggregate()) {
                                    const auto* saved_destination = destination_root;
                                    const auto saved_base = destination_base;
                                    destination_root = child_expr;
                                    destination_base = child_path;
                                    self(child_expr, facts, !field->getType()->isReferenceType(), self);
                                    destination_base = saved_base;
                                    destination_root = saved_destination;
                                    if (pending_temporary_cleanup.nested_stop) break;
                                    if (!terminates)
                                        write(facts, child_path);
                                } else {
                                    self(child_expr, facts,
                                         !field->getType()->isReferenceType(), self);
                                    if (field && field->getIdentifier() && !terminates)
                                        write(facts, child_path);
                                }
                                if (terminates) break;
                            }
                            if (index == 0) {
                                for (const auto* field : aggregate_record->getDefinition()->fields()) {
                                    if (!field->getIdentifier())
                                        continue;
                                    auto field_path = base;
                                    field_path.fields.push_back(field);
                                    if (!field->hasInClassInitializer()) {
                                        write(facts, field_path);
                                        continue;
                                    }
                                    const auto saved_base = expression_base;
                                    expression_base = base;
                                    self(field->getInClassInitializer(), facts,
                                         !field->getType()->isReferenceType(), self);
                                    expression_base = saved_base;
                                    write(facts, field_path);
                                }
                            }
                        };
                        auto aggregate_base = destination_base;
                        if (destination_root == expr->getExpr() &&
                            (aggregate_base.fields.empty() ||
                             aggregate_base.fields.back() != expr->getField()))
                            aggregate_base.fields.push_back(expr->getField());
                        eval_aggregate(current, aggregate_base, state, eval_aggregate);
                        return;
                    }
                    if (isa<InitListExpr>(current) || isa<CXXParenListInitExpr>(current)) {
                        const auto* aggregate_record = current->getType().getNonReferenceType()
                                                           ->getAsCXXRecordDecl();
                        unsigned index = 0;
                        for (const auto* child : current->children()) {
                            const auto* child_expr = dyn_cast_or_null<Expr>(child);
                            if (!child_expr) continue;
                            const FieldDecl* field = aggregate_field(aggregate_record, index);
                            ++index;
                            self(child_expr, state,
                                 !field || !field->getType()->isReferenceType(), self);
                            if (cannot_complete_normally(child_expr)) break;
                        }
                        return;
                    }
                }
                if (const auto* unary = dyn_cast<UnaryOperator>(current)) {
                    if (unary->getOpcode() == UO_AddrOf) {
                        self(unary->getSubExpr(), state, false, self);
                        return;
                    }
                    if (unary->getOpcode() == UO_Deref) {
                        if (need_value)
                            eval_pointer(
                                unary->getSubExpr(), state, {},
                                [&](llvm::BitVector& facts, const Path& path, const Expr* value) {
                                    read_path(facts, path, value, diagnose);
                                },
                                eval_pointer);
                        else
                            self(unary->getSubExpr(), state, true, self);
                        return;
                    }
                    if (unary->isIncrementDecrementOp()) {
                        eval_lvalue_target(
                            unary->getSubExpr(), state, true, {},
                            [&](llvm::BitVector& facts, const Path& path, const Expr* target, bool) {
                                read_path(facts, path, target, diagnose);
                                write(facts, path);
                            },
                            eval_lvalue_target);
                        return;
                    }
                }
                if (const auto* conditional = dyn_cast<ConditionalOperator>(current)) {
                    self(conditional->getCond(), state, true, self);
                    if (cannot_complete_normally(conditional->getCond())) return;
                    bool condition;
                    if (conditional->getCond()->EvaluateAsBooleanCondition(condition,
                                                                          visitor.context)) {
                        self(condition ? conditional->getTrueExpr() : conditional->getFalseExpr(),
                             state, need_value, self);
                    } else {
                        auto on_true = state;
                        auto on_false = state;
                        const auto pending_before = pending_temporary_cleanup;
                        pending_temporary_cleanup = pending_before;
                        self(conditional->getTrueExpr(), on_true, need_value, self);
                        const auto pending_true = pending_temporary_cleanup;
                        pending_temporary_cleanup = pending_before;
                        self(conditional->getFalseExpr(), on_false, need_value, self);
                        const auto pending_false = pending_temporary_cleanup;
                        const bool true_terminates =
                            cannot_complete_normally(conditional->getTrueExpr());
                        const bool false_terminates =
                            cannot_complete_normally(conditional->getFalseExpr());
                        if (true_terminates && false_terminates) {
                            state.reset();
                            pending_temporary_cleanup = pending_before;
                        } else if (true_terminates) {
                            state = std::move(on_false);
                            pending_temporary_cleanup = pending_false;
                        } else if (false_terminates) {
                            state = std::move(on_true);
                            pending_temporary_cleanup = pending_true;
                        } else {
                            pending_temporary_cleanup = merge_cleanup(
                                pending_true, pending_false, on_true, on_false);
                            on_true &= on_false;
                            state = std::move(on_true);
                        }
                    }
                    return;
                }
                if (const auto* conditional = dyn_cast<BinaryConditionalOperator>(current)) {
                    const auto pending_before = pending_temporary_cleanup;
                    self(conditional->getCommon(), state, false, self);
                    const auto pending_common = pending_temporary_cleanup;
                    if (cannot_complete_normally(conditional->getCommon())) {
                        pending_temporary_cleanup = pending_before;
                        return;
                    }
                    self(conditional->getCond(), state, true, self);
                    if (cannot_complete_normally(conditional->getCond())) {
                        pending_temporary_cleanup = pending_before;
                        return;
                    }
                    bool condition;
                    if (gnu_condition(conditional, condition)) {
                        if (condition) return;
                        self(conditional->getFalseExpr(), state, need_value, self);
                        return;
                    }
                    auto on_false = state;
                    pending_temporary_cleanup = pending_common;
                    self(conditional->getFalseExpr(), on_false, need_value, self);
                    const auto pending_false = pending_temporary_cleanup;
                    if (cannot_complete_normally(conditional->getFalseExpr())) {
                        pending_temporary_cleanup = pending_common;
                        return;
                    }
                    pending_temporary_cleanup = merge_cleanup(
                        pending_common, pending_false, state, on_false);
                    state &= on_false;
                    return;
                }
                if (const auto* binary = dyn_cast<BinaryOperator>(current)) {
                    if (binary->getOpcode() == BO_Comma) {
                        self(binary->getLHS(), state, false, self);
                        if (cannot_complete_normally(binary->getLHS())) return;
                        self(binary->getRHS(), state, need_value, self);
                        return;
                    }
                    if (const auto* compound = dyn_cast<CompoundAssignOperator>(binary)) {
                        self(compound->getRHS(), state, true, self);
                        if (cannot_complete_normally(compound->getRHS())) return;
                        eval_lvalue_target(
                            compound->getLHS(), state, true, {},
                            [&](llvm::BitVector& facts, const Path& path, const Expr* target, bool) {
                                read_path(facts, path, target, diagnose);
                                write(facts, path);
                            },
                            eval_lvalue_target);
                        return;
                    }
                    if (binary->isAssignmentOp()) {
                        self(binary->getRHS(), state, true, self);
                        if (cannot_complete_normally(binary->getRHS())) return;
                        eval_lvalue_target(
                            binary->getLHS(), state, false, {},
                            [&](llvm::BitVector& facts, const Path& path, const Expr*, bool) {
                                write(facts, path);
                            },
                            eval_lvalue_target);
                        return;
                    }
                    const auto opcode = binary->getOpcode();
                    if (opcode == BO_Shl || opcode == BO_Shr || opcode == BO_PtrMemD ||
                        opcode == BO_PtrMemI) {
                        self(binary->getLHS(), state, opcode != BO_PtrMemD, self);
                        if (cannot_complete_normally(binary->getLHS())) return;
                        self(binary->getRHS(), state, true, self);
                        return;
                    }
                    if (binary->getOpcode() == BO_LAnd || binary->getOpcode() == BO_LOr) {
                        const auto pending_before = pending_temporary_cleanup;
                        self(binary->getLHS(), state, true, self);
                        const auto pending_lhs = pending_temporary_cleanup;
                        if (cannot_complete_normally(binary->getLHS())) {
                            pending_temporary_cleanup = pending_before;
                            return;
                        }
                        bool lhs;
                        if (binary->getLHS()->EvaluateAsBooleanCondition(lhs, visitor.context) &&
                            ((binary->getOpcode() == BO_LAnd && !lhs) ||
                             (binary->getOpcode() == BO_LOr && lhs)))
                            return;
                        auto eval_rhs = [&](llvm::BitVector& target) {
                            pending_temporary_cleanup = pending_lhs;
                            self(binary->getRHS(), target, true, self);
                        };
                        if (binary->getLHS()->EvaluateAsBooleanCondition(lhs, visitor.context)) {
                            eval_rhs(state);
                            return;
                        }
                        auto rhs = state;
                        eval_rhs(rhs);
                        const auto pending_rhs = pending_temporary_cleanup;
                        if (cannot_complete_normally(binary->getRHS())) {
                            pending_temporary_cleanup = pending_lhs;
                            return;
                        }
                        pending_temporary_cleanup = merge_cleanup(
                            pending_lhs, pending_rhs, state, rhs);
                        state &= rhs;
                        return;
                    }
                }
                if (const auto* subscript = dyn_cast<ArraySubscriptExpr>(current)) {
                    self(subscript->getLHS(), state, true, self);
                    if (cannot_complete_normally(subscript->getLHS())) return;
                    self(subscript->getRHS(), state, true, self);
                    if (cannot_complete_normally(subscript->getRHS())) return;
                    return;
                }
                if (const auto* member = dyn_cast<MemberExpr>(current); need_value && member) {
                    eval_member_projection(member, state, {}, eval_member_projection);
                    return;
                }
                if (const auto* deletion = dyn_cast<CXXDeleteExpr>(current)) {
                    const auto* argument = deletion->getArgument();
                    self(argument, state, true, self);
                    if (cannot_complete_normally(argument)) return;
                    if (on_throw && !known_null_pointer(argument) &&
                        potentially_throwing_delete(deletion))
                        on_throw(state);
                    return;
                }
                if (const auto* allocation = dyn_cast<CXXNewExpr>(current)) {
                    for (const auto* arg : allocation->placement_arguments()) {
                        self(arg, state, true, self);
                        if (cannot_complete_normally(arg)) return;
                    }
                    if (const auto size = allocation->getArraySize()) {
                        self(*size, state, true, self);
                        if (cannot_complete_normally(*size)) return;
                    }
                    if (on_throw && potentially_throwing_new(allocation)) on_throw(state);
                    if (const auto* alloc = allocation->getOperatorNew(); alloc && alloc->isNoReturn())
                        return;
                    const auto pending_before_initializer = pending_temporary_cleanup;
                    if (const auto* init = allocation->getInitializer()) {
                        const auto execution = init_execution(allocation, init);
                        if (execution != InitExecution::Never) {
                            auto initialized = state;
                            self(init, initialized, true, self);
                            const auto pending_initialized = pending_temporary_cleanup;
                            const bool init_terminates = cannot_complete_normally(init);
                            if (execution == InitExecution::Always &&
                                !allocation->shouldNullCheckAllocation()) {
                                state = std::move(initialized);
                                if (init_terminates) return;
                                pending_temporary_cleanup = pending_initialized;
                            } else if (init_terminates) {
                                pending_temporary_cleanup = pending_before_initializer;
                            } else {
                                pending_temporary_cleanup = merge_cleanup(
                                    pending_before_initializer, pending_initialized, state, initialized);
                                state &= initialized;
                            }
                        }
                    }
                    return;
                }
                if (const auto* default_arg = dyn_cast<CXXDefaultArgExpr>(current)) {
                    self(default_arg->getExpr(), state, need_value, self);
                    return;
                }
                if (const auto* ctor = dyn_cast<CXXConstructExpr>(current)) {
                    const auto* c = ctor->getConstructor();
                    if (c->isCopyOrMoveConstructor() && c->isDefaulted() && ctor->getNumArgs()) {
                        eval_copy_source(ctor->getArg(0), state, c->isMoveConstructor(), false, {},
                                         eval_copy_source);
                        if (on_throw && potentially_throwing_constructor(ctor) &&
                            !cannot_complete_normally(ctor->getArg(0)))
                            on_throw(state);
                        return;
                    }
                    bool argument_terminates = false;
                    for (const auto* arg : ctor->arguments()) {
                        self(arg, state, false, self);
                        argument_terminates |= cannot_complete_normally(arg);
                        if (ctor->isListInitialization() && argument_terminates) break;
                    }
                    if (on_throw && potentially_throwing_constructor(ctor) && !argument_terminates)
                        on_throw(state);
                    return;
                }
                if (const auto* call = dyn_cast<CallExpr>(current)) {
                    if (call->isUnevaluatedBuiltinCall(visitor.context)) return;
                    self(call->getCallee(), state, false, self);
                    if (cannot_complete_normally(call->getCallee())) return;
                    if (const auto* out = overflow_output(call)) {
                        bool argument_terminates = false;
                        for (const auto* arg : call->arguments()) {
                            self(arg, state, true, self);
                            argument_terminates |= cannot_complete_normally(arg);
                        }
                        if (argument_terminates) return;
                        if (on_throw && potentially_throwing_call(call) && !argument_terminates)
                            on_throw(state);
                        auto output_path = pointee(out, 0);
                        if (output_path.root == fn) {
                            auto contextual_output = base;
                            contextual_output.fields.append(output_path.fields.begin(),
                                                            output_path.fields.end());
                            write(state, contextual_output);
                        }
                        return;
                    }
                    const Expr* destination = nullptr;
                    const Expr* source = nullptr;
                    bool move = false;
                    if (defaulted_assignment_call(call, destination, source, move)) {
                        eval_copy_source(source, state, move, true, {}, eval_copy_source);
                        if (cannot_complete_normally(source)) return;
                        const auto destination_type = destination->getType().getNonReferenceType();
                        eval_lvalue_target(
                            destination, state, false, {},
                            [&](llvm::BitVector& facts, const Path& path, const Expr*, bool) {
                                if (on_throw && potentially_throwing_call(call)) on_throw(facts);
                                if (path.root)
                                    write_defaulted_assignment_path(facts, path, move,
                                                                    destination_type);
                            },
                            eval_lvalue_target);
                        return;
                    }
                    if (const auto* op = dyn_cast<CXXOperatorCallExpr>(call);
                        op && op->isAssignmentOp() && op->getNumArgs() == 2) {
                        self(op->getArg(1), state, false, self);
                        if (cannot_complete_normally(op->getArg(1))) return;
                        self(op->getArg(0), state, false, self);
                        if (on_throw && !cannot_complete_normally(op->getArg(0)) &&
                            potentially_throwing_call(call))
                            on_throw(state);
                        return;
                    }
                    bool left_first = false;
                    if (const auto* op = dyn_cast<CXXOperatorCallExpr>(call)) {
                        const auto kind = op->getOperator();
                        left_first = kind == OO_LessLess || kind == OO_GreaterGreater ||
                                     kind == OO_AmpAmp || kind == OO_PipePipe ||
                                     kind == OO_ArrowStar || kind == OO_Subscript ||
                                     kind == OO_Comma || kind == OO_Call;
                    }
                    bool argument_terminates = false;
                    for (const auto* arg : call->arguments()) {
                        self(arg, state, false, self);
                        argument_terminates |= cannot_complete_normally(arg);
                        if (left_first && arg == call->getArg(0) && argument_terminates) return;
                    }
                    if (on_throw && potentially_throwing_call(call) && !argument_terminates)
                        on_throw(state);
                    return;
                }
                for (const auto* child : current->children())
                    if (const auto* child_expr = dyn_cast_or_null<Expr>(child))
                        self(child_expr, state, false, self);
            };
            const auto* field = expr->getField();
            eval(expr->getExpr(), facts, !field || !field->getType()->isReferenceType(), eval);
            if (stops) *stops = pending_temporary_cleanup.stops;
            if (pending_temporary_cleanup.may_throw && on_throw &&
                !cannot_complete_normally(expr->getExpr())) {
                auto exceptional = facts;
                if (!pending_temporary_cleanup.exceptional.empty())
                    exceptional |= pending_temporary_cleanup.exceptional;
                on_throw(exceptional);
            }
            if (!pending_temporary_cleanup.normal.empty()) facts |= pending_temporary_cleanup.normal;
        }

        static const Expr* unwrap_cleanups(const Expr* expr) {
            while (expr) {
                if (const auto* cleanups = dyn_cast<ExprWithCleanups>(expr)) {
                    expr = cleanups->getSubExpr();
                    continue;
                }
                if (const auto* temporary = dyn_cast<CXXBindTemporaryExpr>(expr)) {
                    expr = temporary->getSubExpr();
                    continue;
                }
                break;
            }
            return expr;
        }

        static const Expr* destination_aggregate(const Expr* expr) {
            expr = unwrap_cleanups(expr);
            if (!expr) return nullptr;
            if (isa<InitListExpr>(expr) || isa<CXXParenListInitExpr>(expr)) return expr;
            if (const auto* comma = dyn_cast<BinaryOperator>(expr);
                comma && comma->getOpcode() == BO_Comma)
                return destination_aggregate(comma->getRHS());
            if (const auto* conditional = dyn_cast<ConditionalOperator>(expr)) {
                if (const auto* result = destination_aggregate(conditional->getTrueExpr())) {
                    return result;
                } else {
                    return destination_aggregate(conditional->getFalseExpr());
                }
            }
            if (const auto* choose = dyn_cast<ChooseExpr>(expr);
                choose && !choose->isConditionDependent())
                return destination_aggregate(choose->getChosenSubExpr());
            if (const auto* paren = dyn_cast<ParenExpr>(expr))
                return destination_aggregate(paren->getSubExpr());
            if (const auto* cast = dyn_cast<ExplicitCastExpr>(expr))
                return destination_aggregate(cast->getSubExpr());
            return nullptr;
        }

        void register_aggregate_expr(const Expr* expr, Path path, unsigned index,
                                     bool destination = true) {
            if (!expr) return;
            aggregate_inits[expr] = {path, index};
            if (const auto* cleanups = dyn_cast<ExprWithCleanups>(expr)) {
                register_aggregate_expr(cleanups->getSubExpr(), std::move(path), index,
                                        destination);
                return;
            }
            if (const auto* temporary = dyn_cast<CXXBindTemporaryExpr>(expr)) {
                register_aggregate_expr(temporary->getSubExpr(), std::move(path), index,
                                        destination);
                return;
            }
            if (destination)
                if (const auto* default_init = dyn_cast<CXXDefaultInitExpr>(expr))
                default_member_inits[default_init] = path;
            const bool list = destination &&
                              (isa<InitListExpr>(expr) || isa<CXXParenListInitExpr>(expr));
            if (!list) {
                if (const auto* comma = dyn_cast<BinaryOperator>(expr);
                    comma && comma->getOpcode() == BO_Comma) {
                    register_aggregate_expr(comma->getLHS(), path, index, false);
                    register_aggregate_expr(comma->getRHS(), path, index, destination);
                    return;
                }
                if (isa<ParenExpr>(expr) || isa<ImplicitCastExpr>(expr) ||
                    isa<ExplicitCastExpr>(expr)) {
                    for (const auto* child : expr->children())
                        if (const auto* child_expr = dyn_cast_or_null<Expr>(child))
                            register_aggregate_expr(child_expr, path, index, destination);
                    return;
                }
                if (const auto* conditional = dyn_cast<ConditionalOperator>(expr)) {
                    register_aggregate_expr(conditional->getCond(), path, index, false);
                    register_aggregate_expr(conditional->getTrueExpr(), path, index, destination);
                    register_aggregate_expr(conditional->getFalseExpr(), path, index, destination);
                    return;
                }
                if (const auto* choose = dyn_cast<ChooseExpr>(expr)) {
                    register_aggregate_expr(choose->getCond(), path, index, false);
                    if (!choose->isConditionDependent())
                        register_aggregate_expr(choose->getChosenSubExpr(), path, index,
                                                destination);
                    return;
                }
                for (const auto* child : expr->children()) {
                    const auto* child_expr = dyn_cast_or_null<Expr>(child);
                    if (!child_expr) continue;
                    register_aggregate_expr(child_expr, path, index, false);
                }
                return;
            }
            const auto* record = expr->getType()->getAsCXXRecordDecl();
            unsigned child_index = 0;
            for (const auto* child : expr->children()) {
                const auto* child_expr = dyn_cast_or_null<Expr>(child);
                if (!child_expr) continue;
                const unsigned element_index = list ? child_index++ : index;
                auto child_path = path;
                bool descend = true;
                const auto* child_aggregate = destination_aggregate(child_expr);
                if (list && record && record->isAggregate() && child_aggregate) {
                    const auto* field = aggregate_field(record, element_index);
                    if (element_index < record->getNumBases()) {
                        descend = false;
                    } else if (field && field->getIdentifier()) {
                        child_path.fields.push_back(field);
                    } else {
                        descend = false;
                    }
                }
                if (!descend) continue;
                const unsigned child_init_index =
                    child_aggregate ? 0 : element_index;
                register_aggregate_expr(child_expr, std::move(child_path), child_init_index,
                                        destination);
            }
        }

        static bool overflow_builtin(const CallExpr* call) {
            switch (call->getBuiltinCallee()) {
            case Builtin::BI__builtin_add_overflow:
            case Builtin::BI__builtin_sub_overflow:
            case Builtin::BI__builtin_mul_overflow:
                return true;
            default:
                return false;
            }
        }

        // Overflow affects the return value, but the output bits are
        // always stored. Recognize a single direct forwarding return too.
        static const Expr* overflow_output(const CallExpr* call) {
            if (overflow_builtin(call)) return call->getArg(2);
            const auto* target = call->getDirectCallee();
            const auto* def = target ? target->getDefinition() : nullptr;
            if (!def || isa<CXXMethodDecl>(def)) return nullptr;
            const auto* body = dyn_cast_or_null<CompoundStmt>(def->getBody());
            if (!body || body->size() != 1) return nullptr;
            const auto* ret = dyn_cast<ReturnStmt>(body->body_front());
            if (!ret || !ret->getRetValue()) return nullptr;
            const auto* inner = dyn_cast<CallExpr>(ret->getRetValue()->IgnoreParenImpCasts());
            if (!inner || !overflow_builtin(inner)) return nullptr;
            const auto* out = variable(inner->getArg(2));
            for (unsigned i = 0; i < def->getNumParams() && i < call->getNumArgs(); ++i)
                if (def->getParamDecl(i) == out) return call->getArg(i);
            return nullptr;
        }

        enum class TailEhKind { None, NonThrowing, PotentiallyThrowing };

        bool expr_may_throw(const Expr* expr) const {
            if (!expr) return false;
            if (isa<CXXThrowExpr>(expr)) return true;
            if (isa<CXXNoexceptExpr>(expr) || isa<UnaryExprOrTypeTraitExpr>(expr)) return false;
            if (const auto* dc = dyn_cast<CXXDynamicCastExpr>(expr);
                dc && dc->getTypeAsWritten()->isReferenceType())
                return true;
            if (const auto* call = dyn_cast<CallExpr>(expr)) {
                if (call->isUnevaluatedBuiltinCall(visitor.context)) return false;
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
                if (const auto* dtor = bind->getTemporary()->getDestructor()) {
                    const auto spec = dtor->getExceptionSpecType();
                    if (spec != EST_BasicNoexcept && spec != EST_NoexceptTrue &&
                        spec != EST_DynamicNone)
                        return true;
                }
            } else if (const auto* default_arg = dyn_cast<CXXDefaultArgExpr>(expr)) {
                return expr_may_throw(default_arg->getExpr());
            } else if (const auto* default_init = dyn_cast<CXXDefaultInitExpr>(expr)) {
                return expr_may_throw(default_init->getExpr());
            }
            for (const auto* child : expr->children())
                if (const auto* child_expr = dyn_cast_or_null<Expr>(child);
                    child_expr && expr_may_throw(child_expr))
                    return true;
            return false;
        }

        bool default_arg_may_throw(const Expr* arg) const {
            const Expr* cur = arg;
            while (cur) {
                cur = cur->IgnoreParenImpCasts();
                if (const auto* mat = dyn_cast<MaterializeTemporaryExpr>(cur)) {
                    cur = mat->getSubExpr();
                } else if (const auto* bind = dyn_cast<CXXBindTemporaryExpr>(cur)) {
                    cur = bind->getSubExpr();
                } else if (const auto* cleanups = dyn_cast<ExprWithCleanups>(cur)) {
                    cur = cleanups->getSubExpr();
                } else {
                    break;
                }
            }
            const auto* default_arg = dyn_cast_or_null<CXXDefaultArgExpr>(cur);
            if (!default_arg) return false;
            return expr_may_throw(default_arg->getExpr());
        }

        TailEhKind tail_eh_kind(const CFGBlock* block) const {
            if (block->empty() || block->getTerminator().isValid()) return TailEhKind::None;
            const auto item = block->back().getAs<CFGStmt>();
            if (!item) return TailEhKind::None;
            const auto* expr = dyn_cast<Expr>(item->getStmt());
            if (!expr) return TailEhKind::None;
            expr = expr->IgnoreParenImpCasts();
            if (const auto* cleanups = dyn_cast<ExprWithCleanups>(expr))
                expr = cleanups->getSubExpr()->IgnoreParenImpCasts();
            if (const auto* call = dyn_cast<CallExpr>(expr)) {
                if (potentially_throwing_call(call)) return TailEhKind::PotentiallyThrowing;
                for (const auto* arg : call->arguments())
                    if (default_arg_may_throw(arg)) return TailEhKind::PotentiallyThrowing;
                return TailEhKind::NonThrowing;
            }
            if (const auto* ctor = dyn_cast<CXXConstructExpr>(expr)) {
                if (potentially_throwing_constructor(ctor)) return TailEhKind::PotentiallyThrowing;
                for (const auto* arg : ctor->arguments())
                    if (default_arg_may_throw(arg)) return TailEhKind::PotentiallyThrowing;
                return TailEhKind::NonThrowing;
            }
            return TailEhKind::None;
        }

        bool potentially_throwing_call(const CallExpr* call) const {
            const FunctionDecl* callee = call->getDirectCallee();
            QualType type = callee ? callee->getType() : call->getCallee()->getType();
            while (type->isPointerType() || type->isReferenceType()) type = type->getPointeeType();
            const auto* proto = type->getAs<FunctionProtoType>();
            if (!proto) return true;
            const auto spec = proto->getExceptionSpecType();
            return spec != EST_BasicNoexcept && spec != EST_NoexceptTrue &&
                   spec != EST_DynamicNone;
        }

        bool potentially_throwing_constructor(const CXXConstructExpr* ctor) const {
            const auto spec = ctor->getConstructor()->getExceptionSpecType();
            return spec != EST_BasicNoexcept && spec != EST_NoexceptTrue &&
                   spec != EST_DynamicNone;
        }

        bool potentially_throwing_new(const CXXNewExpr* expr) const {
            const auto* alloc = expr->getOperatorNew();
            if (!alloc) return true;
            const auto spec = alloc->getExceptionSpecType();
            return spec != EST_BasicNoexcept && spec != EST_NoexceptTrue &&
                   spec != EST_DynamicNone;
        }

        bool potentially_throwing_delete(const CXXDeleteExpr* expr) const {
            const auto destroyed = expr->getDestroyedType();
            if (destroyed.isNull()) return false;
            const auto* record = destroyed->getAsCXXRecordDecl();
            if (!record || !record->hasDefinition()) return false;
            const auto* destructor = record->getDestructor();
            if (!destructor || destructor->isTrivial()) return false;
            const auto spec = destructor->getExceptionSpecType();
            return spec != EST_BasicNoexcept && spec != EST_NoexceptTrue &&
                   spec != EST_DynamicNone;
        }

        bool mandatory_noreturn_delete(const CXXDeleteExpr* expr) const {
            const auto* operator_delete = expr->getOperatorDelete();
            if (!operator_delete || operator_delete->isDestroyingOperatorDelete()) return false;
            const auto destroyed = expr->getDestroyedType();
            if (destroyed.isNull()) return false;
            const auto* record = destroyed->getAsCXXRecordDecl();
            if (!record || !record->hasDefinition()) return false;
            const auto* destructor = record->getDestructor();
            if (!destructor || !destructor->isNoReturn()) return false;
            const auto* allocation =
                dyn_cast<CXXNewExpr>(expr->getArgument()->IgnoreParenImpCasts());
            if (!allocation || allocation->shouldNullCheckAllocation()) return false;
            const auto* allocated_record =
                allocation->getAllocatedType().getNonReferenceType()->getAsCXXRecordDecl();
            if (allocated_record != record) return false;
            if (!expr->isArrayForm()) return true;
            const auto size = allocation->getArraySize();
            if (!size) return false;
            Expr::EvalResult result;
            return (*size)->EvaluateAsRValue(result, visitor.context) && result.Val.isInt() &&
                   !result.Val.getInt().isZero();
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
            if (isa<CXXThisExpr>(pointer)) return false;
            return true;
        }

        bool known_null_pointer(const Expr* expr) const {
            expr = expr ? expr->IgnoreParenImpCasts() : nullptr;
            if (!expr) return false;
            if (isa<CXXNullPtrLiteralExpr>(expr)) return true;
            if (const auto* cast = dyn_cast<CastExpr>(expr);
                cast && cast->getCastKind() == CK_NullToPointer)
                return true;
            if (const auto* cast = dyn_cast<CastExpr>(expr);
                cast && cast->getSubExpr() != expr)
                return known_null_pointer(cast->getSubExpr());
            if (const auto* literal = dyn_cast<IntegerLiteral>(expr))
                return literal->getValue() == 0;
            Expr::EvalResult result;
            if (expr->EvaluateAsRValue(result, visitor.context) && result.Val.isLValue() &&
                result.Val.isNullPointer())
                return true;
            return false;
        }

        bool potentially_throwing_dtor(const CFGImplicitDtor& dtor) const {
            const auto* destructor = dtor.getDestructorDecl(visitor.context);
            if (!destructor) return true;
            const auto spec = destructor->getExceptionSpecType();
            return spec != EST_BasicNoexcept && spec != EST_NoexceptTrue &&
                   spec != EST_DynamicNone;
        }

        void enclosing_tries(DynTypedNode current,
                             llvm::SmallVectorImpl<const CXXTryStmt*>& tries) const {
            // Parent traversal below is shared by automatic and temporary
            // destructors, and by default member initializers that throw.
            const CXXCatchStmt* active_catch = nullptr;
            for (unsigned depth = 0; depth < 32; ++depth) {
                const auto parents = visitor.context.getParents(current);
                if (parents.empty()) break;
                if (const auto* catch_node = parents[0].get<CXXCatchStmt>())
                    active_catch = catch_node;
                if (const auto* try_stmt = parents[0].get<CXXTryStmt>()) {
                    bool owns_catch = false;
                    if (active_catch)
                        for (unsigned i = 0; i < try_stmt->getNumHandlers(); ++i)
                            owns_catch |= try_stmt->getHandler(i) == active_catch;
                    if (!owns_catch) tries.push_back(try_stmt);
                    bool catches_all = false;
                    for (unsigned i = 0; i < try_stmt->getNumHandlers(); ++i)
                        catches_all |= !try_stmt->getHandler(i)->getExceptionDecl();
                    if (!owns_catch && catches_all) return;
                    if (owns_catch) active_catch = nullptr;
                }
                current = parents[0];
            }
        }

        void enclosing_tries_for_dtor(const CFGImplicitDtor& dtor,
                                      llvm::SmallVectorImpl<const CXXTryStmt*>& tries) const {
            if (dtor.getKind() == CFGElement::AutomaticObjectDtor) {
                const auto* var = static_cast<const CFGAutomaticObjDtor&>(dtor).getVarDecl();
                if (var) enclosing_tries(DynTypedNode::create(*var), tries);
            } else if (dtor.getKind() == CFGElement::TemporaryDtor) {
                const auto* temporary = static_cast<const CFGTemporaryDtor&>(dtor)
                                            .getBindTemporaryExpr();
                if (temporary) enclosing_tries(DynTypedNode::create(*temporary), tries);
            }
        }

        static const CXXCatchStmt* catch_stmt(const CFGBlock* block) {
            for (const auto& element : *block)
                if (const auto item = element.getAs<CFGStmt>())
                    if (const auto* catch_node = dyn_cast<CXXCatchStmt>(item->getStmt()))
                        return catch_node;
            return nullptr;
        }

        static bool defaulted_assignment_call(const CallExpr* call, const Expr*& destination,
                                              const Expr*& source, bool& move) {
            const auto* method = dyn_cast_or_null<CXXMethodDecl>(call->getDirectCallee());
            if (!method || !method->isDefaulted() || method->getOverloadedOperator() != OO_Equal)
                return false;
            if (const auto* op = dyn_cast<CXXOperatorCallExpr>(call)) {
                if (op->getNumArgs() != 2) return false;
                destination = op->getArg(0);
                source = op->getArg(1);
            } else if (const auto* member = dyn_cast<CXXMemberCallExpr>(call)) {
                if (member->getNumArgs() != 1) return false;
                destination = member->getImplicitObjectArgument();
                source = member->getArg(0);
            } else {
                return false;
            }
            move = method->isMoveAssignmentOperator();
            return true;
        }

        bool transfer(
            const CFGBlock* block, llvm::BitVector& facts, bool diagnose,
            const Stmt* stop_before = nullptr,
            llvm::function_ref<void(const CFGImplicitDtor&, const llvm::BitVector&)> on_dtor = {},
            llvm::function_ref<void(const ValueDecl*, const CXXDefaultInitExpr*,
                                    const llvm::BitVector&)> on_dmi_throw = {}) {
            for (const auto& element : *block) {
                if (const auto dtor = element.getAs<CFGImplicitDtor>();
                    dtor && on_dtor && potentially_throwing_dtor(*dtor))
                    on_dtor(*dtor, facts);
                if (auto item = element.getAs<CFGInitializer>()) {
                    const auto* init = item->getInitializer();
                    if (init->isDelegatingInitializer())
                        write(facts, {fn, {}});
                    else if (init->isMemberInitializer())
                        write(facts, {fn, {init->getMember()}}, defaults_only(init->getInit()));
                    continue;
                }
                auto item = element.getAs<CFGStmt>();
                if (!item) continue;
                const auto* stmt = item->getStmt();
                if (stmt == stop_before) break;
                if (const auto* expr = dyn_cast<Expr>(stmt)) {
                    if (const auto* default_init = dyn_cast<CXXDefaultInitExpr>(expr)) {
                        write_default_member_prefix(facts, default_init);
                        const ValueDecl* dmi_root = nullptr;
                        if (on_dmi_throw) {
                            const auto it = default_member_inits.find(default_init);
                            if (it != default_member_inits.end()) dmi_root = it->second.root;
                        }
                        bool dmi_stops = false;
                        if (on_dmi_throw) {
                            read_default_member(
                                facts, default_init, diagnose, nullptr,
                                [&](const llvm::BitVector& at_throw) {
                                    on_dmi_throw(dmi_root, default_init, at_throw);
                                },
                                &dmi_stops);
                        } else {
                            read_default_member(facts, default_init, diagnose, nullptr, {},
                                                &dmi_stops);
                        }
                        if (dmi_stops) return false;
                        if (cannot_complete_normally(default_init->getExpr())) {
                            return false;
                        }
                    }
                    write_aggregate_prefix(facts, expr);
                    if (const auto it = branch_reads.find(expr); it != branch_reads.end()) {
                        auto path = pointer_read_arms.contains(expr) ? pointee(expr, 0)
                                                                      : location(expr);
                        path.fields.append(it->second.begin(), it->second.end());
                        read_path(facts, path, expr, diagnose);
                    }
                    if (const auto it = copy_branch_reads.find(expr); it != copy_branch_reads.end()) {
                        auto path = pointer_read_arms.contains(expr) ? pointee(expr, 0)
                                                                      : location(expr);
                        path.fields.append(it->second.suffix.begin(), it->second.suffix.end());
                        read_defaulted_copy_path(facts, path, expr,
                                                 expr->getType().getNonReferenceType(), diagnose,
                                                 it->second.move, it->second.assignment);
                    }
                }
                if (const auto* decl = dyn_cast<DeclStmt>(stmt)) {
                    for (const auto* d : decl->decls())
                        if (const auto* v = dyn_cast<VarDecl>(d))
                            {
                                write(facts, {v, {}}, defaults_only(v->getInit()));
                                if (const auto pointer_fact = conditional_pointer_indices.find(v);
                                    pointer_fact != conditional_pointer_indices.end())
                                    for (unsigned i = pointer_fact->second.first;
                                         i < pointer_fact->second.second; ++i)
                                        facts.reset(i);
                            }
                } else if (const auto* cast = dyn_cast<CastExpr>(stmt)) {
                    if (cast->getCastKind() == CK_LValueToRValue ||
                        cast->getCastKind() == CK_LValueToRValueBitCast)
                        read(facts, cast->getSubExpr(), diagnose);
                } else if (const auto* op = dyn_cast<BinaryOperator>(stmt)) {
                    if (!op->isAssignmentOp()) continue;
                    if (op->isCompoundAssignmentOp()) read(facts, op->getLHS(), diagnose);
                    write_lvalue(facts, op->getLHS());
                } else if (const auto* op = dyn_cast<UnaryOperator>(stmt)) {
                    if (!op->isIncrementDecrementOp()) continue;
                    read(facts, op->getSubExpr(), diagnose);
                    write_lvalue(facts, op->getSubExpr());
                } else if (const auto* ctor = dyn_cast<CXXConstructExpr>(stmt)) {
                    const auto* c = ctor->getConstructor();
                    if (c->isCopyOrMoveConstructor() && c->isDefaulted() && ctor->getNumArgs())
                        read_defaulted_copy(facts, ctor->getArg(0), diagnose,
                                            c->isMoveConstructor(), false);
                } else if (const auto* call = dyn_cast<CallExpr>(stmt)) {
                    const Expr* destination = nullptr;
                    const Expr* source = nullptr;
                    bool move = false;
                    if (defaulted_assignment_call(call, destination, source, move)) {
                        read_defaulted_copy(facts, source, diagnose, move, true);
                        write_defaulted_assignment(facts, destination, move);
                    } else if (const auto* out = overflow_output(call)) {
                        write(facts, pointee(out, 0));
                    }
                }
            }
            return true;
        }

        // For an lvalue conditional Clang emits a single conversion at
        // the join. Check the selected operand in its own predecessor so
        // writes on that path and unreachable arms are handled correctly.
        void collect_read(const Expr* expr, bool arm = false,
                          llvm::ArrayRef<const FieldDecl*> suffix = {}) {
            expr = expr->IgnoreParenImpCasts();
            if (const auto* cast = dyn_cast<ExplicitCastExpr>(expr);
                cast && cast->getCastKind() == CK_NoOp) {
                collect_read(cast->getSubExpr(), arm, suffix);
                return;
            }
            if (const auto* choose = dyn_cast<ChooseExpr>(expr);
                choose && !choose->isConditionDependent()) {
                collect_read(choose->getChosenSubExpr(), arm, suffix);
                return;
            }
            if (const auto* unary = dyn_cast<UnaryOperator>(expr);
                unary && unary->getOpcode() == UO_Deref) {
                const auto* base = pointer_base(unary->getSubExpr());
                if (const auto* cond = dyn_cast<ConditionalOperator>(base)) {
                    mark_pointer_arm(cond->getTrueExpr());
                    mark_pointer_arm(cond->getFalseExpr());
                    collect_read(cond->getTrueExpr(), true, suffix);
                    collect_read(cond->getFalseExpr(), true, suffix);
                } else if (const auto* cond = dyn_cast<BinaryConditionalOperator>(base)) {
                    mark_pointer_arm(cond->getCommon());
                    mark_pointer_arm(cond->getFalseExpr());
                    collect_read(cond->getCommon(), true, suffix);
                    collect_read(cond->getFalseExpr(), true, suffix);
                } else {
                    if (arm) {
                        mark_pointer_arm(unary->getSubExpr());
                        branch_reads[unary->getSubExpr()] = {suffix.begin(), suffix.end()};
                    }
                    collect_read(unary->getSubExpr(), arm, suffix);
                }
                return;
            }
            if (const auto* member = dyn_cast<MemberExpr>(expr)) {
                if (const auto* field = dyn_cast<FieldDecl>(member->getMemberDecl())) {
                    if (member->isArrow()) {
                        llvm::SmallVector<const FieldDecl*, 4> next(suffix.begin(), suffix.end());
                        next.insert(next.begin(), field);
                        const auto* base = pointer_base(member->getBase());
                        if (const auto* cond = dyn_cast<ConditionalOperator>(base)) {
                            mark_pointer_arm(cond->getTrueExpr());
                            mark_pointer_arm(cond->getFalseExpr());
                            collect_read(cond->getTrueExpr(), true, next);
                            collect_read(cond->getFalseExpr(), true, next);
                        } else if (const auto* cond =
                                       dyn_cast<BinaryConditionalOperator>(base)) {
                            mark_pointer_arm(cond->getCommon());
                            mark_pointer_arm(cond->getFalseExpr());
                            collect_read(cond->getCommon(), true, next);
                            collect_read(cond->getFalseExpr(), true, next);
                        } else if (arm) {
                            branch_reads[expr] = {suffix.begin(), suffix.end()};
                        }
                        return;
                    }
                    llvm::SmallVector<const FieldDecl*, 4> next(suffix.begin(), suffix.end());
                    next.insert(next.begin(), field);
                    collect_read(member->getBase(), arm, next);
                    return;
                }
            }
            if (const auto* cond = dyn_cast<ConditionalOperator>(expr)) {
                collect_read(cond->getTrueExpr(), true, suffix);
                collect_read(cond->getFalseExpr(), true, suffix);
            } else if (const auto* cond = dyn_cast<BinaryConditionalOperator>(expr)) {
                collect_read(cond->getCommon(), true, suffix);
                collect_read(cond->getFalseExpr(), true, suffix);
            } else if (const auto* op = dyn_cast<BinaryOperator>(expr);
                       op && op->getOpcode() == BO_Comma) {
                if (cannot_complete_normally(op->getLHS())) return;
                collect_read(op->getRHS(), arm, suffix);
            } else if (arm) {
                branch_reads[expr] = {suffix.begin(), suffix.end()};
            }
        }

        void collect_copy_read(const Expr* expr, bool move, bool assignment, bool arm = false,
                               llvm::ArrayRef<const FieldDecl*> suffix = {}) {
            expr = expr->IgnoreParenImpCasts();
            if (const auto* cast = dyn_cast<ExplicitCastExpr>(expr);
                cast && cast->getCastKind() == CK_NoOp) {
                collect_copy_read(cast->getSubExpr(), move, assignment, arm, suffix);
                return;
            }
            if (const auto* choose = dyn_cast<ChooseExpr>(expr);
                choose && !choose->isConditionDependent()) {
                collect_copy_read(choose->getChosenSubExpr(), move, assignment, arm, suffix);
                return;
            }
            if (const auto* unary = dyn_cast<UnaryOperator>(expr);
                unary && unary->getOpcode() == UO_Deref) {
                const auto* base = pointer_base(unary->getSubExpr());
                if (const auto* cond = dyn_cast<ConditionalOperator>(base)) {
                    mark_pointer_arm(cond->getTrueExpr());
                    mark_pointer_arm(cond->getFalseExpr());
                    collect_copy_read(cond->getTrueExpr(), move, assignment, true, suffix);
                    collect_copy_read(cond->getFalseExpr(), move, assignment, true, suffix);
                } else if (const auto* cond = dyn_cast<BinaryConditionalOperator>(base)) {
                    mark_pointer_arm(cond->getCommon());
                    mark_pointer_arm(cond->getFalseExpr());
                    collect_copy_read(cond->getCommon(), move, assignment, true, suffix);
                    collect_copy_read(cond->getFalseExpr(), move, assignment, true, suffix);
                } else {
                    if (arm) {
                        mark_pointer_arm(unary->getSubExpr());
                        copy_branch_reads[unary->getSubExpr()] = {
                            move, assignment,
                            llvm::SmallVector<const FieldDecl*, 4>(suffix)};
                    }
                    collect_copy_read(unary->getSubExpr(), move, assignment, arm, suffix);
                }
                return;
            }
            if (const auto* materialized = dyn_cast<MaterializeTemporaryExpr>(expr)) {
                collect_copy_read(materialized->getSubExpr(), move, assignment, arm, suffix);
            } else if (const auto* member = dyn_cast<MemberExpr>(expr)) {
                if (const auto* field = dyn_cast<FieldDecl>(member->getMemberDecl())) {
                    if (member->isArrow()) {
                        llvm::SmallVector<const FieldDecl*, 4> next(suffix.begin(), suffix.end());
                        next.insert(next.begin(), field);
                        const auto* base = pointer_base(member->getBase());
                        if (const auto* cond = dyn_cast<ConditionalOperator>(base)) {
                            mark_pointer_arm(cond->getTrueExpr());
                            mark_pointer_arm(cond->getFalseExpr());
                            collect_copy_read(cond->getTrueExpr(), move, assignment, true, next);
                            collect_copy_read(cond->getFalseExpr(), move, assignment, true, next);
                        } else if (const auto* cond =
                                       dyn_cast<BinaryConditionalOperator>(base)) {
                            mark_pointer_arm(cond->getCommon());
                            mark_pointer_arm(cond->getFalseExpr());
                            collect_copy_read(cond->getCommon(), move, assignment, true, next);
                            collect_copy_read(cond->getFalseExpr(), move, assignment, true, next);
                        } else if (arm) {
                            copy_branch_reads[expr] = {move, assignment,
                                                       llvm::SmallVector<const FieldDecl*, 4>(suffix)};
                        }
                        return;
                    }
                    llvm::SmallVector<const FieldDecl*, 4> next(suffix.begin(), suffix.end());
                    next.insert(next.begin(), field);
                    collect_copy_read(member->getBase(), move, assignment, arm, next);
                }
            } else if (const auto* cond = dyn_cast<ConditionalOperator>(expr)) {
                collect_copy_read(cond->getTrueExpr(), move, assignment, true, suffix);
                collect_copy_read(cond->getFalseExpr(), move, assignment, true, suffix);
            } else if (const auto* cond = dyn_cast<BinaryConditionalOperator>(expr)) {
                collect_copy_read(cond->getCommon(), move, assignment, true, suffix);
                collect_copy_read(cond->getFalseExpr(), move, assignment, true, suffix);
            } else if (const auto* op = dyn_cast<BinaryOperator>(expr);
                       op && op->getOpcode() == BO_Comma) {
                if (cannot_complete_normally(op->getLHS())) return;
                collect_copy_read(op->getRHS(), move, assignment, arm, suffix);
            } else if (arm) {
                copy_branch_reads[expr] = {move, assignment,
                                           llvm::SmallVector<const FieldDecl*, 4>(suffix)};
            }
        }

        void collect(const Stmt* stmt) {
            if (const auto* cast = dyn_cast<CastExpr>(stmt);
                cast && (cast->getCastKind() == CK_LValueToRValue ||
                         cast->getCastKind() == CK_LValueToRValueBitCast))
                collect_read(cast->getSubExpr());
            if (const auto* ctor = dyn_cast<CXXConstructExpr>(stmt)) {
                const auto* c = ctor->getConstructor();
                if (c->isCopyOrMoveConstructor() && c->isDefaulted() && ctor->getNumArgs())
                    collect_copy_read(ctor->getArg(0), c->isMoveConstructor(), false);
                if (visitor.should_analyze_nested_constructor(ctor))
                    visitor.analyze(c);
            }
            if (const auto* call = dyn_cast<CallExpr>(stmt)) {
                const Expr* destination = nullptr;
                const Expr* source = nullptr;
                bool move = false;
                if (defaulted_assignment_call(call, destination, source, move))
                    collect_copy_read(source, move, true);
            }
            if (const auto* op = dyn_cast<BinaryOperator>(stmt); op && op->isCompoundAssignmentOp())
                collect_read(op->getLHS());
            if (const auto* op = dyn_cast<UnaryOperator>(stmt); op && op->isIncrementDecrementOp())
                collect_read(op->getSubExpr());
            if (const auto* decl = dyn_cast<DeclStmt>(stmt)) {
                for (const auto* d : decl->decls())
                    if (const auto* v = dyn_cast<VarDecl>(d);
                        v && v->hasLocalStorage() && !v->isImplicit()) {
                        track(v, v->getType());
                        const auto* init = v->getInit();
                        if (v->getType()->isPointerType() && init) {
                            const auto* address = dyn_cast<UnaryOperator>(
                                init->IgnoreParenImpCasts());
                            if (address && address->getOpcode() == UO_AddrOf) {
                                const auto* addressed = address->getSubExpr()->IgnoreParenImpCasts();
                                if (isa<ConditionalOperator>(addressed) ||
                                    isa<BinaryConditionalOperator>(addressed))
                                    conditional_pointer_indices.try_emplace(v, std::make_pair(0u, 0u));
                            }
                        }
                        const auto* aggregate = destination_aggregate(init);
                        const auto* record = v->getType()->getAsCXXRecordDecl();
                        if (aggregate && record && record->isAggregate())
                            register_aggregate_expr(init, {v, {}}, 0);
                    }
            }
            // Any use other than reading the pointer value may rebind it
            // or allow a reference to the pointer itself to escape.
            const auto* ref = dyn_cast<DeclRefExpr>(stmt);
            if (!ref || !ref->getType()->isPointerType()) return;
            const auto* v = dyn_cast<VarDecl>(ref->getDecl());
            if (!v || !v->hasLocalStorage() || v->getType().isConstQualified()) return;
            const Expr* use = ref;
            const ImplicitCastExpr* cast = nullptr;
            for (;;) {
                const auto parents = visitor.context.getParents(*use);
                if (parents.size() != 1) break;
                if (const auto* paren = parents[0].get<ParenExpr>()) {
                    use = paren;
                    continue;
                }
                if (const auto* conditional = parents[0].get<ConditionalOperator>()) {
                    use = conditional;
                    continue;
                }
                if (const auto* comma = parents[0].get<BinaryOperator>();
                    comma && comma->getOpcode() == BO_Comma && comma->getRHS() == use) {
                    use = comma;
                    continue;
                }
                cast = parents[0].get<ImplicitCastExpr>();
                break;
            }
            if (!cast || cast->getCastKind() != CK_LValueToRValue) unstable.insert(v);
        }

        void run(const CFG& cfg) {
            const auto* ctor = dyn_cast<CXXConstructorDecl>(fn);
            if (ctor) track(fn, ctor->getThisType()->getPointeeType());
            for (const auto* block : cfg)
                for (const auto& element : *block)
                    if (auto item = element.getAs<CFGStmt>()) {
                        collect(item->getStmt());
                    } else if (auto item = element.getAs<CFGInitializer>()) {
                        const auto* initializer = item->getInitializer();
                        if (!initializer->isMemberInitializer()) continue;
                        const auto* expr = initializer->getInit();
                        const auto* aggregate = destination_aggregate(expr);
                        const auto* record = aggregate
                                                 ? aggregate->getType().getNonReferenceType()
                                                       ->getAsCXXRecordDecl()
                                                 : nullptr;
                        if (record && record->isAggregate())
                            register_aggregate_expr(expr, {fn, {initializer->getMember()}}, 0);
                    }
            for (auto& [pointer, range] : conditional_pointer_indices) {
                range.first = leaves.size();
                Path pointer_path{pointer, {}};
                add_leaves(pointer->getType()->getPointeeType(), pointer_path, false);
                range.second = leaves.size();
            }
            if (objects > object_limit) {
                report(fn->getSourceRange(), "incomplete definite initialization analysis");
                return;
            }
            if (leaves.empty()) return;
            // Start with the first reachable predecessor. Subsequent paths
            // can only remove facts, including back edges from later iterations.
            std::map<const CFGBlock*, llvm::BitVector> incoming;
            incoming.emplace(&cfg.getEntry(), llvm::BitVector(leaves.size()));
            std::deque<const CFGBlock*> work{&cfg.getEntry()};
            llvm::SmallVector<std::pair<const CFGBlock*, const CXXCatchStmt*>, 4> catch_blocks;
            for (const auto* candidate : cfg)
                if (const auto* catch_node = catch_stmt(candidate))
                    catch_blocks.push_back({candidate, catch_node});
            llvm::SmallPtrSet<const CFGBlock*, 16> function_try_handlers;
            if (const auto* ctor = dyn_cast<CXXConstructorDecl>(fn);
                ctor && isa<CXXTryStmt>(fn->getBody())) {
                const auto* function_try = cast<CXXTryStmt>(fn->getBody());
                llvm::SmallVector<const CFGBlock*, 8> pending;
                for (const auto& [candidate, catch_node] : catch_blocks) {
                    bool handler = false;
                    for (unsigned i = 0; i < function_try->getNumHandlers(); ++i)
                        handler |= function_try->getHandler(i) == catch_node;
                    if (handler && function_try_handlers.insert(candidate).second)
                        pending.push_back(candidate);
                }
                while (!pending.empty()) {
                    const auto* block = pending.pop_back_val();
                    for (const auto& edge : block->succs()) {
                        const auto* next = edge.getReachableBlock();
                        if (next && next != &cfg.getExit() &&
                            function_try_handlers.insert(next).second)
                            pending.push_back(next);
                    }
                }
            }
            while (!work.empty()) {
                const auto* block = work.front();
                work.pop_front();
                auto facts = incoming.at(block);
                llvm::BitVector pre_exception = facts;
                const Stmt* tail_stmt = nullptr;
                const TailEhKind tail_kind = tail_eh_kind(block);
                const bool throwing_tail = tail_kind == TailEhKind::PotentiallyThrowing;
                const bool nonthrowing_eh_tail = tail_kind == TailEhKind::NonThrowing;
                if (throwing_tail) {
                    if (const auto item = block->back().getAs<CFGStmt>())
                        tail_stmt = item->getStmt();
                    if (tail_stmt) transfer(block, pre_exception, false, tail_stmt);
                }
                auto propagate_handlers = [&](llvm::ArrayRef<const CXXTryStmt*> enclosing_tries,
                                              const llvm::BitVector& at_throw) {
                    for (const auto* enclosing_try : enclosing_tries)
                        for (const auto& [catch_block, catch_node] : catch_blocks) {
                            bool belongs = false;
                            for (unsigned i = 0; i < enclosing_try->getNumHandlers(); ++i)
                                belongs |= enclosing_try->getHandler(i) == catch_node;
                            if (!belongs) continue;
                            auto [it, fresh] = incoming.try_emplace(catch_block, at_throw);
                            if (fresh) {
                                work.push_back(catch_block);
                            } else {
                                auto joined = it->second;
                                joined &= at_throw;
                                if (joined != it->second) {
                                    it->second = std::move(joined);
                                    work.push_back(catch_block);
                                }
                            }
                        }
                };
                auto propagate_dtor = [&](const CFGImplicitDtor& dtor,
                                          const llvm::BitVector& at_dtor) {
                    llvm::SmallVector<const CXXTryStmt*, 4> enclosing_tries;
                    enclosing_tries_for_dtor(dtor, enclosing_tries);
                    propagate_handlers(enclosing_tries, at_dtor);
                };
                auto propagate_dmi_throw = [&](const ValueDecl* root,
                                               const CXXDefaultInitExpr* init,
                                               const llvm::BitVector& at_throw) {
                    llvm::SmallVector<const CXXTryStmt*, 4> tries;
                    if (root)
                        this->enclosing_tries(DynTypedNode::create(*root), tries);
                    else if (init)
                        this->enclosing_tries(DynTypedNode::create(*init), tries);
                    propagate_handlers(tries, at_throw);
                };
                const bool completes = transfer(block, facts, false, nullptr, propagate_dtor,
                                                propagate_dmi_throw);
                if (!completes) continue;
                unsigned edge_index = 0;
                for (const auto& edge : block->succs()) {
                    // CFG exception edges follow the normal continuation; preserve edge 0.
                    const unsigned current_edge = edge_index++;
                    const auto* next = edge.getReachableBlock();
                    if (!next) continue;
                    // Clang's CFGBuilder with AddEHEdges=true still attaches an exception
                    // successor (edge > 0) to some non-throwing calls (e.g. noexcept member
                    // calls and noexcept function-pointer calls). Ignore that dead EH edge.
                    if (nonthrowing_eh_tail && current_edge > 0) continue;
                    if (next == &cfg.getExit() &&
                        (block->hasNoReturnElement() ||
                         function_try_handlers.contains(block) ||
                         (!block->empty() && block->back().getAs<CFGStmt>() &&
                          isa<CXXThrowExpr>(block->back().castAs<CFGStmt>().getStmt())) ||
                         (throwing_tail && current_edge > 0))) {
                        continue;
                    }
                    const auto& outgoing = (tail_stmt && current_edge > 0) ? pre_exception : facts;
                    auto [it, fresh] = incoming.try_emplace(next, outgoing);
                    if (!fresh) {
                        auto joined = it->second;
                        joined &= outgoing;
                        if (joined == it->second) continue;
                        it->second = std::move(joined);
                    }
                    work.push_back(next);
                }
            }
            for (const auto& [block, start] : incoming) {
                auto facts = start;
                transfer(block, facts, true);
            }
            const auto exit = incoming.find(&cfg.getExit());
            if (!ctor || !ctor->isUserProvided() || ctor->isInheritingConstructor() ||
                exit == incoming.end())
                return;
            auto [begin, end] = slots.lookup(fn);
            for (unsigned i = begin; i < end; ++i)
                if (!exit->second.test(i))
                    report(ctor->getLocation(), "constructor may leave field '" +
                                                    leaves[i].path.name() + "' uninitialized");
        }
    };

public:
    static constexpr llvm::StringLiteral gate_name = "init";
    UafWarnings warnings;
    DefiniteInitVisitor(ASTContext& context, std::string checkout)
        : context(context), checkout(std::move(checkout)) {}

    bool shouldVisitTemplateInstantiations() const { return true; }

    bool has_static_storage_initializer(const CXXConstructExpr* expr) const {
        DynTypedNode current = DynTypedNode::create(*expr);
        for (unsigned depth = 0; depth < 16; ++depth) {
            const auto parents = context.getParents(current);
            if (parents.size() != 1) return false;
            if (const auto* var = parents[0].get<VarDecl>())
                return var->getStorageDuration() == SD_Static ||
                       var->getStorageDuration() == SD_Thread;
            if (const auto* parent_expr = parents[0].get<Expr>()) {
                if (!isa<ExprWithCleanups>(parent_expr) && !isa<ParenExpr>(parent_expr) &&
                    !isa<ImplicitCastExpr>(parent_expr) && !isa<ExplicitCastExpr>(parent_expr))
                    return false;
                current = DynTypedNode::create(*parent_expr);
                continue;
            }
            return false;
        }
        return false;
    }

    bool analyze(const FunctionDecl* fn) {
        if (!fn->doesThisDeclarationHaveABody() || fn->isDependentContext() ||
            !in_scope(fn->getLocation()) || !fn->getBody() || !visited.insert(fn).second)
            return true;
        CFG::BuildOptions options;
        options.setAllAlwaysAdd();
        options.AddInitializers = true;
        options.AddCXXDefaultInitExprInCtors = true;
        options.AddImplicitDtors = true;
        options.AddTemporaryDtors = true;
        options.AddEHEdges = true;
        auto graph = CFG::buildCFG(fn, fn->getBody(), &context, options);
        Analysis check{*this, fn};
        if (!graph || graph->getNumBlockIDs() > 4096)
            check.report(fn->getSourceRange(), "incomplete definite initialization analysis");
        else
            check.run(*graph);
        return true;
    }

    bool VisitFunctionDecl(const FunctionDecl* fn) {
        return fn->isImplicit() || fn->isDefaulted() || analyze(fn);
    }

    bool should_analyze_nested_constructor(const CXXConstructExpr* expr) const {
        const auto* ctor = expr->getConstructor();
        return ((ctor->isDefaulted() && ctor->isDefaultConstructor()) ||
                ctor->isInheritingConstructor()) &&
               !expr->requiresZeroInitialization() && !has_static_storage_initializer(expr);
    }

    bool VisitCXXConstructExpr(const CXXConstructExpr* expr) {
        const auto* ctor = expr->getConstructor();
        // An implicit default constructor can evaluate a default member
        // initializer that reads an earlier, still indeterminate member.
        if (should_analyze_nested_constructor(expr))
            return analyze(ctor);
        return true;
    }

    bool VisitLambdaExpr(const LambdaExpr* lambda) { return analyze(lambda->getCallOperator()); }
};
