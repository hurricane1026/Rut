// One CFG per function. Concrete intervals are half-open. A symbolic interval
// starts at first and has the length of a stable symbol, bounded by limit.
class InitializedMemoryCheck {
    ASTContext& context;
    UafWarnings& warnings;
    const FunctionDecl* fn;
    static constexpr unsigned max_capacity = 65536;

    struct Range {
        const VarDecl* owner = nullptr;
        unsigned first = 0;
        unsigned limit = 0;
        const VarDecl* length = nullptr;
        unsigned extra = 0; // Read-only, nonnegative constant suffix.
        bool operator==(const Range& other) const {
            return owner == other.owner && first == other.first && limit == other.limit &&
                   length == other.length && extra == other.extra;
        }
    };
    struct Access {
        Range range;
        bool write;
        unsigned current = 0;
    };
    struct Copy {
        Range source;
        Range destination;
        bool move = false;
        bool literal = false;
    };
    llvm::DenseMap<const Stmt*, Access> accesses;
    llvm::DenseMap<const Stmt*, Copy> copies;

    // Disjoint sorted ranges. Consecutive writes coalesce, including across
    // different views of the same array. Holes must survive a join.
    struct Intervals {
        using Segment = std::pair<unsigned, unsigned>;
        llvm::SmallVector<Segment, 4> fixed;
        std::set<std::pair<unsigned, const VarDecl*>> symbolic;

        bool operator==(const Intervals& b) const {
            return fixed == b.fixed && symbolic == b.symbolic;
        }

        void insert(unsigned first, unsigned end) {
            if (first == end) return;
            auto it = fixed.begin();
            while (it != fixed.end() && it->second < first)
                ++it;
            auto last = it;
            while (last != fixed.end() && last->first <= end) {
                first = std::min(first, last->first);
                end = std::max(end, last->second);
                ++last;
            }
            if (it == last)
                fixed.insert(it, {first, end});
            else {
                *it = {first, end};
                fixed.erase(it + 1, last);
            }
        }

        bool covers(unsigned first, unsigned end) const {
            if (first == end) return true;
            for (auto [lo, hi] : fixed) {
                if (lo > first) break;
                if (hi >= end) return true;
            }
            return false;
        }

        void intersect(const Intervals& other) {
            decltype(fixed) common;
            auto b = other.fixed.begin();
            for (auto [lo, hi] : fixed) {
                while (b != other.fixed.end() && b->second <= lo)
                    ++b;
                for (auto j = b; j != other.fixed.end() && j->first < hi; ++j)
                    common.emplace_back(std::max(lo, j->first), std::min(hi, j->second));
            }
            fixed = std::move(common);
        }
    };

    // Saturate at one beyond the largest supported buffer. Negative signed
    // lengths remain unproven until a guard establishes a lower bound.
    struct Bounds {
        int lo;
        unsigned hi;
        bool operator==(const Bounds& b) const { return lo == b.lo && hi == b.hi; }
    };
    struct State {
        std::map<const VarDecl*, Intervals> initialized;
        std::map<const VarDecl*, Bounds> lengths;
        // snprintf reports the would-have-written count. Publish the
        // prefix only once success and non-truncation have been proved.
        std::map<const VarDecl*, Range> pending;
        using Relation = std::pair<const VarDecl*, const VarDecl*>;
        std::set<Relation> at_most;
        llvm::BitVector loop;

        bool operator==(const State& b) const {
            return pending == b.pending && initialized == b.initialized && lengths == b.lengths &&
                   at_most == b.at_most && loop == b.loop;
        }

        void forget(const VarDecl* owner) {
            initialized.at(owner) = {};
            for (auto it = pending.begin(); it != pending.end();) {
                if (it->second.owner == owner)
                    it = pending.erase(it);
                else
                    ++it;
            }
        }
        void join(const State& b) {
            for (auto it = pending.begin(); it != pending.end();) {
                if (!b.pending.count(it->first))
                    it = pending.erase(it);
                else
                    ++it;
            }
            for (auto& [owner, ranges] : initialized) {
                const auto& other = b.initialized.at(owner);
                // A full fixed write on one path can satisfy the other
                // path's symbolic prefix. Test before joining length bounds.
                auto common = ranges.symbolic;
                common.insert(other.symbolic.begin(), other.symbolic.end());
                for (auto it = common.begin(); it != common.end();) {
                    Range r{owner, it->first, 0, it->second};
                    if (!contains(r) || !b.contains(r))
                        it = common.erase(it);
                    else
                        ++it;
                }
                ranges.symbolic = std::move(common);
                ranges.intersect(other);
            }
            for (auto it = at_most.begin(); it != at_most.end();) {
                if (!b.at_most.count(*it))
                    it = at_most.erase(it);
                else
                    ++it;
            }
            for (auto& [length, bounds] : lengths) {
                const auto& other = b.lengths.at(length);
                bounds.lo = std::min(bounds.lo, other.lo);
                bounds.hi = std::max(bounds.hi, other.hi);
            }
            loop &= b.loop;
        }

        Bounds bounds(const Range& r) const {
            if (r.length) {
                auto n = lengths.at(r.length);
                if (n.lo >= 0) n.lo += r.extra;
                n.hi += r.extra;
                return n;
            }
            return {int(r.limit - r.first), r.limit - r.first};
        }

        bool fits(const Range& r) const {
            auto n = bounds(r);
            return n.lo >= 0 && unsigned(n.lo) <= n.hi && n.hi <= r.limit - r.first;
        }

        bool contains(const Range& r) const {
            const auto& set = initialized.at(r.owner);
            if (r.length && !r.extra) {
                for (auto [start, symbol] : set.symbolic) {
                    if (start == r.first &&
                        (symbol == r.length || at_most.count({r.length, symbol})))
                        return true;
                }
            }
            return set.covers(r.first, r.first + bounds(r).hi);
        }

        void materialize(const VarDecl* length) {
            const auto n = lengths.at(length);
            if (auto it = pending.find(length); it != pending.end() && n.lo >= 0 &&
                                                unsigned(n.lo) <= n.hi &&
                                                n.hi < it->second.limit - it->second.first) {
                mark(it->second);
                pending.erase(it);
            }
            if (n.lo <= 0 || unsigned(n.lo) > n.hi) return;
            for (auto& [owner, set] : initialized) {
                for (auto [first, symbol] : set.symbolic)
                    if (symbol == length) set.insert(first, first + n.lo);
            }
        }

        void mark(const Range& r) {
            auto& set = initialized.at(r.owner);
            if (r.length) set.symbolic.emplace(r.first, r.length);
            set.insert(r.first, r.first + bounds(r).lo);
        }
    };
    State entry;

    llvm::DenseSet<unsigned> diagnostics;
    void reject(SourceRange range, const char* reason) {
        if (!diagnostics.insert(range.getBegin().getRawEncoding()).second) return;
        auto& source = context.getSourceManager();
        warnings.report(context, source.getExpansionLoc(range.getBegin()), reason,
                        source.getExpansionRange(range));
    }

    const Stmt* parent(const Stmt* stmt) const {
        const auto parents = context.getParents(*stmt);
        return parents.size() == 1 ? parents[0].get<Stmt>() : nullptr;
    }

    const Stmt* skip_parens(const Stmt* stmt) const {
        while (isa_and_nonnull<ParenExpr, ExprWithCleanups>(stmt))
            stmt = parent(stmt);
        return stmt;
    }

    bool constant(const Expr* expr, unsigned limit, unsigned& result) const {
        if (expr->isValueDependent() || !expr->getType()->isIntegralOrEnumerationType())
            return false;
        auto value = expr->getIntegerConstantExpr(context);
        if (!value || value->isNegative() || value->getLimitedValue() > limit) return false;
        result = value->getZExtValue();
        return true;
    }

    // Views share the array's CFG facts. A binding has one immutable
    // origin in this analysis. Reassignment and escapes are unsupported.
    struct View {
        unsigned offset;
        unsigned length;
        const VarDecl* owner;
    };
    llvm::DenseMap<const VarDecl*, View> views;
    // Incoming buffers have a symbolic extent. Never use the saturation
    // sentinel as a concrete size or a proof for a fixed index.
    llvm::DenseMap<const VarDecl*, const VarDecl*> incoming_sizes;
    llvm::DenseMap<const Stmt*, Range> span_bounds;

    const VarDecl* incoming_size(const Expr* expr) const {
        const auto* call = dyn_cast<CXXMemberCallExpr>(expr->IgnoreParenImpCasts());
        if (!call || !call->getMethodDecl() || !call->getMethodDecl()->getIdentifier())
            return nullptr;
        auto name = call->getMethodDecl()->getName();
        if (name != "size" && name != "size_bytes") return nullptr;
        auto it = views.find(variable(call->getImplicitObjectArgument()));
        return it == views.end() || it->second.length != max_capacity + 1
                   ? nullptr
                   : incoming_sizes.lookup(it->second.owner);
    }

    static const ClassTemplateSpecializationDecl* std_template(QualType type,
                                                               llvm::StringRef name) {
        const auto* record =
            dyn_cast_or_null<ClassTemplateSpecializationDecl>(type->getAsCXXRecordDecl());
        if (!record || !record->isInStdNamespace() || !record->getIdentifier() ||
            record->getName() != name)
            return nullptr;
        return record;
    }

    static bool extent_matches(QualType type, unsigned length) {
        const auto* span = std_template(type, "span");
        if (!span || span->getTemplateArgs().size() != 2) return false;
        const auto& arg = span->getTemplateArgs()[1];
        if (arg.getKind() != TemplateArgument::Integral) return false;
        const auto& extent = arg.getAsIntegral();
        return extent.isAllOnes() || (length <= max_capacity && extent == length);
    }

    bool slice(const CXXMemberCallExpr* call, View& view) const {
        const auto* method = call->getMethodDecl();
        if (!method || !method->getIdentifier()) return false;
        const auto name = method->getName();
        if (name != "first" && name != "last" && name != "subspan") return false;
        const auto argument = [&](unsigned i, unsigned limit, unsigned& result) {
            if (i < call->getNumArgs()) {
                const auto* arg = call->getArg(i);
                if (i == 1 && isa<CXXDefaultArgExpr>(arg)) {
                    result = limit;
                    return true;
                }
                return constant(arg, limit, result);
            }
            const auto* args = method->getTemplateSpecializationArgs();
            if (!args || i >= args->size() || args->get(i).getKind() != TemplateArgument::Integral)
                return false;
            const auto& n = args->get(i).getAsIntegral();
            if (i == 1 && n.isAllOnes()) {
                result = limit;
                return true;
            }
            if (n.getLimitedValue() > limit) return false;
            result = n.getZExtValue();
            return true;
        };
        unsigned first;
        if (!argument(0, view.length, first)) return false;
        if (name == "subspan") {
            view.offset += first;
            if (!argument(1, view.length - first, view.length)) return false;
        } else {
            if (name == "last") view.offset += view.length - first;
            view.length = first;
        }
        return extent_matches(call->getType(), view.length);
    }

    // A symbol must denote the same value throughout this function. Check
    // both direct writes and reference escapes. Loop-local initializers
    // could produce a different value each iteration.
    const VarDecl* symbol(const Expr* expr) {
        if (!expr->getType()->isIntegerType() || expr->getType()->isBooleanType()) return nullptr;
        if (const auto* n = incoming_size(expr)) return n;
        const auto* v = variable(expr);
        return register_length(v) ? v : nullptr;
    }

    bool register_length(const VarDecl* v) {
        if (!v || v->getDeclContext() != fn || !v->getType()->isIntegerType() ||
            v->getType()->isBooleanType() || v->getType().isVolatileQualified())
            return false;
        const auto type = v->getType();
        const unsigned digits = context.getIntWidth(type) - type->isSignedIntegerType();
        if (!entry.lengths.count(v)) {
            if (!isa<ParmVarDecl>(v)) {
                const auto parents = context.getParents(*v);
                const auto* decl = parents.size() == 1 ? parents[0].get<DeclStmt>() : nullptr;
                if (!v->hasInit() || !v->hasLocalStorage() || !decl ||
                    parent(decl) != fn->getBody())
                    return false;
            }
            if (!only_reads(fn->getBody(), v)) return false;
            entry.lengths[v] = {type->isSignedIntegerType() ? -1 : 0,
                                digits > 16 ? max_capacity + 1 : (1u << digits) - 1};
        }
        return true;
    }

    bool range(const Expr* count, View view, Range& out, bool read = false) {
        unsigned n;
        if (known_size(count, n)) {
            if (n > view.length) return false;
            out = {view.owner, view.offset, view.offset + n};
            return true;
        }
        const auto* length = symbol(count);
        unsigned extra = 0;
        if (!length && read) {
            const auto* add = dyn_cast<BinaryOperator>(count->IgnoreParenImpCasts());
            if (!add || add->getOpcode() != BO_Add || !constant(add->getRHS(), view.length, extra))
                return false;
            length = symbol(add->getLHS());
            const auto sum = add->getType();
            const unsigned digits = context.getIntWidth(sum) - sum->isSignedIntegerType();
            if (digits <= 16 && view.length >= (1u << digits)) return false;
        }
        if (!length) return false;
        // A guarded length can also establish that conversion to the sink's
        // count parameter is lossless, even for a narrower parameter.
        const auto type = count->getType();
        const unsigned digits = context.getIntWidth(type) - type->isSignedIntegerType();
        const unsigned limit =
            digits > 16 ? view.length : std::min(view.length, (1u << digits) - 1);
        out = {view.owner, view.offset, view.offset + limit, length, extra};
        return true;
    }

    enum class ResultKind { Elements, UnsignedBytes, SignedBytes, Formatted };
    struct Producer {
        Range output;
        ResultKind kind;
        Range capacity;
    };
    llvm::DenseMap<const Stmt*, Producer> producers;
    llvm::DenseMap<const Stmt*, const VarDecl*> resets;
    llvm::DenseMap<const Stmt*, llvm::SmallVector<Range, 4>> helper_stores;

    bool producer(const CallExpr* call, View view, ResultKind kind, unsigned slot = 2) {
        if (incoming_sizes.count(view.owner) || producers.count(call)) return false;
        // Require the original return type. Truncating a count breaks the
        // link between the call and a later check of its result.
        const Stmt* outer = call;
        while (isa_and_nonnull<ExprWithCleanups, ParenExpr>(parent(outer)))
            outer = parent(outer);
        const auto parents = context.getParents(*outer);
        const auto* result = parents.size() == 1 ? parents[0].get<VarDecl>() : nullptr;
        if (!result || !context.hasSameUnqualifiedType(result->getType(), call->getType()) ||
            !register_length(result))
            return false;
        unsigned count;
        if (kind == ResultKind::Elements && (!constant(call->getArg(1), 1, count) || count != 1))
            return false;
        Range capacity;
        if (kind == ResultKind::Formatted) slot = 1;
        if (slot >= call->getNumArgs() || !range(call->getArg(slot), view, capacity) ||
            (kind == ResultKind::Formatted && capacity.length))
            return false;
        producers[call] = {{view.owner, view.offset, capacity.limit, result}, kind, capacity};
        return true;
    }

    // Infer a deliberately small summary from the actual definition. No
    // effect is assumed for declarations or partial summaries.
    bool summarize(const CallExpr* call, const FunctionDecl* callee, View view) {
        const auto* def = callee->getDefinition();
        if (!def || incoming_sizes.count(view.owner) || def->getNumParams() != 1 ||
            !def->getReturnType()->isVoidType() || !standalone(call))
            return false;
        if (const auto* method = dyn_cast<CXXMethodDecl>(def);
            method && !method->getParent()->isLambda())
            return false;
        const auto* p = def->getParamDecl(0);
        const auto* body = dyn_cast_or_null<CompoundStmt>(def->getBody());
        const bool span = std_template(p->getType().getNonReferenceType(), "span");
        if (!body || (!span && (!p->getType()->isPointerType() ||
                                !byte_element(p->getType()->getPointeeType()))))
            return false;
        llvm::SmallVector<Range, 4> stores;
        for (const auto* stmt : body->body()) {
            const auto* store = dyn_cast<BinaryOperator>(stmt);
            if (!store || store->getOpcode() != BO_Assign ||
                !store->getRHS()->isIntegerConstantExpr(context))
                return false;
            const auto* lhs = store->getLHS()->IgnoreParens();
            const Expr* idx;
            if (span) {
                const auto* sub = dyn_cast<CXXOperatorCallExpr>(lhs);
                if (!sub || sub->getOperator() != OO_Subscript || sub->getNumArgs() != 2 ||
                    variable(sub->getArg(0)) != p)
                    return false;
                idx = sub->getArg(1);
            } else {
                const auto* sub = dyn_cast<ArraySubscriptExpr>(lhs);
                if (!sub || variable(sub->getBase()) != p) return false;
                idx = sub->getIdx();
            }
            unsigned index;
            if (!view.length || !constant(idx, view.length - 1, index)) return false;
            index += view.offset;
            stores.push_back({view.owner, index, index + 1});
        }
        helper_stores[call] = std::move(stores);
        return true;
    }

    static bool contract(const Decl* d, llvm::StringRef name) {
        for (const auto* attr : d->specific_attrs<AnnotateAttr>())
            if (attr->getAnnotation() == name) return true;
        return false;
    }

    bool writer(const CallExpr* call, const Expr* data, View view, unsigned slot) {
        if (slot >= call->getNumArgs() || call->getNumArgs() - slot < 2 ||
            call->getArg(slot)->IgnoreParenImpCasts() != data)
            return false;
        const auto type = call->getArg(slot)->getType();
        const auto size = call->getArg(slot + 1)->getType();
        const auto result = call->getType();
        if (!type->isPointerType() || type->getPointeeType().isConstQualified() ||
            (!type->getPointeeType()->isVoidType() && !byte_element(type->getPointeeType())) ||
            !size->isIntegerType() || size->isBooleanType() || !result->isIntegerType() ||
            result->isBooleanType())
            return false;
        return producer(call, view,
                        result->isSignedIntegerType() ? ResultKind::SignedBytes
                                                      : ResultKind::UnsignedBytes,
                        slot + 1);
    }

    bool prefix(const CallExpr* call, const Expr* data, const Expr* ref, View view) {
        const auto* callee = call->getDirectCallee();
        if (!callee) {
            const auto* targetExpr = call->getCallee()->IgnoreParenImpCasts();
            if (const auto* op = dyn_cast<UnaryOperator>(targetExpr);
                op && op->getOpcode() == UO_Deref)
                targetExpr = op->getSubExpr()->IgnoreParenImpCasts();
            const auto* cb = variable(targetExpr);
            const auto* member = dyn_cast<MemberExpr>(targetExpr);
            const ValueDecl* binding = member ? member->getMemberDecl() : cb;
            if (!binding || !binding->getType()->isFunctionPointerType()) return false;
            const auto* alias = binding->getType()->getAs<TypedefType>();
            for (const Decl* d : {static_cast<const Decl*>(binding),
                                  alias ? static_cast<const Decl*>(alias->getDecl()) : nullptr}) {
                if (!d) continue;
                for (const auto* attr : d->specific_attrs<AnnotateAttr>()) {
                    auto tag = attr->getAnnotation();
                    unsigned slot;
                    if (tag.consume_front("safecpp.writer."))
                        return !tag.getAsInteger(10, slot) && writer(call, data, view, slot);
                }
            }
            // A local function pointer with a single stable target can
            // reuse that function's declaration or visible store summary.
            if (!cb || !cb->hasLocalStorage() || !cb->hasInit() || !only_reads(fn->getBody(), cb))
                return false;
            const auto* init = cb->getInit()->IgnoreParenImpCasts();
            if (const auto* addr = dyn_cast<UnaryOperator>(init);
                addr && addr->getOpcode() == UO_AddrOf)
                init = addr->getSubExpr()->IgnoreParenImpCasts();
            const auto* target = dyn_cast<DeclRefExpr>(init);
            callee = target ? dyn_cast<FunctionDecl>(target->getDecl()) : nullptr;
            if (!callee) return false;
        }
        if (const auto* op = dyn_cast<CXXOperatorCallExpr>(call))
            return op->getOperator() == OO_Call && op->getNumArgs() == 2 &&
                   op->getArg(1)->IgnoreParenImpCasts() == data && summarize(call, callee, view);
        for (unsigned i = 0; i < callee->getNumParams(); ++i)
            if (contract(callee->getParamDecl(i), "safecpp.writes_return"))
                return i + 1 < callee->getNumParams() && writer(call, data, view, i);
        const auto id = callee->getBuiltinID();
        const bool first = call->getNumArgs() && call->getArg(0)->IgnoreParenImpCasts() == data;
        if (first && (id == Builtin::BIfread || id == Builtin::BIsnprintf ||
                      id == Builtin::BI__builtin_snprintf))
            return producer(call, view,
                            id == Builtin::BIfread ? ResultKind::Elements : ResultKind::Formatted);
        const bool system =
            context.getSourceManager().isInSystemHeader(callee->getCanonicalDecl()->getLocation());
        auto consume = [&](const Expr* count) {
            Range r;
            if (!range(count, view, r, true)) return false;
            accesses[ref] = {r, false};
            return true;
        };
        if (first && id == Builtin::BIfwrite && call->getNumArgs() == 4) {
            unsigned size;
            return constant(call->getArg(1), 1, size) && size == 1 && consume(call->getArg(2));
        }
        if (system && callee->isExternC() && callee->getIdentifier() && call->getNumArgs() >= 3 &&
            call->getArg(1)->IgnoreParenImpCasts() == data) {
            const auto name = callee->getName();
            unsigned flags;
            const unsigned argc = call->getNumArgs();
            // Nonzero flags may change the reported byte count or allow
            // the kernel to retain the buffer after the call returns.
            if ((name == "read" && argc == 3) || (name == "pread" && argc == 4) ||
                (((name == "recv" && argc == 4) || (name == "recvfrom" && argc == 6)) &&
                 constant(call->getArg(3), 0, flags)))
                return producer(call, view, ResultKind::SignedBytes);
            if ((name == "write" && argc == 3) || (name == "pwrite" && argc == 4) ||
                (((name == "send" && argc == 4) || (name == "sendto" && argc == 6)) &&
                 constant(call->getArg(3), 0, flags)))
                return consume(call->getArg(2));
        }
        if (first && callee->getQualifiedNameAsString() == "safecpp::detail::reset_init" &&
            variable(data) == view.owner && !incoming_sizes.count(view.owner) && standalone(call)) {
            resets[call] = view.owner;
            return true;
        }
        const bool fill = id == Builtin::BImemset || id == Builtin::BI__builtin_memset;
        const bool move = id == Builtin::BImemmove || id == Builtin::BI__builtin_memmove;
        const bool copy = id == Builtin::BImemcpy || id == Builtin::BI__builtin_memcpy;
        const bool algorithm = system && callee->getIdentifier() && callee->isInStdNamespace();
        const bool copy_n = algorithm && callee->getName() == "copy_n";
        if (first && algorithm && callee->getName() == "fill_n" && call->getNumArgs() == 3) {
            Range r;
            if (incoming_sizes.count(view.owner) || !standalone(call) ||
                !range(call->getArg(1), view, r))
                return false;
            remember_fill_value(call->getArg(2));
            accesses[call] = {r, true};
            return true;
        }
        if ((fill || copy || move || copy_n) && call->getNumArgs() == 3) {
            const auto* source = call->getArg(copy_n ? 0 : 1)->IgnoreParenImpCasts();
            const bool dest = call->getArg(copy_n ? 2 : 0)->IgnoreParenImpCasts() == data;
            if (!dest && (fill || source != data)) return false;
            Range r;
            if (!range(call->getArg(copy_n ? 1 : 2), view, r)) return false;
            // The returned destination pointer must not become an untracked alias.
            if (dest && (incoming_sizes.count(view.owner) || !standalone(call))) return false;
            if (fill) {
                remember_input(call->getArg(1));
                accesses[call] = {r, true};
            } else {
                auto& op = copies[call];
                op.move = move;
                if (dest) {
                    op.destination = r;
                    const auto* literal = dyn_cast<StringLiteral>(source);
                    if (literal && literal->getCharByteWidth() == 1) {
                        op.literal = true;
                        op.source.limit =
                            std::min<uint64_t>(literal->getLength() + 1ULL, max_capacity);
                    } else if (const auto* v = variable(source);
                               v && v->getType()->isArrayType() &&
                               v->getType().isConstQualified() && v->hasInit() &&
                               v->getInit()->isConstantInitializer(context, false)) {
                        op.literal = true;
                        op.source.limit = capacity_of(v->getType());
                    }
                } else
                    op.source = r;
            }
            return true;
        }
        for (unsigned i = 0; i + 1 < callee->getNumParams() && i + 1 < call->getNumArgs(); ++i) {
            if (call->getArg(i)->IgnoreParenImpCasts() != data) continue;
            const auto* param = callee->getParamDecl(i);
            const auto type = param->getType();
            if (!type->isPointerType() ||
                (!type->getPointeeType().isConstQualified() &&
                 !contract(param, "safecpp.initialized")) ||
                !callee->getParamDecl(i + 1)->getType()->isIntegerType())
                return false;
            for (const auto* attr : param->specific_attrs<AnnotateAttr>()) {
                if (attr->getAnnotation() != "safecpp.reads" &&
                    attr->getAnnotation() != "safecpp.initialized")
                    continue;
                return consume(call->getArg(i + 1));
            }
        }
        return first && summarize(call, callee, view);
    }

    bool standalone(const Stmt* stmt) const {
        // A temporary span wraps the whole call in ExprWithCleanups. Compare
        // the outermost expression with the branch or loop body.
        const auto* outer = parent(stmt);
        while (isa_and_nonnull<ParenExpr, ExprWithCleanups>(outer)) {
            stmt = outer;
            outer = parent(stmt);
        }
        if (isa_and_nonnull<CompoundStmt, CaseStmt, DefaultStmt>(outer)) return true;
        if (const auto* branch = dyn_cast_or_null<IfStmt>(outer))
            return branch->getThen() == stmt || branch->getElse() == stmt;
        if (const auto* loop = dyn_cast_or_null<ForStmt>(outer)) return loop->getBody() == stmt;
        if (const auto* loop = dyn_cast_or_null<WhileStmt>(outer)) return loop->getBody() == stmt;
        if (const auto* loop = dyn_cast_or_null<DoStmt>(outer)) return loop->getBody() == stmt;
        return false;
    }

    bool classify(const Expr* ref, View view) {
        const Expr* current = ref;
        const Stmt* use = nullptr;
        // Preserve direct C array indexing. After data()/begin() the pointer
        // may only feed a modeled call, even when the offset is constant.
        bool extracted = false;
        bool span = std_template(ref->getType(), "span") || std_template(ref->getType(), "array");
        for (;;) {
            const auto parents = context.getParents(*current);
            if (parents.size() != 1) return false;
            if (const auto* local = parents[0].get<VarDecl>()) {
                if (local->getType()->isPointerType()) {
                    reject(ref->getSourceRange(),
                           "raw pointer alias of tracked storage is forbidden, use std::span");
                    return true;
                }
                if (!span || !local->hasLocalStorage() || local->getDeclContext() != fn ||
                    !extent_matches(local->getType(), view.length))
                    return false;
                views[local] = view;
                return true;
            }
            use = parents[0].get<Stmt>();
            if (!use) return false;
            if (isa<UnaryExprOrTypeTraitExpr>(use)) return true;
            if (isa<ParenExpr, MaterializeTemporaryExpr, ExprWithCleanups>(use)) {
                current = cast<Expr>(use);
                continue;
            }
            if (const auto* cast = dyn_cast<CXXStaticCastExpr>(use);
                cast && incoming_sizes.count(view.owner) && cast->getType()->isPointerType() &&
                current->getType()->isVoidPointerType() &&
                byte_element(cast->getType()->getPointeeType())) {
                current = cast;
                continue;
            }
            if (const auto* conversion = dyn_cast<ImplicitCastExpr>(use)) {
                const auto kind = conversion->getCastKind();
                if (kind == CK_LValueToRValue && current->getType()->isPointerType() &&
                    incoming_sizes.count(view.owner)) {
                    current = conversion;
                    continue;
                }
                if (kind != CK_ArrayToPointerDecay && kind != CK_NoOp && kind != CK_BitCast &&
                    kind != CK_ConstructorConversion)
                    return false;
                current = conversion;
                continue;
            }
            if (const auto* ctor = dyn_cast<CXXConstructExpr>(use)) {
                if (!std_template(ctor->getType(), "span") || !ctor->getNumArgs() ||
                    ctor->getArg(0) != current || ctor->getNumArgs() > 2)
                    return false;
                if (ctor->getNumArgs() == 2) {
                    if (view.length > max_capacity) {
                        const auto* n = incoming_sizes.lookup(view.owner);
                        if (!n || symbol(ctor->getArg(1)) != n ||
                            context.getIntWidth(n->getType()) >
                                context.getIntWidth(ctor->getArg(1)->getType()))
                            return false;
                        span_bounds[ctor] = {view.owner, 0, view.length, n};
                    } else if (!constant(ctor->getArg(1), view.length, view.length))
                        return false;
                }
                if (!extent_matches(ctor->getType(), view.length)) return false;
                current = ctor;
                span = true;
                continue;
            }
            if (!span) {
                if (const auto* op = dyn_cast<BinaryOperator>(use); op && op->isAdditiveOp()) {
                    reject(ref->getSourceRange(), "pointer arithmetic on tracked storage is "
                                                  "forbidden, use std::span::subspan");
                    return true;
                }
                if (extracted && isa<ArraySubscriptExpr>(use)) {
                    reject(ref->getSourceRange(),
                           "index the tracked array or std::span directly instead of its pointer");
                    return true;
                }
                break;
            }
            if (const auto* call = dyn_cast<CallExpr>(use);
                call && (!isa<CXXOperatorCallExpr>(call) ||
                         cast<CXXOperatorCallExpr>(call)->getOperator() == OO_Call))
                return prefix(call, current->IgnoreParenImpCasts(), ref, view);
            if (const auto* op = dyn_cast<CXXOperatorCallExpr>(use)) {
                if (op->getOperator() != OO_Subscript || op->getNumArgs() != 2 ||
                    op->getArg(0) != current)
                    return false;
                return element(op, op->getArg(1), ref, view);
            }
            if (!isa<MemberExpr>(use)) return false;
            const auto* call = dyn_cast_or_null<CXXMemberCallExpr>(parent(use));
            if (!call || !call->getMethodDecl() || !call->getMethodDecl()->getIdentifier())
                return false;
            auto name = call->getMethodDecl()->getName();
            if (name == "size" || name == "size_bytes" || name == "empty") return true;
            if (view.length > max_capacity) {
                if (name == "back" || name == "last") return false;
                if (name == "first" || name == "subspan") {
                    if (!slice(call, view) || view.offset + view.length > max_capacity)
                        return false;
                    // Forming even an empty subspan requires a valid offset.
                    accesses[call] = {{view.owner, 0, view.offset + view.length}, false};
                    current = call;
                    continue;
                }
            }
            if (name == "front" || name == "back") {
                if (!view.length) return false;
                const unsigned index = view.offset + (name == "front" ? 0 : view.length - 1);
                return element(call, {view.owner, index, index + 1}, ref);
            }
            if (name == "fill" && std_template(current->getType(), "array") &&
                call->getNumArgs() == 1 && standalone(call)) {
                remember_fill_value(call->getArg(0));
                accesses[call] = {{view.owner, view.offset, view.offset + view.length}, true};
                return true;
            }
            if (name == "data" || name == "begin" || name == "cbegin") {
                span = false;
                extracted = true;
            } else if (!slice(call, view))
                return false;
            current = call;
        }
        if (const auto* call = dyn_cast<CallExpr>(use))
            return prefix(call, current->IgnoreParenImpCasts(), ref, view);
        const auto* sub = dyn_cast<ArraySubscriptExpr>(use);
        if (!sub || sub->getBase() != current) return false;
        return element(sub, sub->getIdx(), ref, view);
    }

    // For each (loop, storage offset) reserve two compiler-only facts:
    // current = this iteration stored element i, complete = every iteration
    // reaching the increment so far stored it. Both merge by intersection.
    struct Sweep {
        const ForStmt* loop;
        const VarDecl* counter;
        Range range;
        unsigned current;
        unsigned complete;
    };
    llvm::SmallVector<Sweep, 4> sweeps;
    const ForStmt* active_loop = nullptr;

    bool only_reads(const Stmt* stmt, const VarDecl* counter) const {
        if (!stmt) return true;
        if (const auto* ref = dyn_cast<DeclRefExpr>(stmt); ref && ref->getDecl() == counter) {
            const auto* cast = dyn_cast_or_null<ImplicitCastExpr>(skip_parens(parent(ref)));
            return cast && cast->getCastKind() == CK_LValueToRValue;
        }
        if (const auto* lambda = dyn_cast<LambdaExpr>(stmt))
            for (const auto& capture : lambda->captures())
                if (capture.capturesVariable() && capture.getCapturedVar() == counter) return false;
        if (isa<AsmStmt, GotoStmt, IndirectGotoStmt>(stmt)) return false;
        for (const auto* child : stmt->children())
            if (!only_reads(child, counter)) return false;
        return true;
    }

    bool known_size(const Expr* bound, unsigned& end) const {
        if (constant(bound, max_capacity, end)) return true;
        const auto* size = dyn_cast<CXXMemberCallExpr>(bound->IgnoreParenImpCasts());
        if (!size || !size->getMethodDecl() || !size->getMethodDecl()->getIdentifier())
            return false;
        const auto name = size->getMethodDecl()->getName();
        if (name != "size" && name != "size_bytes") return false;
        auto it = views.find(variable(size->getImplicitObjectArgument()));
        if (it == views.end() || it->second.length > max_capacity) return false;
        end = it->second.length;
        const auto type = bound->getType();
        if (!type->isIntegerType() || type->isBooleanType()) return false;
        const unsigned width = context.getIntWidth(type) - type->isSignedIntegerType();
        return width > 16 || end < (1u << width);
    }

    const Sweep* sweep_for(const Expr* idx, View view) {
        const auto* loop = active_loop;
        if (!loop || !loop->getCond() || !loop->getInc()) return nullptr;
        const auto* init = dyn_cast_or_null<DeclStmt>(loop->getInit());
        if (!init || !init->isSingleDecl()) return nullptr;
        const auto* counter = dyn_cast<VarDecl>(init->getSingleDecl());
        if (!counter || !counter->hasLocalStorage() || !counter->hasInit() ||
            !counter->getType()->isIntegerType() || counter->getType().isVolatileQualified() ||
            variable(idx) != counter)
            return nullptr;
        const auto* cmp = dyn_cast<BinaryOperator>(loop->getCond()->IgnoreParens());
        const auto* step = dyn_cast<UnaryOperator>(loop->getInc()->IgnoreParens());
        if (!cmp ||
            (cmp->getOpcode() != BO_LT && cmp->getOpcode() != BO_LE && cmp->getOpcode() != BO_NE) ||
            variable(cmp->getLHS()) != counter || !step || !step->isIncrementOp() ||
            variable(step->getSubExpr()) != counter || !only_reads(loop->getBody(), counter))
            return nullptr;
        unsigned begin, end;
        if (!constant(counter->getInit(), view.length, begin)) return nullptr;
        const auto type = counter->getType();
        const unsigned digits = context.getIntWidth(type) - type->isSignedIntegerType();
        const unsigned maximum = digits > 16 ? max_capacity : (1u << digits) - 1;
        Range r{view.owner, view.offset + begin, 0};
        if (known_size(cmp->getRHS(), end)) {
            if (cmp->getOpcode() == BO_LE) ++end;
            if (begin > end || end > view.length || end > maximum) return nullptr;
            r.limit = view.offset + end;
        } else {
            r.length = symbol(cmp->getRHS());
            if (!r.length || begin != 0 || cmp->getOpcode() != BO_LT) return nullptr;
            const auto length_type = r.length->getType();
            const unsigned required =
                context.getIntWidth(length_type) - length_type->isSignedIntegerType();
            // The sentinel can stand for an arbitrary callback extent only
            // when the induction variable can represent the entire domain.
            r.limit =
                view.offset + (digits >= required ? view.length : std::min(view.length, maximum));
        }
        for (auto& sweep : sweeps) {
            if (sweep.loop == loop && sweep.range.owner == r.owner &&
                sweep.range.first == r.first) {
                sweep.range.limit = std::min(sweep.range.limit, r.limit);
                return &sweep;
            }
        }
        const unsigned bit = 1 + 2 * sweeps.size();
        sweeps.push_back({loop, counter, r, bit, bit + 1});
        return &sweeps.back();
    }

    bool element(const Expr* sub, const Expr* idx, const Expr* ref, View view) {
        unsigned index;
        if (view.length && constant(idx, view.length - 1, index))
            return element(sub, {view.owner, view.offset + index, view.offset + index + 1}, ref);
        const auto* sweep = sweep_for(idx, view);
        if (!sweep) return false;
        return element(sub, sweep->range, ref, sweep->current);
    }

    bool element(const Expr* sub, Range r, const Expr* ref, unsigned current = 0) {
        const auto* use = skip_parens(parent(sub));
        if (const auto* cast = dyn_cast_or_null<ImplicitCastExpr>(use)) {
            if (cast->getCastKind() != CK_LValueToRValue) return false;
            accesses[ref] = {r, false, current};
            return true;
        }
        const auto* assign = dyn_cast_or_null<BinaryOperator>(use);
        if (incoming_sizes.count(r.owner) || !assign || assign->getOpcode() != BO_Assign ||
            assign->getLHS()->IgnoreParens() != sub || !standalone(assign))
            return false;
        remember_input(assign->getRHS());
        accesses[assign] = {r, true, current};
        return true;
    }

    // Direct scalar assignments are part of the same definite-initialization
    // problem. Only check locals that feed a tracked write or initializer.
    llvm::DenseSet<const VarDecl*> scalar_inputs;
    llvm::DenseMap<const DeclRefExpr*, const VarDecl*> scalar_reads;
    llvm::DenseMap<const Stmt*, const VarDecl*> scalar_stores;
    llvm::DenseMap<const VarDecl*, Intervals> initial;
    using FieldKey = std::pair<const VarDecl*, const FieldDecl*>;
    std::map<FieldKey, View> members;
    llvm::DenseSet<const VarDecl*> records;

    // fill and fill_n bind the value by const reference, so Clang emits
    // no lvalue-to-rvalue conversion at the call site.
    void remember_fill_value(const Expr* value) {
        remember_input(value);
        if (const auto* ref = dyn_cast<DeclRefExpr>(value->IgnoreParenImpCasts()))
            if (const auto* v = dyn_cast<VarDecl>(ref->getDecl())) scalar_reads[ref] = v;
    }

    void remember_input(const Stmt* stmt) {
        if (!stmt) return;
        if (const auto* ref = dyn_cast<DeclRefExpr>(stmt)) {
            const auto* v = dyn_cast<VarDecl>(ref->getDecl());
            if (v && !isa<ParmVarDecl>(v) && v->getDeclContext() == fn && v->hasLocalStorage() &&
                v->getType()->isIntegerType() && scalar_inputs.insert(v).second)
                remember_input(v->getInit());
        }
        for (const auto* child : stmt->children())
            remember_input(child);
    }

    bool byte_element(QualType type) const {
        return type->isAnyCharacterType() && context.getTypeSize(type) == 8;
    }

    unsigned capacity_of(QualType type) const {
        if (const auto* raw = context.getAsConstantArrayType(type)) {
            if (byte_element(raw->getElementType()))
                return raw->getSize().getLimitedValue(max_capacity + 1);
        }
        if (const auto* storage = std_template(type, "array")) {
            const auto& args = storage->getTemplateArgs();
            if (args.size() == 2 && args[0].getKind() == TemplateArgument::Type &&
                byte_element(args[0].getAsType()) &&
                args[1].getKind() == TemplateArgument::Integral)
                return args[1].getAsIntegral().getLimitedValue(max_capacity + 1);
        }
        return 0;
    }

    static bool tracked(const Decl* d) {
        for (const auto* attr : d->specific_attrs<AnnotateAttr>())
            if (attr->getAnnotation() == "safecpp.track_init") return true;
        return false;
    }

    void track(const VarDecl* array) {
        if (array->getDeclContext() != fn) return;
        const auto* record = array->getType()->getAsCXXRecordDecl();
        const auto* init = array->getInit();
        if (init) init = init->IgnoreParenImpCasts();
        if (!tracked(array)) {
            if (!record || !record->hasDefinition() || !array->hasLocalStorage() ||
                context.getSourceManager().isInSystemHeader(record->getLocation()))
                return;
            unsigned offset = 0;
            unsigned field_index = 0;
            const auto* aggregate = dyn_cast_or_null<InitListExpr>(init);
            const bool aligned_initializers = aggregate && !aggregate->hasDesignatedInit();
            for (const auto* field : record->getDefinition()->fields()) {
                if (field->isUnnamedBitField()) continue;
                const auto* field_init =
                    aligned_initializers && field_index < aggregate->getNumInits()
                        ? aggregate->getInit(field_index)
                        : nullptr;
                ++field_index;
                if (!tracked(field)) continue;
                const unsigned capacity = capacity_of(field->getType());
                if (!capacity || capacity > max_capacity - offset || record->isUnion() ||
                    !record->isAggregate() || record->getNumBases()) {
                    reject(array->getSourceRange(), "cannot prove tracked member storage");
                    return;
                }
                // Give each object its own address space. These offsets are
                // logical intervals, independent of object padding and ABI.
                members[{array, field}] = {offset, capacity, array};
                records.insert(array);
                entry.initialized.try_emplace(array);
                if (aggregate && aggregate->isConstantInitializer(context, false))
                    initial[array].insert(offset, offset + capacity);
                else if (field_init && field_init->isConstantInitializer(context, false))
                    initial[array].insert(offset, offset + capacity);
                offset += capacity;
            }
            return;
        }
        const unsigned capacity = capacity_of(array->getType());
        if (!array->hasLocalStorage() || !capacity || capacity > max_capacity) {
            reject(array->getSourceRange(),
                   "SAFECPP_TRACK_INIT requires a local byte array of 1..65536 bytes");
            return;
        }
        // A default-constructed std::array leaves scalar elements unwritten.
        if (init && !isa<CXXConstructExpr>(init)) {
            if (!isa<InitListExpr>(init) && !init->isConstantInitializer(context, false)) {
                reject(array->getSourceRange(), "cannot prove tracked byte array initializer");
                return;
            }
            remember_input(init);
            initial[array].insert(0, capacity);
        } else if (init && cast<CXXConstructExpr>(init)->getNumArgs()) {
            reject(array->getSourceRange(), "cannot prove tracked byte array initializer");
        }
        views[array] = {0, capacity, array};
        entry.initialized.try_emplace(array);
    }

    // Split only repeated, immutable boolean parameter tests. Other
    // conditions retain ordinary must-analysis joins. Three flags bound
    // path growth to at most eight fixed-point runs per function.
    struct FlagTest {
        const ParmVarDecl* flag;
        bool inverted;
    };
    llvm::DenseMap<const IfStmt*, FlagTest> tests;
    llvm::DenseMap<const ParmVarDecl*, unsigned> flags;

    void remember_condition(const IfStmt* branch) {
        if (!branch->getCond()) return;
        const auto* condition = branch->getCond()->IgnoreParenImpCasts();
        const auto* unary = dyn_cast<UnaryOperator>(condition);
        const bool inverted = unary && unary->getOpcode() == UO_LNot;
        if (inverted) condition = unary->getSubExpr();
        const auto* flag = dyn_cast_or_null<ParmVarDecl>(variable(condition));
        if (!flag || !flag->getType()->isBooleanType() || flag->getType().isVolatileQualified() ||
            flag->getDeclContext() != fn)
            return;
        tests[branch] = {flag, inverted};
    }

    void collect(const Stmt* stmt) {
        if (!stmt) return;
        if (const auto* branch = dyn_cast<IfStmt>(stmt)) remember_condition(branch);
        if (const auto* decl = dyn_cast<DeclStmt>(stmt))
            for (const auto* d : decl->decls())
                if (const auto* var = dyn_cast<VarDecl>(d)) track(var);
        if (const auto* lambda = dyn_cast<LambdaExpr>(stmt)) {
            for (const auto& capture : lambda->captures()) {
                if (capture.capturesVariable() &&
                    views.contains(dyn_cast<VarDecl>(capture.getCapturedVar())))
                    return reject(stmt->getSourceRange(),
                                  "tracked byte array cannot escape into a lambda");
            }
        }
        if (const auto* member = dyn_cast<MemberExpr>(stmt)) {
            const auto* field = dyn_cast<FieldDecl>(member->getMemberDecl());
            if (field && tracked(field)) {
                auto it = members.find({variable(member->getBase()), field});
                if (it == members.end() || !classify(member, it->second))
                    reject(stmt->getSourceRange(), "cannot prove access to tracked member array");
            }
        }
        if (const auto* assign = dyn_cast<BinaryOperator>(stmt);
            assign && assign->getOpcode() == BO_Assign) {
            const auto* v = variable(assign->getLHS());
            if (v && v->getType()->isIntegerType() && v->hasLocalStorage() && standalone(assign))
                scalar_stores[stmt] = v;
        }
        if (const auto* ref = dyn_cast<DeclRefExpr>(stmt)) {
            const auto* v = dyn_cast<VarDecl>(ref->getDecl());
            if (v && v->getType()->isIntegerType() && !isa<ParmVarDecl>(v) &&
                v->hasLocalStorage()) {
                const auto* cast = dyn_cast_or_null<ImplicitCastExpr>(skip_parens(parent(ref)));
                if (cast && cast->getCastKind() == CK_LValueToRValue) scalar_reads[ref] = v;
            }
            if (records.contains(v) && !isa_and_nonnull<MemberExpr>(skip_parens(parent(ref))))
                reject(ref->getSourceRange(), "cannot prove use of record with tracked storage");
            auto it = views.find(dyn_cast<VarDecl>(ref->getDecl()));
            if (it != views.end() && !classify(ref, it->second))
                reject(ref->getSourceRange(), "cannot prove access to tracked byte array");
        }
        for (const auto* child : stmt->children()) {
            const auto* loop = dyn_cast<ForStmt>(stmt);
            llvm::SaveAndRestore<const ForStmt*> scope(
                active_loop, loop && child == loop->getBody() ? loop : active_loop);
            collect(child);
        }
    }

    // Refine a stable symbol on a comparison edge. Leave complex expressions
    // unknown. At a merge the hull must include both incoming possibilities.
    void refine(State& state, const BinaryOperator* cmp, bool truth) const {
        if (!cmp || !cmp->isComparisonOp() || cmp->getOpcode() == BO_Cmp) return;
        auto op = cmp->getOpcode();
        const Expr* lhs = cmp->getLHS();
        const Expr* rhs = cmp->getRHS();
        if (!incoming_size(lhs) && !state.lengths.count(variable(lhs))) {
            std::swap(lhs, rhs);
            op = BinaryOperator::reverseComparisonOp(op);
        }
        const auto* v = incoming_size(lhs) ? incoming_size(lhs) : variable(lhs);
        auto it = state.lengths.find(v);
        unsigned n;
        if (it == state.lengths.end() || !lhs->getType()->isIntegerType()) return;
        if (!truth) op = BinaryOperator::negateComparisonOp(op);
        if (auto* other = variable(rhs); other && state.lengths.count(other)) {
            // Record direct comparisons only when signedness cannot reverse
            // the order. No arithmetic on unknown values is needed.
            if (it->second.lo < 0 || state.lengths.at(other).lo < 0) return;
            if (op == BO_GE || op == BO_GT) {
                std::swap(v, other);
                op = BinaryOperator::reverseComparisonOp(op);
            }
            if (op != BO_LT && op != BO_LE && op != BO_EQ) return;
            auto& smaller = state.lengths.at(v);
            auto& larger = state.lengths.at(other);
            state.at_most.emplace(v, other);
            smaller.hi = std::min(smaller.hi, larger.hi);
            larger.lo = std::max(smaller.lo, larger.lo);
            state.materialize(other);
            if (op == BO_EQ) {
                state.at_most.emplace(other, v);
                smaller = larger = {larger.lo, smaller.hi};
                state.materialize(v);
            }
            return;
        }
        if (!known_size(rhs, n)) return;
        auto& b = it->second;
        const unsigned width = context.getIntWidth(lhs->getType());
        const bool converted = b.lo < 0 && v->getType()->isSignedIntegerType() &&
                               lhs->getType()->isUnsignedIntegerType();
        if (converted && width <= 17) return;
        switch (op) {
        case BO_EQ:
            b.lo = std::max(b.lo, int(n));
            b.hi = std::min(b.hi, n);
            break;
        case BO_GE:
        case BO_GT:
            if (!converted) b.lo = std::max(b.lo, int(n) + (op == BO_GT));
            break;
        case BO_LT:
        case BO_LE:
            if (converted) b.lo = std::max(b.lo, 0);
            b.hi = std::min(b.hi, n - (op == BO_LT && n != 0));
            break;
        default:
            break;
        }
        state.materialize(v);
    }

    const char* transfer_copy(State& state, const Copy& op) const {
        const auto& src = op.source;
        const auto& dst = op.destination;
        if (dst.owner && !state.fits(dst)) return "cannot prove copy destination bounds";
        if (!src.owner) {
            if (!op.literal || !dst.owner || state.bounds(dst).hi > src.limit)
                return "cannot prove initialized copy source";
        } else {
            // Validate the pre-copy snapshot before updating the destination.
            if (!state.fits(src)) return "cannot prove copy source bounds";
            if (!state.contains(src)) return "read of byte range not initialized on every path";
            if (src.owner == dst.owner && !op.move) {
                const unsigned gap =
                    std::max(src.first, dst.first) - std::min(src.first, dst.first);
                if (state.bounds(src).hi > gap) return "cannot prove memcpy ranges are disjoint";
            }
        }
        if (dst.owner) state.mark(dst);
        return nullptr;
    }

    void replace_slice(State& state, const Range& output) const {
        // A short write must never expose stale bytes in this slice.
        // Preserve disjoint header/trailer writes and invalidate any
        // loop proof or pending result that could overlap the slice.
        if (output.first == output.limit) return;
        auto& bytes = state.initialized.at(output.owner);
        auto old = std::move(bytes);
        bytes = {};
        for (auto [lo, hi] : old.fixed) {
            if (lo < output.first) bytes.insert(lo, std::min(hi, output.first));
            if (hi > output.limit) bytes.insert(std::max(lo, output.limit), hi);
        }
        auto overlaps = [&](unsigned start, unsigned limit) {
            return start < output.limit && output.first < limit;
        };
        for (auto [start, n] : old.symbolic)
            if (!overlaps(start, start + state.lengths.at(n).hi)) bytes.symbolic.emplace(start, n);
        for (auto pos = state.pending.begin(); pos != state.pending.end();) {
            const auto& prev = pos->second;
            if (prev.owner == output.owner &&
                overlaps(prev.first, prev.first + state.lengths.at(pos->first).hi))
                pos = state.pending.erase(pos);
            else
                ++pos;
        }
        for (const auto& sweep : sweeps) {
            if (sweep.range.owner == output.owner &&
                overlaps(sweep.range.first, sweep.range.limit)) {
                state.loop.reset(sweep.current);
                state.loop.reset(sweep.complete);
            }
        }
    }

    void transfer(const CFGBlock* block, State& state, bool diagnose) {
        for (const auto& element : *block) {
            auto item = element.getAs<CFGStmt>();
            if (!item) continue;
            const auto* stmt = item->getStmt();
            if (const auto* decl = dyn_cast<DeclStmt>(stmt)) {
                for (const auto* d : decl->decls()) {
                    const auto* var = dyn_cast<VarDecl>(d);
                    auto found = state.initialized.find(var);
                    if (found != state.initialized.end()) {
                        state.forget(var);
                        if (const auto init = initial.find(var); init != initial.end())
                            found->second = init->second;
                    }
                    for (const auto& sweep : sweeps) {
                        if (var == sweep.counter) {
                            state.loop.set(sweep.complete);
                            state.loop.reset(sweep.current);
                        }
                        if (var == sweep.range.owner) {
                            state.loop.reset(sweep.complete);
                            state.loop.reset(sweep.current);
                        }
                    }
                }
            }
            for (const auto& sweep : sweeps) {
                if (stmt != sweep.loop->getInc()->IgnoreParens()) continue;
                if (!state.loop.test(sweep.current)) state.loop.reset(sweep.complete);
                state.loop.reset(sweep.current);
            }
            auto forget_record = [&](const VarDecl* owner) {
                state.forget(owner);
                for (const auto& sweep : sweeps)
                    if (sweep.range.owner == owner) {
                        state.loop.reset(sweep.current);
                        state.loop.reset(sweep.complete);
                    }
            };
            if (auto bound = span_bounds.find(stmt);
                bound != span_bounds.end() && !state.fits(bound->second) && diagnose)
                reject(stmt->getSourceRange(), "cannot prove nonnegative callback span length");
            if (auto reset = resets.find(stmt); reset != resets.end()) forget_record(reset->second);
            if (auto it = helper_stores.find(stmt); it != helper_stores.end())
                for (const auto& store : it->second)
                    state.mark(store);
            if (auto it = producers.find(stmt); it != producers.end()) {
                auto output = it->second.output;
                const auto& capacity = it->second.capacity;
                if (!state.fits(capacity)) {
                    if (diagnose) reject(stmt->getSourceRange(), "cannot prove writer capacity");
                    continue;
                }
                output.limit = output.first + state.bounds(capacity).hi;
                if (capacity.length) state.at_most.emplace(output.length, capacity.length);
                replace_slice(state, output);
                const auto kind = it->second.kind;
                if (kind != ResultKind::Formatted)
                    state.lengths.at(output.length) = {kind == ResultKind::SignedBytes ? -1 : 0,
                                                       output.limit - output.first};
                if (kind == ResultKind::Elements || kind == ResultKind::UnsignedBytes) {
                    state.mark(output);
                } else {
                    // A signed read needs a success guard. A formatted result
                    // also needs a strict upper bound to exclude truncation.
                    auto pending = output;
                    if (kind == ResultKind::SignedBytes) ++pending.limit;
                    state.pending[output.length] = pending;
                }
            }
            if (auto write = scalar_stores.find(stmt);
                write != scalar_stores.end() && scalar_inputs.contains(write->second))
                state.initialized.at(write->second).insert(0, 1);
            if (auto it = copies.find(stmt); it != copies.end()) {
                if (auto* error = transfer_copy(state, it->second); error && diagnose)
                    reject(stmt->getSourceRange(), error);
            }
            auto it = accesses.find(stmt);
            if (it == accesses.end()) continue;
            const auto& a = it->second;
            if (!state.fits(a.range)) {
                if (diagnose)
                    reject(stmt->getSourceRange(), "cannot prove access to tracked byte array");
            } else if (a.write) {
                if (a.current)
                    state.loop.set(a.current);
                else
                    state.mark(a.range);
            } else if (diagnose && (!a.current || !state.loop.test(a.current)) &&
                       !state.contains(a.range)) {
                reject(stmt->getSourceRange(), "read of byte range not initialized on every path");
            }
        }
    }

public:
    InitializedMemoryCheck(ASTContext& context, UafWarnings& warnings, const FunctionDecl* fn)
        : context(context), warnings(warnings), fn(fn) {}

    void run() {
        for (unsigned i = 0; i < fn->getNumParams(); ++i) {
            const auto* p = fn->getParamDecl(i);
            if (!contract(p, "safecpp.initialized")) continue;
            const auto* n = i + 1 < fn->getNumParams() ? fn->getParamDecl(i + 1) : nullptr;
            const auto type = p->getType();
            if (!type->isPointerType() ||
                (!type->getPointeeType()->isVoidType() && !byte_element(type->getPointeeType())) ||
                !register_length(n) || !only_reads(fn->getBody(), p)) {
                reject(p->getSourceRange(),
                       "SAFECPP_INITIALIZED requires a stable byte pointer and byte count");
                continue;
            }
            views[p] = {0, max_capacity + 1, p};
            incoming_sizes[p] = n;
            entry.initialized[p].symbolic.emplace(0, n);
        }
        collect(fn->getBody());
        if (entry.initialized.empty()) return;
        // Follow direct local-to-local assignments as well as initializers.
        size_t before;
        do {
            before = scalar_inputs.size();
            for (const auto& [store, v] : scalar_stores)
                if (scalar_inputs.contains(v))
                    remember_input(cast<BinaryOperator>(store)->getRHS());
        } while (before != scalar_inputs.size());
        for (const auto* v : scalar_inputs) {
            entry.initialized.try_emplace(v);
            if (v->hasInit()) initial[v].insert(0, 1);
        }
        for (const auto& [ref, v] : scalar_reads)
            if (scalar_inputs.contains(v)) accesses[ref] = {{v, 0, 1}, false};
        CFG::BuildOptions options;
        options.setAllAlwaysAdd();
        auto graph = CFG::buildCFG(fn, fn->getBody(), &context, options);
        if (!graph || graph->getNumBlockIDs() > 4096) {
            reject(fn->getSourceRange(), "cannot build bounded CFG for tracked byte array");
            return;
        }
        llvm::DenseSet<const Stmt*> represented;
        for (const auto* block : *graph) {
            for (const auto& element : *block)
                if (auto item = element.getAs<CFGStmt>()) represented.insert(item->getStmt());
        }
        for (const auto& [stmt, access] : accesses)
            if (!represented.contains(stmt))
                reject(stmt->getSourceRange(), "cannot locate tracked byte access in control flow");
        const auto require_cfg = [&](const auto& operations) {
            for (const auto& operation : operations)
                if (!represented.contains(operation.first))
                    reject(operation.first->getSourceRange(),
                           "cannot locate tracked operation in control flow");
        };
        require_cfg(span_bounds);
        require_cfg(copies);
        require_cfg(producers);
        require_cfg(resets);
        require_cfg(helper_stores);

        entry.loop.resize(1 + 2 * sweeps.size());
        for (const auto* param : fn->parameters()) {
            if (flags.size() == 3) break;
            unsigned uses = 0;
            for (const auto& test : tests)
                uses += test.second.flag == param;
            if (uses > 1 && only_reads(fn->getBody(), param)) {
                const unsigned mask = 1u << flags.size();
                flags[param] = mask;
            }
        }
        for (unsigned values = 0; values < (1u << flags.size()); ++values)
            solve(*graph, values);
    }

private:
    void solve(const CFG& graph, unsigned values) {
        std::map<const CFGBlock*, State> incoming;
        incoming.emplace(&graph.getEntry(), entry);
        std::deque<const CFGBlock*> pending{&graph.getEntry()};
        while (!pending.empty()) {
            const auto* block = pending.front();
            pending.pop_front();
            auto out = incoming.at(block);
            transfer(block, out, false);
            unsigned successor = 0;
            for (const auto& edge : block->succs()) {
                const bool first = successor++ == 0;
                const auto* next = edge.getReachableBlock();
                if (!next) continue;
                auto path = out;
                if (block->succ_size() == 2) {
                    const auto* term = block->getTerminatorStmt();
                    if (const auto* branch = dyn_cast_or_null<IfStmt>(term)) {
                        const auto test = tests.lookup(branch);
                        const auto mask = flags.lookup(test.flag);
                        if (mask && first != (bool(values & mask) != test.inverted)) continue;
                    }
                    if (isa_and_nonnull<IfStmt, BinaryOperator>(term))
                        refine(path, dyn_cast_or_null<BinaryOperator>(block->getLastCondition()),
                               first);
                    // Clang orders the for-condition successors as body, exit.
                    // A break bypasses the normal exit and contributes its own facts.
                    if (!first) {
                        for (const auto& sweep : sweeps) {
                            if (term == sweep.loop && out.loop.test(sweep.complete) &&
                                out.fits(sweep.range))
                                path.mark(sweep.range);
                        }
                    }
                }
                auto [it, fresh] = incoming.try_emplace(next, path);
                if (!fresh) {
                    auto merged = it->second;
                    merged.join(path);
                    if (merged == it->second) continue;
                    it->second = std::move(merged);
                }
                pending.push_back(next);
            }
        }
        for (const auto& [block, state] : incoming) {
            auto snapshot = state;
            transfer(block, snapshot, true);
        }
    }
};
