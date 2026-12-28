// Object lifetime and byte-operation gate (roadmap #5):
// - Rejects memcpy/memmove/memset/bcopy/bzero (including std:: and __builtin_
//   variants) on non-trivially-copyable or polymorphic object pointers, even
//   when routed through explicit void*/byte-pointer casts.
// - Rejects constant-size bytewise overruns of known objects or arrays.
// - Rejects reinterpreting raw byte storage (char/signed char/unsigned char/
//   std::byte arrays or pointers, including casts through void* from raw byte
//   storage) as a non-implicit-lifetime type, or from under-aligned / undersized
//   byte arrays (including constant byte offsets such as `buf + 1` or `&buf[k]`).
// - Avoids false positives on opaque C callback `void*` context pointers.
class ObjectLifetimeVisitor : public RecursiveASTVisitor<ObjectLifetimeVisitor> {
    ASTContext& context;
    std::string checkout;
    std::set<std::pair<unsigned, std::string>> reported;

    bool in_scope(SourceLocation loc) const {
        const auto& source = context.getSourceManager();
        loc = source.getExpansionLoc(loc);
        if (loc.isInvalid() || source.isInSystemHeader(loc)) return false;
        const auto file = source.getFileEntryRefForID(source.getFileID(loc));
        if (!file) return false;
        const llvm::StringRef name = file->getName();
        const llvm::StringRef real = file->getFileEntry().tryGetRealPathName();
        // Narrow TCB for reviewed safecpp byte/lifetime primitives.
        if (name.ends_with("/safecpp/object_lifetime.h") ||
            real.ends_with("/safecpp/object_lifetime.h") ||
            name.ends_with("/safecpp/bounded_io.h") ||
            real.ends_with("/safecpp/bounded_io.h"))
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
        warnings.report(context, loc, ("[lifetime] " + reason).c_str(), sm.getExpansionRange(range));
    }

    // Strict raw byte element types (excludes opaque `void`).
    static bool is_strict_byte_type(QualType type) {
        type = type.getCanonicalType().getUnqualifiedType();
        if (const auto* bt = type->getAs<BuiltinType>()) {
            switch (bt->getKind()) {
                case BuiltinType::Char_S:
                case BuiltinType::Char_U:
                case BuiltinType::SChar:
                case BuiltinType::UChar:
                    return true;
                default:
                    return false;
            }
        }
        if (const auto* ed = type->getAs<EnumType>()) {
            const auto* decl = ed->getDecl();
            return decl && decl->isInStdNamespace() && decl->getIdentifier() &&
                   decl->getName() == "byte";
        }
        return false;
    }

    static bool is_raw_byte_or_void(QualType type) {
        type = type.getCanonicalType().getUnqualifiedType();
        return type->isVoidType() || is_strict_byte_type(type);
    }

    static const Expr* unwrap_to_pre_void_ptr(const Expr* expr) {
        while (expr) {
            expr = expr->IgnoreParens();
            if (const auto* cast = dyn_cast<ImplicitCastExpr>(expr)) {
                const auto kind = cast->getCastKind();
                if (kind == CK_BitCast || kind == CK_NoOp || kind == CK_LValueToRValue ||
                    kind == CK_ArrayToPointerDecay) {
                    expr = cast->getSubExpr();
                    continue;
                }
            }
            if (const auto* cast = dyn_cast<ExplicitCastExpr>(expr)) {
                const QualType dst = cast->getType().getCanonicalType();
                if (dst->isPointerType() && is_raw_byte_or_void(dst->getPointeeType())) {
                    expr = cast->getSubExpr();
                    continue;
                }
            }
            if (const auto* cleanups = dyn_cast<ExprWithCleanups>(expr)) {
                expr = cleanups->getSubExpr();
                continue;
            }
            break;
        }
        return expr;
    }

    static QualType underlying_object_type(const Expr* expr) {
        const Expr* inner = unwrap_to_pre_void_ptr(expr);
        if (!inner) return {};
        QualType t = inner->getType().getCanonicalType();
        if (t->isConstantArrayType() || t->isIncompleteArrayType()) {
            const auto* arr = t->getAsArrayTypeUnsafe();
            return arr ? arr->getElementType() : QualType{};
        }
        if (t->isPointerType()) return t->getPointeeType();
        return {};
    }

    static bool checked_add_i64(int64_t a, int64_t b, int64_t& out) {
        if ((b > 0 && a > INT64_MAX - b) || (b < 0 && a < INT64_MIN - b)) return false;
        out = a + b;
        return true;
    }

    bool eval_nonneg_u64(const Expr* expr, uint64_t& out) const {
        if (!expr) return false;
        auto val = expr->getIntegerConstantExpr(context);
        if (!val || val->isNegative() || val->getActiveBits() > 64) return false;
        out = val->getZExtValue();
        return true;
    }

    bool eval_signed_i64(const Expr* expr, int64_t& out) const {
        if (!expr) return false;
        auto val = expr->getIntegerConstantExpr(context);
        if (!val) return false;
        if (val->isNegative()) {
            if (!val->isSignedIntN(64)) return false;
            out = val->getSExtValue();
            return true;
        }
        if (val->getActiveBits() > 63) return false;
        out = static_cast<int64_t>(val->getZExtValue());
        return true;
    }

    // Resolve a constant-array object with optional element subscript (`&arr[k]`)
    // and constant element pointer addition (`arr + k`, `k + arr`, `&arr[0] + k`).
    // Deliberately uses IgnoreParenImpCasts rather than unwrap_to_pre_void_ptr so
    // explicit byte-pointer casts like `(char*)int_arr + k` are never misread as
    // element-scaled offsets. Returns false for raw pointers, nested subscripts
    // (e.g., `&m[0][0]`), dynamic indices, negative offsets, or indices > N.
    static const Expr* addr_of_operand(const Expr* expr) {
        if (!expr) return nullptr;
        if (const auto* op = dyn_cast<UnaryOperator>(expr); op && op->getOpcode() == UO_AddrOf)
            return op->getSubExpr();
        if (const auto* call = dyn_cast<CallExpr>(expr);
            call && call->getBuiltinCallee() == Builtin::BI__builtin_addressof &&
            call->getNumArgs() == 1)
            return call->getArg(0);
        return nullptr;
    }

    bool resolve_constant_array_slice(const Expr* expr, uint64_t& elem_bytes, uint64_t& elem_count,
                                      uint64_t& offset_elems, unsigned depth = 0) const {
        if (!expr || depth > 32) return false;
        expr = expr->IgnoreParenImpCasts();

        if (const auto* bin = dyn_cast<BinaryOperator>(expr); bin && bin->getOpcode() == BO_Add) {
            uint64_t k = 0;
            if (eval_nonneg_u64(bin->getRHS(), k) &&
                resolve_constant_array_slice(bin->getLHS(), elem_bytes, elem_count, offset_elems,
                                             depth + 1)) {
                if (offset_elems > elem_count || k > elem_count - offset_elems) return false;
                offset_elems += k;
                return true;
            }
            if (eval_nonneg_u64(bin->getLHS(), k) &&
                resolve_constant_array_slice(bin->getRHS(), elem_bytes, elem_count, offset_elems,
                                             depth + 1)) {
                if (offset_elems > elem_count || k > elem_count - offset_elems) return false;
                offset_elems += k;
                return true;
            }
            return false;
        }

        if (const Expr* addr_sub = addr_of_operand(expr)) {
            const Expr* sub = addr_sub->IgnoreParens();
            const auto* arr_sub = dyn_cast<ArraySubscriptExpr>(sub);
            if (!arr_sub) return false;
            const Expr* base = arr_sub->getBase()->IgnoreParenImpCasts();
            if (isa<ArraySubscriptExpr>(base)) return false;
            uint64_t idx = 0;
            if (!eval_nonneg_u64(arr_sub->getIdx(), idx)) return false;
            if (!resolve_constant_array_slice(base, elem_bytes, elem_count, offset_elems,
                                              depth + 1))
                return false;
            if (offset_elems > elem_count || idx > elem_count - offset_elems) return false;
            offset_elems += idx;
            return true;
        }

        QualType t = expr->getType().getCanonicalType();
        if (const auto* cat = context.getAsConstantArrayType(t)) {
            if (cat->isDependentType()) return false;
            QualType elem = cat->getElementType();
            if (elem->isDependentType() || elem->isIncompleteType() || elem->isVoidType())
                return false;
            if (cat->getSize().getActiveBits() > 64) return false;
            const int64_t qty = context.getTypeSizeInChars(elem).getQuantity();
            if (qty < 0) return false;
            elem_bytes = static_cast<uint64_t>(qty);
            elem_count = cat->getSize().getZExtValue();
            offset_elems = 0;
            return true;
        }
        return false;
    }

    bool known_lvalue_storage_size(const Expr* lvalue, uint64_t& bytes, unsigned depth) const {
        if (!lvalue || depth > 32) return false;
        lvalue = lvalue->IgnoreParenImpCasts();
        // Do not fall back to sizeof(elem) for unresolved array subscripts
        // (e.g., `&p[0]`, `&m[0][0]`, `&arr[dynamic]`, or out-of-range indices).
        if (isa<ArraySubscriptExpr, CallExpr>(lvalue)) return false;
        if (const auto* deref = dyn_cast<UnaryOperator>(lvalue);
            deref && deref->getOpcode() == UO_Deref)
            return known_storage_size(deref->getSubExpr(), bytes, depth + 1);
        if (const auto* bin = dyn_cast<BinaryOperator>(lvalue);
            bin && bin->getOpcode() == BO_Comma)
            return known_lvalue_storage_size(bin->getRHS(), bytes, depth + 1);
        if (const auto* cond = dyn_cast<ConditionalOperator>(lvalue)) {
            uint64_t t_bytes = 0, f_bytes = 0;
            if (!known_lvalue_storage_size(cond->getTrueExpr(), t_bytes, depth + 1) ||
                !known_lvalue_storage_size(cond->getFalseExpr(), f_bytes, depth + 1))
                return false;
            bytes = t_bytes > f_bytes ? t_bytes : f_bytes;
            return true;
        }
        if (const auto* bcond = dyn_cast<BinaryConditionalOperator>(lvalue)) {
            uint64_t t_bytes = 0, f_bytes = 0;
            if (!known_lvalue_storage_size(bcond->getCommon(), t_bytes, depth + 1) ||
                !known_lvalue_storage_size(bcond->getFalseExpr(), f_bytes, depth + 1))
                return false;
            bytes = t_bytes > f_bytes ? t_bytes : f_bytes;
            return true;
        }
        if (const auto* cast = dyn_cast<ExplicitCastExpr>(lvalue))
            return known_lvalue_storage_size(cast->getSubExpr(), bytes, depth + 1);
        if (const auto* ref = dyn_cast<DeclRefExpr>(lvalue)) {
            if (const auto* v = dyn_cast<VarDecl>(ref->getDecl());
                v && v->getType()->isReferenceType()) {
                if (v->hasLocalStorage() && v->hasInit())
                    return known_lvalue_storage_size(v->getInit(), bytes, depth + 1);
                if (is_strict_byte_type(v->getType().getNonReferenceType())) return false;
            }
        }
        QualType sub = lvalue->getType().getCanonicalType();
        if (!sub->isDependentType() && !sub->isIncompleteType() && !sub->isVoidType()) {
            const int64_t qty = context.getTypeSizeInChars(sub).getQuantity();
            if (qty < 0) return false;
            bytes = static_cast<uint64_t>(qty);
            return true;
        }
        return false;
    }

    bool known_storage_size(const Expr* expr, uint64_t& bytes, unsigned depth = 0) const {
        if (depth > 32) return false;
        const Expr* inner = unwrap_to_pre_void_ptr(expr);
        if (!inner) return false;
        uint64_t elem_bytes = 0;
        uint64_t elem_count = 0;
        uint64_t offset_elems = 0;
        if (resolve_constant_array_slice(inner, elem_bytes, elem_count, offset_elems)) {
            if (offset_elems > elem_count) return false;
            const uint64_t remaining = elem_count - offset_elems;
            if (elem_bytes > 0 && remaining > UINT64_MAX / elem_bytes) return false;
            bytes = remaining * elem_bytes;
            return true;
        }
        if (const Expr* addr_sub = addr_of_operand(inner))
            return known_lvalue_storage_size(addr_sub, bytes, depth + 1);
        return false;
    }

    bool implicit_default_ctor_not_deleted(const CXXRecordDecl* rd, unsigned depth = 0) const {
        if (!rd || !rd->hasDefinition() || depth > 32) return false;
        for (const auto* field : rd->fields()) {
            QualType ft = field->getType().getCanonicalType();
            if (ft->isReferenceType()) return false;
            QualType base = context.getBaseElementType(ft);
            if (base.isConstQualified()) return false;
            if (const auto* frd = base->getAsCXXRecordDecl()) {
                if (!frd->hasDefinition()) return false;
                if (frd->hasDefaultConstructor() && !frd->hasTrivialDefaultConstructor())
                    return false;
                bool has_non_deleted_default = false;
                bool saw_default = false;
                for (const auto* ctor : frd->ctors()) {
                    if (!ctor->isDefaultConstructor()) continue;
                    saw_default = true;
                    if (!ctor->isDeleted() && !ctor->isIneligibleOrNotSelected() &&
                        ctor->getAccess() == AS_public) {
                        has_non_deleted_default = true;
                        break;
                    }
                }
                if (saw_default && !has_non_deleted_default) return false;
                if (!saw_default && (!frd->needsImplicitDefaultConstructor() ||
                                     !implicit_default_ctor_not_deleted(frd, depth + 1)))
                    return false;
            }
        }
        for (const auto& base_spec : rd->bases()) {
            const auto* brd = base_spec.getType()->getAsCXXRecordDecl();
            if (!brd || !brd->hasDefinition()) return false;
            bool saw_default = false;
            bool has_non_deleted_default = false;
            for (const auto* ctor : brd->ctors()) {
                if (!ctor->isDefaultConstructor()) continue;
                saw_default = true;
                if (!ctor->isDeleted() && !ctor->isIneligibleOrNotSelected() &&
                    ctor->getAccess() != AS_private) {
                    has_non_deleted_default = true;
                    break;
                }
            }
            if (saw_default && !has_non_deleted_default) return false;
            if (!saw_default && (!brd->needsImplicitDefaultConstructor() ||
                                 !implicit_default_ctor_not_deleted(brd, depth + 1)))
                return false;
        }
        return true;
    }

    bool has_trivial_eligible_ctor(const CXXRecordDecl* rd) const {
        bool has_declared_default = false;
        bool has_declared_copy = false;
        bool has_declared_move = false;
        for (const auto* ctor : rd->ctors()) {
            const bool is_def = ctor->isDefaultConstructor();
            const bool is_copy = ctor->isCopyConstructor();
            const bool is_move = ctor->isMoveConstructor();
            has_declared_default |= is_def;
            has_declared_copy |= is_copy;
            has_declared_move |= is_move;
            if ((is_def || is_copy || is_move) && ctor->isTrivial() && !ctor->isDeleted() &&
                !ctor->isUserProvided() && !ctor->isIneligibleOrNotSelected()) {
                return true;
            }
        }
        // Account for implicitly-declared special constructors not yet materialized
        // in ctors(). Guard overload-resolution queries to avoid Clang assertions.
        if (!has_declared_default && rd->needsImplicitDefaultConstructor() &&
            rd->hasTrivialDefaultConstructor() && implicit_default_ctor_not_deleted(rd))
            return true;
        if (!has_declared_copy && rd->needsImplicitCopyConstructor() &&
            rd->hasTrivialCopyConstructor() && !rd->needsOverloadResolutionForCopyConstructor() &&
            rd->hasSimpleCopyConstructor())
            return true;
        if (!has_declared_move && rd->needsImplicitMoveConstructor() &&
            rd->hasTrivialMoveConstructor() && !rd->needsOverloadResolutionForMoveConstructor() &&
            rd->hasSimpleMoveConstructor())
            return true;
        return false;
    }

    bool is_implicit_lifetime_type(QualType type) const {
        type = type.getCanonicalType().getUnqualifiedType();
        if (type.isNull() || type->isDependentType() || type->isIncompleteType()) return false;
        if (type->isScalarType()) return true;
        if (const auto* arr = context.getAsArrayType(type)) {
            return arr->isConstantArrayType() && is_implicit_lifetime_type(arr->getElementType());
        }
        if (!context.getLangOpts().CPlusPlus) {
            const auto* record = type->getAsRecordDecl();
            return record && record->getDefinition() != nullptr;
        }
        const auto* rd = type->getAsCXXRecordDecl();
        if (!rd || !rd->hasDefinition()) return false;

        const CXXDestructorDecl* dtor = rd->getDestructor();
        // C++23 [class.prop]/14: an aggregate whose destructor is not user-provided
        // (implicit, defaulted, or deleted) is an implicit-lifetime class.
        if (rd->isAggregate() && (!dtor || !dtor->isUserProvided())) return true;

        // Otherwise require a trivial, non-deleted destructor and at least one
        // trivial eligible constructor.
        if (!rd->hasTrivialDestructor()) return false;
        if (dtor) {
            if (dtor->isDeleted() || dtor->isUserProvided()) return false;
        } else if (rd->needsOverloadResolutionForDestructor() ||
                   rd->defaultedDestructorIsDeleted()) {
            return false;
        }
        return has_trivial_eligible_ctor(rd);
    }

    static bool is_nontrivial_or_polymorphic(const ASTContext& ctx, QualType type,
                                             bool check_polymorphic) {
        type = type.getCanonicalType().getUnqualifiedType();
        if (type.isNull() || type->isDependentType() || type->isIncompleteType() ||
            is_raw_byte_or_void(type))
            return false;
        if (!type.isTriviallyCopyableType(ctx)) return true;
        if (check_polymorphic) {
            if (const auto* rd = type->getAsCXXRecordDecl(); rd && rd->hasDefinition()) {
                if (rd->isPolymorphic() || rd->getNumVBases() > 0) return true;
            }
        }
        return false;
    }

    // Resolve a direct byte-array storage declaration plus any constant byte offset
    // (supports `buf`, `&buf[k]`, `buf + k`, and `k + buf`).
    const ValueDecl* direct_storage_decl(const Expr* expr, int64_t& byte_offset) const {
        byte_offset = 0;
        expr = unwrap_to_pre_void_ptr(expr);
        if (!expr) return nullptr;

        if (const auto* bin = dyn_cast<BinaryOperator>(expr);
            bin && (bin->getOpcode() == BO_Add || bin->getOpcode() == BO_Sub)) {
            const Expr* lhs = bin->getLHS()->IgnoreParenImpCasts();
            const Expr* rhs = bin->getRHS()->IgnoreParenImpCasts();
            if (bin->getOpcode() == BO_Add) {
                int64_t delta = 0;
                if (eval_signed_i64(rhs, delta)) {
                    int64_t base_off = 0;
                    int64_t total_off = 0;
                    if (const auto* decl = direct_storage_decl(lhs, base_off)) {
                        if (!checked_add_i64(base_off, delta, total_off)) return nullptr;
                        byte_offset = total_off;
                        return decl;
                    }
                }
                if (eval_signed_i64(lhs, delta)) {
                    int64_t base_off = 0;
                    int64_t total_off = 0;
                    if (const auto* decl = direct_storage_decl(rhs, base_off)) {
                        if (!checked_add_i64(base_off, delta, total_off)) return nullptr;
                        byte_offset = total_off;
                        return decl;
                    }
                }
            }
            return nullptr;
        }

        if (const Expr* addr_sub = addr_of_operand(expr)) expr = addr_sub->IgnoreParens();
        if (const auto* arr = dyn_cast<ArraySubscriptExpr>(expr)) {
            int64_t idx = 0;
            if (eval_signed_i64(arr->getIdx(), idx)) {
                byte_offset = idx;
                expr = arr->getBase()->IgnoreParenImpCasts();
            } else {
                return nullptr;
            }
        }
        if (const auto* ref = dyn_cast<DeclRefExpr>(expr))
            return dyn_cast<ValueDecl>(ref->getDecl());
        if (const auto* mem = dyn_cast<MemberExpr>(expr))
            return dyn_cast<ValueDecl>(mem->getMemberDecl());
        return nullptr;
    }

    static bool is_byte_op_name(llvm::StringRef name, bool& is_fill, bool& is_bzero,
                                bool& is_bcopy) {
        is_fill = false;
        is_bzero = false;
        is_bcopy = false;
        if (name == "memcpy" || name == "memmove" || name == "__builtin_memcpy" ||
            name == "__builtin_memmove")
            return true;
        if (name == "bcopy" || name == "__builtin_bcopy") {
            is_bcopy = true;
            return true;
        }
        if (name == "memset" || name == "__builtin_memset") {
            is_fill = true;
            return true;
        }
        if (name == "bzero" || name == "__builtin_bzero") {
            is_fill = true;
            is_bzero = true;
            return true;
        }
        return false;
    }

    void check_byte_arg(const CallExpr* call, const Expr* arg, bool is_fill) {
        QualType pointee = underlying_object_type(arg);
        if (pointee.isNull()) return;
        if (is_nontrivial_or_polymorphic(context, pointee, is_fill)) {
            std::string name = pointee.getUnqualifiedType().getAsString();
            report(call->getSourceRange(),
                   std::string(is_fill ? "bytewise fill of non-trivially-copyable or polymorphic type '"
                                       : "bytewise copy of non-trivially-copyable type '") +
                       name + "'");
        }
    }

    static uint64_t effective_alignment(uint64_t base_align, uint64_t offset) {
        if (offset == 0) return base_align;
        const uint64_t lowbit = offset & (~offset + 1);
        return lowbit < base_align ? lowbit : base_align;
    }

    void check_raw_storage_cast(const ExplicitCastExpr* cast) {
        const QualType dst_type = cast->getType().getCanonicalType();
        if (!dst_type->isPointerType()) return;
        const QualType target = dst_type->getPointeeType().getCanonicalType().getUnqualifiedType();
        if (target->isDependentType() || target->isIncompleteType() || target->isFunctionType() ||
            is_raw_byte_or_void(target))
            return;

        // Unwrap casts to void* so `reinterpret_cast<T*>(static_cast<void*>(byte_buf))`
        // is inspected, while genuinely opaque `void* ctx` callback pointers are NOT
        // falsely treated as raw byte buffers.
        const Expr* src = unwrap_to_pre_void_ptr(cast->getSubExpr());
        if (!src) return;
        const QualType src_ptr_type = src->getType().getCanonicalType();
        if (!src_ptr_type->isPointerType() && !src_ptr_type->isArrayType()) return;
        const QualType src_pointee =
            src_ptr_type->isPointerType()
                ? src_ptr_type->getPointeeType()
                : src_ptr_type->getAsArrayTypeUnsafe()->getElementType();
        if (!is_strict_byte_type(src_pointee)) return;

        const bool is_implicit_lifetime = is_implicit_lifetime_type(target);

        if (!is_implicit_lifetime) {
            report(cast->getSourceRange(),
                   "raw storage cast to non-implicit-lifetime type '" +
                       target.getAsString() + "'");
            return;
        }

        int64_t byte_offset = 0;
        if (const auto* storage_decl = direct_storage_decl(src, byte_offset)) {
            const QualType storage_type = storage_decl->getType().getCanonicalType();
            if (storage_type->isConstantArrayType() && !storage_type->isDependentType()) {
                const QualType elem = storage_type->getAsArrayTypeUnsafe()->getElementType();
                if (is_strict_byte_type(elem)) {
                    const uint64_t storage_size =
                        context.getTypeSizeInChars(storage_type).getQuantity();
                    const uint64_t target_size =
                        context.getTypeSizeInChars(target).getQuantity();
                    if (byte_offset < 0 || static_cast<uint64_t>(byte_offset) > storage_size ||
                        storage_size - static_cast<uint64_t>(byte_offset) < target_size) {
                        report(cast->getSourceRange(),
                               "raw storage cast from undersized storage to '" +
                                   target.getAsString() + "'");
                        return;
                    }
                    const uint64_t storage_align =
                        context.getDeclAlign(storage_decl).getQuantity();
                    const uint64_t eff_align =
                        effective_alignment(storage_align, static_cast<uint64_t>(byte_offset));
                    const uint64_t target_align =
                        context.getTypeAlignInChars(target).getQuantity();
                    if (eff_align < target_align) {
                        report(cast->getSourceRange(),
                               "raw storage cast from under-aligned storage to '" +
                                   target.getAsString() + "'");
                    }
                }
            }
        }
    }

public:
    static constexpr llvm::StringLiteral gate_name = "lifetime";
    UafWarnings warnings;

    ObjectLifetimeVisitor(ASTContext& context, std::string checkout)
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
        return RecursiveASTVisitor<ObjectLifetimeVisitor>::TraverseCallExpr(call);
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
        return RecursiveASTVisitor<ObjectLifetimeVisitor>::TraverseIfStmt(stmt);
    }

    bool VisitCallExpr(const CallExpr* call) {
        const auto* fn = call->getDirectCallee();
        if (!fn || isa<CXXMethodDecl>(fn) || !fn->getIdentifier()) return true;
        if (!in_scope(call->getExprLoc())) return true;
        bool is_fill = false, is_bzero = false, is_bcopy = false;
        if (!is_byte_op_name(fn->getName(), is_fill, is_bzero, is_bcopy)) return true;

        if (is_bzero) {
            if (call->getNumArgs() < 2) return true;
            check_byte_arg(call, call->getArg(0), true);
            if (auto count = call->getArg(1)->getIntegerConstantExpr(context);
                count && !count->isNegative()) {
                uint64_t cap = 0;
                if (known_storage_size(call->getArg(0), cap) &&
                    count->getZExtValue() > cap) {
                    report(call->getSourceRange(),
                           "bytewise operation size exceeds object storage");
                }
            }
            return true;
        }

        if (call->getNumArgs() < 3) return true;
        const Expr* dst = is_bcopy ? call->getArg(1) : call->getArg(0);
        const Expr* src = is_fill ? nullptr : (is_bcopy ? call->getArg(0) : call->getArg(1));
        const Expr* len = call->getArg(2);

        check_byte_arg(call, dst, is_fill);
        if (src) check_byte_arg(call, src, false);

        if (auto count = len->getIntegerConstantExpr(context); count && !count->isNegative()) {
            const uint64_t bytes = count->getZExtValue();
            uint64_t dst_cap = 0;
            if (known_storage_size(dst, dst_cap) && bytes > dst_cap) {
                report(call->getSourceRange(),
                       "bytewise operation size exceeds destination storage");
            }
            uint64_t src_cap = 0;
            if (src && known_storage_size(src, src_cap) && bytes > src_cap) {
                report(call->getSourceRange(),
                       "bytewise operation size exceeds source storage");
            }
        }
        return true;
    }

    bool VisitCXXReinterpretCastExpr(const CXXReinterpretCastExpr* cast) {
        if (in_scope(cast->getExprLoc())) check_raw_storage_cast(cast);
        return true;
    }

    bool VisitCXXStaticCastExpr(const CXXStaticCastExpr* cast) {
        if (in_scope(cast->getExprLoc())) check_raw_storage_cast(cast);
        return true;
    }

    bool VisitCStyleCastExpr(const CStyleCastExpr* cast) {
        if (in_scope(cast->getExprLoc())) check_raw_storage_cast(cast);
        return true;
    }
};
