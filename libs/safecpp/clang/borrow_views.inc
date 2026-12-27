// Included in UafCfgGateVisitor. Each path names a stored view, not the
// enclosing object. Copying an aggregate copies its leaves independently.
using ViewPath = std::vector<const Decl*>;
using ViewLocation = std::pair<const VarDecl*, ViewPath>;
struct ViewFact {
    std::set<OwnerKey> owners;
    bool dead = false;
    // Reference captures read the current binding at invocation.
    std::set<ViewLocation> references;
    std::set<ViewLocation> lifetime_references;

    bool merge(const ViewFact& other) {
        const auto before = owners.size();
        const auto refs = references.size();
        const auto lifetimes = lifetime_references.size();
        references.insert(other.references.begin(), other.references.end());
        lifetime_references.insert(other.lifetime_references.begin(), other.lifetime_references.end());
        owners.insert(other.owners.begin(), other.owners.end());
        const bool changed =
            refs != references.size() || lifetimes != lifetime_references.size() ||
            before != owners.size() || (other.dead && !dead);
        dead |= other.dead;
        return changed;
    }
};
using ViewTree = std::map<ViewPath, ViewFact>;

static bool merge_views(ViewTree& dest, const ViewTree& src, const ViewPath& prefix = {}) {
    bool changed = false;
    for (const auto& [path, fact] : src) {
        auto key = prefix;
        key.insert(key.end(), path.begin(), path.end());
        changed |= dest[key].merge(fact);
    }
    return changed;
}

static bool is_std_view(QualType type) {
    const auto* record = type.getNonReferenceType()->getAsCXXRecordDecl();
    if (!record || !record->getIdentifier() || !record->isInStdNamespace()) return false;
    return record->getName() == "span" || record->getName() == "basic_string_view";
}

// Querying stored metadata need not touch an invalidated data pointer.
// Limit this exception to a direct object so receiver side effects still run.
static bool view_metadata(const CXXMemberCallExpr* call) {
    const auto* method = call->getMethodDecl();
    const auto* obj = call->getImplicitObjectArgument();
    if (!obj || !method || !method->getIdentifier() || !is_std_view(obj->getType())) return false;
    const auto name = method->getName();
    if (name != "size" && name != "size_bytes" && name != "length" && name != "empty") return false;
    ViewPath path;
    const auto* root = view_location(obj, path, false);
    const bool named_reference =
        root && root->getType()->isReferenceType() && root->hasLocalStorage() && root->hasInit();
    return root && (!root->getType()->isReferenceType() || extends_view_temporary(root) ||
                    root->isInitCapture() || named_reference);
}

static const Expr* view_receiver(const CallExpr* call) {
    const auto* method = dyn_cast_or_null<CXXMethodDecl>(call->getDirectCallee());
    if (!method) return nullptr;
    if (const auto* op = dyn_cast<CXXOperatorCallExpr>(call)) {
        if (op->getOperator() == OO_Subscript && op->getNumArgs() &&
            is_std_view(op->getArg(0)->getType()))
            return op->getArg(0);
    }
    const auto* member = dyn_cast<CXXMemberCallExpr>(call);
    if (!member || !method->getIdentifier()) return nullptr;
    const auto* obj = member->getImplicitObjectArgument();
    if (!obj || !is_std_view(obj->getType())) return nullptr;
    const auto name = method->getName();
    if (name == "subspan" || name == "first" || name == "last" || name == "substr" ||
        name == "data" || name == "front" || name == "back" || name == "at" || name == "begin" ||
        name == "end")
        return obj;
    return nullptr;
}

static bool extends_view_temporary(const VarDecl* var) {
    if (!var || !var->getType()->isReferenceType() || !var->hasInit()) return false;
    const Expr* expr = var->getInit();
    while (const auto* cleanup = dyn_cast<ExprWithCleanups>(expr)) expr = cleanup->getSubExpr();
    while (const auto* paren = dyn_cast<ParenExpr>(expr)) expr = paren->getSubExpr();
    const auto* materialized = dyn_cast<MaterializeTemporaryExpr>(expr);
    return materialized && materialized->getExtendingDecl() == var;
}

static const VarDecl* view_location(const Expr* expr, ViewPath& path, bool follow_refs = true) {
    bool reached_virtual = false;
    for (unsigned depth = 0; depth < 32; ++depth) {
        if (const auto* cast = dyn_cast_or_null<CastExpr>(expr);
            cast && (cast->getCastKind() == CK_DerivedToBase ||
                     cast->getCastKind() == CK_UncheckedDerivedToBase)) {
            for (auto it = cast->path().end(); it != cast->path().begin();) {
                const auto* base = *--it;
                if (reached_virtual) continue;
                path.push_back(base->getType()->getAsCXXRecordDecl()->getCanonicalDecl());
                reached_virtual = base->isVirtual();
            }
            expr = cast->getSubExpr();
            continue;
        }
        if (const auto* cast = dyn_cast_or_null<CastExpr>(expr);
            cast && cast->getCastKind() == CK_NoOp) {
            expr = cast->getSubExpr();
            continue;
        }
        expr = strip_wrappers(expr);
        if (const auto* member = dyn_cast_or_null<MemberExpr>(expr)) {
            reached_virtual = false;
            const auto* field = dyn_cast<FieldDecl>(member->getMemberDecl());
            if (!field || member->isArrow()) return nullptr;
            path.push_back(field);
            expr = member->getBase();
            continue;
        }
        const auto* ref = dyn_cast_or_null<DeclRefExpr>(expr);
        const auto* var = ref ? dyn_cast<VarDecl>(ref->getDecl()) : nullptr;
        if (follow_refs && var && var->getType()->isReferenceType() && var->hasInit() &&
            var->getType().getNonReferenceType()->isRecordType() &&
            !extends_view_temporary(var)) {
            expr = var->getInit();
            continue;
        }
        std::reverse(path.begin(), path.end());
        return var;
    }
    return nullptr;
}

static bool under_path(const ViewPath& path, const ViewPath& prefix) {
    return path.size() >= prefix.size() && std::equal(prefix.begin(), prefix.end(), path.begin());
}

// A closure that reads only a length does not use a sibling borrowed pointer.
static void capture_accesses(const Stmt* stmt, std::set<ViewLocation>& accesses,
                             bool include_metadata = false) {
    if (!stmt || is_unevaluated_expr(stmt)) return;
    if (const auto* call = dyn_cast<CXXMemberCallExpr>(stmt); call && view_metadata(call) &&
        !include_metadata)
        return;
    if (isa<MemberExpr>(stmt) || isa<DeclRefExpr>(stmt)) {
        ViewPath path;
        if (const auto* root = view_location(cast<Expr>(stmt), path, false)) {
            accesses.emplace(root, std::move(path));
            return;
        }
    }
    for (const auto* child : stmt->children())
        capture_accesses(child, accesses, include_metadata);
}
