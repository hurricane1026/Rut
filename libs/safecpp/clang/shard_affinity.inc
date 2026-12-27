// Shard affinity gate (roadmap #10):
// - Rejects transferable messages (`SAFECPP_SHARD_MESSAGE` / `safecpp::shard_message<T>`)
//   that embed shard-local types, raw pointers/references, or borrowed views.
// - Rejects non-thread_local global/static storage of `SAFECPP_SHARD_LOCAL` objects.
class ShardAffinityVisitor : public RecursiveASTVisitor<ShardAffinityVisitor> {
    ASTContext& context;
    std::string checkout;
    std::set<std::pair<unsigned, std::string>> reported;
    llvm::DenseSet<const CXXRecordDecl*> audited_messages;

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
        const auto& sm = context.getSourceManager();
        const SourceLocation loc = sm.getExpansionLoc(range.getBegin());
        if (!in_scope(loc)) return;
        if (!reported.emplace(loc.getRawEncoding(), reason).second) return;
        warnings.report(context, loc, ("[shard] " + reason).c_str(), sm.getExpansionRange(range));
    }

    static bool is_shard_local_record(const CXXRecordDecl* rec, unsigned depth = 0) {
        if (!rec || depth > 16) return false;
        const auto* def = rec->getDefinition();
        if (!def) return record_has_annot(rec, "safecpp.shard_local");
        if (record_has_annot(def, "safecpp.shard_local")) return true;
        if (def->getIdentifier() && def->getName() == "shard_local_tag" &&
            def->getQualifiedNameAsString() == "safecpp::shard_local_tag")
            return true;
        for (const auto& base : def->bases()) {
            if (is_shard_local_record(base.getType()->getAsCXXRecordDecl(), depth + 1)) return true;
        }
        return false;
    }

    static bool contains_shard_local_storage(const ASTContext& ctx,
                                             QualType type,
                                             llvm::SmallPtrSetImpl<const CXXRecordDecl*>& visited,
                                             unsigned depth = 0) {
        if (type.isNull() || depth > 32) return false;
        type = ctx.getBaseElementType(type).getCanonicalType();
        if (type->isDependentType() || type->isPointerType() || type->isReferenceType())
            return false;
        const auto* rec = type->getAsCXXRecordDecl();
        if (!rec) return false;
        if (is_shard_local_record(rec)) return true;
        const auto* def = rec->getDefinition();
        if (!def || !visited.insert(def).second) return false;
        for (const auto& base : def->bases()) {
            if (contains_shard_local_storage(ctx, base.getType(), visited, depth + 1)) return true;
        }
        for (const auto* field : def->fields()) {
            if (field->isUnnamedBitField()) continue;
            if (has_annot(field, "safecpp.shard_local")) return true;
            if (contains_shard_local_storage(ctx, field->getType(), visited, depth + 1))
                return true;
        }
        return false;
    }

    static bool is_borrowed_view_record(const CXXRecordDecl* rec) {
        if (!rec) return false;
        const auto* def = rec->getDefinition();
        const auto* target = def ? def : rec;
        if (record_has_annot(target, "safecpp.borrow_guard") ||
            record_has_annot(target, "safecpp.lease") ||
            record_has_annot(target, "safecpp.slot"))
            return true;
        if (target->isInStdNamespace() && target->getIdentifier()) {
            const auto name = target->getName();
            if (name == "span" || name == "basic_string_view") return true;
        }
        return false;
    }

    void audit_payload_type(QualType type,
                            const std::string& field_path,
                            SourceRange report_range,
                            unsigned depth = 0) {
        if (type.isNull() || depth > 12) return;
        type = type.getCanonicalType();
        if (type->isDependentType()) return;
        if (type->isArrayType()) {
            if (const auto* arr = type->getAsArrayTypeUnsafe())
                audit_payload_type(arr->getElementType(), field_path, report_range, depth + 1);
            return;
        }
        if (type->isPointerType() || type->isReferenceType()) {
            report(report_range,
                   "transferable message embeds raw pointer or reference field '" + field_path +
                       "'");
            return;
        }
        const auto* rec = type->getAsCXXRecordDecl();
        if (!rec) return;
        if (is_shard_local_record(rec)) {
            report(report_range,
                   "transferable message embeds shard-local field '" + field_path + "'");
            return;
        }
        if (is_borrowed_view_record(rec)) {
            report(report_range,
                   "transferable message embeds borrowed view field '" + field_path + "'");
            return;
        }
        const auto* def = rec->getDefinition();
        if (!def) return;
        for (const auto& base : def->bases()) {
            audit_payload_type(base.getType(), field_path, report_range, depth + 1);
        }
        for (const auto* field : def->fields()) {
            if (field->isUnnamedBitField()) continue;
            const std::string next_path =
                field_path.empty() ? field->getNameAsString()
                                   : field_path + "." + field->getNameAsString();
            if (has_annot(field, "safecpp.shard_local")) {
                report(report_range,
                       "transferable message embeds shard-local field '" + next_path + "'");
                continue;
            }
            audit_payload_type(field->getType(), next_path, report_range, depth + 1);
        }
    }

    void audit_message_record(const CXXRecordDecl* rec, SourceRange report_range) {
        if (!rec || rec->isDependentContext()) return;
        const auto* def = rec->getDefinition();
        if (!def || !record_has_annot(def, "safecpp.shard_message")) return;
        if (!audited_messages.insert(def).second) return;
        for (const auto& base : def->bases()) {
            audit_payload_type(base.getType(), base.getType().getAsString(), report_range, 1);
        }
        const bool is_spec = isa<ClassTemplateSpecializationDecl>(def);
        for (const auto* field : def->fields()) {
            if (field->isUnnamedBitField()) continue;
            const SourceRange range =
                (!is_spec && in_scope(field->getLocation())) ? field->getSourceRange()
                                                             : report_range;
            if (has_annot(field, "safecpp.shard_local")) {
                report(range,
                       "transferable message embeds shard-local field '" +
                           field->getNameAsString() + "'");
                continue;
            }
            audit_payload_type(field->getType(), field->getNameAsString(), range, 1);
        }
    }

public:
    static constexpr llvm::StringLiteral gate_name = "shard";
    UafWarnings warnings;

    ShardAffinityVisitor(ASTContext& context, std::string checkout)
        : context(context), checkout(std::move(checkout)) {}

    bool shouldVisitTemplateInstantiations() const { return true; }

    bool VisitCXXRecordDecl(const CXXRecordDecl* decl) {
        if (!decl->isThisDeclarationADefinition() || decl->isDependentContext()) return true;
        if (!record_has_annot(decl, "safecpp.shard_message")) return true;
        SourceRange loc = decl->getLocation();
        if (const auto* spec = dyn_cast<ClassTemplateSpecializationDecl>(decl);
            spec && spec->getPointOfInstantiation().isValid())
            loc = spec->getPointOfInstantiation();
        if (in_scope(loc.getBegin())) audit_message_record(decl, loc);
        return true;
    }

    bool VisitVarDecl(const VarDecl* var) {
        if (!var || var->isImplicit() || var->getType()->isDependentType()) return true;
        if (!in_scope(var->getLocation())) return true;
        if (var->hasGlobalStorage() && var->getTLSKind() == VarDecl::TLS_None) {
            llvm::SmallPtrSet<const CXXRecordDecl*, 16> visited;
            const bool local_type =
                has_annot(var, "safecpp.shard_local") ||
                contains_shard_local_storage(context, var->getType(), visited);
            if (local_type) {
                report(var->getSourceRange(),
                       "shard-local object '" + var->getNameAsString() +
                           "' cannot have shared global or static storage");
            }
        }
        return true;
    }
};
