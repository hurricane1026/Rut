template <class Matches> static void invalidate_views(CfgState& state, Matches matches) {
    for (auto& [var, tree] : state.views)
        for (auto& [path, fact] : tree)
            if (llvm::any_of(fact.owners, matches)) fact.dead = true;
}

template <class Visit>
static void visit_reference_leaves(const Expr* source, Visit&& visit) {
    if (const auto* default_init = dyn_cast<CXXDefaultInitExpr>(source)) {
        visit_reference_leaves(default_init->getExpr(), std::forward<Visit>(visit));
        return;
    }
    ViewPath path;
    if (const auto* root = view_location(source, path)) {
        visit(source, root, std::move(path));
        return;
    }
    source = strip_wrappers(source);
    if (const auto* cast = dyn_cast<ExplicitCastExpr>(source);
        cast && cast->getCastKind() == CK_NoOp) {
        visit_reference_leaves(cast->getSubExpr(), std::forward<Visit>(visit));
        return;
    }
    if (const auto* cond = dyn_cast<AbstractConditionalOperator>(source)) {
        visit_reference_leaves(cond->getTrueExpr(), visit);
        visit_reference_leaves(cond->getFalseExpr(), std::forward<Visit>(visit));
        return;
    }
    if (const auto* comma = dyn_cast<BinaryOperator>(source);
        comma && comma->getOpcode() == BO_Comma) {
        visit_reference_leaves(comma->getRHS(), std::forward<Visit>(visit));
        return;
    }
    visit(source, nullptr, {});
}

static std::set<ViewLocation> resolved_view_locations(const Expr* expr, const CfgState& state) {
    std::set<ViewLocation> result;
    std::set<ViewLocation> seen;
    std::deque<ViewLocation> work;
    visit_reference_leaves(expr, [&](const Expr*, const VarDecl* root, ViewPath path) {
        if (root) work.emplace_back(root, std::move(path));
    });
    if (work.empty()) {
        ViewPath path;
        if (const auto* root = view_location(expr, path, false))
            work.emplace_back(root, std::move(path));
    }
    while (!work.empty()) {
        auto current = std::move(work.front());
        work.pop_front();
        if (!seen.insert(current).second) continue;
        result.insert(current);
        if (current.second.size() > 64) continue;
        auto it = state.views.find(current.first);
        if (it == state.views.end()) continue;
        bool expanded = false;
        for (const auto& [prefix, fact] : it->second) {
            if (prefix.empty()) {
                if (!current.first->getType()->isReferenceType() ||
                    !current.first->getType().getNonReferenceType()->isRecordType() ||
                    extends_view_temporary(current.first))
                    continue;
                for (const auto& [next, next_path] : fact.references) {
                    ViewPath combined = next_path;
                    combined.insert(combined.end(), current.second.begin(), current.second.end());
                    work.emplace_back(next, std::move(combined));
                }
                expanded |= !fact.references.empty();
                continue;
            }
            if (!under_path(current.second, prefix)) continue;
            const auto* field = dyn_cast<FieldDecl>(prefix.back());
            if (!field) continue;
            const auto type = field->getType();
            if (!type->isReferenceType() || !type.getNonReferenceType()->isRecordType() ||
                is_std_view(type))
                continue;
            for (const auto& [next, next_path] : fact.references) {
                ViewPath combined = next_path;
                combined.insert(combined.end(), current.second.begin() + prefix.size(),
                                current.second.end());
                work.emplace_back(next, std::move(combined));
                expanded = true;
            }
        }
        if (expanded) result.erase(current);
    }
    return result;
}

static ViewTree stored_views(const Expr* expr, const CfgState& state) {
    if (state.views.empty()) return {};
    ViewTree result;
    for (const auto& [root, prefix] : resolved_view_locations(expr, state)) {
        auto it = state.views.find(root);
        if (it == state.views.end()) continue;
        for (const auto& [path, fact] : it->second)
            if (under_path(path, prefix))
                result[path == prefix ? ViewPath{} : ViewPath(path.begin() + prefix.size(), path.end())]
                    .merge(fact);
    }
    return result;
}

static void materialize_view_fact(ViewFact& fact, const CfgState& state,
                                  std::set<ViewLocation>& visiting) {
    const auto references = fact.references;
    fact.references.clear();
    for (const auto& [root, prefix] : references) {
        auto views = state.views.find(root);
        if (views != state.views.end()) {
            for (const auto& [path, nested] : views->second) {
                if (!under_path(path, prefix) || !visiting.insert({root, path}).second) continue;
                ViewFact resolved = nested;
                materialize_view_fact(resolved, state, visiting);
                fact.merge(resolved);
            }
        } else {
            if (state.dead_aliases.count(root)) fact.dead = true;
            if (auto aliases = state.aliases.find(root); aliases != state.aliases.end())
                fact.owners.insert(aliases->second.begin(), aliases->second.end());
            if (auto aliases = state.owner_aliases.find(root); aliases != state.owner_aliases.end())
                fact.owners.insert(aliases->second.begin(), aliases->second.end());
            if (auto targets = state.ptr_ref_targets.find(root);
                targets != state.ptr_ref_targets.end())
                for (const auto* target : targets->second) {
                    if (state.dead_aliases.count(target)) fact.dead = true;
                    if (auto aliases = state.aliases.find(target);
                        aliases != state.aliases.end())
                        fact.owners.insert(aliases->second.begin(), aliases->second.end());
                }
        }
    }
}

static ViewFact project_reference(const ViewFact& source, const ViewPath& path,
                                  const ViewPath& prefix, bool metadata = false) {
    ViewFact result = metadata ? ViewFact{} : source;
    result.references.clear();
    if (prefix.size() < path.size()) return result;
    const ViewPath suffix(prefix.begin() + path.size(), prefix.end());
    for (const auto& [root, ref_prefix] : source.references) {
        auto combined = ref_prefix;
        combined.insert(combined.end(), suffix.begin(), suffix.end());
        if (metadata)
            result.lifetime_references.emplace(root, std::move(combined));
        else
            result.references.emplace(root, std::move(combined));
    }
    return result;
}

static ViewTree collect_views(const Expr* expr, const CfgState& state, unsigned depth = 0) {
    if (!expr || depth > 24) return {};
    if (const auto* cast = dyn_cast<CastExpr>(expr);
        cast && (cast->getCastKind() == CK_DerivedToBase ||
                 cast->getCastKind() == CK_UncheckedDerivedToBase)) {
        ViewPath location_path;
        if (view_location(expr, location_path)) return stored_views(expr, state);
        ViewTree result;
        ViewPath prefix;
        for (const auto* base : cast->path()) {
            prefix.push_back(base->getType()->getAsCXXRecordDecl()->getCanonicalDecl());
        }
        for (const auto& [path, fact] : collect_views(cast->getSubExpr(), state, depth + 1))
            if (under_path(path, prefix))
                result[ViewPath(path.begin() + prefix.size(), path.end())].merge(fact);
        return result;
    }
    expr = strip_wrappers(expr);
    auto recurse = [&](const Expr* child) { return collect_views(child, state, depth + 1); };
    if (const auto* materialized = dyn_cast<MaterializeTemporaryExpr>(expr))
        return recurse(materialized->getSubExpr());
    if (const auto* default_init = dyn_cast<CXXDefaultInitExpr>(expr))
        return recurse(default_init->getExpr());
    if (const auto* cast = dyn_cast<ExplicitCastExpr>(expr);
        cast && (cast->getCastKind() == CK_NoOp || cast->getCastKind() == CK_ConstructorConversion))
        return recurse(cast->getSubExpr());
    if (const auto* cond = dyn_cast<AbstractConditionalOperator>(expr)) {
        auto result = recurse(cond->getTrueExpr());
        merge_views(result, recurse(cond->getFalseExpr()));
        return result;
    }
    if (const auto* binary = dyn_cast<BinaryOperator>(expr);
        binary && binary->getOpcode() == BO_Comma)
        return recurse(binary->getRHS());
    if (const auto* ctor = dyn_cast<CXXConstructExpr>(expr)) {
        if (!ctor->getNumArgs()) return {};
        if (is_std_view(ctor->getType()) ||
            (ctor->getConstructor()->isDefaulted() &&
             ctor->getConstructor()->isCopyOrMoveConstructor()))
            return recurse(ctor->getArg(0));
        return {};
    }
    if (const auto* call = dyn_cast<CallExpr>(expr)) {
        if (const auto* obj = view_receiver(call)) return recurse(obj);
        const auto* target = call->getDirectCallee();
        if (target && target->isInStdNamespace() && target->getIdentifier() &&
            call->getNumArgs() == 1 &&
            (target->getName() == "move" || target->getName() == "forward" ||
             target->getName() == "as_bytes" || target->getName() == "as_writable_bytes"))
            return recurse(call->getArg(0));
    }
    if (const auto* lambda = dyn_cast<LambdaExpr>(expr)) {
        ViewFact all;
        std::set<ViewLocation> accesses;
        std::set<ViewLocation> metadata_accesses;
        capture_accesses(lambda->getBody(), accesses);
        capture_accesses(lambda->getBody(), metadata_accesses, true);
        auto init = lambda->capture_init_begin();
        for (const auto& capture : lambda->captures()) {
            const auto* value = *init++;
            if (!value || !capture.capturesVariable()) continue;
            const auto* var = dyn_cast<VarDecl>(capture.getCapturedVar());
            if (!var) continue;
            const auto type = var->getType().getNonReferenceType();
            const bool scalar_reference = capture.getCaptureKind() == LCK_ByRef &&
                                          var->getType()->isReferenceType();
            if (!type->isPointerType() && !type->isRecordType() && !scalar_reference) continue;
            const auto captured = capture.getCaptureKind() == LCK_ByRef ? ViewTree{} : recurse(value);
            auto merge_captured = [&](const ViewTree& facts, const ViewPath& prefix) {
                for (const auto& [path, fact] : facts)
                    if (under_path(path, prefix)) {
                        all.merge(fact);
                    } else if (under_path(prefix, path) && !fact.references.empty()) {
                        ViewFact projected = project_reference(fact, path, prefix);
                        all.merge(projected);
                    }
            };
            auto merge_metadata = [&](const ViewTree& facts, const ViewPath& prefix) {
                for (const auto& [path, fact] : facts) {
                    if (!under_path(prefix, path) || fact.references.empty()) continue;
                    ViewFact projected = project_reference(fact, path, prefix, true);
                    all.merge(projected);
                }
            };
            auto collect_reference = [&](const Expr* source, const ViewPath& prefix,
                                         bool metadata) {
                visit_reference_leaves(source, [&](const Expr* leaf, const VarDecl* root,
                                                  ViewPath path) {
                    if (root) {
                        path.insert(path.end(), prefix.begin(), prefix.end());
                        if (metadata)
                            all.lifetime_references.emplace(root, std::move(path));
                        else
                            all.references.emplace(root, std::move(path));
                        return;
                    }
                    const auto locations = resolved_view_locations(leaf, state);
                    if (!locations.empty()) {
                        for (const auto& [target, target_path] : locations) {
                            auto combined = target_path;
                            combined.insert(combined.end(), prefix.begin(), prefix.end());
                            if (metadata)
                                all.lifetime_references.emplace(target, std::move(combined));
                            else
                                all.references.emplace(target, std::move(combined));
                        }
                        return;
                    }
                    if (metadata)
                        merge_metadata(recurse(leaf), prefix);
                    else
                        merge_captured(recurse(leaf), prefix);
                });
            };
            for (const auto& [used, prefix] : accesses) {
                if (used != var) continue;
                if (capture.getCaptureKind() == LCK_ByRef) {
                    collect_reference(value, prefix, false);
                        continue;
                }
                merge_captured(captured, prefix);
            }
            for (const auto& [used, prefix] : metadata_accesses) {
                if (used != var || accesses.count({used, prefix})) continue;
                if (capture.getCaptureKind() == LCK_ByRef) {
                    collect_reference(value, prefix, true);
                        continue;
                }
                merge_metadata(captured, prefix);
            }
        }
        if (all.owners.empty() && all.references.empty() && all.lifetime_references.empty()) return {};
        return {{{}, all}};
    }
    if (isa<InitListExpr>(expr) || isa<CXXParenListInitExpr>(expr)) {
        const auto* record = expr->getType()->getAsCXXRecordDecl();
        if (!record || !record->hasDefinition() || !record->isAggregate()) return {};
        ViewTree result;
        auto child = expr->child_begin();
        const auto end = expr->child_end();
        for (const auto& base : record->bases()) {
            if (child == end) break;
            const auto* init = dyn_cast_or_null<Expr>(*child++);
            if (!init) continue;
            auto base_views = recurse(init);
            const auto* base_record = base.getType()->getAsCXXRecordDecl();
            if (base_record && !base.isVirtual())
                merge_views(result, base_views, {base_record->getCanonicalDecl()});
            else if (base_record)
                merge_views(result, base_views);
        }
        const auto* list = dyn_cast<InitListExpr>(expr);
        for (const auto* field : record->getDefinition()->fields()) {
            if (child == end) break;
            if (field->isUnnamedBitField()) continue;
            if (record->isUnion() && (!list || list->getInitializedFieldInUnion() != field))
                continue;
            const auto* init = dyn_cast_or_null<Expr>(*child++);
            auto type = field->getType();
            if (type->isReferenceType()) {
                ViewFact deferred;
                visit_reference_leaves(init, [&](const Expr* leaf, const VarDecl* root,
                                                ViewPath) {
                    if (root) {
                        for (const auto& [target, path] : resolved_view_locations(leaf, state))
                            deferred.references.emplace(target, path);
                    } else {
                        merge_views(result, recurse(leaf), {field});
                    }
                });
                if (!deferred.references.empty()) {
                    result[ViewPath{field}].merge(deferred);
                    continue;
                }
            }
            if (!type->isPointerType() && !type->isReferenceType() && !type->isRecordType())
                continue;
            auto child_views = recurse(init);
            if (type->isPointerType() || is_std_view(type)) {
                for (auto& [child_path, child_fact] : child_views) {
                    std::set<ViewLocation> visiting;
                    materialize_view_fact(child_fact, state, visiting);
                }
            }
            merge_views(result, child_views, {field});
        }
        return result;
    }
    auto stored = stored_views(expr, state);
    if (is_std_view(expr->getType()) ||
        (expr->getType()->isPointerType() &&
         (isa<MemberExpr>(expr) || isa<DeclRefExpr>(expr)))) {
        for (auto& [path, fact] : stored) {
            std::set<ViewLocation> visiting;
            materialize_view_fact(fact, state, visiting);
        }
    }
    if (!stored.empty()) return stored;
    if (expr->getType()->isRecordType() && !isa<CallExpr>(expr)) return {};
    if (!expr->getType()->isPointerType() && !expr->isGLValue() &&
        !(isa<CallExpr>(expr) && is_std_view(expr->getType())))
        return {};
    auto owners = derive_owners_from_expr(expr, state, expr->getType()->isPointerType());
    if (owners.empty()) return {};
    const auto deps = expr_dead_deps(expr, state, expr->getType()->isPointerType());
    return {{{}, {std::move(owners), deps.alias || deps.conn}}};
}

static ViewTree projected_views(const Expr* expr, const CfgState& state) {
    if (const auto* call = dyn_cast<CallExpr>(expr)) {
        if (const auto* obj = view_receiver(call)) return collect_views(obj, state);
        return {};
    }
    auto stored = stored_views(expr, state);
    if (is_std_view(expr->getType()) ||
        (expr->getType()->isPointerType() &&
         (isa<MemberExpr>(expr) || isa<DeclRefExpr>(expr))) ||
        (isa<MemberExpr>(expr) &&
         cast<MemberExpr>(expr)->getMemberDecl()->getType()->isReferenceType())) {
        for (auto& [path, fact] : stored) {
            std::set<ViewLocation> visiting;
            materialize_view_fact(fact, state, visiting);
        }
    }
    return stored;
}

static void bind_views(const VarDecl* var, const ViewPath& prefix, const Expr* value,
                       CfgState& state) {
    if (!var || (!var->hasLocalStorage() && !isa<ParmVarDecl>(var))) return;
    auto incoming = collect_views(value, state);
    if (prefix.empty()) {
        if (incoming.empty())
            state.views.erase(var);
        else
            state.views[var] = std::move(incoming);
        return;
    }
    if (incoming.empty() && !state.views.count(var)) return;
    auto& tree = state.views[var];
    for (auto it = tree.begin(); it != tree.end();) {
        const auto& path = it->first;
        if (under_path(path, prefix))
            it = tree.erase(it);
        else
            ++it;
    }
    merge_views(tree, incoming, prefix);
    if (tree.empty()) state.views.erase(var);
}

static bool view_fact_dead(const ViewFact& fact, const CfgState& state,
                           std::set<ViewLocation>& visiting) {
    if (fact.dead) return true;
    for (const auto& [var, prefix] : fact.references) {
        if (state.dead_aliases.count(var)) return true;
        if (auto targets = state.ptr_ref_targets.find(var);
            targets != state.ptr_ref_targets.end())
            for (const auto* target : targets->second)
                if (target && state.dead_aliases.count(target)) return true;
        if (auto views = state.views.find(var); views != state.views.end())
            for (const auto& [path, nested] : views->second) {
                if (under_path(path, prefix) && visiting.insert({var, path}).second &&
                    view_fact_dead(nested, state, visiting))
                    return true;
                if (under_path(prefix, path) && prefix.size() > path.size()) {
                    ViewFact projected = project_reference(nested, path, prefix);
                    if (visiting.insert({var, prefix}).second &&
                        view_fact_dead(projected, state, visiting))
                        return true;
                }
            }
    }
    return false;
}

void check_view_use(const Expr* expr, const CfgState& state) {
    auto tree = stored_views(expr, state);
    auto it = tree.find({});
    if (it == tree.end()) return;
    std::set<ViewLocation> visiting;
    const bool dead = view_fact_dead(it->second, state, visiting);
    if (dead)
        report_uaf(expr->getExprLoc(), expr->getSourceRange(), 1,
                   "use of borrowed view after owning lease/slot was released or overwritten");
}

static bool local_view_owner(const OwnerKey& owner) {
    const auto* var = owner.base;
    return var && var->hasLocalStorage() && !var->getType()->isPointerType() &&
           !var->getType()->isReferenceType();
}

static bool local_view_storage(const VarDecl* var) {
    return var && var->hasLocalStorage() &&
           (!var->getType()->isReferenceType() || extends_view_temporary(var));
}

static bool view_fact_has_local_owner(const ViewFact& fact, const CfgState& state,
                                      std::set<ViewLocation>& visiting) {
    for (const auto& owner : fact.owners) {
        if (local_view_owner(owner))
            return true;
    }
    for (const auto& [var, prefix] : fact.references) {
        if (view_var_has_local_owner(var, prefix, state, visiting)) return true;
    }
    for (const auto& [var, prefix] : fact.lifetime_references) {
        if (view_var_has_local_owner(var, prefix, state, visiting)) return true;
    }
    return false;
}

static bool view_var_has_local_owner(const VarDecl* var, const ViewPath& prefix,
                                     const CfgState& state,
                                     std::set<ViewLocation>& visiting) {
    if (!var) return false;
    if (local_view_storage(var)) return true;
    if (auto aliases = state.aliases.find(var); aliases != state.aliases.end())
        for (const auto& owner : aliases->second) {
            if (local_view_owner(owner))
                return true;
        }
    if (auto aliases = state.owner_aliases.find(var); aliases != state.owner_aliases.end())
        for (const auto& owner : aliases->second) {
            if (local_view_owner(owner))
                return true;
        }
    if (auto views = state.views.find(var); views != state.views.end()) {
        for (const auto& [path, nested] : views->second)
            if (under_path(path, prefix) && visiting.insert({var, path}).second &&
                view_fact_has_local_owner(nested, state, visiting))
                return true;
    }
    if (auto targets = state.ptr_ref_targets.find(var);
        targets != state.ptr_ref_targets.end())
        for (const auto* target : targets->second) {
            if (target && target->hasLocalStorage() &&
                !target->getType()->isReferenceType())
                return true;
        }
    return false;
}

// Only diagnose escape when the root itself has automatic storage. A
// reference parameter can describe a caller-owned resource of unknown lifetime.
void check_view_escape(const Expr* value, const CfgState& state) {
    value = strip_wrappers(value);
    if (!value || !value->getType()->isRecordType()) return;
    for (const auto& [path, fact] : collect_views(value, state)) {
        std::set<ViewLocation> visiting;
        for (const auto& [root, prefix] : fact.references) {
            if (local_view_storage(root)) {
                report_uaf(value->getExprLoc(), value->getSourceRange(), 3,
                           "borrowed view escapes via a reference capture of local storage");
                return;
            }
        }
        for (const auto& [root, prefix] : fact.lifetime_references) {
            if (local_view_storage(root)) {
                report_uaf(value->getExprLoc(), value->getSourceRange(), 3,
                           "borrowed view escapes via a reference capture of local storage");
                return;
            }
        }
        if ((!fact.references.empty() || !fact.lifetime_references.empty()) &&
            view_fact_has_local_owner(fact, state, visiting)) {
            report_uaf(value->getExprLoc(), value->getSourceRange(), 3,
                       "borrowed view escapes via a reference capture of local storage");
            return;
        }
        for (const auto& owner : fact.owners) {
            if (local_view_owner(owner)) {
                report_uaf(value->getExprLoc(), value->getSourceRange(), 3,
                           "borrowed view escapes the lifetime of a local lease/slot");
                return;
            }
        }
    }
}
