// Check native integer conversions after Clang resolves aliases and promotions.
#include "clang/AST/ParentMapContext.h"
#include "clang/AST/PrettyPrinter.h"
#include "clang/AST/RecursiveASTVisitor.h"
#include "clang/AST/TypeLoc.h"
#include "clang/Analysis/CFG.h"
#include "clang/Frontend/CompilerInstance.h"
#include "clang/Frontend/FrontendPluginRegistry.h"
#include "clang/Lex/Lexer.h"
#include "llvm/ADT/APFloat.h"
#include "llvm/ADT/BitVector.h"
#include "llvm/ADT/DenseMap.h"
#include "llvm/ADT/DenseSet.h"
#include "llvm/ADT/SmallVector.h"
#include "llvm/Config/llvm-config.h"
#include "llvm/Support/MD5.h"
#include "llvm/Support/SaveAndRestore.h"
#include "llvm/Support/raw_ostream.h"
#include <map>
#include <set>
#include <tuple>

using namespace clang;

namespace {
const VarDecl* variable(const Expr* expr) {
    const auto* ref = dyn_cast<DeclRefExpr>(expr->IgnoreParenImpCasts());
    return ref ? dyn_cast<VarDecl>(ref->getDecl()) : nullptr;
}

bool fits_i64(ASTContext& context, const Expr* expr, bool allow_first_out_of_range = false) {
    if (const auto value = expr->getIntegerConstantExpr(context)) {
        return !value->isNegative() &&
               (value->getActiveBits() < 64 ||
                (allow_first_out_of_range && value->getActiveBits() == 64 && value->isPowerOf2()));
    }
    // Usual arithmetic conversions promote a narrow unsigned loop bound to u64.
    // Stripping an implicit conversion from a signed bound would lose negatives.
    expr = expr->IgnoreParens();
    while (expr->getType()->isUnsignedIntegerType()) {
        if (context.getIntWidth(expr->getType()) < 64) return true;
        if (const auto* op = dyn_cast<BinaryOperator>(expr); op && op->getOpcode() == BO_Rem) {
            // A constant unsigned divisor at most 2^63 bounds every remainder to i64.
            const auto divisor = op->getRHS()->getIntegerConstantExpr(context);
            return divisor && !divisor->isZero() && !divisor->isNegative() &&
                   (divisor->getActiveBits() < 64 ||
                    (divisor->getActiveBits() == 64 && divisor->isPowerOf2()));
        }
        if (const auto* op = dyn_cast<BinaryOperator>(expr);
            op && op->getOpcode() == BO_Div && context.getIntWidth(expr->getType()) == 64) {
            const auto divisor = op->getRHS()->getIntegerConstantExpr(context);
            // UINT64_MAX / 2 == INT64_MAX.
            return divisor && !divisor->isNegative() && divisor->getActiveBits() >= 2;
        }
        const auto* cast = dyn_cast<ImplicitCastExpr>(expr);
        if (!cast) break;
        expr = cast->getSubExpr()->IgnoreParens();
    }
    return false;
}

const FunctionDecl* enclosing_function(ASTContext& context, const Stmt& stmt) {
    auto node = DynTypedNode::create(stmt);
    while (true) {
        const auto parents = context.getParents(node);
        if (parents.size() != 1) return nullptr;
        node = parents[0];
        if (const auto* function = node.get<FunctionDecl>()) return function;
    }
}

// Follow lvalue-preserving wrappers until every semantic use reads the value.
// Clang can also attach an unconverted syntactic initializer-list parent;
// its semantic form supplies the actual conversion (or reference binding).
bool read_only_value(ASTContext& context, const Expr* expression, unsigned depth = 0) {
    if (depth > 16) return false;
    const auto parents = context.getParents(*expression);
    if (parents.empty()) return false;
    bool semantic_use = false;
    for (const auto& parent : parents) {
        if (const auto* list = parent.get<InitListExpr>()) {
            // ParentMap can additionally report the semantic list itself for
            // an original initializer now nested under a conversion.
            bool direct = false;
            for (const auto* init : list->inits()) direct = direct || init == expression;
            if (!direct || (list->isSyntacticForm() && list->getSemanticForm())) continue;
        }
        semantic_use = true;
        if (const auto* cast = parent.get<ImplicitCastExpr>()) {
            if (cast->getCastKind() == CK_LValueToRValue) continue;
            if (cast->getCastKind() == CK_NoOp && read_only_value(context, cast, depth + 1))
                continue;
        }
        if (const auto* paren = parent.get<ParenExpr>();
            paren && read_only_value(context, paren, depth + 1))
            continue;
        if (const auto* choice = parent.get<ConditionalOperator>();
            choice &&
            (choice->getTrueExpr() == expression || choice->getFalseExpr() == expression) &&
            read_only_value(context, choice, depth + 1))
            continue;
        return false;
    }
    return semantic_use;
}

// Keep the proof local. A reference, capture, or address escape could change a
// counter without a visible assignment. Nested writes can have unspecified
// evaluation order relative to the cast, so only standalone writes are tracked.
class LocalReads : public RecursiveASTVisitor<LocalReads> {
    ASTContext& context;
    const VarDecl* cursor;
    bool allow_writes;
    const Expr* permitted_write;
    bool control_body_writes;

public:
    LocalReads(ASTContext& context,
               const VarDecl* cursor,
               bool allow_writes = true,
               const Expr* permitted_write = nullptr,
               bool control_body_writes = false)
        : context(context),
          cursor(cursor),
          allow_writes(allow_writes),
          permitted_write(permitted_write),
          control_body_writes(control_body_writes) {}

    bool VisitLambdaExpr(LambdaExpr* lambda) {
        for (const LambdaCapture& capture : lambda->captures())
            if (capture.capturesVariable() && capture.getCapturedVar() == cursor) return false;
        return true;
    }

    bool VisitDeclRefExpr(DeclRefExpr* ref) {
        if (ref->getDecl() != cursor) return true;
        if (read_only_value(context, ref)) return true;
        const Stmt* operand = ref;
        auto parents = context.getParents(*operand);
        while (parents.size() == 1) {
            const auto* cast = parents[0].get<ImplicitCastExpr>();
            if (!parents[0].get<ParenExpr>() && (!cast || cast->getCastKind() != CK_NoOp)) break;
            operand = parents[0].get<Expr>();
            parents = context.getParents(*operand);
        }
        if (parents.size() != 1) return false;
        const auto* parent = parents[0].get<Expr>();
        if (const auto* cast = dyn_cast_or_null<ImplicitCastExpr>(parent))
            return cast->getCastKind() == CK_LValueToRValue;
        if (const auto* op = dyn_cast_or_null<UnaryOperator>(parent);
            op && op->isIncrementDecrementOp())
            return standalone_write(*op);
        if (const auto* op = dyn_cast_or_null<BinaryOperator>(parent);
            op && op->isAssignmentOp() && op->getLHS() == operand)
            return standalone_write(*op);
        return false;
    }

private:
    bool standalone_write(const Expr& expr) {
        if (&expr == permitted_write) return true;
        if (!allow_writes) return false;
        const auto parents = context.getParents(expr);
        if (parents.size() != 1) return false;
        if (parents[0].get<CompoundStmt>()) return true;
        if (const auto* loop = parents[0].get<ForStmt>())
            return loop->getInc() == &expr || (control_body_writes && loop->getBody() == &expr);
        if (!control_body_writes) return false;
        if (const auto* branch = parents[0].get<IfStmt>())
            return branch->getThen() == &expr || branch->getElse() == &expr;
        if (const auto* loop = parents[0].get<WhileStmt>()) return loop->getBody() == &expr;
        if (const auto* loop = parents[0].get<DoStmt>()) return loop->getBody() == &expr;
        if (const auto* label = parents[0].get<LabelStmt>()) return label->getSubStmt() == &expr;
        if (const auto* branch = parents[0].get<CaseStmt>()) return branch->getSubStmt() == &expr;
        if (const auto* branch = parents[0].get<DefaultStmt>())
            return branch->getSubStmt() == &expr;
        return false;
    }
};

bool proves_bound(ASTContext& context, const Expr* condition, const VarDecl* cursor, bool taken) {
    if (!condition) return false;
    condition = condition->IgnoreParenImpCasts();
    if (const auto* op = dyn_cast<UnaryOperator>(condition); op && op->getOpcode() == UO_LNot)
        return proves_bound(context, op->getSubExpr(), cursor, !taken);
    const auto* comparison = dyn_cast<BinaryOperator>(condition);
    if (!comparison) return false;
    auto op = comparison->getOpcode();
    const Expr* lhs = comparison->getLHS();
    const Expr* rhs = comparison->getRHS();
    if ((op == BO_LAnd && taken) || (op == BO_LOr && !taken))
        return proves_bound(context, lhs, cursor, taken) ||
               proves_bound(context, rhs, cursor, taken);
    if (!comparison->isComparisonOp() || op == BO_Cmp) return false;
    if (variable(lhs) != cursor) {
        if (variable(rhs) != cursor) return false;
        op = BinaryOperator::reverseComparisonOp(op);
        rhs = lhs;
    }
    if (!taken) op = BinaryOperator::negateComparisonOp(op);
    // A dependent upper bound is checked when the visitor sees the instantiated body.
    return (op == BO_LT || op == BO_LE || op == BO_EQ) &&
           (rhs->isValueDependent() || fits_i64(context, rhs, op == BO_LT));
}

class SignedConversionVisitor : public RecursiveASTVisitor<SignedConversionVisitor> {
    ASTContext& context;
    llvm::DenseSet<unsigned> explicit_reports;

    void report_explicit(const Expr* expr) {
        const auto loc = context.getSourceManager().getExpansionLoc(expr->getExprLoc());
        if (!explicit_reports.insert(loc.getRawEncoding()).second) return;
        auto& diagnostics = context.getDiagnostics();
        const auto id = diagnostics.getCustomDiagID(
            DiagnosticsEngine::Warning,
            "explicit non-i64 to i64 conversion requires a range proof");
        diagnostics.Report(expr->getExprLoc(), id) << expr->getSourceRange();
    }

    const FunctionDecl* cached_function = nullptr;
    std::unique_ptr<CFG> graph;
    llvm::DenseMap<const VarDecl*, bool> eligible;

public:
    explicit SignedConversionVisitor(ASTContext& context) : context(context) {}

    bool shouldVisitTemplateInstantiations() const { return true; }

    bool VisitBuiltinBitCastExpr(BuiltinBitCastExpr* cast) {
        if (context.getSourceManager().isInSystemHeader(cast->getExprLoc()) ||
            context.getSourceManager().isInSystemHeader(
                context.getSourceManager().getSpellingLoc(cast->getExprLoc())) ||
            !cast->getSubExpr()->getType()->isIntegralOrEnumerationType() ||
            !cast->getType()->isIntegralOrEnumerationType())
            return true;
        auto& diagnostics = context.getDiagnostics();
        const auto id = diagnostics.getCustomDiagID(
            DiagnosticsEngine::Warning, "use a value conversion for integer or enum bit casts");
        diagnostics.Report(cast->getExprLoc(), id) << cast->getSourceRange();
        return true;
    }

    bool VisitCXXUnresolvedConstructExpr(CXXUnresolvedConstructExpr* expr) {
        const auto target = expr->getType();
        if (context.getSourceManager().isInSystemHeader(expr->getExprLoc()) ||
            !target->isSignedIntegerType() || context.getIntWidth(target) != 64 ||
            expr->getNumArgs() != 1)
            return true;
        const Expr* input = expr->getArg(0)->IgnoreParenImpCasts();
        if (const auto* init = dyn_cast<InitListExpr>(input); init && init->getNumInits() == 1)
            input = init->getInit(0)->IgnoreParenImpCasts();
        const auto source = input->getType();
        if (source->isDependentType() || source->isEnumeralType() ||
            (source->isIntegerType() &&
             (!source->isSignedIntegerType() || context.getIntWidth(source) != 64)))
            report_explicit(expr);
        return true;
    }

    bool VisitCastExpr(CastExpr* cast) {
        if (context.getSourceManager().isInSystemHeader(cast->getExprLoc())) return true;
        // Preserve the original subtree for the implicit u64 proof logic;
        // stripping implicit casts changes the type/value shape of template
        // constants such as sizeof(T) and N - 1.
        const Expr* original_input = cast->getSubExpr();
        const Expr* input = cast->getSubExpr();
        if (const auto* init = dyn_cast<InitListExpr>(input->IgnoreParenImpCasts());
            init && init->getNumInits() == 1)
            input = init->getInit(0);
        input = input->IgnoreParenImpCasts();
        const QualType source = input->getType();
        const QualType target = cast->getType();
        // Every explicit conversion to native i64 must be justified at the
        // conversion site.  The only exception is a signed wide integer
        // constant whose value is semantically representable in i64; this is
        // needed for intrinsic range bounds and does not depend on spelling or
        // header names.  Dependent template expressions are rejected here too,
        // rather than disappearing until (or unless) an instantiation occurs.
        const bool target_i64 = target->isSignedIntegerType() && context.getIntWidth(target) == 64;
        bool nonnative_source = source->isDependentType();
        if (source->isIntegralOrEnumerationType()) {
            nonnative_source = source->isEnumeralType() || context.getIntWidth(source) != 64 ||
                               !source->isSignedIntegerType();
        }
        const bool explicit_cast = isa<ExplicitCastExpr>(cast);
        const bool old_u64_cast = cast->getCastKind() == CK_IntegralCast &&
                                  source->isUnsignedIntegerType() &&
                                  context.getIntWidth(source) == 64 && target_i64;
        if (!target_i64 || (!explicit_cast && !old_u64_cast) ||
            (explicit_cast && !nonnative_source))
            return true;
        const auto constant = input->getIntegerConstantExpr(context);
        const bool proven_wide_constant = source->isSignedIntegerType() &&
                                          context.getIntWidth(source) > 64 && constant &&
                                          constant->isSignedIntN(64);
        if (explicit_cast && nonnative_source && !proven_wide_constant) {
            report_explicit(cast);
            return true;
        }
        if (cast->getCastKind() != CK_IntegralCast) return true;
        if (!source->isUnsignedIntegerType() || !target->isSignedIntegerType() ||
            context.getIntWidth(source) != 64 || context.getIntWidth(target) != 64 ||
            context.getSourceManager().isInSystemHeader(cast->getExprLoc()))
            return true;
        if (original_input->isValueDependent()) return true;
        // A functional/static cast can contain an implicit integral conversion.
        // Its explicit parent already receives the stronger diagnostic.
        const Expr* parent_expr = cast;
        for (;;) {
            const auto parents = context.getParents(*parent_expr);
            if (parents.size() != 1) break;
            const auto* parent = parents[0].get<Expr>();
            if (!parent) break;
            if (const auto* explicit_parent = dyn_cast<ExplicitCastExpr>(parent)) {
                if (explicit_parent->getType()->isSignedIntegerType() &&
                    context.getIntWidth(explicit_parent->getType()) == 64)
                    return true;
                break;
            }
            if (!isa<ParenExpr, InitListExpr, ImplicitCastExpr>(parent)) break;
            parent_expr = parent;
        }
        if (fits_i64(context, original_input) || prove_local_cast(*cast)) return true;
        auto& diagnostics = context.getDiagnostics();
        const auto id = diagnostics.getCustomDiagID(DiagnosticsEngine::Warning,
                                                    "u64 to i64 conversion requires a range proof");
        diagnostics.Report(cast->getExprLoc(), id) << cast->getSourceRange();
        return true;
    }

private:
    bool prove_local_cast(const CastExpr& cast) {
        const auto* cursor = variable(cast.getSubExpr());
        if (!cursor || !cursor->hasLocalStorage() || cursor->getType()->isReferenceType() ||
            cursor->getType().isVolatileQualified())
            return false;
        const auto* function = enclosing_function(context, cast);
        if (!function || !function->hasBody()) return false;
        if (function != cached_function) {
            cached_function = function;
            eligible.clear();
            graph.reset();
        }
        const auto [entry, inserted] = eligible.try_emplace(cursor, false);
        if (inserted) entry->second = LocalReads(context, cursor).TraverseStmt(function->getBody());
        if (!entry->second) return false;
        if (!graph) {
            CFG::BuildOptions options;
            options.setAlwaysAdd(Stmt::ImplicitCastExprClass);
            options.setAlwaysAdd(Stmt::CXXStaticCastExprClass);
            options.setAlwaysAdd(Stmt::CStyleCastExprClass);
            options.setAlwaysAdd(Stmt::CXXFunctionalCastExprClass);
            options.setAlwaysAdd(Stmt::BinaryOperatorClass);
            options.setAlwaysAdd(Stmt::CompoundAssignOperatorClass);
            options.setAlwaysAdd(Stmt::UnaryOperatorClass);
            options.setAlwaysAdd(Stmt::DeclStmtClass);
            graph = CFG::buildCFG(function, function->getBody(), &context, options);
        }
        if (!graph) return false;
        struct State {
            const CFGBlock* block;
            bool bounded;
        };
        llvm::SmallVector<State, 16> work;
        // Explore guarded and unguarded paths independently at every join.
        // A write invalidates the fact until a later branch establishes it again.
        llvm::BitVector visited[2] = {llvm::BitVector(graph->size()),
                                      llvm::BitVector(graph->size())};
        auto enqueue = [&](const CFGBlock* block, bool bounded) {
            const auto id = block->getBlockID();
            if (visited[bounded].test(id)) return;
            visited[bounded].set(id);
            work.push_back({block, bounded});
        };
        enqueue(&graph->getEntry(), false);
        bool found = false;
        while (!work.empty()) {
            auto [block, bounded] = work.pop_back_val();
            for (const auto& element : *block) {
                const auto stmt = element.getAs<CFGStmt>();
                if (!stmt) continue;
                const Stmt* node = stmt->getStmt();
                if (node == &cast) {
                    if (!bounded) return false;
                    found = true;
                }
                if (const auto* decl = dyn_cast<DeclStmt>(node))
                    for (const auto* local : decl->decls())
                        if (local == cursor) bounded = false;
                if (const auto* op = dyn_cast<BinaryOperator>(node);
                    op && op->isAssignmentOp() && variable(op->getLHS()) == cursor)
                    bounded = false;
                if (const auto* op = dyn_cast<UnaryOperator>(node);
                    op && op->isIncrementDecrementOp() && variable(op->getSubExpr()) == cursor)
                    bounded = false;
            }
            const Stmt* terminator = block->getTerminatorStmt();
            const auto* logical = dyn_cast_or_null<BinaryOperator>(terminator);
            const bool branch = block->succ_size() == 2 &&
                                (isa_and_nonnull<IfStmt, ForStmt, WhileStmt, DoStmt>(terminator) ||
                                 (logical && logical->isLogicalOp()));
            unsigned edge = 0;
            for (const auto& successor : block->succs()) {
                if (const auto* next = successor.getReachableBlock()) {
                    const bool proof =
                        branch &&
                        proves_bound(context, block->getLastCondition(), cursor, edge == 0);
                    enqueue(next, bounded || proof);
                }
                ++edge;
            }
        }
        return found;
    }
};

class SignedConversionConsumer : public ASTConsumer {
    void HandleTranslationUnit(ASTContext& context) override {
        SignedConversionVisitor(context).TraverseDecl(context.getTranslationUnitDecl());
    }
};

class SignedConversionAction : public PluginASTAction {
    std::unique_ptr<ASTConsumer> CreateASTConsumer(CompilerInstance&, llvm::StringRef) override {
        return std::make_unique<SignedConversionConsumer>();
    }

    bool ParseArgs(const CompilerInstance&, const std::vector<std::string>&) override {
        return true;
    }
};
class OverflowResultVisitor : public RecursiveASTVisitor<OverflowResultVisitor> {
    ASTContext& context;
    const FunctionDecl* function = nullptr;

public:
    explicit OverflowResultVisitor(ASTContext& context) : context(context) {}

    bool shouldVisitTemplateInstantiations() const { return true; }

    bool TraverseFunctionDecl(FunctionDecl* decl) {
        return traverse_function(decl,
                                 [&] { return RecursiveASTVisitor::TraverseFunctionDecl(decl); });
    }

    bool TraverseCXXMethodDecl(CXXMethodDecl* decl) {
        return traverse_function(decl,
                                 [&] { return RecursiveASTVisitor::TraverseCXXMethodDecl(decl); });
    }

    bool TraverseLambdaExpr(LambdaExpr* lambda) {
        return traverse_function(lambda->getCallOperator(),
                                 [&] { return RecursiveASTVisitor::TraverseLambdaExpr(lambda); });
    }

    bool VisitCallExpr(CallExpr* call) {
        const auto* callee = call->getDirectCallee();
        if (!callee || !callee->getIdentifier() ||
            context.getSourceManager().isInSystemHeader(call->getExprLoc()))
            return true;
        const auto name = callee->getName();
        const auto namespace_decl =
            dyn_cast<NamespaceDecl>(callee->getDeclContext()->getRedeclContext());
        if (!namespace_decl || namespace_decl->getName() != "rut" ||
            (name != "add_overflow" && name != "sub_overflow" && name != "mul_overflow"))
            return true;
        if (function && returns_status(*call)) {
            if (!function->hasAttr<WarnUnusedResultAttr>()) {
                auto& diagnostics = context.getDiagnostics();
                const auto id = diagnostics.getCustomDiagID(
                    DiagnosticsEngine::Warning, "checked arithmetic status requires [[nodiscard]]");
                diagnostics.Report(call->getExprLoc(), id) << call->getSourceRange();
            }
            return true;
        }
        auto& diagnostics = context.getDiagnostics();
        const auto id = diagnostics.getCustomDiagID(
            DiagnosticsEngine::Warning,
            "checked arithmetic requires an explicit return from a nodiscard function");
        diagnostics.Report(call->getExprLoc(), id) << call->getSourceRange();
        return true;
    }

private:
    template <typename Traverse>
    bool traverse_function(const FunctionDecl* decl, Traverse traverse) {
        const auto* previous = function;
        function = decl;
        const bool ok = traverse();
        function = previous;
        return ok;
    }

    static const ReturnStmt* exit_return(const Stmt* branch) {
        if (const auto* block = dyn_cast_or_null<CompoundStmt>(branch)) {
            if (block->body_empty()) return nullptr;
            branch = block->body_back();
            for (const auto* statement : block->body())
                if (statement != branch && !isa<Expr, DeclStmt>(statement)) return nullptr;
        }
        return dyn_cast_or_null<ReturnStmt>(branch);
    }

    bool returns_status(const CallExpr& call) {
        // Follow the truth value determined by the overflow flag. In a
        // short-circuit guard, only expressions forced by that flag qualify.
        const Stmt* expression = &call;
        bool overflow_value = true;
        while (true) {
            const auto parents = context.getParents(*expression);
            if (parents.size() != 1) return false;
            const auto& parent = parents[0];
            if (const auto* branch = parent.get<IfStmt>()) {
                if (branch->getCond() != expression) return false;
                const auto* result =
                    exit_return(overflow_value ? branch->getThen() : branch->getElse());
                if (!result || !result->getRetValue()) return false;
                if (function->getReturnType()->isBooleanType()) {
                    bool value;
                    if (result->getRetValue()->EvaluateAsBooleanCondition(value, context))
                        return !value;
                }
                return true;
            }
            if (const auto* result = parent.get<ReturnStmt>())
                return result->getRetValue() == expression &&
                       function->getReturnType()->isBooleanType();
            if (const auto* op = parent.get<UnaryOperator>()) {
                if (op->getOpcode() != UO_LNot) return false;
                overflow_value = !overflow_value;
            } else if (const auto* op = parent.get<BinaryOperator>()) {
                if (op->getOpcode() != (overflow_value ? BO_LOr : BO_LAnd)) return false;
            } else if (!parent.get<ParenExpr>() && !parent.get<ImplicitCastExpr>()) {
                return false;
            }
            expression = parent.get<Stmt>();
        }
    }
};

class OverflowResultConsumer : public ASTConsumer {
    void HandleTranslationUnit(ASTContext& context) override {
        OverflowResultVisitor(context).TraverseDecl(context.getTranslationUnitDecl());
    }
};

class OverflowResultAction : public PluginASTAction {
    std::unique_ptr<ASTConsumer> CreateASTConsumer(CompilerInstance&, llvm::StringRef) override {
        return std::make_unique<OverflowResultConsumer>();
    }

    bool ParseArgs(const CompilerInstance&, const std::vector<std::string>&) override {
        return true;
    }
};

// Recognize integer addresses through casts and local aliases. A difference
// between two addresses is an offset and does not carry address provenance.
class AddressAdditionVisitor : public RecursiveASTVisitor<AddressAdditionVisitor> {
    ASTContext& context;

    static bool is_address(const Expr* expr, unsigned depth = 0) {
        if (depth == 12) return false;
        expr = expr->IgnoreParenImpCasts();
        if (const auto* cast = dyn_cast<CastExpr>(expr))
            return cast->getCastKind() == CK_PointerToIntegral ||
                   is_address(cast->getSubExpr(), depth + 1);
        if (const auto* local = variable(expr); local && local->hasInit())
            return is_address(local->getInit(), depth + 1);
        if (const auto* branch = dyn_cast<ConditionalOperator>(expr))
            return is_address(branch->getTrueExpr(), depth + 1) ||
                   is_address(branch->getFalseExpr(), depth + 1);
        if (const auto* op = dyn_cast<BinaryOperator>(expr)) {
            if (op->getOpcode() == BO_Add)
                return is_address(op->getLHS(), depth + 1) || is_address(op->getRHS(), depth + 1);
            if (op->getOpcode() == BO_Sub)
                return is_address(op->getLHS(), depth + 1) && !is_address(op->getRHS(), depth + 1);
        }
        return false;
    }

public:
    explicit AddressAdditionVisitor(ASTContext& context) : context(context) {}

    bool shouldVisitTemplateInstantiations() const { return true; }

    bool VisitCallExpr(CallExpr* call) {
        const auto* callee = call->getDirectCallee();
        if (!callee || !callee->getIdentifier() || call->getNumArgs() < 2 ||
            context.getSourceManager().isInSystemHeader(call->getExprLoc()))
            return true;
        const auto name = callee->getName();
        const bool builtin = name.starts_with("__builtin_add") ||
                             name.starts_with("__builtin_sadd") ||
                             name.starts_with("__builtin_uadd");
        if (name != "add_overflow" && name != "wrapping_add" && !builtin) return true;
        if (!is_address(call->getArg(0)) && !is_address(call->getArg(1))) return true;
        if (const auto* function = enclosing_function(context, *call);
            function && function->getQualifiedNameAsString() == "rut::raw_byte_span_address_end")
            return true;
        auto& diagnostics = context.getDiagnostics();
        const auto id = diagnostics.getCustomDiagID(
            DiagnosticsEngine::Warning,
            "use bounded offsets for address arithmetic or validate a raw span explicitly");
        diagnostics.Report(call->getExprLoc(), id) << call->getSourceRange();
        return true;
    }
};

class AddressAdditionConsumer : public ASTConsumer {
    void HandleTranslationUnit(ASTContext& context) override {
        AddressAdditionVisitor(context).TraverseDecl(context.getTranslationUnitDecl());
    }
};

class AddressAdditionAction : public PluginASTAction {
    std::unique_ptr<ASTConsumer> CreateASTConsumer(CompilerInstance&, llvm::StringRef) override {
        return std::make_unique<AddressAdditionConsumer>();
    }

    bool ParseArgs(const CompilerInstance&, const std::vector<std::string>&) override {
        return true;
    }
};

// Widen enough to represent the exact product of any two native 128-bit
// integers. Use signed comparisons even for original unsigned operands.
class IntegerArithmeticVisitor : public RecursiveASTVisitor<IntegerArithmeticVisitor> {
    using Int = llvm::APInt;
    struct Range {
        Int min, max;
    };
    static constexpr unsigned Width = 257;
    ASTContext& context;
    llvm::DenseMap<const VarDecl*, bool> unescaped_counters;
    llvm::DenseMap<const FunctionDecl*, bool> structured_step_functions;
    using GuardKey = std::pair<const VarDecl*, const FieldDecl*>;
    std::map<GuardKey, bool> guarded_eligible, guarded_immutable;
    llvm::DenseMap<const Stmt*, bool> guarded_control_flow;
    llvm::DenseMap<const FunctionDecl*, bool> guarded_functions, binary_functions;
    struct WriteSummary {
        bool valid;
        llvm::SmallVector<const Expr*, 4> values;
    };
    std::map<const VarDecl*, WriteSummary> guarded_writes;

    struct StepControlFlow : RecursiveASTVisitor<StepControlFlow> {
        unsigned switch_depth = 0;
        bool TraverseSwitchStmt(SwitchStmt* statement) {
            ++switch_depth;
            const bool valid = RecursiveASTVisitor<StepControlFlow>::TraverseSwitchStmt(statement);
            --switch_depth;
            return valid;
        }
        bool VisitCaseStmt(const CaseStmt*) { return switch_depth != 0; }
        bool VisitDefaultStmt(const DefaultStmt*) { return switch_depth != 0; }
        bool VisitLabelStmt(const LabelStmt*) { return false; }
        bool VisitGotoStmt(const GotoStmt*) { return false; }
        bool VisitIndirectGotoStmt(const IndirectGotoStmt*) { return false; }
        bool VisitGCCAsmStmt(const GCCAsmStmt* statement) { return !statement->isAsmGoto(); }
    };

    bool guarded_flow(const Stmt* statement) {
        auto found = guarded_control_flow.find(statement);
        if (found != guarded_control_flow.end()) return found->second;
        const bool valid = StepControlFlow{}.TraverseStmt(const_cast<Stmt*>(statement));
        guarded_control_flow.try_emplace(statement, valid);
        return valid;
    }

    bool guarded_function(const FunctionDecl* function, bool binary = false) {
        if (!function || !function->hasBody()) return false;
        auto& cache = binary ? binary_functions : guarded_functions;
        if (auto found = cache.find(function); found != cache.end()) return found->second;
        struct Scan : RecursiveASTVisitor<Scan> {
            unsigned remaining;
            explicit Scan(unsigned remaining) : remaining(remaining) {}
            bool VisitStmt(const Stmt*) { return remaining && --remaining; }
            bool VisitAsmStmt(const AsmStmt*) { return false; }
        };
        // Large functions stay diagnostic rather than repeatedly scanning
        // unbounded ASTs for each binary expression. Unary proofs retain their
        // existing scope. This limit affects completeness, never soundness.
        const bool valid = Scan(binary ? 8192 : ~0u).TraverseStmt(function->getBody()) &&
                           guarded_flow(function->getBody());
        cache.try_emplace(function, valid);
        return valid;
    }

    Range type_range(QualType type) const {
        const auto width = context.getIntWidth(type);
        if (type->isUnsignedIntegerOrEnumerationType())
            return {Int(Width, 0), Int::getMaxValue(width).zext(Width)};
        return {Int::getSignedMinValue(width).sext(Width),
                Int::getSignedMaxValue(width).sext(Width)};
    }

    static bool fits(const Range& value, const Range& type) {
        return value.min.sge(type.min) && value.max.sle(type.max);
    }

    static bool arithmetic(BinaryOperatorKind kind) {
        return kind == BO_Add || kind == BO_Sub || kind == BO_Mul;
    }

    static Range calculate(BinaryOperatorKind kind, const Range& a, const Range& b) {
        if (kind == BO_Add || kind == BO_AddAssign) return {a.min + b.min, a.max + b.max};
        if (kind == BO_Sub || kind == BO_SubAssign) return {a.min - b.max, a.max - b.min};
        return product(a, b);
    }

    Range expr_range(const Expr* expr, QualType type, unsigned depth = 0) const {
        const auto limits = type_range(type);
        if (depth == 12) return limits;
        expr = expr->IgnoreParens();
        if (auto value = expr->getIntegerConstantExpr(context)) {
            const Int exact = value->extend(Width);
            if (fits({exact, exact}, limits)) return {exact, exact};
        }
        if (const auto* list = dyn_cast<InitListExpr>(expr); list && list->getNumInits() == 1)
            return expr_range(list->getInit(0), type, depth + 1);
        if (const auto* cast = dyn_cast<CastExpr>(expr)) {
            const auto* input = cast->getSubExpr();
            if (input->getType()->isIntegerType()) {
                const auto narrower = expr_range(input, input->getType(), depth + 1);
                if (fits(narrower, type_range(expr->getType())) && fits(narrower, limits))
                    return narrower;
            }
        } else if (expr->getType()->isIntegerType()) {
            if (const auto* op = dyn_cast<BinaryOperator>(expr);
                op && (arithmetic(op->getOpcode()) || op->getOpcode() == BO_And) &&
                op->getLHS()->getType()->isIntegerType() &&
                op->getRHS()->getType()->isIntegerType()) {
                const auto* lhs = op->getLHS();
                const auto* rhs = op->getRHS();
                const auto a = expr_range(lhs, lhs->getType(), depth + 1);
                const auto b = expr_range(rhs, rhs->getType(), depth + 1);
                Range result = type_range(expr->getType());
                if (arithmetic(op->getOpcode())) {
                    result = calculate(op->getOpcode(), a, b);
                } else {
                    // A nonnegative operand has no sign bit set. The AND can
                    // only clear further bits and cannot grow past that operand.
                    if (!a.min.isNegative()) result = {Int(Width, 0), a.max};
                    if (!b.min.isNegative() && b.max.slt(result.max))
                        result = {Int(Width, 0), b.max};
                }
                if (fits(result, type_range(expr->getType())) && fits(result, limits))
                    return result;
            }
            const auto narrower = type_range(expr->getType());
            if (fits(narrower, limits)) return narrower;
        }
        return limits;
    }

    static Range product(const Range& a, const Range& b) {
        const Int products[] = {a.min * b.min, a.min * b.max, a.max * b.min, a.max * b.max};
        Range result{products[0], products[0]};
        for (const auto& candidate : products) {
            if (candidate.slt(result.min)) result.min = candidate;
            if (candidate.sgt(result.max)) result.max = candidate;
        }
        return result;
    }

    void report(SourceLocation loc) const {
        if (context.getSourceManager().isInSystemHeader(loc)) return;
        auto& diagnostics = context.getDiagnostics();
        const auto id = diagnostics.getCustomDiagID(DiagnosticsEngine::Warning,
                                                    "integer arithmetic needs a range proof");
        diagnostics.Report(loc, id);
    }

    bool uses_range_value(const Expr* index, unsigned depth = 0) const {
        if (depth == 12) return false;
        index = index->IgnoreParens();
        if (const auto* cast = dyn_cast<CastExpr>(index)) {
            if (cast->getCastKind() == CK_IntegralCast ||
                cast->getCastKind() == CK_LValueToRValue || cast->getCastKind() == CK_NoOp)
                return uses_range_value(cast->getSubExpr(), depth + 1);
        }
        if (const auto* list = dyn_cast<InitListExpr>(index); list && list->getNumInits() == 1)
            return uses_range_value(list->getInit(0), depth + 1);
        if (const auto* op = dyn_cast<BinaryOperator>(index)) {
            if (op->getOpcode() == BO_Comma) return uses_range_value(op->getRHS(), depth + 1);
            return uses_range_value(op->getLHS(), depth + 1) ||
                   uses_range_value(op->getRHS(), depth + 1);
        }
        if (const auto* op = dyn_cast<UnaryOperator>(index))
            return uses_range_value(op->getSubExpr(), depth + 1);
        if (const auto* choice = dyn_cast<ConditionalOperator>(index))
            return uses_range_value(choice->getTrueExpr(), depth + 1) ||
                   uses_range_value(choice->getFalseExpr(), depth + 1);
        if (const auto* source = variable(index);
            source && source->hasInit() && uses_range_value(source->getInit(), depth + 1)) {
            if (source->getType().isConstQualified()) return true;
            if (!source->hasLocalStorage() || !source->getType()->isIntegerType() ||
                source->getType().isVolatileQualified())
                return false;
            const auto* function = enclosing_function(context, *index);
            return function && function->hasBody() &&
                   LocalReads(context, source, false).TraverseStmt(function->getBody());
        }

        const auto* call = dyn_cast<CXXMemberCallExpr>(index);
        const auto* method = call ? call->getMethodDecl() : nullptr;
        if (!method || !method->getIdentifier() || method->getName() != "value") return false;
        const auto* spec = dyn_cast<ClassTemplateSpecializationDecl>(method->getParent());
        return spec &&
               spec->getSpecializedTemplate()->getQualifiedNameAsString() == "rut::range_int";
    }

    void check_index(const Expr& index) const {
        if (index.isTypeDependent() || index.isValueDependent() ||
            context.getSourceManager().isInSystemHeader(index.getExprLoc()) ||
            !uses_range_value(&index))
            return;
        auto& diagnostics = context.getDiagnostics();
        const auto id = diagnostics.getCustomDiagID(
            DiagnosticsEngine::Warning, "use range_int::index() or at() for array indexing");
        diagnostics.Report(index.getExprLoc(), id) << index.getSourceRange();
    }

    bool range_record_bounds(const CXXRecordDecl* record, Range* out) const {
        const auto* spec = dyn_cast_or_null<ClassTemplateSpecializationDecl>(record);
        if (!spec || spec->getSpecializedTemplate()->getQualifiedNameAsString() != "rut::range_int")
            return false;
        const auto& arguments = spec->getTemplateArgs();
        if (arguments.size() != 2 || arguments[0].getKind() != TemplateArgument::Integral ||
            arguments[1].getKind() != TemplateArgument::Integral)
            return false;
        *out = {arguments[0].getAsIntegral().extend(Width),
                arguments[1].getAsIntegral().extend(Width) - Int(Width, 1)};
        return true;
    }

    bool range_type_bounds(QualType type, Range* out) const {
        return range_record_bounds(type->getAsCXXRecordDecl(), out);
    }

    // Recover bounds at the comparison, without assuming that a mutable
    // counter still has the range of its original initializer.
    bool step_bound_range(const Expr* expr, Range* out, unsigned depth = 0) const {
        if (depth == 12 || expr->isTypeDependent()) return false;
        expr = expr->IgnoreParens();
        if (range_type_bounds(expr->getType(), out)) return true;
        if (!expr->getType()->isIntegerType()) return false;
        const auto limits = type_range(expr->getType());
        // A dependent value can still have a concrete, bounded storage type.
        // For example, u32 template capacities are always valid strict upper
        // bounds for u32 counters, regardless of their eventual value.
        *out = expr->isValueDependent() ? limits : expr_range(expr, expr->getType());
        Range source;
        if (const auto* cast = dyn_cast<CastExpr>(expr)) {
            if (cast->getSubExpr()->getType()->isIntegerType() &&
                step_bound_range(cast->getSubExpr(), &source, depth + 1) && fits(source, limits))
                *out = source;
        } else if (const auto* var = variable(expr);
                   var && var->hasInit() && !var->getType().isVolatileQualified()) {
            bool stable = var->getType().isConstQualified();
            if (!stable && var->hasLocalStorage() && !var->isStaticLocal()) {
                const auto* function = enclosing_function(context, *expr);
                stable = function && var->getDeclContext() == function && function->hasBody() &&
                         LocalReads(context, var, false).TraverseStmt(function->getBody());
            }
            if (stable && step_bound_range(var->getInit(), &source, depth + 1) &&
                fits(source, limits))
                *out = source;
        } else if (const auto* call = dyn_cast<CXXMemberCallExpr>(expr)) {
            const auto* method = call->getMethodDecl();
            if (method && method->getIdentifier() && call->getNumArgs() == 0 &&
                (method->getName() == "value" || method->getName() == "index" ||
                 method->getName() == "to" || method->getName() == "to_u64") &&
                range_record_bounds(method->getParent(), &source) && fits(source, limits))
                *out = source;
        }
        return true;
    }

    bool condition_counter_range(const Expr* condition,
                                 const VarDecl* counter,
                                 bool taken,
                                 Range* reachable,
                                 unsigned depth = 0) const {
        if (!condition || depth == 16) return false;
        condition = condition->IgnoreParenImpCasts();
        if (const auto* negation = dyn_cast<UnaryOperator>(condition);
            negation && negation->getOpcode() == UO_LNot)
            return condition_counter_range(
                negation->getSubExpr(), counter, !taken, reachable, depth + 1);
        const Expr* cursor;
        const Expr* bound;
        BinaryOperatorKind code;
        bool range_comparison = false;
        if (const auto* comparison = dyn_cast<BinaryOperator>(condition)) {
            code = comparison->getOpcode();
            cursor = comparison->getLHS();
            bound = comparison->getRHS();
            if ((code == BO_LAnd && taken) || (code == BO_LOr && !taken)) {
                // Both constraints hold. Evaluate both even if one is enough
                // for a one-sided update: +=/-= may require two-sided margin.
                const bool left =
                    condition_counter_range(cursor, counter, taken, reachable, depth + 1);
                const bool right =
                    condition_counter_range(bound, counter, taken, reachable, depth + 1);
                return left || right;
            }
            if (!comparison->isComparisonOp() || code == BO_Cmp) return false;
        } else if (const auto* comparison = dyn_cast<CXXRewrittenBinaryOperator>(condition)) {
            const auto parts = comparison->getDecomposedForm();
            const auto* call = dyn_cast<CallExpr>(parts.InnerBinOp->IgnoreParenImpCasts());
            const auto* method =
                call ? dyn_cast_or_null<CXXMethodDecl>(call->getDirectCallee()) : nullptr;
            Range ignored;
            if (!method || method->getOverloadedOperator() != OO_Spaceship ||
                !range_record_bounds(method->getParent(), &ignored))
                return false;
            code = parts.Opcode;
            cursor = parts.LHS;
            bound = parts.RHS;
            range_comparison = true;
        } else {
            return false;
        }
        if (variable(cursor) != counter) {
            if (variable(bound) != counter) return false;
            std::swap(cursor, bound);
            code = BinaryOperator::reverseComparisonOp(code);
        }
        if (!taken) code = BinaryOperator::negateComparisonOp(code);
        const auto limits = type_range(counter->getType());
        // A native comparison must not change the counter's ordering through
        // a signed/unsigned conversion. range_int compares in signed i128.
        if (!cursor->getType()->isIntegerType() ||
            (!range_comparison && !fits(limits, type_range(cursor->getType()))))
            return false;
        Range threshold;
        if (!step_bound_range(bound, &threshold)) return false;
        const Int one(Width, 1);
        switch (code) {
            case BO_LT:
                if ((threshold.max - one).slt(reachable->max)) reachable->max = threshold.max - one;
                break;
            case BO_LE:
                if (threshold.max.slt(reachable->max)) reachable->max = threshold.max;
                break;
            case BO_GT:
                if ((threshold.min + one).sgt(reachable->min)) reachable->min = threshold.min + one;
                break;
            case BO_GE:
                if (threshold.min.sgt(reachable->min)) reachable->min = threshold.min;
                break;
            case BO_EQ:
                if (threshold.min.sgt(reachable->min)) reachable->min = threshold.min;
                if (threshold.max.slt(reachable->max)) reachable->max = threshold.max;
                break;
            case BO_NE:
                if (threshold.min != threshold.max) return false;
                if (threshold.min == reachable->min)
                    reachable->min += one;
                else if (threshold.max == reachable->max)
                    reachable->max -= one;
                else
                    return false;
                break;
            default:
                return false;
        }
        return true;
    }

    bool condition_bounds_subtraction(const Expr* condition,
                                      const VarDecl* counter,
                                      const VarDecl* amount,
                                      bool taken,
                                      unsigned depth = 0) const {
        if (!condition || depth == 16) return false;
        condition = condition->IgnoreParenImpCasts();
        if (const auto* negation = dyn_cast<UnaryOperator>(condition);
            negation && negation->getOpcode() == UO_LNot)
            return condition_bounds_subtraction(
                negation->getSubExpr(), counter, amount, !taken, depth + 1);
        const auto* comparison = dyn_cast<BinaryOperator>(condition);
        if (!comparison) return false;
        auto code = comparison->getOpcode();
        const Expr* lhs = comparison->getLHS();
        const Expr* rhs = comparison->getRHS();
        if ((code == BO_LAnd && taken) || (code == BO_LOr && !taken))
            return condition_bounds_subtraction(lhs, counter, amount, taken, depth + 1) ||
                   condition_bounds_subtraction(rhs, counter, amount, taken, depth + 1);
        if (!comparison->isComparisonOp() || code == BO_Cmp) return false;
        if (variable(lhs) != counter) {
            std::swap(lhs, rhs);
            code = BinaryOperator::reverseComparisonOp(code);
        }
        if (!taken) code = BinaryOperator::negateComparisonOp(code);
        // With a nonnegative amount, n >= amount proves n-amount in
        // [0, native_max]. Keep both comparison conversions order-preserving.
        return variable(lhs) == counter && variable(rhs) == amount &&
               (code == BO_GE || code == BO_GT || code == BO_EQ) &&
               lhs->getType()->isIntegerType() && rhs->getType()->isIntegerType() &&
               fits(type_range(counter->getType()), type_range(lhs->getType())) &&
               fits(type_range(amount->getType()), type_range(rhs->getType()));
    }

    bool bounded_update(const Expr& step,
                        const VarDecl* counter,
                        const Range& delta,
                        const VarDecl* subtracted_amount = nullptr,
                        bool negate = false) {
        const auto* function = enclosing_function(context, step);
        if (!counter || !counter->hasLocalStorage() || counter->isStaticLocal() ||
            !counter->getType()->isIntegerType() || counter->getType().isVolatileQualified() ||
            !function || counter->getDeclContext() != function || !function->hasBody())
            return false;
        // Reject escaped/captured counters even if the escape precedes the
        // guard. An opaque call could otherwise mutate the value after it.
        auto cached = unescaped_counters.try_emplace(counter, false);
        if (cached.second)
            cached.first->second =
                LocalReads(context, counter, true, nullptr, true).TraverseStmt(function->getBody());
        if (!cached.first->second) return false;
        const auto guarded = [&](const Expr* condition, bool taken, const Stmt* scope) {
            auto reachable = type_range(counter->getType());
            const bool constrained = condition_counter_range(condition, counter, taken, &reachable);
            const Range next = negate ? Range{-reachable.max, -reachable.min}
                                      : Range{reachable.min + delta.min, reachable.max + delta.max};
            const bool independent = constrained && (reachable.min.sgt(reachable.max) ||
                                                     fits(next, type_range(counter->getType())));
            const bool relational =
                subtracted_amount &&
                condition_bounds_subtraction(condition, counter, subtracted_amount, taken);
            return (independent || relational) &&
                   StepControlFlow{}.TraverseStmt(const_cast<Stmt*>(scope)) &&
                   LocalReads(context, counter, false, &step)
                       .TraverseStmt(const_cast<Stmt*>(scope));
        };
        const auto leaves_block = [](const Stmt* statement) {
            while (const auto* block = dyn_cast_or_null<CompoundStmt>(statement)) {
                if (block->size() != 1) return false;
                statement = *block->body_begin();
            }
            return statement && (isa<ReturnStmt>(statement) || isa<BreakStmt>(statement) ||
                                 isa<ContinueStmt>(statement));
        };
        const auto initial_step_fits = [&] {
            // Without a loop ancestor, backward/indirect/asm jumps are the
            // remaining ways to repeat a supposedly single initialized write.
            auto flow = structured_step_functions.try_emplace(function, false);
            if (flow.second)
                flow.first->second = StepControlFlow{}.TraverseStmt(function->getBody());
            if (!flow.first->second) return false;
            if (isa<ParmVarDecl>(counter) || !counter->hasInit() ||
                !LocalReads(context, counter, false, &step).TraverseStmt(function->getBody()))
                return false;
            Range initial;
            if (!step_bound_range(counter->getInit(), &initial)) return false;
            const auto limits = type_range(counter->getType());
            if (!fits(initial, limits)) return false;
            const Range next = negate ? Range{-initial.max, -initial.min}
                                      : Range{initial.min + delta.min, initial.max + delta.max};
            return fits(next, limits);
        };
        auto node = DynTypedNode::create(step);
        const Stmt* child = &step;
        while (true) {
            const auto parents = context.getParents(node);
            if (parents.size() != 1) return false;
            node = parents[0];
            // With no enclosing loop the sole write executes at most once.
            // Never carry initializer bounds through a repeated execution.
            if (node.get<FunctionDecl>()) return initial_step_fits();
            if (const auto* block = node.get<CompoundStmt>()) {
                // A preceding early exit guards the remaining block on each
                // execution. Do not carry this proof across a nested loop:
                // loop ancestors below already stop this upward traversal.
                const Stmt* previous = nullptr;
                for (const auto* statement : block->body()) {
                    if (statement == child) {
                        if (const auto* branch = dyn_cast_or_null<IfStmt>(previous)) {
                            if ((leaves_block(branch->getThen()) &&
                                 guarded(branch->getCond(), false, block)) ||
                                (leaves_block(branch->getElse()) &&
                                 guarded(branch->getCond(), true, block)))
                                return true;
                        }
                        break;
                    }
                    previous = statement;
                }
            }
            if (const auto* loop = node.get<ForStmt>()) {
                // The guard is rechecked before each body/increment execution.
                // It does not guard an operation in the initializer/condition.
                return (child == loop->getInc() || child == loop->getBody()) &&
                       guarded(loop->getCond(), true, loop);
            }
            if (const auto* loop = node.get<WhileStmt>())
                return child == loop->getBody() && guarded(loop->getCond(), true, loop);
            if (node.get<DoStmt>() || node.get<CXXForRangeStmt>()) return false;
            if (const auto* branch = node.get<IfStmt>()) {
                if ((child == branch->getThen() && guarded(branch->getCond(), true, branch)) ||
                    (child == branch->getElse() && guarded(branch->getCond(), false, branch)))
                    return true;
            }
            if (const auto* statement = node.get<Stmt>()) child = statement;
        }
    }

    bool bounded_step(const UnaryOperator& step) {
        if (!step.isIncrementDecrementOp()) return false;
        const Int delta(Width, step.isIncrementOp() ? 1 : -1, true);
        return bounded_update(step, variable(step.getSubExpr()), {delta, delta});
    }

    // A conservative, function-local range proof for negation and binary +/-.
    // Union every scalar assignment; refine only immutable values.
    // Unknown aliases, captures, mutation forms and unsupported math widen to
    // the native type. No function names or source locations are trusted.
    struct GuardedRanges {
        IntegerArithmeticVisitor& owner;
        const FunctionDecl* function;
        using Key = GuardKey;
        using Site = std::tuple<const VarDecl*, const FieldDecl*, const Stmt*>;
        std::map<Key, bool>& eligible = owner.guarded_eligible;
        std::map<Site, Range> cache;
        std::set<Site> active;
        unsigned budget = 4096;

        Key key(const Expr* expression) const {
            expression = expression->IgnoreParenImpCasts();
            if (const auto* member = dyn_cast<MemberExpr>(expression)) {
                if (member->isArrow()) return {};
                return {variable(member->getBase()), dyn_cast<FieldDecl>(member->getMemberDecl())};
            }
            return {variable(expression), nullptr};
        }

        struct MemberReads : RecursiveASTVisitor<MemberReads> {
            ASTContext& context;
            Key target;
            MemberReads(ASTContext& context, Key target) : context(context), target(target) {}
            bool VisitLambdaExpr(const LambdaExpr* lambda) {
                for (const auto& capture : lambda->captures())
                    if (capture.capturesVariable() && capture.getCapturedVar() == target.first)
                        return false;
                return true;
            }
            bool VisitDeclRefExpr(const DeclRefExpr* reference) {
                if (reference->getDecl() != target.first) return true;
                auto parents = context.getParents(*reference);
                if (parents.size() != 1) return false;
                const auto* member = parents[0].get<MemberExpr>();
                return member && !member->isArrow() && isa<FieldDecl>(member->getMemberDecl());
            }
            bool VisitMemberExpr(const MemberExpr* member) {
                if (member->getMemberDecl() != target.second ||
                    variable(member->getBase()) != target.first)
                    return true;
                return read_only_value(context, member);
            }
        };

        bool allowed(Key target) {
            if (!target.first || target.first->getDeclContext() != function) return false;
            if (auto found = eligible.find(target); found != eligible.end()) return found->second;
            const auto* variable = target.first;
            bool valid = variable->hasLocalStorage() && !variable->isStaticLocal() &&
                         variable->getDeclContext() == function &&
                         !variable->getType().isVolatileQualified();
            if (target.second) {
                const auto* record = variable->getType()->getAsCXXRecordDecl();
                valid = valid && record && !record->isUnion() && record->isAggregate() &&
                        record->getNumBases() == 0 && record->isTriviallyCopyable() &&
                        !target.second->getType().isVolatileQualified();
                if (record)
                    for (const auto* field : record->fields())
                        valid =
                            valid && field->getType()->isIntegralOrEnumerationType() &&
                            !field->getType().isVolatileQualified() &&
                            (!field->hasInClassInitializer() ||
                             field->getInClassInitializer()->getIntegerConstantExpr(owner.context));
                valid =
                    valid && MemberReads(owner.context, target).TraverseStmt(function->getBody());
            } else {
                valid = valid && variable->getType()->isIntegerType() &&
                        LocalReads(owner.context, variable, true, nullptr, true)
                            .TraverseStmt(function->getBody());
            }
            eligible.emplace(target, valid);
            return valid;
        }

        bool immutable(Key target) {
            if (!allowed(target)) return false;
            if (auto found = owner.guarded_immutable.find(target);
                found != owner.guarded_immutable.end())
                return found->second;
            const bool result =
                target.second ||
                LocalReads(owner.context, target.first, false).TraverseStmt(function->getBody());
            owner.guarded_immutable.emplace(target, result);
            return result;
        }

        static bool exits(const Stmt* statement) {
            while (const auto* block = dyn_cast_or_null<CompoundStmt>(statement)) {
                if (block->size() != 1) return false;
                statement = *block->body_begin();
            }
            // Return is enough for early function guards; break/continue need
            // loop-specific control-flow treatment and stay conservative here.
            return statement && isa<ReturnStmt>(statement);
        }

        void refine(const Expr* condition,
                    bool taken,
                    Key target,
                    Range* range,
                    const Stmt* point,
                    unsigned depth) {
            if (!condition || depth > 64 || budget == 0) return;
            --budget;
            condition = condition->IgnoreParenImpCasts();
            if (const auto* unary = dyn_cast<UnaryOperator>(condition);
                unary && unary->getOpcode() == UO_LNot) {
                refine(unary->getSubExpr(), !taken, target, range, point, depth + 1);
                return;
            }
            const Expr* lhs = condition;
            const Expr* rhs = nullptr;
            auto code = taken ? BO_NE : BO_EQ;
            if (const auto* binary = dyn_cast<BinaryOperator>(condition)) {
                code = binary->getOpcode();
                lhs = binary->getLHS();
                rhs = binary->getRHS();
                if ((code == BO_LAnd && taken) || (code == BO_LOr && !taken)) {
                    refine(lhs, taken, target, range, point, depth + 1);
                    refine(rhs, taken, target, range, point, depth + 1);
                    return;
                }
                if (!binary->isComparisonOp() || code == BO_Cmp) return;
                if (key(lhs) != target) {
                    std::swap(lhs, rhs);
                    code = BinaryOperator::reverseComparisonOp(code);
                }
                if (!taken) code = BinaryOperator::negateComparisonOp(code);
            }
            if (key(lhs) != target || !lhs->getType()->isIntegerType()) return;
            const auto type = target.second ? target.second->getType() : target.first->getType();
            if (!fits(owner.type_range(type), owner.type_range(lhs->getType()))) return;
            const auto bound =
                rhs ? infer(rhs, point, depth + 1) : Range{Int(Width, 0), Int(Width, 0)};
            const Int one(Width, 1);
            switch (code) {
                case BO_LT:
                    if ((bound.max - one).slt(range->max)) range->max = bound.max - one;
                    break;
                case BO_LE:
                    if (bound.max.slt(range->max)) range->max = bound.max;
                    break;
                case BO_GT:
                    if ((bound.min + one).sgt(range->min)) range->min = bound.min + one;
                    break;
                case BO_GE:
                    if (bound.min.sgt(range->min)) range->min = bound.min;
                    break;
                case BO_EQ:
                    if (bound.min.sgt(range->min)) range->min = bound.min;
                    if (bound.max.slt(range->max)) range->max = bound.max;
                    break;
                case BO_NE:
                    if (bound.min == bound.max) {
                        if (bound.min == range->min)
                            range->min += one;
                        else if (bound.max == range->max)
                            range->max -= one;
                    }
                    break;
                default:
                    break;
            }
        }

        template <typename Apply>
        void context_conditions(const Stmt* point, Apply apply) {
            auto node = DynTypedNode::create(*point);
            const Stmt* child = point;
            for (unsigned level = 0; level < 128; ++level) {
                const auto parents = owner.context.getParents(node);
                if (parents.size() != 1) return;
                node = parents[0];
                if (node.get<FunctionDecl>()) return;
                if (const auto* branch = node.get<IfStmt>()) {
                    if (owner.guarded_flow(branch)) {
                        if (child == branch->getThen()) apply(branch->getCond(), true);
                        if (child == branch->getElse()) apply(branch->getCond(), false);
                    }
                }
                if (const auto* choice = node.get<ConditionalOperator>()) {
                    if (child == choice->getTrueExpr()) apply(choice->getCond(), true);
                    if (child == choice->getFalseExpr()) apply(choice->getCond(), false);
                }
                if (const auto* binary = node.get<BinaryOperator>();
                    binary && child == binary->getRHS()) {
                    if (binary->getOpcode() == BO_LAnd) apply(binary->getLHS(), true);
                    if (binary->getOpcode() == BO_LOr) apply(binary->getLHS(), false);
                }
                if (const auto* block = node.get<CompoundStmt>();
                    block && owner.guarded_flow(block)) {
                    for (const auto* statement : block->body()) {
                        if (statement == child) break;
                        if (const auto* branch = dyn_cast<IfStmt>(statement)) {
                            if (exits(branch->getThen())) apply(branch->getCond(), false);
                            if (exits(branch->getElse())) apply(branch->getCond(), true);
                        }
                    }
                }
                if (const auto* statement = node.get<Stmt>()) child = statement;
            }
        }

        void context_bounds(Key target, Range* range, const Stmt* point, unsigned depth) {
            context_conditions(point, [&](const Expr* condition, bool taken) {
                refine(condition, taken, target, range, point, depth + 1);
            });
        }

        // Preserve operand relations lost by independent intervals. Bounds
        // such as a<=MAX-b are used only after proving MAX-b itself cannot
        // overflow at the comparison, before its result constrains a+b.
        void arithmetic_bound(const Expr* condition,
                              bool taken,
                              BinaryOperatorKind operation,
                              Key a,
                              Key b,
                              Range* result,
                              unsigned depth = 0) {
            if (!condition || depth > 64 || budget == 0) return;
            --budget;
            condition = condition->IgnoreParenImpCasts();
            if (const auto* unary = dyn_cast<UnaryOperator>(condition);
                unary && unary->getOpcode() == UO_LNot) {
                arithmetic_bound(unary->getSubExpr(), !taken, operation, a, b, result, depth + 1);
                return;
            }
            const auto* comparison = dyn_cast<BinaryOperator>(condition);
            if (!comparison) return;
            auto code = comparison->getOpcode();
            if ((code == BO_LAnd && taken) || (code == BO_LOr && !taken)) {
                arithmetic_bound(comparison->getLHS(), taken, operation, a, b, result, depth + 1);
                arithmetic_bound(comparison->getRHS(), taken, operation, a, b, result, depth + 1);
                return;
            }
            if (!comparison->isComparisonOp() || code == BO_Cmp) return;
            const auto* lhs = comparison->getLHS();
            const auto* rhs = comparison->getRHS();
            if (key(lhs) != a) {
                std::swap(lhs, rhs);
                code = BinaryOperator::reverseComparisonOp(code);
            }
            if (key(lhs) != a || !lhs->getType()->isIntegerType() ||
                !rhs->getType()->isIntegerType())
                return;
            const auto type_a = a.second ? a.second->getType() : a.first->getType();
            const auto type_b = b.second ? b.second->getType() : b.first->getType();
            if (!fits(owner.type_range(type_a), owner.type_range(lhs->getType()))) return;
            if (!taken) code = BinaryOperator::negateComparisonOp(code);
            Int bound(Width, 0);
            if (operation == BO_Sub && key(rhs) == b) {
                if (!fits(owner.type_range(type_b), owner.type_range(rhs->getType()))) return;
            } else {
                const auto* math = dyn_cast<BinaryOperator>(rhs->IgnoreParenImpCasts());
                if (!math || math->getOpcode() != (operation == BO_Add ? BO_Sub : BO_Add)) return;
                const Expr* constant = math->getLHS();
                const Expr* other = math->getRHS();
                if (operation == BO_Sub && key(other) != b) std::swap(constant, other);
                if (key(other) != b || !constant->getType()->isIntegerType() ||
                    !other->getType()->isIntegerType() ||
                    !fits(owner.type_range(type_b), owner.type_range(other->getType())))
                    return;
                const auto exact = constant->getIntegerConstantExpr(owner.context);
                if (!exact || exact->getBitWidth() > 128) return;
                const auto native = calculate(
                    math->getOpcode(), infer(math->getLHS(), math), infer(math->getRHS(), math));
                if (!fits(native, owner.type_range(math->getType())) ||
                    !fits(owner.type_range(math->getType()), owner.type_range(rhs->getType())))
                    return;
                bound = exact->extend(Width);
            }
            if ((code == BO_GE || code == BO_GT || code == BO_EQ) && result->min.slt(bound))
                result->min = bound;
            if ((code == BO_LE || code == BO_LT || code == BO_EQ) && result->max.sgt(bound))
                result->max = bound;
        }

        bool binary_safe(const BinaryOperator& operation) {
            const auto code = operation.getOpcode();
            if (code != BO_Add && code != BO_Sub) return false;
            const auto* lhs = operation.getLHS();
            const auto* rhs = operation.getRHS();
            if (!lhs->getType()->isIntegerType() || !rhs->getType()->isIntegerType()) return false;
            auto result = calculate(code, infer(lhs, &operation), infer(rhs, &operation));
            const auto a = key(lhs), b = key(rhs);
            if (immutable(a) && immutable(b)) {
                const auto type_a = a.second ? a.second->getType() : a.first->getType();
                const auto type_b = b.second ? b.second->getType() : b.first->getType();
                const auto limits = owner.type_range(operation.getType());
                if (fits(owner.type_range(type_a), limits) &&
                    fits(owner.type_range(type_b), limits)) {
                    if (code == BO_Sub && a == b) result = {Int(Width, 0), Int(Width, 0)};
                    context_conditions(&operation, [&](const Expr* condition, bool taken) {
                        arithmetic_bound(condition, taken, code, a, b, &result);
                        if (code == BO_Add) arithmetic_bound(condition, taken, code, b, a, &result);
                    });
                }
            }
            return result.min.sle(result.max) &&
                   fits(result, owner.type_range(operation.getType()));
        }

        struct Writes : RecursiveASTVisitor<Writes> {
            const VarDecl* variable;
            llvm::SmallVector<const Expr*, 4> values;
            bool valid = true;
            explicit Writes(const VarDecl* variable) : variable(variable) {}
            bool VisitBinaryOperator(const BinaryOperator* operation) {
                if (operation->isAssignmentOp() && ::variable(operation->getLHS()) == variable) {
                    if (operation->getOpcode() != BO_Assign)
                        valid = false;
                    else
                        values.push_back(operation->getRHS());
                }
                return true;
            }
            bool VisitUnaryOperator(const UnaryOperator* operation) {
                if (operation->isIncrementDecrementOp() &&
                    ::variable(operation->getSubExpr()) == variable)
                    valid = false;
                return true;
            }
        };

        struct ConstantReturns : RecursiveASTVisitor<ConstantReturns> {
            ASTContext& context;
            llvm::SmallVector<Int, 8> values;
            bool valid = true;
            explicit ConstantReturns(ASTContext& context) : context(context) {}
            bool TraverseLambdaExpr(LambdaExpr*) { return true; }
            bool VisitAsmStmt(const AsmStmt*) {
                valid = false;
                return false;
            }
            bool VisitReturnStmt(const ReturnStmt* statement) {
                const auto* expression = statement->getRetValue();
                const auto value = expression && expression->getType()->isIntegerType()
                                       ? expression->getIntegerConstantExpr(context)
                                       : std::nullopt;
                if (!value || value->getBitWidth() > 128)
                    valid = false;
                else
                    values.push_back(value->extend(Width));
                return true;
            }
        };

        Range infer(const Expr* expression, const Stmt* point, unsigned depth = 0) {
            // A concrete local can have a dependent/noninteger initializer in
            // an uninstantiated template. Never ask Clang for that type's width.
            if (expression->isTypeDependent() || !expression->getType()->isIntegerType())
                return {Int::getSignedMinValue(128).sext(Width), Int::getMaxValue(128).zext(Width)};
            const auto limits = owner.type_range(expression->getType());
            if (expression->isValueDependent()) return limits;
            if (depth > 64 || budget == 0 || owner.context.getIntWidth(expression->getType()) > 128)
                return limits;
            --budget;
            expression = expression->IgnoreParens();
            if (auto value = expression->getIntegerConstantExpr(owner.context)) {
                const Int exact = value->extend(Width);
                return {exact, exact};
            }
            if (const auto* cast = dyn_cast<CastExpr>(expression)) {
                if (!cast->getSubExpr()->getType()->isIntegerType()) return limits;
                auto source = infer(cast->getSubExpr(), point, depth + 1);
                return fits(source, limits) ? source : limits;
            }
            const auto target = key(expression);
            if (allowed(target)) {
                const Site site{target.first, target.second, point};
                if (auto found = cache.find(site); found != cache.end()) return found->second;
                if (!active.insert(site).second) return limits;
                Range result = limits;
                if (!target.second && !isa<ParmVarDecl>(target.first) && target.first->hasInit()) {
                    auto found = owner.guarded_writes.find(target.first);
                    if (found == owner.guarded_writes.end()) {
                        Writes writes(target.first);
                        writes.TraverseStmt(function->getBody());
                        found =
                            owner.guarded_writes
                                .try_emplace(target.first,
                                             WriteSummary{writes.valid, std::move(writes.values)})
                                .first;
                    }
                    const auto& writes = found->second;
                    if (writes.valid) {
                        const auto* initial = target.first->getInit();
                        result = infer(initial, initial, depth + 1);
                        for (const auto* value : writes.values) {
                            const auto next = infer(value, value, depth + 1);
                            if (next.min.slt(result.min)) result.min = next.min;
                            if (next.max.sgt(result.max)) result.max = next.max;
                        }
                        if (!fits(result, limits)) result = limits;
                    }
                }
                if (immutable(target)) context_bounds(target, &result, point, depth + 1);
                active.erase(site);
                // Contradictory constraints represent an unreachable path;
                // keep the full type instead of allowing it to pollute unions.
                if (result.min.sgt(result.max)) result = limits;
                cache.emplace(site, result);
                return result;
            }
            if (const auto* unary = dyn_cast<UnaryOperator>(expression);
                unary && unary->getOpcode() == UO_Minus) {
                const auto source = infer(unary->getSubExpr(), point, depth + 1);
                const Range result{-source.max, -source.min};
                return fits(result, limits) ? result : limits;
            }
            if (const auto* choice = dyn_cast<ConditionalOperator>(expression)) {
                const auto a = infer(choice->getTrueExpr(), choice->getTrueExpr(), depth + 1);
                const auto b = infer(choice->getFalseExpr(), choice->getFalseExpr(), depth + 1);
                return {a.min.slt(b.min) ? a.min : b.min, a.max.sgt(b.max) ? a.max : b.max};
            }
            if (const auto* binary = dyn_cast<BinaryOperator>(expression)) {
                if (!binary->getLHS()->getType()->isIntegerType() ||
                    !binary->getRHS()->getType()->isIntegerType())
                    return limits;
                const auto a = infer(binary->getLHS(), point, depth + 1);
                const auto b = infer(binary->getRHS(), point, depth + 1);
                Range result = limits;
                if (arithmetic(binary->getOpcode()))
                    result = calculate(binary->getOpcode(), a, b);
                else if (binary->getOpcode() == BO_Shl && !b.min.isNegative() &&
                         b.max.slt(Int(Width, owner.context.getIntWidth(expression->getType())))) {
                    result = product(a,
                                     {Int::getOneBitSet(Width, b.min.getZExtValue()),
                                      Int::getOneBitSet(Width, b.max.getZExtValue())});
                }
                return fits(result, limits) ? result : limits;
            }
            if (const auto* call = dyn_cast<CallExpr>(expression)) {
                if (const auto* member = dyn_cast<CXXMemberCallExpr>(call)) {
                    Range bounded;
                    if (member->getMethodDecl() &&
                        owner.range_record_bounds(member->getMethodDecl()->getParent(), &bounded) &&
                        owner.step_bound_range(member, &bounded) && fits(bounded, limits))
                        return bounded;
                }
                const auto* callee = call->getDirectCallee();
                if (callee && callee->hasBody() &&
                    (!isa<CXXMethodDecl>(callee) || !cast<CXXMethodDecl>(callee)->isVirtual())) {
                    ConstantReturns returns(owner.context);
                    returns.TraverseStmt(callee->getBody());
                    if (returns.valid && !returns.values.empty()) {
                        Range result{returns.values[0], returns.values[0]};
                        for (const auto& value : returns.values) {
                            if (value.slt(result.min)) result.min = value;
                            if (value.sgt(result.max)) result.max = value;
                        }
                        if (fits(result, limits)) return result;
                    }
                }
            }
            return limits;
        }
    };

    bool bounded_negation(const UnaryOperator& operation) {
        if (operation.getOpcode() != UO_Minus) return false;
        const auto limits = type_range(operation.getType());
        Range value;
        if (step_bound_range(operation.getSubExpr(), &value) &&
            fits({-value.max, -value.min}, limits))
            return true;
        const auto* function = enclosing_function(context, operation);
        if (guarded_function(function)) {
            GuardedRanges ranges{*this, function};
            const auto inferred = ranges.infer(operation.getSubExpr(), &operation);
            if (fits({-inferred.max, -inferred.min}, limits)) return true;
        }
        const auto* operand = variable(operation.getSubExpr());
        if (!operand || !fits(type_range(operand->getType()), limits)) return false;
        const Int zero(Width, 0);
        return bounded_update(operation, operand, {zero, zero}, nullptr, true);
    }

    bool bounded_binary(const BinaryOperator& operation) {
        if (operation.getOpcode() != BO_Add && operation.getOpcode() != BO_Sub) return false;
        const auto* function = enclosing_function(context, operation);
        if (!guarded_function(function, true)) return false;
        GuardedRanges ranges{*this, function};
        return ranges.binary_safe(operation);
    }

    bool bounded_compound(const CompoundAssignOperator& update) {
        if (update.getOpcode() != BO_AddAssign && update.getOpcode() != BO_SubAssign) return false;
        const auto* counter = variable(update.getLHS());
        if (!counter || !counter->getType()->isIntegerType()) return false;
        const auto computation = type_range(update.getComputationResultType());
        const auto storage = type_range(counter->getType());
        // Reject ordering-changing signed/unsigned computation conversions.
        if (!fits(storage, computation) ||
            !fits(storage, type_range(update.getComputationLHSType())))
            return false;
        Range rhs;
        if (!step_bound_range(update.getRHS(), &rhs) || !fits(rhs, computation)) return false;
        const Range delta = update.getOpcode() == BO_AddAssign ? rhs : Range{-rhs.max, -rhs.min};
        const VarDecl* amount = nullptr;
        if (update.getOpcode() == BO_SubAssign && !rhs.min.isNegative()) {
            const auto* candidate = variable(update.getRHS());
            const auto* function = enclosing_function(context, update);
            if (candidate && candidate->hasLocalStorage() && !candidate->isStaticLocal() &&
                !candidate->getType().isVolatileQualified() && function &&
                candidate->getDeclContext() == function && function->hasBody() &&
                fits(type_range(candidate->getType()), type_range(update.getRHS()->getType())) &&
                LocalReads(context, candidate, false).TraverseStmt(function->getBody()))
                amount = candidate;
        }
        return bounded_update(update, counter, delta, amount);
    }

public:
    explicit IntegerArithmeticVisitor(ASTContext& context) : context(context) {}

    bool shouldVisitTemplateInstantiations() const { return true; }

    bool VisitArraySubscriptExpr(const ArraySubscriptExpr* expr) {
        check_index(*expr->getIdx());
        return true;
    }

    bool VisitCXXOperatorCallExpr(const CXXOperatorCallExpr* expr) {
        if (expr->getOperator() == OO_Subscript)
            for (unsigned i = 1; i < expr->getNumArgs(); ++i) check_index(*expr->getArg(i));
        return true;
    }

    bool VisitCXXMemberCallExpr(const CXXMemberCallExpr* expr) {
        const auto* callee = expr->getMethodDecl();
        if (callee && callee->getOverloadedOperator() == OO_Subscript)
            for (const auto* argument : expr->arguments()) check_index(*argument);
        return true;
    }

    bool VisitBinaryOperator(const BinaryOperator* op) {
        if (!op->getType()->isIntegerType() || op->isTypeDependent() || op->isValueDependent() ||
            context.getSourceManager().isInSystemHeader(op->getOperatorLoc()))
            return true;
        const auto kind = op->getOpcode();
        if (kind != BO_Add && kind != BO_Sub && kind != BO_Mul && kind != BO_AddAssign &&
            kind != BO_SubAssign && kind != BO_MulAssign && kind != BO_Div && kind != BO_Rem &&
            kind != BO_DivAssign && kind != BO_RemAssign && kind != BO_Shl && kind != BO_Shr &&
            kind != BO_ShlAssign && kind != BO_ShrAssign)
            return true;
        const auto* compound = dyn_cast<CompoundAssignOperator>(op);
        const auto arithmetic_type =
            compound ? compound->getComputationResultType() : op->getType();
        const auto lhs_type =
            compound ? compound->getComputationLHSType() : op->getLHS()->getType();
        const auto rhs_type = op->getRHS()->getType();
        if (!arithmetic_type->isIntegerType() || !lhs_type->isIntegerType() ||
            !rhs_type->isIntegerType())
            return true;
        const auto a = expr_range(op->getLHS(), lhs_type);
        const auto b = expr_range(op->getRHS(), rhs_type);
        const auto limits = type_range(arithmetic_type);
        if (kind == BO_Div || kind == BO_Rem || kind == BO_DivAssign || kind == BO_RemAssign) {
            const Int negative_one(Width, -1, true);
            if ((b.min.isNonPositive() && !b.max.isNegative()) ||
                (arithmetic_type->isSignedIntegerType() && a.min == limits.min &&
                 b.min.sle(negative_one) && b.max.sge(negative_one)) ||
                (compound && !fits(limits, type_range(op->getType()))))
                report(op->getOperatorLoc());
            return true;
        }
        if (kind == BO_Shl || kind == BO_Shr || kind == BO_ShlAssign || kind == BO_ShrAssign) {
            const auto width = context.getIntWidth(arithmetic_type);
            if (b.min.isNegative() || b.max.sge(Int(Width, width))) {
                report(op->getOperatorLoc());
            } else if (kind == BO_Shl || kind == BO_ShlAssign) {
                const auto min_factor = Int::getOneBitSet(Width, b.min.getZExtValue());
                const auto max_factor = Int::getOneBitSet(Width, b.max.getZExtValue());
                const auto result = product(a, {min_factor, max_factor});
                if (!fits(result, limits) || !fits(result, type_range(op->getType())))
                    report(op->getOperatorLoc());
            }
            return true;
        }
        const Range result = calculate(kind, a, b);
        if ((!fits(result, limits) || !fits(result, type_range(op->getType()))) &&
            !(compound && bounded_compound(*compound)) && !bounded_binary(*op))
            report(op->getOperatorLoc());
        return true;
    }

    bool VisitExplicitCastExpr(const ExplicitCastExpr* cast) {
        if (cast->isTypeDependent() || cast->isValueDependent() ||
            context.getSourceManager().isInSystemHeader(cast->getExprLoc()))
            return true;
        const auto* operand = cast->getSubExprAsWritten();
        if (operand->getType()->isIntegerType() && cast->getType()->isIntegerType() &&
            !fits(type_range(operand->getType()), type_range(cast->getType())) &&
            uses_range_value(operand)) {
            auto& diagnostics = context.getDiagnostics();
            const auto id = diagnostics.getCustomDiagID(
                DiagnosticsEngine::Warning, "narrow a range_int with a range-checked conversion");
            diagnostics.Report(cast->getExprLoc(), id) << cast->getSourceRange();
        }
        return true;
    }

    bool VisitCastExpr(const CastExpr* cast) {
        if (cast->getCastKind() != CK_IntegralCast || cast->isTypeDependent() ||
            cast->isValueDependent() ||
            context.getSourceManager().isInSystemHeader(cast->getExprLoc()))
            return true;
        const auto* op = dyn_cast<BinaryOperator>(cast->getSubExpr()->IgnoreParens());
        if (!op || !arithmetic(op->getOpcode()) || !op->getType()->isIntegerType() ||
            !cast->getType()->isIntegerType())
            return true;
        if (!fits(expr_range(op, op->getType()), type_range(cast->getType()))) {
            auto& diagnostics = context.getDiagnostics();
            const auto id = diagnostics.getCustomDiagID(
                DiagnosticsEngine::Warning,
                "integer arithmetic result may not fit the destination");
            diagnostics.Report(cast->getExprLoc(), id) << cast->getSourceRange();
        }
        return true;
    }

    bool VisitUnaryOperator(const UnaryOperator* op) {
        if (!op->getType()->isIntegerType() || op->isTypeDependent() || op->isValueDependent() ||
            context.getSourceManager().isInSystemHeader(op->getOperatorLoc()) ||
            (!op->isIncrementDecrementOp() && op->getOpcode() != UO_Minus))
            return true;
        const auto value = expr_range(op->getSubExpr(), op->getType());
        const Int one(Width, 1);
        const auto result = op->getOpcode() == UO_Minus ? Range{-value.max, -value.min}
                            : op->isIncrementOp()       ? Range{value.min + one, value.max + one}
                                                        : Range{value.min - one, value.max - one};
        if (!fits(result, type_range(op->getType())) && !bounded_step(*op) &&
            !bounded_negation(*op))
            report(op->getOperatorLoc());
        return true;
    }
};

class IntegerArithmeticConsumer : public ASTConsumer {
    void HandleTranslationUnit(ASTContext& context) override {
        IntegerArithmeticVisitor(context).TraverseDecl(context.getTranslationUnitDecl());
    }
};

class IntegerArithmeticAction : public PluginASTAction {
    std::unique_ptr<ASTConsumer> CreateASTConsumer(CompilerInstance&, llvm::StringRef) override {
        return std::make_unique<IntegerArithmeticConsumer>();
    }

    bool ParseArgs(const CompilerInstance&, const std::vector<std::string>&) override {
        return true;
    }
};
class NodiscardVisitor : public RecursiveASTVisitor<NodiscardVisitor> {
    ASTContext& context;
    llvm::DenseSet<unsigned> reported;

    static bool has_nodiscard_type(QualType type) {
        if (const auto* tag = type->getAsTagDecl(); tag && tag->hasAttr<WarnUnusedResultAttr>())
            return true;
        for (const auto* alias = type->getAs<TypedefType>(); alias;
             alias = alias->desugar()->getAs<TypedefType>())
            if (alias->getDecl()->hasAttr<WarnUnusedResultAttr>()) return true;
        return false;
    }

    bool discards_nodiscard(const Expr* expr) const {
        expr = expr->IgnoreParenImpCasts();
        if (const auto* call = dyn_cast<CallExpr>(expr)) return call->hasUnusedResultAttr(context);
        if (const auto* construct = dyn_cast<CXXConstructExpr>(expr))
            return construct->getConstructor()->hasAttr<WarnUnusedResultAttr>() ||
                   has_nodiscard_type(expr->getType());
        if (isa<InitListExpr>(expr)) return has_nodiscard_type(expr->getType());
        if (const auto* cast = dyn_cast<ExplicitCastExpr>(expr))
            return cast->getCastKind() != CK_ToVoid &&
                   discards_nodiscard(cast->getSubExprAsWritten());
        if (const auto* conditional = dyn_cast<AbstractConditionalOperator>(expr))
            return discards_nodiscard(conditional->getTrueExpr()) ||
                   discards_nodiscard(conditional->getFalseExpr());
        if (const auto* binary = dyn_cast<BinaryOperator>(expr);
            binary && binary->getOpcode() == BO_Comma)
            return discards_nodiscard(binary->getRHS());
        return false;
    }

public:
    explicit NodiscardVisitor(ASTContext& context) : context(context) {}

    bool shouldVisitTemplateInstantiations() const { return true; }

    bool VisitExplicitCastExpr(const ExplicitCastExpr* cast) {
        const auto loc = cast->getExprLoc();
        if (cast->getCastKind() != CK_ToVoid || loc.isInvalid() ||
            context.getSourceManager().isInSystemHeader(loc) ||
            !discards_nodiscard(cast->getSubExprAsWritten()) ||
            !reported.insert(loc.getRawEncoding()).second)
            return true;
        auto& diagnostics = context.getDiagnostics();
        const auto id = diagnostics.getCustomDiagID(DiagnosticsEngine::Warning,
                                                    "void cast discards a [[nodiscard]] result");
        diagnostics.Report(loc, id) << cast->getSourceRange();
        return true;
    }

    bool VisitParmVarDecl(const ParmVarDecl* param) {
        const auto* function = dyn_cast<FunctionDecl>(param->getDeclContext());
        // An overloaded unary operator takes the operand itself.
        if (function && (function->getOverloadedOperator() == OO_PlusPlus ||
                         function->getOverloadedOperator() == OO_MinusMinus))
            return true;
        const auto loc = param->getLocation();
        if (loc.isInvalid() || param->isImplicit() ||
            context.getSourceManager().isInSystemHeader(loc))
            return true;
        const auto* reference = param->getType()->getAs<LValueReferenceType>();
        if (!reference) return true;
        const auto value = reference->getPointeeType();
        if (value.isConstQualified() || !value->isScalarType()) return true;
        if (!reported.insert(loc.getRawEncoding()).second) return true;
        auto& diagnostics = context.getDiagnostics();
        const auto id = diagnostics.getCustomDiagID(DiagnosticsEngine::Warning,
                                                    "use a pointer for a mutable scalar parameter");
        diagnostics.Report(loc, id) << param->getSourceRange();
        return true;
    }

    bool VisitFunctionDecl(const FunctionDecl* decl) {
        const auto loc = decl->getLocation();
        const auto result = decl->getReturnType();
        if (loc.isInvalid() || decl->isImplicit() || result->isVoidType() ||
            (result->isDependentType() && !result->isPointerType() && !result->isReferenceType()) ||
            decl->hasAttr<WarnUnusedResultAttr>() ||
            isa<CXXConstructorDecl, CXXDestructorDecl, CXXDeductionGuideDecl>(decl) ||
            context.getSourceManager().isInSystemHeader(loc))
            return true;
        if (const auto* method = dyn_cast<CXXMethodDecl>(decl);
            method && method->getParent()->isLambda())
            return true;
        if (!reported.insert(loc.getRawEncoding()).second) return true;
        auto end = loc;
        if (const auto* type = decl->getTypeSourceInfo()) {
            if (const auto function = type->getTypeLoc().getAs<FunctionTypeLoc>()) {
                if (function.getRParenLoc().isValid()) end = function.getRParenLoc();
                const auto result_end = function.getReturnLoc().getEndLoc();
                if (result_end.isValid() &&
                    context.getSourceManager().isBeforeInTranslationUnit(end, result_end))
                    end = result_end;
            }
        }
        auto& diagnostics = context.getDiagnostics();
        const auto id = diagnostics.getCustomDiagID(DiagnosticsEngine::Warning,
                                                    "non-void functions require [[nodiscard]]");
        diagnostics.Report(loc, id) << SourceRange(decl->getBeginLoc(), end);
        return true;
    }
};

class NodiscardConsumer : public ASTConsumer {
    void HandleTranslationUnit(ASTContext& context) override {
        NodiscardVisitor(context).TraverseDecl(context.getTranslationUnitDecl());
    }
};

class NodiscardAction : public PluginASTAction {
    std::unique_ptr<ASTConsumer> CreateASTConsumer(CompilerInstance&, llvm::StringRef) override {
        return std::make_unique<NodiscardConsumer>();
    }

    bool ParseArgs(const CompilerInstance&, const std::vector<std::string>&) override {
        return true;
    }
};
// A dynamic unsigned value cannot represent the full signed Str length
// domain. Follow scalar aliases, but stop at explicit checked range boundaries.
using StrBoundAssignmentMap = llvm::DenseMap<const VarDecl*, llvm::SmallVector<const Expr*, 4>>;

// One index per enclosing function, keyed by declaration identity. Nested
// lambda assignments to a captured declaration are intentionally conservative.
class StrBoundAssignments : public RecursiveASTVisitor<StrBoundAssignments> {
    StrBoundAssignmentMap& sources;

public:
    explicit StrBoundAssignments(StrBoundAssignmentMap& sources) : sources(sources) {}
    bool VisitBinaryOperator(const BinaryOperator* op) {
        if (op->isAssignmentOp())
            if (const auto* target = variable(op->getLHS()))
                sources[target].push_back(op->getRHS());
        return true;
    }
};

class StrBoundVisitor : public RecursiveASTVisitor<StrBoundVisitor> {
    ASTContext& context;
    mutable llvm::DenseMap<const FunctionDecl*, std::unique_ptr<StrBoundAssignmentMap>> assignments;
    llvm::DenseSet<std::pair<unsigned, unsigned>> reported;
    llvm::DenseSet<std::pair<unsigned, unsigned>> reported_narrowing;

    const llvm::SmallVector<const Expr*, 4>* assigned_sources(const DeclRefExpr& ref,
                                                              const VarDecl* var) const {
        const auto* function = enclosing_function(context, ref);
        if (!function || !function->hasBody()) return nullptr;
        auto& index = assignments[function];
        if (!index) {
            index = std::make_unique<StrBoundAssignmentMap>();
            StrBoundAssignments(*index).TraverseStmt(function->getBody());
        }
        const auto found = index->find(var);
        return found == index->end() ? nullptr : &found->second;
    }

    static bool is_range_type(QualType type) {
        type = type.getNonReferenceType().getUnqualifiedType();
        const auto* record = type->getAsCXXRecordDecl();
        const auto* spec = dyn_cast_or_null<ClassTemplateSpecializationDecl>(record);
        return spec &&
               spec->getSpecializedTemplate()->getQualifiedNameAsString() == "rut::range_int";
    }

    bool is_str_length_type(QualType type) const {
        type = type.getNonReferenceType().getUnqualifiedType();
        for (unsigned depth = 0; depth < 16 && !type.isNull(); ++depth) {
            if (const auto* alias = dyn_cast<TypedefType>(type.getTypePtr())) {
                if (alias->getDecl()->getQualifiedNameAsString() == "rut::StrLength") return true;
                type = alias->desugar().getUnqualifiedType();
                continue;
            }
            const QualType next = type.getSingleStepDesugaredType(context);
            if (next == type) break;
            type = next.getUnqualifiedType();
        }
        return false;
    }

    bool checked_range_boundary(const Expr* expr) const {
        if (!expr) return false;
        expr = expr->IgnoreParenImpCasts();
        if (const auto* call = dyn_cast<CXXMemberCallExpr>(expr)) {
            const auto* object = call->getImplicitObjectArgument();
            return object && is_range_type(object->getType());
        }
        return isa<CXXConstructExpr>(expr) && is_range_type(expr->getType());
    }

    bool str_length(const Stmt* node,
                    llvm::SmallPtrSetImpl<const VarDecl*>& seen,
                    unsigned depth = 0) const {
        if (!node || depth > 32) return false;
        if (const auto* expr = dyn_cast<Expr>(node))
            if (expr->getType()->isPointerType()) return false;
        if (const auto* member = dyn_cast<MemberExpr>(node)) {
            const auto* field = dyn_cast<FieldDecl>(member->getMemberDecl());
            return field && field->getIdentifier() && field->getName() == "len" &&
                   field->getParent()->getQualifiedNameAsString() == "rut::Str";
        }
        if (const auto* call = dyn_cast<CXXMemberCallExpr>(node)) {
            const auto* method = call->getMethodDecl();
            const auto* object = call->getImplicitObjectArgument();
            return method && method->getIdentifier() && object &&
                   (method->getName() == "value" || method->getName() == "index") &&
                   str_length(object, seen, depth + 1);
        }
        if (isa<CallExpr, ArraySubscriptExpr>(node)) return false;
        if (const auto* ref = dyn_cast<DeclRefExpr>(node)) {
            const auto* var = dyn_cast<VarDecl>(ref->getDecl());
            if (var && is_str_length_type(var->getType())) return true;
            if (var && !isa<ParmVarDecl>(var) && seen.insert(var).second) {
                if (var->hasInit() && str_length(var->getInit(), seen, depth + 1)) return true;
                if (const auto* sources = assigned_sources(*ref, var))
                    for (const Expr* source : *sources)
                        if (str_length(source, seen, depth + 1)) return true;
            }
            return false;
        }
        if (const auto* conditional = dyn_cast<ConditionalOperator>(node))
            return str_length(conditional->getTrueExpr(), seen, depth + 1) ||
                   str_length(conditional->getFalseExpr(), seen, depth + 1);
        if (const auto* op = dyn_cast<BinaryOperator>(node)) {
            if (op->getLHS()->getType()->isPointerType() ||
                op->getRHS()->getType()->isPointerType())
                return false;
            if (op->isComparisonOp() || op->isLogicalOp()) return false;
            if (op->getOpcode() == BO_Comma || op->getOpcode() == BO_Assign)
                return str_length(op->getRHS(), seen, depth + 1);
            return str_length(op->getLHS(), seen, depth + 1) ||
                   str_length(op->getRHS(), seen, depth + 1);
        }
        if (const auto* op = dyn_cast<UnaryOperator>(node)) {
            if (op->getOpcode() != UO_Plus && op->getOpcode() != UO_Minus &&
                op->getOpcode() != UO_Not)
                return false;
            return str_length(op->getSubExpr(), seen, depth + 1);
        }
        if (const auto* temporary = dyn_cast<MaterializeTemporaryExpr>(node))
            return str_length(temporary->getSubExpr(), seen, depth + 1);
        if (const auto* cleanup = dyn_cast<ExprWithCleanups>(node))
            return str_length(cleanup->getSubExpr(), seen, depth + 1);
        if (const auto* binding = dyn_cast<CXXBindTemporaryExpr>(node))
            return str_length(binding->getSubExpr(), seen, depth + 1);
        if (const auto* cast = dyn_cast<CastExpr>(node))
            return str_length(cast->getSubExpr(), seen, depth + 1);
        if (const auto* paren = dyn_cast<ParenExpr>(node))
            return str_length(paren->getSubExpr(), seen, depth + 1);
        return false;
    }

    bool unsigned_parameter(const Stmt* node,
                            llvm::SmallPtrSetImpl<const VarDecl*>& seen,
                            unsigned depth = 0) const {
        if (!node || depth > 32) return false;
        const auto* expr = dyn_cast<Expr>(node);
        if (!expr || expr->getIntegerConstantExpr(context) || checked_range_boundary(expr))
            return false;
        if (const auto* ref = dyn_cast<DeclRefExpr>(expr)) {
            const auto* var = dyn_cast<VarDecl>(ref->getDecl());
            if (!var) return false;
            if (const auto* param = dyn_cast<ParmVarDecl>(var))
                return param->getType().getNonReferenceType()->isUnsignedIntegerType();
            if (!seen.insert(var).second) return false;
            const auto* sources = assigned_sources(*ref, var);
            if (var->hasInit() && unsigned_parameter(var->getInit(), seen, depth + 1)) return true;
            if (sources)
                for (const Expr* source : *sources)
                    if (unsigned_parameter(source, seen, depth + 1)) return true;
            if (var->hasInit() && checked_range_boundary(var->getInit()) && !sources) return false;
            return var->getType().getNonReferenceType()->isUnsignedIntegerType();
        }
        if (isa<MemberExpr, ArraySubscriptExpr, CallExpr>(expr))
            return expr->getType()->isUnsignedIntegerType();
        if (const auto* conditional = dyn_cast<ConditionalOperator>(expr))
            return unsigned_parameter(conditional->getTrueExpr(), seen, depth + 1) ||
                   unsigned_parameter(conditional->getFalseExpr(), seen, depth + 1);
        if (const auto* op = dyn_cast<BinaryOperator>(expr)) {
            if (op->isComparisonOp() || op->isLogicalOp()) return false;
            if (op->getOpcode() == BO_Comma || op->getOpcode() == BO_Assign)
                return unsigned_parameter(op->getRHS(), seen, depth + 1);
            return unsigned_parameter(op->getLHS(), seen, depth + 1) ||
                   unsigned_parameter(op->getRHS(), seen, depth + 1);
        }
        if (const auto* op = dyn_cast<UnaryOperator>(expr)) {
            if (op->getOpcode() != UO_Plus && op->getOpcode() != UO_Minus &&
                op->getOpcode() != UO_Not)
                return false;
            return unsigned_parameter(op->getSubExpr(), seen, depth + 1);
        }
        if (const auto* cast = dyn_cast<CastExpr>(expr)) {
            if (isa<ExplicitCastExpr>(cast) && cast->getType()->isUnsignedIntegerType())
                return true;
            return unsigned_parameter(cast->getSubExpr(), seen, depth + 1);
        }
        if (const auto* paren = dyn_cast<ParenExpr>(expr))
            return unsigned_parameter(paren->getSubExpr(), seen, depth + 1);
        return expr->getType()->isUnsignedIntegerType();
    }

    void check_relational(const Expr* op, const Expr* lhs, const Expr* rhs) {
        if (op->isTypeDependent() || op->isValueDependent() ||
            context.getSourceManager().isInSystemHeader(op->getExprLoc()))
            return;
        llvm::SmallPtrSet<const VarDecl*, 16> a, b;
        const bool forward = str_length(lhs, a) && unsigned_parameter(rhs, b);
        a.clear();
        b.clear();
        const bool reverse = str_length(rhs, a) && unsigned_parameter(lhs, b);
        if (forward || reverse) {
            const auto& source = context.getSourceManager();
            const auto begin = source.getExpansionLoc(op->getBeginLoc());
            const auto end = source.getExpansionLoc(op->getEndLoc());
            if (!reported.insert({begin.getRawEncoding(), end.getRawEncoding()}).second) return;
            auto& diagnostics = context.getDiagnostics();
            const auto id = diagnostics.getCustomDiagID(
                DiagnosticsEngine::Warning,
                "Str length bounds must use signed or checked range integers");
            diagnostics.Report(op->getExprLoc(), id) << op->getSourceRange();
        }
    }

public:
    explicit StrBoundVisitor(ASTContext& context) : context(context) {}
    bool shouldVisitTemplateInstantiations() const { return true; }
    bool VisitCastExpr(const CastExpr* cast) {
        if (cast->isTypeDependent() || cast->isValueDependent() ||
            cast->getCastKind() != CK_IntegralCast ||
            context.getSourceManager().isInSystemHeader(cast->getExprLoc()))
            return true;
        const QualType dest = cast->getType();
        if (dest->isDependentType() || !dest->isIntegerType() || dest->isBooleanType() ||
            context.getTypeSize(dest) >= 64 || cast->getSubExpr()->getIntegerConstantExpr(context))
            return true;
        llvm::SmallPtrSet<const VarDecl*, 16> seen;
        if (!str_length(cast->getSubExpr(), seen)) return true;
        const auto& source = context.getSourceManager();
        const auto begin = source.getExpansionLoc(cast->getBeginLoc());
        const auto end = source.getExpansionLoc(cast->getEndLoc());
        if (!reported_narrowing.insert({begin.getRawEncoding(), end.getRawEncoding()}).second)
            return true;
        auto& diagnostics = context.getDiagnostics();
        const auto id = diagnostics.getCustomDiagID(
            DiagnosticsEngine::Warning, "Str length narrowing requires checked conversion");
        diagnostics.Report(cast->getExprLoc(), id) << cast->getSourceRange();
        return true;
    }
    bool VisitBinaryOperator(const BinaryOperator* op) {
        if (op->isRelationalOp()) check_relational(op, op->getLHS(), op->getRHS());
        return true;
    }
    bool VisitCXXRewrittenBinaryOperator(const CXXRewrittenBinaryOperator* op) {
        const auto opcode = op->getOpcode();
        if (opcode == BO_LT || opcode == BO_LE || opcode == BO_GT || opcode == BO_GE)
            check_relational(op, op->getLHS(), op->getRHS());
        return true;
    }
    bool VisitCXXOperatorCallExpr(const CXXOperatorCallExpr* op) {
        const auto opcode = op->getOperator();
        if (op->getNumArgs() == 2 && (opcode == OO_Less || opcode == OO_LessEqual ||
                                      opcode == OO_Greater || opcode == OO_GreaterEqual))
            check_relational(op, op->getArg(0), op->getArg(1));
        return true;
    }
};

class StrBoundConsumer : public ASTConsumer {
    void HandleTranslationUnit(ASTContext& context) override {
        StrBoundVisitor(context).TraverseDecl(context.getTranslationUnitDecl());
    }
};

class StrBoundAction : public PluginASTAction {
    std::unique_ptr<ASTConsumer> CreateASTConsumer(CompilerInstance&, llvm::StringRef) override {
        return std::make_unique<StrBoundConsumer>();
    }
    bool ParseArgs(const CompilerInstance&, const std::vector<std::string>&) override {
        return true;
    }
};

// Detect a checked radix update written back into the same narrow raw storage.
// Trace stable local aliases, one field and simple visible return helpers. Rebound
// aliases, deeper member paths and opaque/indirect calls are outside this proof.
bool is_range_int_method(const CXXMethodDecl* method) {
    if (!method) return false;
    const auto* spec = dyn_cast<ClassTemplateSpecializationDecl>(method->getParent());
    return spec && spec->getSpecializedTemplate()->getQualifiedNameAsString() == "rut::range_int";
}

struct NumericStorage {
    const Decl* root = nullptr;
    const FieldDecl* field = nullptr;
    explicit operator bool() const { return root != nullptr; }
    bool operator==(const NumericStorage& other) const {
        return root == other.root && field == other.field;
    }
    bool operator!=(const NumericStorage& other) const { return !(*this == other); }
};

NumericStorage numeric_pointer_identity(ASTContext& context, const Expr* expr, unsigned depth = 0) {
    if (!expr || depth > 16) return {};
    expr = expr->IgnoreParenImpCasts();
    if (const auto* address = dyn_cast<UnaryOperator>(expr);
        address && address->getOpcode() == UO_AddrOf)
        expr = address->getSubExpr()->IgnoreParenImpCasts();
    if (const auto* deref = dyn_cast<UnaryOperator>(expr); deref && deref->getOpcode() == UO_Deref)
        return numeric_pointer_identity(context, deref->getSubExpr(), depth + 1);
    if (isa<CXXThisExpr>(expr)) {
        if (const auto* function = enclosing_function(context, *expr))
            return {function->getCanonicalDecl(), nullptr};
        return {};
    }
    if (const auto* member = dyn_cast<MemberExpr>(expr)) {
        const auto* field = dyn_cast<FieldDecl>(member->getMemberDecl());
        if (!field) return {};
        auto base = numeric_pointer_identity(context, member->getBase(), depth + 1);
        if (!base || base.field) return {};
        base.field = field->getCanonicalDecl();
        return base;
    }
    const auto* ref = dyn_cast<DeclRefExpr>(expr);
    const auto* var = ref ? dyn_cast<VarDecl>(ref->getDecl()) : nullptr;
    if (!var) return {};
    if (!isa<ParmVarDecl>(var) && var->hasInit() && var->getType()->isPointerType()) {
        const auto* function = enclosing_function(context, *expr);
        if (function && function->hasBody()) {
            LocalReads stable(context, var, false);
            if (stable.TraverseStmt(function->getBody())) {
                auto source = numeric_pointer_identity(context, var->getInit(), depth + 1);
                if (source) return source;
            }
        }
    }
    return {var->getCanonicalDecl(), nullptr};
}

class NumericRangeAdmissions : public RecursiveASTVisitor<NumericRangeAdmissions> {
    ASTContext& context;

public:
    explicit NumericRangeAdmissions(ASTContext& context) : context(context) {}
    struct Admission {
        NumericStorage source;
        SourceLocation location;
    };
    llvm::DenseMap<const VarDecl*, Admission> sources;
    llvm::DenseMap<const Decl*, llvm::SmallVector<SourceLocation, 2>> writes;
    bool VisitCXXMemberCallExpr(const CXXMemberCallExpr* call) {
        const auto* method = call->getMethodDecl();
        if (!is_range_int_method(method) || !method->getIdentifier() ||
            method->getName() != "try_set" || call->getNumArgs() != 1)
            return true;
        const auto* object = variable(call->getImplicitObjectArgument());
        const Expr* arg = call->getArg(0)->IgnoreParenImpCasts();
        if (!object) return true;
        writes[object->getCanonicalDecl()].push_back(call->getExprLoc());
        const auto* deref = dyn_cast<UnaryOperator>(arg);
        const Expr* raw_expr = deref && deref->getOpcode() == UO_Deref ? deref->getSubExpr() : arg;
        if (const auto raw = numeric_pointer_identity(context, raw_expr); raw) {
            const auto* key = object->getCanonicalDecl();
            const auto found = sources.find(key);
            if (found == sources.end())
                sources[key] = {raw, call->getExprLoc()};
            else
                found->second = {};
        }
        return true;
    }
    bool VisitBinaryOperator(const BinaryOperator* op) {
        if (op->isAssignmentOp()) {
            const auto storage = numeric_pointer_identity(context, op->getLHS());
            if (storage.root) writes[storage.root].push_back(op->getExprLoc());
        }
        return true;
    }
    bool VisitCallExpr(const CallExpr* call) {
        const auto* callee = call->getDirectCallee();
        for (unsigned i = 0; i < call->getNumArgs(); ++i) {
            const Expr* arg = call->getArg(i)->IgnoreParenImpCasts();
            QualType parameter;
            if (callee && i < callee->getNumParams())
                parameter = callee->getParamDecl(i)->getType();
            bool mutable_arg = false;
            if (!parameter.isNull() && (parameter->isPointerType() || parameter->isReferenceType()))
                mutable_arg = !parameter->getPointeeType().isConstQualified();
            else if (!callee || (callee && i >= callee->getNumParams()))
                mutable_arg = arg->getType()->isPointerType() || arg->isLValue();
            if (!mutable_arg) continue;
            const auto storage = numeric_pointer_identity(context, arg);
            if (storage.root) writes[storage.root].push_back(call->getExprLoc());
        }
        return true;
    }
    bool VisitUnaryOperator(const UnaryOperator* op) {
        if (op->isIncrementDecrementOp())
            if (const auto* var = variable(op->getSubExpr()))
                writes[var->getCanonicalDecl()].push_back(op->getExprLoc());
        return true;
    }
    bool VisitCXXOperatorCallExpr(const CXXOperatorCallExpr* op) {
        if (op->getOperator() == OO_Equal && op->getNumArgs() >= 1)
            if (const auto* var = variable(op->getArg(0)))
                writes[var->getCanonicalDecl()].push_back(op->getExprLoc());
        return true;
    }
};

class NumericAccumulatorSources : public RecursiveASTVisitor<NumericAccumulatorSources> {
    ASTContext& context;
    NumericStorage target;
    SourceLocation site;
    const NumericRangeAdmissions& admissions;
    llvm::SmallPtrSet<const VarDecl*, 16> seen;
    llvm::SmallPtrSet<const FunctionDecl*, 8> helpers;
    llvm::DenseMap<const ParmVarDecl*, const Expr*> arguments;
    unsigned owned_budget = 256;
    unsigned* budget = &owned_budget;
    bool target_stable_after(SourceLocation read) const {
        const auto writes = admissions.writes.find(target.root);
        if (writes == admissions.writes.end()) return true;
        const auto& sm = context.getSourceManager();
        read = sm.getExpansionLoc(read);
        const auto end = sm.getExpansionLoc(site);
        if (!read.isValid() || !end.isValid()) return false;
        for (auto write : writes->second) {
            write = sm.getExpansionLoc(write);
            if (!write.isValid() || (sm.isBeforeInTranslationUnit(read, write) &&
                                     sm.isBeforeInTranslationUnit(write, end)))
                return false;
        }
        return true;
    }
    bool alignment_division(const Expr* expr,
                            const llvm::APSInt& factor,
                            unsigned depth = 0) const {
        if (!expr || depth > 16) return false;
        expr = expr->IgnoreParenImpCasts();
        if (const auto* temporary = dyn_cast<MaterializeTemporaryExpr>(expr))
            return alignment_division(temporary->getSubExpr(), factor, depth + 1);
        if (const auto* temporary = dyn_cast<CXXBindTemporaryExpr>(expr))
            return alignment_division(temporary->getSubExpr(), factor, depth + 1);
        if (const auto* ref = dyn_cast<DeclRefExpr>(expr)) {
            const auto* var = dyn_cast<VarDecl>(ref->getDecl());
            if (!var || !var->hasInit()) return false;
            const auto writes = admissions.writes.find(var->getCanonicalDecl());
            if (writes != admissions.writes.end()) return false;
            return alignment_division(var->getInit(), factor, depth + 1);
        }
        const auto* call = dyn_cast<CXXMemberCallExpr>(expr);
        const auto* method = call ? call->getMethodDecl() : nullptr;
        if (!is_range_int_method(method) || !method->getIdentifier() ||
            method->getName() != "divided_by")
            return false;
        const auto* args = method->getTemplateSpecializationArgs();
        return args && args->size() == 1 && (*args)[0].getKind() == TemplateArgument::Integral &&
               (*args)[0].getAsIntegral() == factor;
    }

public:
    bool reads = false;
    bool radix = false;
    bool range = false;
    NumericAccumulatorSources(ASTContext& context,
                              NumericStorage target,
                              SourceLocation site,
                              const NumericRangeAdmissions& admissions)
        : context(context), target(target), site(site), admissions(admissions) {}
    bool VisitUnaryOperator(const UnaryOperator* op) {
        if (op->getOpcode() == UO_Deref &&
            numeric_pointer_identity(context, op->getSubExpr()) == target &&
            target_stable_after(op->getExprLoc()))
            reads = true;
        return true;
    }
    bool VisitMemberExpr(const MemberExpr* member) {
        if (target.field && numeric_pointer_identity(context, member) == target &&
            target_stable_after(member->getExprLoc()))
            reads = true;
        return true;
    }
    bool VisitDeclRefExpr(const DeclRefExpr* ref) {
        const auto* var = dyn_cast<VarDecl>(ref->getDecl());
        if (!var) return true;
        if (const auto* parameter = dyn_cast<ParmVarDecl>(var)) {
            const auto arg = arguments.find(parameter);
            if (arg != arguments.end()) {
                TraverseStmt(const_cast<Expr*>(arg->second));
                return true;
            }
        }
        if (!seen.insert(var->getCanonicalDecl()).second) return true;
        if (!target.field && var->getCanonicalDecl() == target.root &&
            !var->getType()->isPointerType() && target_stable_after(ref->getExprLoc()))
            reads = true;
        const auto* key = var->getCanonicalDecl();
        const auto found = admissions.sources.find(key);
        if (found != admissions.sources.end() && found->second.source == target &&
            found->second.location.isValid()) {
            const auto& sm = context.getSourceManager();
            const auto start = sm.getExpansionLoc(found->second.location);
            const auto end = sm.getExpansionLoc(site);
            bool safe =
                start.isValid() && end.isValid() && sm.isBeforeInTranslationUnit(start, end);
            const auto check_writes = [&](const Decl* written) {
                const auto writes = admissions.writes.find(written);
                if (writes == admissions.writes.end()) return;
                for (auto write : writes->second) {
                    write = sm.getExpansionLoc(write);
                    if (!write.isValid() || (sm.isBeforeInTranslationUnit(start, write) &&
                                             sm.isBeforeInTranslationUnit(write, end)))
                        safe = false;
                }
            };
            check_writes(key);
            if (target.root) check_writes(target.root);
            if (safe) reads = true;
        }
        bool initial_value_valid = true;
        const auto prior_writes = admissions.writes.find(key);
        if (prior_writes != admissions.writes.end()) {
            const auto& sm = context.getSourceManager();
            const auto end = sm.getExpansionLoc(site);
            for (auto write : prior_writes->second) {
                write = sm.getExpansionLoc(write);
                if (!write.isValid() || !end.isValid() || sm.isBeforeInTranslationUnit(write, end))
                    initial_value_valid = false;
            }
        }
        if (initial_value_valid && var->hasInit() && !isa<ParmVarDecl>(var))
            TraverseStmt(const_cast<Expr*>(var->getInit()));
        return true;
    }
    bool TraverseConditionalOperator(ConditionalOperator* conditional) {
        return TraverseStmt(conditional->getTrueExpr()) &&
               TraverseStmt(conditional->getFalseExpr());
    }
    bool TraverseBinaryOperator(BinaryOperator* op) {
        if (op->isComparisonOp() || op->isLogicalOp()) return true;
        if (op->getOpcode() == BO_Comma || op->isAssignmentOp()) return TraverseStmt(op->getRHS());
        return RecursiveASTVisitor<NumericAccumulatorSources>::TraverseBinaryOperator(op);
    }
    bool TraverseCXXOperatorCallExpr(CXXOperatorCallExpr* op) {
        const auto kind = op->getOperator();
        if (kind == OO_EqualEqual || kind == OO_ExclaimEqual || kind == OO_Less ||
            kind == OO_LessEqual || kind == OO_Greater || kind == OO_GreaterEqual ||
            kind == OO_AmpAmp || kind == OO_PipePipe)
            return true;
        return RecursiveASTVisitor<NumericAccumulatorSources>::TraverseCXXOperatorCallExpr(op);
    }

    // Only expand a visible helper whose body consists of local declarations
    // and a return; do not infer a returned value from opaque call arguments.
    bool TraverseCallExpr(CallExpr* call) {
        if (*budget == 0) return true;
        --*budget;
        const auto* callee = call->getDirectCallee();
        if (!callee || !callee->hasBody() || helpers.size() >= 8 ||
            !helpers.insert(callee->getCanonicalDecl()).second)
            return true;
        const auto* body = dyn_cast<CompoundStmt>(callee->getBody());
        const ReturnStmt* result = nullptr;
        bool supported = body && call->getNumArgs() == callee->getNumParams();
        if (body)
            for (const Stmt* stmt : body->body()) {
                if (const auto* ret = dyn_cast<ReturnStmt>(stmt)) {
                    if (result) supported = false;
                    result = ret;
                } else if (!isa<DeclStmt, NullStmt>(stmt))
                    supported = false;
            }
        if (supported && result && result->getRetValue()) {
            llvm::SmallVector<std::pair<const ParmVarDecl*, const Expr*>, 4> saved;
            for (unsigned i = 0; i < call->getNumArgs(); ++i) {
                const auto* param = callee->getParamDecl(i);
                saved.push_back({param, arguments.lookup(param)});
                arguments[param] = call->getArg(i);
            }
            TraverseStmt(const_cast<Expr*>(result->getRetValue()));
            for (auto item : saved) {
                if (item.second)
                    arguments[item.first] = item.second;
                else
                    arguments.erase(item.first);
            }
        }
        helpers.erase(callee->getCanonicalDecl());
        return true;
    }
    bool VisitCXXConstructExpr(const CXXConstructExpr* expr) {
        const auto* record = expr->getType()->getAsCXXRecordDecl();
        const auto* spec = dyn_cast_or_null<ClassTemplateSpecializationDecl>(record);
        if (spec && spec->getSpecializedTemplate()->getQualifiedNameAsString() == "rut::range_int")
            range = true;
        return true;
    }
    bool VisitCXXMemberCallExpr(const CXXMemberCallExpr* call) {
        const auto* method = call->getMethodDecl();
        if (!is_range_int_method(method) || !method->getIdentifier() ||
            method->getName() != "scaled_by")
            return true;
        const auto* args = method->getTemplateSpecializationArgs();
        if (args && args->size() == 1 && (*args)[0].getKind() == TemplateArgument::Integral) {
            const auto value = (*args)[0].getAsIntegral();
            if (value == 10 || value == 16) {
                if (alignment_division(call->getImplicitObjectArgument(), value)) return true;
                if (*budget == 0) return true;
                --*budget;
                NumericAccumulatorSources object_sources(context, target, site, admissions);
                object_sources.budget = budget;
                object_sources.arguments = arguments;
                object_sources.TraverseStmt(const_cast<Expr*>(call->getImplicitObjectArgument()));
                if (object_sources.reads) {
                    radix = true;
                    range = true;
                }
            }
        }
        return true;
    }
};

class NumericAccumulatorVisitor : public RecursiveASTVisitor<NumericAccumulatorVisitor> {
    ASTContext& context;
    llvm::DenseSet<unsigned> reported;
    mutable llvm::DenseMap<const FunctionDecl*, std::unique_ptr<NumericRangeAdmissions>> indexes;
    bool narrow_pointer(const Expr* expr) const {
        const QualType type = expr->getType();
        if (!type->isPointerType()) return false;
        const QualType pointee = type->getPointeeType();
        return !pointee->isDependentType() && pointee->isUnsignedIntegerType() &&
               context.getTypeSize(pointee) <= 32;
    }
    void check_target(const Expr* site, NumericStorage target, const Expr* value) {
        if (!target || !value || context.getSourceManager().isInSystemHeader(site->getExprLoc()))
            return;
        const auto* function = enclosing_function(context, *site);
        if (!target || !function || !function->hasBody()) return;
        auto& index = indexes[function];
        if (!index) {
            index = std::make_unique<NumericRangeAdmissions>(context);
            index->TraverseStmt(function->getBody());
        }
        NumericAccumulatorSources sources(context, target, site->getExprLoc(), *index);
        sources.TraverseStmt(const_cast<Expr*>(value));
        if (!sources.reads || !sources.radix || !sources.range) return;
        const auto loc = context.getSourceManager().getExpansionLoc(site->getExprLoc());
        if (!reported.insert(loc.getRawEncoding()).second) return;
        auto& diagnostics = context.getDiagnostics();
        const auto id = diagnostics.getCustomDiagID(
            DiagnosticsEngine::Warning, "Narrow radix accumulator requires checked range storage");
        diagnostics.Report(site->getExprLoc(), id) << site->getSourceRange();
    }
    void check(const Expr* site, const Expr* pointer, const Expr* value) {
        if (pointer && narrow_pointer(pointer))
            check_target(site, numeric_pointer_identity(context, pointer), value);
    }

public:
    explicit NumericAccumulatorVisitor(ASTContext& context) : context(context) {}
    bool shouldVisitTemplateInstantiations() const { return true; }
    bool VisitCXXMemberCallExpr(const CXXMemberCallExpr* call) {
        const auto* method = call->getMethodDecl();
        if (is_range_int_method(method) && method->getIdentifier() && method->getName() == "to" &&
            call->getNumArgs() == 1 && !call->isTypeDependent())
            check(call, call->getArg(0)->IgnoreParenImpCasts(), call->getImplicitObjectArgument());
        return true;
    }
    bool VisitBinaryOperator(const BinaryOperator* op) {
        if (op->getOpcode() != BO_Assign || op->isTypeDependent()) return true;
        const auto* lhs = dyn_cast<UnaryOperator>(op->getLHS()->IgnoreParenImpCasts());
        if (lhs && lhs->getOpcode() == UO_Deref)
            check(op, lhs->getSubExpr()->IgnoreParenImpCasts(), op->getRHS());
        else if (const auto* var = variable(op->getLHS());
                 var && !var->getType()->isDependentType() &&
                 var->getType()->isUnsignedIntegerType() &&
                 context.getTypeSize(var->getType()) <= 32)
            check_target(op, {var->getCanonicalDecl(), nullptr}, op->getRHS());
        else if (const auto* member = dyn_cast<MemberExpr>(op->getLHS()->IgnoreParenImpCasts());
                 member && !member->getType()->isDependentType() &&
                 member->getType()->isUnsignedIntegerType() &&
                 context.getTypeSize(member->getType()) <= 32)
            check_target(op, numeric_pointer_identity(context, member), op->getRHS());
        return true;
    }
};
class NumericAccumulatorConsumer : public ASTConsumer {
    void HandleTranslationUnit(ASTContext& context) override {
        NumericAccumulatorVisitor(context).TraverseDecl(context.getTranslationUnitDecl());
    }
};
class NumericAccumulatorAction : public PluginASTAction {
    std::unique_ptr<ASTConsumer> CreateASTConsumer(CompilerInstance&, llvm::StringRef) override {
        return std::make_unique<NumericAccumulatorConsumer>();
    }
    bool ParseArgs(const CompilerInstance&, const std::vector<std::string>&) override {
        return true;
    }
};

class SignedBufferArithmeticVisitor : public RecursiveASTVisitor<SignedBufferArithmeticVisitor> {
    ASTContext& context;
    using ScopedStorage = std::tuple<const Decl*, const Decl*, const FieldDecl*>;
    using ScopedSite = std::pair<ScopedStorage, SourceRange>;
    llvm::SmallVector<ScopedSite> narrowed, scoped_sinks;
    std::map<ScopedStorage, llvm::SmallVector<ScopedSite, 2>> scoped_inputs;
    const std::vector<std::string>& strict_functions;
    llvm::SmallVector<SourceRange> strict_ranges;
    llvm::SmallVector<std::pair<const Decl*, SourceRange>> buffer_amounts;
    llvm::SmallVector<std::pair<const Decl*, SourceRange>> computations;
    llvm::DenseMap<const Decl*, llvm::SmallVector<std::pair<const Decl*, SourceRange>, 2>> inputs;
    llvm::DenseSet<unsigned> reported;

    bool is_u32(QualType type) const {
        type = type.getNonReferenceType();
        return type->isUnsignedIntegerType() && !type->isEnumeralType() &&
               context.getIntWidth(type) == 32;
    }

    static const ValueDecl* value(const Expr* expr) {
        expr = expr->IgnoreParenImpCasts();
        if (const auto* ref = dyn_cast<DeclRefExpr>(expr)) return ref->getDecl();
        if (const auto* member = dyn_cast<MemberExpr>(expr)) return member->getMemberDecl();
        return nullptr;
    }

    ScopedStorage scoped(const Expr* expr) const {
        const auto* function = enclosing_function(context, *expr);
        const auto storage = numeric_pointer_identity(context, expr);
        return {function ? function->getCanonicalDecl() : nullptr, storage.root, storage.field};
    }

    static bool valid(const ScopedStorage& key) { return std::get<0>(key) && std::get<1>(key); }

    static bool is_writer_extent(const FieldDecl* field) {
        return field && (field->getName() == "cap" || field->getName() == "len") &&
               field->getParent()->getQualifiedNameAsString() == "rut::json::Writer";
    }

    static bool arithmetic(BinaryOperatorKind kind) {
        return kind == BO_Add || kind == BO_Sub || kind == BO_Mul || kind == BO_Div ||
               kind == BO_Rem || kind == BO_AddAssign || kind == BO_SubAssign ||
               kind == BO_MulAssign || kind == BO_DivAssign || kind == BO_RemAssign;
    }

    bool computes_amount(const Expr* expr) const {
        expr = expr->IgnoreParenCasts();
        if (expr->isTypeDependent() || expr->isValueDependent()) return false;
        if (const auto* op = dyn_cast<CXXOperatorCallExpr>(expr)) {
            const auto* range = dyn_cast_or_null<ClassTemplateSpecializationDecl>(
                op->getType()->getAsCXXRecordDecl());
            if (range &&
                range->getSpecializedTemplate()->getQualifiedNameAsString() == "rut::range_int")
                return op->getOperator() == OO_Plus || op->getOperator() == OO_Minus ||
                       op->getOperator() == OO_Star;
        }
        if (!expr->getType()->isIntegerType() || expr->getIntegerConstantExpr(context))
            return false;
        if (const auto* binary = dyn_cast<BinaryOperator>(expr))
            return arithmetic(binary->getOpcode());
        if (const auto* unary = dyn_cast<UnaryOperator>(expr))
            return unary->isIncrementDecrementOp() || unary->getOpcode() == UO_Minus;
        if (const auto* call = dyn_cast<CallExpr>(expr)) {
            const auto* callee = call->getDirectCallee();
            if (!callee) return false;
            const auto name = callee->getQualifiedNameAsString();
            return name == "rut::wrapping_add" || name == "rut::wrapping_sub" ||
                   name == "rut::wrapping_mul";
        }
        return false;
    }

    void report(SourceRange range) {
        auto& source = context.getSourceManager();
        const auto location = source.getExpansionLoc(range.getBegin());
        if (location.isInvalid() || source.isInSystemHeader(location) ||
            !reported.insert(location.getRawEncoding()).second)
            return;
        auto& diagnostics = context.getDiagnostics();
        bool strict = false;
        for (const auto& bounds : strict_ranges) {
            const auto begin = source.getExpansionLoc(bounds.getBegin());
            const auto end = source.getExpansionLoc(bounds.getEnd());
            if (begin.isValid() && end.isValid() &&
                source.getFileID(begin) == source.getFileID(location) &&
                source.getFileID(end) == source.getFileID(location) &&
                !source.isBeforeInTranslationUnit(location, begin) &&
                !source.isBeforeInTranslationUnit(end, location)) {
                strict = true;
                break;
            }
        }
        const auto id =
            strict ? diagnostics.getCustomDiagID(DiagnosticsEngine::Warning,
                                                 "narrow buffer extent in strict signed function")
                   : diagnostics.getCustomDiagID(
                         DiagnosticsEngine::Warning,
                         "use i64 or range_int for buffer size and offset arithmetic");
        diagnostics.Report(location, id) << range;
    }

    void mark_buffer_amount(const Expr* expr) {
        expr = expr->IgnoreParenCasts();
        if (expr->isTypeDependent() || expr->isValueDependent() || !is_u32(expr->getType())) return;
        if (const auto* carrier = value(expr))
            buffer_amounts.emplace_back(carrier->getCanonicalDecl(), expr->getSourceRange());
        const auto key = scoped(expr);
        if (valid(key)) scoped_sinks.emplace_back(key, expr->getSourceRange());
        if (computes_amount(expr)) report(expr->getSourceRange());
    }

    void record_computation(const ValueDecl* carrier, SourceRange range) {
        if (carrier && is_u32(carrier->getType()) &&
            !context.getSourceManager().isInSystemHeader(range.getBegin()))
            computations.emplace_back(carrier->getCanonicalDecl(), range);
    }

    void record_assignment(const ValueDecl* carrier, const Expr* input, SourceRange range) {
        if (!carrier || !is_u32(carrier->getType()) ||
            context.getSourceManager().isInSystemHeader(range.getBegin()))
            return;
        if (computes_amount(input)) record_computation(carrier, range);
        if (const auto* from = value(input); from && is_u32(from->getType())) {
            // A local explicitly typed as decltype(field) stages a conversion
            // for that exact stored boundary. Other direct byte uses of the
            // local still seed the analysis and are checked independently.
            if (const auto* var = dyn_cast<VarDecl>(from))
                if (const auto* type = dyn_cast<DecltypeType>(var->getType().getTypePtr()))
                    if (const auto* field = value(type->getUnderlyingExpr());
                        field && field->getCanonicalDecl() == carrier->getCanonicalDecl())
                        return;
            inputs[carrier->getCanonicalDecl()].emplace_back(from->getCanonicalDecl(), range);
        }
    }

public:
    explicit SignedBufferArithmeticVisitor(ASTContext& context,
                                           const std::vector<std::string>& strict_functions)
        : context(context), strict_functions(strict_functions) {}
    bool shouldVisitTemplateInstantiations() const { return true; }

    bool VisitFunctionDecl(const FunctionDecl* decl) {
        if (decl->doesThisDeclarationHaveABody())
            for (const auto& name : strict_functions)
                if (decl->getQualifiedNameAsString() == name) {
                    strict_ranges.push_back(decl->getBody()->getSourceRange());
                    llvm::MD5 hash;
                    hash.update(name);
                    const auto identity = hash.final().digest();
                    auto& diagnostics = context.getDiagnostics();
                    const auto id = diagnostics.getCustomDiagID(
                        DiagnosticsEngine::Warning,
                        "strict signed function definition observed [%0]");
                    diagnostics.Report(
                        context.getSourceManager().getExpansionLoc(decl->getLocation()), id)
                        << identity;
                }
        return true;
    }

    bool VisitVarDecl(const VarDecl* decl) {
        if (!decl->hasInit()) return true;
        const auto* init = decl->getInit()->IgnoreParenImpCasts();
        const auto* call = dyn_cast<CXXMemberCallExpr>(init);
        const auto* method = call ? call->getMethodDecl() : nullptr;
        const auto* spec =
            method ? dyn_cast<ClassTemplateSpecializationDecl>(method->getParent()) : nullptr;
        if (is_u32(decl->getType()) && method && method->getIdentifier() &&
            method->getName() == "write_avail" && spec &&
            spec->getSpecializedTemplate()->getQualifiedNameAsString() == "rut::BasicBuffer")
            report(decl->getSourceRange());
        record_assignment(decl, decl->getInit(), decl->getSourceRange());
        const auto source = scoped(decl->getInit());
        if (is_u32(decl->getType()) && valid(source)) {
            const auto destination =
                ScopedStorage{std::get<0>(source), decl->getCanonicalDecl(), nullptr};
            scoped_inputs[destination].emplace_back(source, decl->getSourceRange());
        }
        return true;
    }

    bool VisitBinaryOperator(const BinaryOperator* expr) {
        const auto kind = expr->getOpcode();
        const auto* left = expr->getLHS();
        const auto* right = expr->getRHS();
        if ((kind == BO_Add || kind == BO_Sub || kind == BO_AddAssign || kind == BO_SubAssign) &&
            left->getType()->isPointerType())
            mark_buffer_amount(right);
        else if (kind == BO_Add && right->getType()->isPointerType())
            mark_buffer_amount(left);
        if (expr->isCompoundAssignmentOp() && arithmetic(kind))
            record_computation(value(left), expr->getSourceRange());
        else if (kind == BO_Assign) {
            const auto* destination = value(left);
            if (is_writer_extent(dyn_cast_or_null<FieldDecl>(destination)))
                mark_buffer_amount(right);
            record_assignment(destination, right, expr->getSourceRange());
            const auto target = scoped(left);
            const auto input = scoped(right);
            if (is_u32(left->getType()) && is_u32(right->getType()) && valid(target) &&
                valid(input))
                scoped_inputs[target].emplace_back(input, expr->getSourceRange());
        }
        return true;
    }

    bool VisitUnaryOperator(const UnaryOperator* expr) {
        if (expr->isIncrementDecrementOp())
            record_computation(value(expr->getSubExpr()), expr->getSourceRange());
        return true;
    }

    bool VisitArraySubscriptExpr(const ArraySubscriptExpr* expr) {
        const auto base = expr->getBase()->getType();
        if (base->isPointerType() && base->getPointeeType()->isAnyCharacterType())
            mark_buffer_amount(expr->getIdx());
        return true;
    }

    bool VisitCXXMemberCallExpr(const CXXMemberCallExpr* call) {
        const auto* method = call->getMethodDecl();
        if (!is_range_int_method(method) || !method->getIdentifier() || method->getName() != "to" ||
            call->getNumArgs() != 1 || call->isTypeDependent())
            return true;
        const auto* address = dyn_cast<UnaryOperator>(call->getArg(0)->IgnoreParenImpCasts());
        if (!address || address->getOpcode() != UO_AddrOf) return true;
        const auto* object = call->getImplicitObjectArgument()->IgnoreParenImpCasts();
        const auto* construction = dyn_cast<CXXConstructExpr>(object);
        if (computes_amount(object) || (construction && construction->getNumArgs() &&
                                        computes_amount(construction->getArg(0))))
            record_computation(value(address->getSubExpr()), call->getSourceRange());
        const auto key = scoped(address->getSubExpr());
        if (is_u32(address->getSubExpr()->getType()) && valid(key))
            narrowed.emplace_back(key, call->getSourceRange());
        return true;
    }

    bool VisitCXXOperatorCallExpr(const CXXOperatorCallExpr* call) {
        const auto* method = dyn_cast_or_null<CXXMethodDecl>(call->getDirectCallee());
        if (call->getOperator() != OO_Call || !method || !method->getParent()->isLambda() ||
            call->getNumArgs() != method->getNumParams() + 1)
            return true;
        for (const auto* param : method->parameters()) {
            const auto* argument = call->getArg(param->getFunctionScopeIndex() + 1);
            if (!is_u32(param->getType()) || !is_u32(argument->IgnoreParenImpCasts()->getType()))
                continue;
            const auto source = scoped(argument);
            if (!valid(source)) continue;
            const auto destination =
                ScopedStorage{method->getCanonicalDecl(), param->getCanonicalDecl(), nullptr};
            scoped_inputs[destination].emplace_back(source, argument->getSourceRange());
        }
        return true;
    }

    bool VisitCallExpr(const CallExpr* expr) {
        const auto* callee = expr->getDirectCallee();
        if (!callee || !callee->getIdentifier()) return true;
        const auto name = callee->getName();
        if (callee->getQualifiedNameAsString() == "rut::normalize_forward_target" &&
            expr->getNumArgs() == 4)
            mark_buffer_amount(expr->getArg(2));
        if (name == "client_send" && callee->getQualifiedNameAsString() == "rut::client_send" &&
            expr->getNumArgs() == 4)
            mark_buffer_amount(expr->getArg(3));
        const auto* send_method = dyn_cast<CXXMethodDecl>(callee);
        if ((name == "submit_send" || name == "submit_send_upstream") && send_method &&
            llvm::StringRef(send_method->getParent()->getQualifiedNameAsString())
                .starts_with("rut::") &&
            expr->getNumArgs() == 3)
            mark_buffer_amount(expr->getArg(2));
        if (callee->getBuiltinID() && expr->getNumArgs() >= 3 &&
            (name == "memcpy" || name == "__builtin_memcpy" || name == "memmove" ||
             name == "__builtin_memmove" || name == "memcmp" || name == "__builtin_memcmp" ||
             name == "memset" || name == "__builtin_memset"))
            mark_buffer_amount(expr->getArg(2));
        // POSIX byte counts have a size_t ABI, but their producers can still
        // narrow the arithmetic to 32 bits before the implicit conversion.
        if (expr->getNumArgs() >= 3 &&
            (name == "read" || name == "write" || name == "pread" || name == "pwrite" ||
             name == "pread64" || name == "pwrite64" || name == "recv" || name == "send" ||
             name == "recvfrom" || name == "sendto") &&
            callee->isExternC() &&
            context.getSourceManager().isInSystemHeader(callee->getCanonicalDecl()->getLocation()))
            mark_buffer_amount(expr->getArg(2));
        const auto* method = dyn_cast<CXXMethodDecl>(callee);
        if (!method) return true;
        const auto* record = method->getParent();
        if (record->getQualifiedNameAsString() == "rut::Arena" && name == "alloc" &&
            expr->getNumArgs() == 1)
            mark_buffer_amount(expr->getArg(0));
        if (const auto* spec = dyn_cast<ClassTemplateSpecializationDecl>(record);
            spec &&
            spec->getSpecializedTemplate()->getQualifiedNameAsString() == "rut::BasicBuffer") {
            if (expr->getNumArgs() >= 2 && (name == "read" || name == "write" ||
                                            name == "append_up_to_capacity" || name == "bind"))
                mark_buffer_amount(expr->getArg(1));
            if (expr->getNumArgs() == 1 &&
                (name == "consume" || name == "commit" || name == "set_len"))
                mark_buffer_amount(expr->getArg(0));
        }
        return true;
    }

    bool VisitCXXConstructExpr(const CXXConstructExpr* expr) {
        const auto* record = expr->getConstructor()->getParent();
        if (expr->getNumArgs() == 2 && record->getIdentifier() && record->getName() == "Str" &&
            record->getQualifiedNameAsString() == "rut::Str")
            mark_buffer_amount(expr->getArg(1));
        return true;
    }

    bool VisitInitListExpr(const InitListExpr* expr) {
        const auto* record = expr->getType()->getAsCXXRecordDecl();
        if (!record || record->getQualifiedNameAsString() != "rut::json::Writer") return true;
        const auto* initialization = expr->isSemanticForm() ? expr : expr->getSemanticForm();
        if (!initialization) return true;
        // The semantic initializer preserves field positions for designated initializers.
        for (const auto* field : record->fields()) {
            const auto index = field->getFieldIndex();
            if (index < initialization->getNumInits() && is_writer_extent(field))
                mark_buffer_amount(initialization->getInit(index));
        }
        return true;
    }

    void finish() {
        // Checked conversions use function and object identity; otherwise one
        // object's persisted field would taint every instance across this TU.
        std::set<ScopedStorage> scoped_used;
        std::map<ScopedStorage, llvm::SmallVector<ScopedSite, 2>> scoped_consumers;
        std::vector<ScopedStorage> scoped_pending;
        for (const auto& item : scoped_sinks)
            if (scoped_used.insert(item.first).second) scoped_pending.push_back(item.first);
        while (!scoped_pending.empty()) {
            const auto carrier = scoped_pending.back();
            scoped_pending.pop_back();
            const auto found = scoped_inputs.find(carrier);
            if (found == scoped_inputs.end()) continue;
            for (const auto& [input, range] : found->second) {
                scoped_consumers[input].emplace_back(carrier, range);
                if (scoped_used.insert(input).second) scoped_pending.push_back(input);
            }
        }
        std::set<ScopedStorage> scoped_computed;
        for (const auto& [carrier, range] : narrowed) {
            if (!scoped_used.count(carrier)) continue;
            if (scoped_computed.insert(carrier).second) scoped_pending.push_back(carrier);
            report(range);
        }
        while (!scoped_pending.empty()) {
            const auto carrier = scoped_pending.back();
            scoped_pending.pop_back();
            const auto found = scoped_consumers.find(carrier);
            if (found == scoped_consumers.end()) continue;
            for (const auto& [consumer, range] : found->second) {
                report(range);
                if (scoped_computed.insert(consumer).second) scoped_pending.push_back(consumer);
            }
        }
        for (const auto& [carrier, range] : scoped_sinks)
            if (scoped_computed.count(carrier)) report(range);
        // Walk backward from buffer uses through copies, then report each
        // reachable computation and the uses it feeds. A new copy or use can
        // bring an older computation into the gate's changed-line scope.
        llvm::DenseSet<const Decl*> used;
        llvm::DenseMap<const Decl*, llvm::SmallVector<std::pair<const Decl*, SourceRange>, 2>>
            consumers;
        llvm::SmallVector<const Decl*> pending;
        for (const auto& item : buffer_amounts)
            if (used.insert(item.first).second) pending.push_back(item.first);
        while (!pending.empty()) {
            const auto* carrier = pending.pop_back_val();
            const auto found = inputs.find(carrier);
            if (found == inputs.end()) continue;
            for (const auto& [input, range] : found->second) {
                consumers[input].emplace_back(carrier, range);
                if (used.insert(input).second) pending.push_back(input);
            }
        }
        llvm::DenseSet<const Decl*> computed;
        for (const auto& [carrier, range] : computations) {
            if (!used.contains(carrier)) continue;
            if (computed.insert(carrier).second) pending.push_back(carrier);
            report(range);
        }
        while (!pending.empty()) {
            const auto* carrier = pending.pop_back_val();
            const auto found = consumers.find(carrier);
            if (found == consumers.end()) continue;
            for (const auto& [consumer, range] : found->second) {
                report(range);
                if (computed.insert(consumer).second) pending.push_back(consumer);
            }
        }
        for (const auto& [carrier, range] : buffer_amounts)
            if (computed.contains(carrier)) report(range);
    }
};

class SignedBufferArithmeticConsumer : public ASTConsumer {
    const std::vector<std::string> strict_functions;

public:
    explicit SignedBufferArithmeticConsumer(std::vector<std::string> names)
        : strict_functions(std::move(names)) {}

private:
    void HandleTranslationUnit(ASTContext& context) override {
        SignedBufferArithmeticVisitor visitor(context, strict_functions);
        visitor.TraverseDecl(context.getTranslationUnitDecl());
        visitor.finish();
    }
};

class SignedBufferArithmeticAction : public PluginASTAction {
    std::vector<std::string> strict_functions;
    std::unique_ptr<ASTConsumer> CreateASTConsumer(CompilerInstance&, llvm::StringRef) override {
        return std::make_unique<SignedBufferArithmeticConsumer>(strict_functions);
    }

    bool ParseArgs(const CompilerInstance&, const std::vector<std::string>& args) override {
        strict_functions = args;
        return true;
    }
};

class ExplicitCastStyleVisitor : public RecursiveASTVisitor<ExplicitCastStyleVisitor> {
    ASTContext& context;

public:
    explicit ExplicitCastStyleVisitor(ASTContext& context) : context(context) {}

    bool VisitExplicitCastExpr(const ExplicitCastExpr* cast) {
        const auto* functional = dyn_cast<CXXFunctionalCastExpr>(cast);
        bool narrowing = false;
        bool runtime_integer_conversion = false;
        if (functional && !cast->isTypeDependent() && !cast->isValueDependent()) {
            const Expr* operand = functional->getSubExpr();
            if (const auto* init = dyn_cast<InitListExpr>(operand)) {
                if (init->getNumInits() != 1) return true;
                operand = init->getInit(0);
            }
            operand = operand->IgnoreParenImpCasts();
            const QualType source_type = operand->getType();
            const QualType target_type = cast->getType();
            const bool source_int = source_type->isIntegerType() && !source_type->isBooleanType();
            const bool target_int = target_type->isIntegerType() && !target_type->isBooleanType();
            const bool source_float = source_type->isRealFloatingType();
            const bool target_float = target_type->isRealFloatingType();
            if (source_int && target_int) {
                const unsigned source_bits = context.getIntWidth(source_type);
                const unsigned target_bits = context.getIntWidth(target_type);
                const bool source_signed = source_type->isSignedIntegerType();
                const bool target_signed = target_type->isSignedIntegerType();
                narrowing = source_signed == target_signed ? source_bits > target_bits
                            : source_signed                ? true
                                                           : source_bits >= target_bits;
                // Preserve conventional typed literals such as u32{0}; only a
                // single integer or character literal qualifies, never a compound expression.
                if (narrowing) {
                    const unsigned available = target_bits - (target_signed ? 1 : 0);
                    if (const auto* literal = dyn_cast<IntegerLiteral>(operand)) {
                        if (literal->getValue().getActiveBits() <= available) narrowing = false;
                    } else if (const auto* literal = dyn_cast<CharacterLiteral>(operand)) {
                        if (llvm::APInt(64, literal->getValue()).getActiveBits() <= available)
                            narrowing = false;
                    }
                }
                runtime_integer_conversion =
                    !context.hasSameUnqualifiedType(source_type, target_type) &&
                    !operand->isIntegerConstantExpr(context);
            } else if (source_float && target_int) {
                narrowing = true;
            } else if (source_int && target_float) {
                const auto& semantics = context.getFloatTypeSemantics(target_type);
                const unsigned bits =
                    context.getIntWidth(source_type) - (source_type->isSignedIntegerType() ? 1 : 0);
                narrowing = bits > llvm::APFloat::semanticsPrecision(semantics);
            } else if (source_float && target_float) {
                const auto& source_semantics = context.getFloatTypeSemantics(source_type);
                const auto& target_semantics = context.getFloatTypeSemantics(target_type);
                narrowing = llvm::APFloat::semanticsPrecision(source_semantics) >
                                llvm::APFloat::semanticsPrecision(target_semantics) ||
                            llvm::APFloat::semanticsMinExponent(source_semantics) <
                                llvm::APFloat::semanticsMinExponent(target_semantics) ||
                            llvm::APFloat::semanticsMaxExponent(source_semantics) >
                                llvm::APFloat::semanticsMaxExponent(target_semantics);
            }
        }
        const char* message;
        if (narrowing)
            message = "narrowing numeric functional casts are prohibited";
        else if (runtime_integer_conversion)
            message = "widening runtime integer functional casts are prohibited";
        else if (isa<CXXStaticCastExpr>(cast))
            message = "static_cast is prohibited";
        else if (isa<CStyleCastExpr>(cast))
            message = "C-style casts are prohibited";
        else
            return true;
        const auto& source = context.getSourceManager();
        auto loc = source.getSpellingLoc(cast->getBeginLoc());
        if (!loc.isFileID() || source.isWrittenInScratchSpace(loc))
            loc = source.getExpansionLoc(cast->getBeginLoc());
        if (loc.isInvalid() || source.isInSystemHeader(loc)) return true;

        auto& diagnostics = context.getDiagnostics();
        const auto id = diagnostics.getCustomDiagID(DiagnosticsEngine::Warning, "%0");
        const auto end = source.getSpellingLoc(cast->getEndLoc());
        auto report = diagnostics.Report(loc, id);
        report << message;
        if (!cast->getBeginLoc().isMacroID() && end.isValid() &&
            source.isWrittenInSameFile(loc, end) && !source.isBeforeInTranslationUnit(end, loc))
            report << SourceRange(loc, end);
        return true;
    }
};

class ExplicitCastStyleConsumer : public ASTConsumer {
    void HandleTranslationUnit(ASTContext& context) override {
        ExplicitCastStyleVisitor(context).TraverseDecl(context.getTranslationUnitDecl());
    }
};

class ExplicitCastStyleAction : public PluginASTAction {
    std::unique_ptr<ASTConsumer> CreateASTConsumer(CompilerInstance&, llvm::StringRef) override {
        return std::make_unique<ExplicitCastStyleConsumer>();
    }

    bool ParseArgs(const CompilerInstance&, const std::vector<std::string>&) override {
        return true;
    }
};

class ParameterIdentityPaths final : public PrintingCallbacks {
    llvm::StringRef checkout;

public:
    explicit ParameterIdentityPaths(llvm::StringRef checkout) : checkout(checkout) {}

    bool is_first_party(llvm::StringRef path) const {
        return checkout_relative(path) &&
               (path.starts_with("src/") || path.starts_with("include/"));
    }

    std::string remapPath(llvm::StringRef path) const override {
        auto relative = path;
        return checkout_relative(relative) ? relative.str() : path.str();
    }

private:
    bool checkout_relative(llvm::StringRef& path) const {
        return !checkout.empty() && path.consume_front(checkout) && path.consume_front("/");
    }
};

class IntegerWidthVisitor : public RecursiveASTVisitor<IntegerWidthVisitor> {
    ASTContext& context;
    ParameterIdentityPaths identity_paths;
    llvm::DenseSet<const ParmVarDecl*> reported;
    llvm::DenseSet<unsigned> reported_origins;
    llvm::DenseSet<unsigned> reported_field_origins;
    llvm::DenseSet<unsigned> checked_callable_types;
    const TypedefNameDecl* enclosing_alias = nullptr;
    using Aliases = llvm::SmallVector<const TypedefNameDecl*, 4>;
    enum class Site { Parameter, Field };

    struct MemberTemplate {
        const ClassTemplateSpecializationDecl* owner;
        TemplateSpecializationTypeLoc qualifier;

        QualType written_type(const SubstTemplateTypeParmType& parameter) const {
            if (const auto* partial = owner->getSpecializedTemplateOrPartial()
                                          .dyn_cast<ClassTemplatePartialSpecializationDecl*>()) {
                // Recover an unambiguous direct parameter with plain pointer
                // layers. Qualifier deduction and nested types need a different
                // provenance mapping, so leave those patterns unaudited.
                QualType result;
                const auto& patterns = partial->getTemplateArgs();
                for (unsigned i = 0; i < patterns.size(); ++i) {
                    const auto& pattern = patterns.get(i);
                    if (pattern.getKind() != TemplateArgument::Type) continue;
                    QualType type = pattern.getAsType();
                    if (!type->isDependentType()) continue;
                    if (i >= qualifier.getNumArgs() || !result.isNull()) return {};
                    const auto argument = qualifier.getArgLoc(i).getArgument();
                    if (argument.getKind() != TemplateArgument::Type) return {};
                    QualType written = argument.getAsType();
                    while (const auto* pointer = dyn_cast<PointerType>(type.getTypePtr())) {
                        if (type.hasLocalQualifiers() || written.isConstQualified() ||
                            written.isVolatileQualified() || written.isRestrictQualified())
                            return {};
                        const auto* written_pointer = written->getAs<PointerType>();
                        if (!written_pointer) return {};
                        type = pointer->getPointeeType();
                        written = written_pointer->getPointeeType();
                    }
                    const auto* parm = dyn_cast<TemplateTypeParmType>(type.getTypePtr());
                    const auto* replaced = parameter.getReplacedParameter();
                    if (type.hasLocalQualifiers() || !parm || !replaced ||
                        replaced->isParameterPack() || parameter.getPackIndex() ||
                        parm->getIndex() != parameter.getIndex() ||
                        parm->getDepth() != replaced->getDepth())
                        return {};
                    result = written;
                }
                return result;
            }
            unsigned index = parameter.getIndex();
            if (const auto pack_index = parameter.getPackIndex()) {
                const auto& args = owner->getTemplateArgs();
                if (index >= args.size()) return {};
                const auto& pack = args.get(index);
                if (pack.getKind() != TemplateArgument::Pack || *pack_index >= pack.pack_size())
                    return {};
                index += pack.pack_size() - 1 - *pack_index;
            }
            if (index < qualifier.getNumArgs()) {
                const auto argument = qualifier.getArgLoc(index).getArgument();
                if (argument.getKind() == TemplateArgument::Type) return argument.getAsType();
            } else if (const auto* replaced = parameter.getReplacedParameter();
                       replaced && replaced->hasDefaultArgument()) {
                const auto& argument = replaced->getDefaultArgument().getArgument();
                if (argument.getKind() == TemplateArgument::Type) return argument.getAsType();
            }
            return {};
        }
    };

    bool audit_location(SourceLocation loc) const {
        if (loc.isInvalid()) return false;
        const auto& source = context.getSourceManager();
        if (!source.isInSystemHeader(loc)) return true;
        const auto file = source.getFileEntryRefForID(source.getFileID(loc));
        return file && identity_paths.is_first_party(file->getFileEntry().tryGetRealPathName());
    }

    llvm::SmallString<32> parameter_identity(const ParmVarDecl& parameter) const {
        std::string name;
        llvm::raw_string_ostream key(name);
        auto policy = context.getPrintingPolicy();
        policy.Callbacks = &identity_paths;
        const auto* function = dyn_cast<FunctionDecl>(parameter.getDeclContext());
        if (function) {
            key << "function\n";
            function->printQualifiedName(key, policy);
            key << '\n'
                << function->getType().getCanonicalType().getAsString(policy) << '\n'
                << function->isThisDeclarationADefinition() << '\n';
        } else if (enclosing_alias) {
            key << "type alias\n";
            enclosing_alias->printQualifiedName(key, policy);
            key << '\n'
                << enclosing_alias->getUnderlyingType().getCanonicalType().getAsString(policy)
                << '\n';
        }
        key << parameter.getFunctionScopeDepth() << '\n'
            << parameter.getFunctionScopeIndex() << '\n'
            << parameter.getName() << '\n'
            << parameter.getOriginalType().getCanonicalType().getAsString(policy);
        llvm::MD5 hash;
        hash.update(key.str());
        return hash.final().digest();
    }

    bool abi_or_protocol_alias(const TypedefNameDecl& decl) const {
        const auto& source = context.getSourceManager();
        const SourceLocation end = decl.getEndLoc();
        if (end.isInvalid() || end.isMacroID()) return false;
        const SourceLocation after =
            Lexer::getLocForEndOfToken(end, 0, source, context.getLangOpts());
        if (after.isInvalid()) return false;
        const auto [file, offset] = source.getDecomposedLoc(after);
        bool invalid_buffer = false;
        const auto buffer = source.getBufferData(file, &invalid_buffer);
        if (invalid_buffer || offset > buffer.size()) return false;
        auto suffix = buffer.drop_front(offset).split('\n').first.ltrim();
        if (suffix.consume_front(";")) suffix = suffix.ltrim();
        if (!suffix.consume_front("//")) return false;
        suffix = suffix.ltrim();
        if (!suffix.consume_front("RUT_32BIT:")) return false;
        suffix = suffix.ltrim();
        const auto separator = suffix.find_first_of(" \t");
        const auto category = suffix.take_front(separator);
        return (category == "ABI" || category == "PROTOCOL") &&
               !suffix.drop_front(category.size()).trim().empty();
    }

    static QualType atomic_value_type(QualType type) {
        // The standard library may implement integral atomics with explicit specializations.
        // Prefer written arguments so an ABI or protocol alias survives that implementation.
        if (const auto* written = dyn_cast<TemplateSpecializationType>(type.getTypePtr());
            written && !written->isTypeAlias()) {
            const auto* declaration = written->getTemplateName().getAsTemplateDecl();
            if (declaration && declaration->getIdentifier() && declaration->getName() == "atomic" &&
                declaration->isInStdNamespace())
                return written->template_arguments().front().getAsType();
        }
        if (const auto* record = dyn_cast<RecordType>(type.getTypePtr())) {
            const auto* specialization =
                dyn_cast<ClassTemplateSpecializationDecl>(record->getDecl());
            if (specialization && specialization->getName() == "atomic" &&
                specialization->isInStdNamespace())
                return specialization->getTemplateArgs().get(0).getAsType();
        }
        return {};
    }

    bool has_unmarked_width(QualType type,
                            Aliases& aliases,
                            Site site,
                            const MemberTemplate* member = nullptr) const {
        const auto narrow_integer = [&](QualType candidate) {
            return (candidate->isUnsignedIntegerType() ||
                    (site == Site::Field && candidate->isSignedIntegerType())) &&
                   !candidate->isBooleanType() && !candidate->isAnyCharacterType() &&
                   context.getIntWidth(candidate) == 32;
        };
        bool substituted = !member;
        while (!type.isNull() && !type->isDependentType()) {
            type = type.getLocalUnqualifiedType();
            if (member) {
                const auto* arg = dyn_cast<SubstTemplateTypeParmType>(type.getTypePtr());
                if (arg && arg->getAssociatedDecl() == member->owner) {
                    substituted = !isa<ClassTemplatePartialSpecializationDecl*>(
                        member->owner->getSpecializedTemplateOrPartial());
                    const auto written = member->written_type(*arg);
                    if (!written.isNull() && !written->isDependentType() &&
                        context.hasSameType(written, arg->getReplacementType())) {
                        substituted = true;
                        type = written;
                        continue;
                    }
                }
            }
            if (const auto* alias = dyn_cast<TypedefType>(type.getTypePtr())) {
                if (narrow_integer(type) && abi_or_protocol_alias(*alias->getDecl())) return false;
                aliases.push_back(alias->getDecl());
            }
            if (site == Site::Field) {
                if (const auto value = atomic_value_type(type); !value.isNull()) {
                    type = value;
                    continue;
                }
            }
            const auto inner = type.getSingleStepDesugaredType(context);
            if (inner != type) {
                type = inner;
            } else if (const auto* pointer = dyn_cast<PointerType>(type.getTypePtr())) {
                type = pointer->getPointeeType();
            } else if (const auto* ref = dyn_cast<ReferenceType>(type.getTypePtr())) {
                type = ref->getPointeeType();
            } else if (const auto* array = dyn_cast<ArrayType>(type.getTypePtr())) {
                type = array->getElementType();
            } else {
                return substituted && narrow_integer(type);
            }
        }
        return false;
    }

    static const FunctionProtoType* callable_type(QualType type) {
        while (!type.isNull()) {
            if (const auto* pointer = type->getAs<PointerType>())
                type = pointer->getPointeeType();
            else if (const auto* reference = type->getAs<ReferenceType>())
                type = reference->getPointeeType();
            else if (const auto* pointer = type->getAs<MemberPointerType>())
                type = pointer->getPointeeType();
            else
                return type->getAs<FunctionProtoType>();
        }
        return nullptr;
    }

    void report_origin(SourceLocation loc, CharSourceRange range, Site site) {
        auto& seen = site == Site::Field ? reported_field_origins : reported_origins;
        if (!audit_location(loc) || !seen.insert(loc.getRawEncoding()).second) return;
        auto& diagnostics = context.getDiagnostics();
        const auto id = site == Site::Field
                            ? diagnostics.getCustomDiagID(
                                  DiagnosticsEngine::Warning,
                                  "type source introduces an unmarked 32-bit integer field")
                            : diagnostics.getCustomDiagID(
                                  DiagnosticsEngine::Warning,
                                  "type source introduces an unmarked 32-bit unsigned parameter");
        diagnostics.Report(loc, id) << range;
    }

    void report_type_macro(SourceLocation loc, Site site) {
        if (!loc.isMacroID()) return;
        const auto& source = context.getSourceManager();
        const auto spelling = source.getSpellingLoc(loc);
        report_origin(spelling, CharSourceRange::getTokenRange(spelling), site);
    }

    void report_aliases(const Aliases& aliases, Site site) {
        const auto& source = context.getSourceManager();
        for (const auto* alias : aliases) {
            report_origin(source.getExpansionLoc(alias->getLocation()),
                          source.getExpansionRange(alias->getSourceRange()),
                          site);
            if (const auto* info = alias->getTypeSourceInfo())
                report_type_macro(info->getTypeLoc().getBeginLoc(), site);
        }
    }

    void report_parameter(SourceLocation location,
                          SourceRange range,
                          llvm::StringRef identity,
                          const Aliases& aliases) {
        const auto& source = context.getSourceManager();
        auto& diagnostics = context.getDiagnostics();
        const auto id = diagnostics.getCustomDiagID(
            DiagnosticsEngine::Warning,
            "32-bit unsigned parameter requires a named ABI or protocol type [%0]");
        diagnostics.Report(source.getExpansionLoc(location), id)
            << identity << source.getExpansionRange(range);
        report_aliases(aliases, Site::Parameter);
    }

    void inspect_callable(const FunctionProtoType& prototype,
                          const FunctionProtoType* pattern,
                          TypeLoc written,
                          llvm::StringRef path,
                          const MemberTemplate* member) {
        if (pattern && pattern->getNumParams() != prototype.getNumParams()) pattern = nullptr;
        for (unsigned index = 0; index < prototype.getNumParams(); ++index) {
            const auto original = pattern ? pattern->getParamType(index) : QualType{};
            if (!original.isNull() && !original->isDependentType()) continue;
            const auto param = prototype.getParamType(index);
            const std::string slot = path.str() + "." + std::to_string(index);
            if (const auto* nested = callable_type(param)) {
                inspect_callable(*nested, callable_type(original), written, slot, member);
                continue;
            }
            Aliases aliases;
            if (!has_unmarked_width(param, aliases, Site::Parameter, member)) continue;

            auto policy = context.getPrintingPolicy();
            policy.Callbacks = &identity_paths;
            llvm::MD5 hash;
            hash.update("specialized callable\n");
            hash.update(written.getType().getCanonicalType().getAsString(policy));
            hash.update(slot);
            const auto identity = hash.final().digest();
            report_parameter(written.getBeginLoc(), written.getSourceRange(), identity, aliases);
            report_type_macro(written.getBeginLoc(), Site::Parameter);
        }
    }

    void audit_callable_specialization(TypeLoc written,
                                       QualType original,
                                       const MemberTemplate* member = nullptr) {
        const auto loc = written.getBeginLoc();
        if (!audit_location(context.getSourceManager().getExpansionLoc(loc))) return;
        if (const auto* prototype = callable_type(written.getType());
            prototype && checked_callable_types.insert(loc.getRawEncoding()).second)
            inspect_callable(*prototype, callable_type(original), written, "", member);
    }

    bool first_party_definition(const ClassTemplateSpecializationDecl& owner) const {
        const auto& source = context.getSourceManager();
        const auto definition = source.getExpansionLoc(owner.getLocation());
        const auto file = source.getFileEntryRefForID(source.getFileID(definition));
        return source.isWrittenInMainFile(definition) ||
               (file && identity_paths.is_first_party(file->getFileEntry().tryGetRealPathName()));
    }

    void audit_member_callable(TypeLoc written,
                               NestedNameSpecifierLoc qualifier,
                               const TypedefNameDecl& alias) {
        const auto* owner = dyn_cast<ClassTemplateSpecializationDecl>(alias.getDeclContext());
        if (!owner || !qualifier) return;
        if (isa<ClassTemplatePartialSpecializationDecl*>(
                owner->getSpecializedTemplateOrPartial()) &&
            !first_party_definition(*owner))
            return;
#if LLVM_VERSION_MAJOR >= 22
        const auto type = qualifier.getAsTypeLoc();
#else
        const auto type = qualifier.getTypeLoc();
#endif
        if (!type) return;
        const auto specialization = type.getAs<TemplateSpecializationTypeLoc>();
        if (!specialization || specialization.getTypePtr()->isTypeAlias() ||
            specialization.getType()->getAsCXXRecordDecl() != owner)
            return;

        // The instantiated member stores canonical arguments, which lose the written ABI alias.
        const MemberTemplate member{owner, specialization};
        audit_callable_specialization(written, {}, &member);
    }

    void audit_instantiated_fields(TemplateSpecializationTypeLoc written) {
        const auto& source = context.getSourceManager();
        const auto loc = source.getExpansionLoc(written.getBeginLoc());
        if (!audit_location(loc) || written.getType()->isDependentType()) return;
        const auto* record = written.getType()->getAsCXXRecordDecl();
        const auto* owner = dyn_cast_or_null<ClassTemplateSpecializationDecl>(
            record ? record->getDefinition() : nullptr);
        if (!owner) return;

        if (!first_party_definition(*owner)) return;

        // Inspect only the substituted members. Their written type arguments retain width aliases.
        const MemberTemplate member{owner, written};
        for (const auto* declaration : owner->decls()) {
            const auto* field = dyn_cast<FieldDecl>(declaration);
            const auto* storage = dyn_cast<VarDecl>(declaration);
            const DeclaratorDecl* member_field = field;
            if (storage && storage->isStaticDataMember()) member_field = storage;
            if (!member_field || member_field->isImplicit()) continue;
            Aliases aliases;
            if (!has_unmarked_width(member_field->getType(), aliases, Site::Field, &member))
                continue;
            report_field(loc, written.getSourceRange(), aliases);
            report_type_macro(written.getBeginLoc(), Site::Field);
        }
    }

    void report_field(SourceLocation loc, SourceRange range, const Aliases& aliases) {
        auto& diagnostics = context.getDiagnostics();
        const auto id = diagnostics.getCustomDiagID(
            DiagnosticsEngine::Warning,
            "32-bit integer field requires a named ABI or protocol type");
        diagnostics.Report(loc, id) << context.getSourceManager().getExpansionRange(range);
        report_aliases(aliases, Site::Field);
    }

public:
    IntegerWidthVisitor(ASTContext& context, llvm::StringRef checkout)
        : context(context), identity_paths(checkout) {}

    bool TraverseTypeAliasDecl(TypeAliasDecl* alias) {
        llvm::SaveAndRestore<const TypedefNameDecl*> scope(enclosing_alias, alias);
        return RecursiveASTVisitor::TraverseTypeAliasDecl(alias);
    }

    bool TraverseTypedefDecl(TypedefDecl* alias) {
        llvm::SaveAndRestore<const TypedefNameDecl*> scope(enclosing_alias, alias);
        return RecursiveASTVisitor::TraverseTypedefDecl(alias);
    }

    bool VisitTemplateSpecializationTypeLoc(TemplateSpecializationTypeLoc written) {
        const auto* specialization = written.getTypePtr();
        if (specialization->isTypeAlias()) {
            const auto* named = dyn_cast_or_null<TypeAliasTemplateDecl>(
                specialization->getTemplateName().getAsTemplateDecl());
            if (named)
                audit_callable_specialization(written,
                                              named->getTemplatedDecl()->getUnderlyingType());
        } else {
            audit_instantiated_fields(written);
        }
        return true;
    }

#if LLVM_VERSION_MAJOR >= 22
    bool VisitTypedefTypeLoc(TypedefTypeLoc written) {
        audit_member_callable(written, written.getQualifierLoc(), *written.getTypePtr()->getDecl());
        return true;
    }
#else
    bool VisitElaboratedTypeLoc(ElaboratedTypeLoc written) {
        if (const auto alias = written.getNamedTypeLoc().getAs<TypedefTypeLoc>())
            audit_member_callable(
                written, written.getQualifierLoc(), *alias.getTypePtr()->getDecl());
        return true;
    }
#endif

    bool VisitParmVarDecl(const ParmVarDecl* parameter) {
        const auto& source = context.getSourceManager();
        const auto loc = source.getExpansionLoc(parameter->getLocation());
        const auto* function = dyn_cast<FunctionDecl>(parameter->getDeclContext());
        Aliases aliases;
        if (parameter->isImplicit() || !audit_location(loc) ||
            (function && (function->isDeleted() || function->getTemplateSpecializationKind() ==
                                                       TSK_ImplicitInstantiation)) ||
            !has_unmarked_width(parameter->getOriginalType(), aliases, Site::Parameter) ||
            !reported.insert(parameter).second)
            return true;
        const auto identity = parameter_identity(*parameter);
        report_parameter(parameter->getLocation(), parameter->getSourceRange(), identity, aliases);
        if (const auto* info = parameter->getTypeSourceInfo())
            report_type_macro(info->getTypeLoc().getBeginLoc(), Site::Parameter);
        return true;
    }

    void audit_field(const DeclaratorDecl& field) {
        const auto& source = context.getSourceManager();
        const auto loc = source.getExpansionLoc(field.getLocation());
        Aliases aliases;
        if (field.isImplicit() || !audit_location(loc) ||
            !has_unmarked_width(field.getType(), aliases, Site::Field))
            return;
        report_field(loc, SourceRange(field.getBeginLoc(), field.getLocation()), aliases);
        if (const auto* info = field.getTypeSourceInfo())
            report_type_macro(info->getTypeLoc().getBeginLoc(), Site::Field);
    }

    bool VisitFieldDecl(const FieldDecl* field) {
        audit_field(*field);
        return true;
    }

    bool VisitVarDecl(const VarDecl* declaration) {
        if (declaration->isStaticDataMember()) audit_field(*declaration);
        return true;
    }
};

class UnsignedParameterWidthConsumer : public ASTConsumer {
    std::string checkout;

public:
    explicit UnsignedParameterWidthConsumer(std::string checkout) : checkout(std::move(checkout)) {}

    void HandleTranslationUnit(ASTContext& context) override {
        IntegerWidthVisitor(context, checkout).TraverseDecl(context.getTranslationUnitDecl());
    }
};

class UnsignedParameterWidthAction : public PluginASTAction {
    std::string checkout;

    std::unique_ptr<ASTConsumer> CreateASTConsumer(CompilerInstance&, llvm::StringRef) override {
        return std::make_unique<UnsignedParameterWidthConsumer>(checkout);
    }

    bool ParseArgs(const CompilerInstance&, const std::vector<std::string>& args) override {
        if (args.size() > 1) return false;
        if (!args.empty()) checkout = args.front();
        return true;
    }
};

class MixedSignCompareVisitor : public RecursiveASTVisitor<MixedSignCompareVisitor> {
    ASTContext& context;
    llvm::DenseSet<unsigned> reported;

    static bool is_plain_integer(QualType type) {
        const auto canonical = type.getCanonicalType();
        return canonical->isIntegerType() && !canonical->isBooleanType() &&
               !canonical->isEnumeralType();
    }

    bool is_nonnegative_literal(const Expr* expr) const {
        if (!expr) return false;
        expr = expr->IgnoreParens();
        while (const auto* unary = dyn_cast<UnaryOperator>(expr)) {
            if (unary->getOpcode() != UO_Plus) return false;
            expr = unary->getSubExpr()->IgnoreParens();
        }
        if (!isa<IntegerLiteral, CharacterLiteral>(expr)) return false;
        if (const auto value = expr->getIntegerConstantExpr(context)) {
            return value->isNonNegative();
        }
        return false;
    }

public:
    explicit MixedSignCompareVisitor(ASTContext& context) : context(context) {}

    bool shouldVisitTemplateInstantiations() const { return true; }

    bool VisitBinaryOperator(const BinaryOperator* op) {
        if (!op->isComparisonOp() || op->isValueDependent() || op->isTypeDependent()) return true;
        const auto loc = op->getOperatorLoc();
        if (loc.isInvalid() || context.getSourceManager().isInSystemHeader(loc)) return true;

        const Expr* lhs = op->getLHS()->IgnoreParenImpCasts();
        const Expr* rhs = op->getRHS()->IgnoreParenImpCasts();
        const QualType lhs_type = lhs->getType();
        const QualType rhs_type = rhs->getType();
        if (!is_plain_integer(lhs_type) || !is_plain_integer(rhs_type)) return true;

        const bool lhs_signed = lhs_type->isSignedIntegerType();
        const bool lhs_unsigned = lhs_type->isUnsignedIntegerType();
        const bool rhs_signed = rhs_type->isSignedIntegerType();
        const bool rhs_unsigned = rhs_type->isUnsignedIntegerType();
        if (!((lhs_signed && rhs_unsigned) || (lhs_unsigned && rhs_signed))) return true;

        // Allow comparing an unsigned value against a non-negative signed literal
        // such as `u32_len == 0`, `u32_len < 16`, or `byte == ' '`.
        if (lhs_signed && is_nonnegative_literal(lhs)) return true;
        if (rhs_signed && is_nonnegative_literal(rhs)) return true;

        if (!reported.insert(loc.getRawEncoding()).second) return true;
        auto& diagnostics = context.getDiagnostics();
        const auto id = diagnostics.getCustomDiagID(DiagnosticsEngine::Warning,
                                                    "mixed signed and unsigned integer comparison; "
                                                    "align operand types or widen via range_int");
        diagnostics.Report(loc, id) << op->getSourceRange();
        return true;
    }
};

class MixedSignCompareConsumer : public ASTConsumer {
public:
    void HandleTranslationUnit(ASTContext& context) override {
        MixedSignCompareVisitor(context).TraverseDecl(context.getTranslationUnitDecl());
    }
};

class MixedSignCompareAction : public PluginASTAction {
    std::unique_ptr<ASTConsumer> CreateASTConsumer(CompilerInstance&, llvm::StringRef) override {
        return std::make_unique<MixedSignCompareConsumer>();
    }

    bool ParseArgs(const CompilerInstance&, const std::vector<std::string>& args) override {
        return args.empty();
    }
};
}  // namespace

static FrontendPluginRegistry::Add<SignedConversionAction> registration(
    "rut-u64-to-i64",
    "Require range proofs for conversions from unsigned to signed 64-bit integers");

static FrontendPluginRegistry::Add<OverflowResultAction> overflow_registration(
    "rut-overflow-result", "Require explicit error returns for checked arithmetic");

static FrontendPluginRegistry::Add<IntegerArithmeticAction> arithmetic_registration(
    "rut-integer-arithmetic", "Find native integer operations without a type-range proof");

static FrontendPluginRegistry::Add<NodiscardAction> nodiscard_registration(
    "rut-nodiscard", "Require [[nodiscard]] on non-void functions");

static FrontendPluginRegistry::Add<AddressAdditionAction> address_addition_registration(
    "rut-address-addition", "Require bounded offsets or explicit raw-span address validation");

static FrontendPluginRegistry::Add<ExplicitCastStyleAction> cast_style_registration(
    "rut-explicit-cast-style", "Prohibit explicit and narrowing numeric casts");

static FrontendPluginRegistry::Add<StrBoundAction> str_bound_registration(
    "rut-str-bound", "Require signed or checked Str length bounds");

static FrontendPluginRegistry::Add<NumericAccumulatorAction> numeric_accumulator_registration(
    "rut-numeric-accumulator", "Detect narrow checked radix state");

static FrontendPluginRegistry::Add<SignedBufferArithmeticAction> signed_buffer_registration(
    "rut-signed-buffer-arithmetic", "Use signed bounded buffer lengths and offsets");

static FrontendPluginRegistry::Add<UnsignedParameterWidthAction> parameter_width_registration(
    "rut-u32-parameters", "Audit unsigned 32-bit parameters and 32-bit aggregate fields");

static FrontendPluginRegistry::Add<MixedSignCompareAction> mixed_sign_compare_registration(
    "rut-mixed-sign-compare",
    "Disallow mixed signed and unsigned integer comparisons without explicit widening");
