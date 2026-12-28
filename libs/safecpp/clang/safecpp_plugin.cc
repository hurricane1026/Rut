#include "../include/safecpp/checked_arithmetic_c.h"
// Check native integer conversions after Clang resolves aliases and promotions.
#include "clang/AST/Attr.h"
#include "clang/AST/DeclTemplate.h"
#include "clang/AST/ExprCXX.h"
#include "clang/AST/ExprConcepts.h"
#include "clang/AST/ParentMapContext.h"
#include "clang/AST/PrettyPrinter.h"
#include "clang/AST/RecursiveASTVisitor.h"
#include "clang/AST/TypeLoc.h"
#include "clang/Analysis/CFG.h"
#include "clang/Basic/Builtins.h"
#include "clang/Frontend/CompilerInstance.h"
#include "clang/Frontend/FrontendPluginRegistry.h"
#include "clang/Lex/Lexer.h"
#include "llvm/ADT/APFloat.h"
#include "llvm/ADT/BitVector.h"
#include "llvm/ADT/DenseMap.h"
#include "llvm/ADT/DenseSet.h"
#include "llvm/ADT/STLExtras.h"
#include "llvm/ADT/SmallPtrSet.h"
#include "llvm/ADT/SmallVector.h"
#include "llvm/Config/llvm-config.h"
#include "llvm/Support/ErrorHandling.h"
#include "llvm/Support/MD5.h"
#include "llvm/Support/SaveAndRestore.h"
#include "llvm/Support/raw_ostream.h"
#include <algorithm>
#include <array>
#include <deque>
#include <limits>
#include <map>
#include <optional>
#include <set>
#include <tuple>
#include <vector>

using namespace clang;

namespace {
bool take_analysis_budget(unsigned* budget) {
    unsigned next;
    if (SAFECPP_SUB_OVERFLOW(*budget, 1u, &next)) return false;
    *budget = next;
    return true;
}

template <typename Count>
void increment_analysis_count(Count& count) {
    Count next;
    if (SAFECPP_ADD_OVERFLOW(count, 1u, &next))
        llvm::report_fatal_error("SafeCpp analysis counter overflow");
    count = next;
}

bool argument_index(unsigned position, unsigned offset, size_t count, unsigned* index) {
    return !SAFECPP_ADD_OVERFLOW(position, offset, index) && *index < count;
}

unsigned integer_magnitude_bits(unsigned width, bool is_signed) {
    unsigned bits;
    if (SAFECPP_SUB_OVERFLOW(width, is_signed ? 1u : 0u, &bits))
        llvm::report_fatal_error("SafeCpp invalid integer type width");
    return bits;
}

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
        if (!namespace_decl ||
            (namespace_decl->getName() != "rut" && namespace_decl->getName() != "safecpp") ||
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
            function &&
            (function->getQualifiedNameAsString() == "rut::raw_byte_span_address_end" ||
             function->getQualifiedNameAsString() == "safecpp::raw_byte_span_address_end"))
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
    bool require_checked_operands;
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
        bool inside_switch = false;
        bool outgoing_gotos = false;
        explicit StepControlFlow(bool outgoing_gotos = false) : outgoing_gotos(outgoing_gotos) {}
        bool TraverseSwitchStmt(SwitchStmt* statement) {
            llvm::SaveAndRestore<bool> guard(inside_switch, true);
            return RecursiveASTVisitor<StepControlFlow>::TraverseSwitchStmt(statement);
        }
        bool VisitCaseStmt(const CaseStmt*) { return inside_switch; }
        bool VisitDefaultStmt(const DefaultStmt*) { return inside_switch; }
        bool VisitLabelStmt(const LabelStmt*) { return false; }
        // With no labels inside a loop, every direct goto leaves its guard.
        // LabelStmt, indirect jumps and asm-goto remain rejected separately.
        bool VisitGotoStmt(const GotoStmt*) { return outgoing_gotos; }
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
            bool VisitStmt(const Stmt*) {
                return take_analysis_budget(&remaining) && remaining != 0;
            }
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

    static Range unary_result(const UnaryOperator& op, const Range& value, bool expression_value) {
        if (op.getOpcode() == UO_Plus || (expression_value && op.isPostfix())) return value;
        const Int one(Width, 1);
        return op.getOpcode() == UO_Minus ? Range{-value.max, -value.min}
               : op.isIncrementOp()       ? Range{value.min + one, value.max + one}
                                          : Range{value.min - one, value.max - one};
    }

    Range expr_range(const Expr* expr, QualType type) const {
        unsigned budget = 256;
        return expr_range_impl(expr, type, 0, budget);
    }

    Range expr_range_impl(const Expr* expr, QualType type, unsigned depth, unsigned& budget) const {
        const auto limits = type_range(type);
        if (depth == 12 || expr->isTypeDependent() || expr->isValueDependent() ||
            !take_analysis_budget(&budget))
            return limits;
        unsigned next_depth;
        if (SAFECPP_ADD_OVERFLOW(depth, 1u, &next_depth)) return limits;
        expr = expr->IgnoreParens();
        if (const auto* cleanups = dyn_cast<ExprWithCleanups>(expr))
            return expr_range_impl(cleanups->getSubExpr(), type, next_depth, budget);
        if (const auto* opaque = dyn_cast<OpaqueValueExpr>(expr)) {
            const auto* source = opaque->getSourceExpr();
            if (source && source->getType()->isIntegerType()) {
                const auto value = expr_range_impl(source, source->getType(), next_depth, budget);
                if (fits(value, type_range(expr->getType())) && fits(value, limits)) return value;
            }
            return limits;
        }
        if (auto value = expr->getIntegerConstantExpr(context)) {
            const Int exact = value->extend(Width);
            if (fits({exact, exact}, limits)) return {exact, exact};
        }
        // C comparisons have int type but still produce exactly zero or one.
        const Range boolean{Int(Width, 0), Int(Width, 1)};
        if (expr->isKnownToHaveBooleanValue() && fits(boolean, limits)) return boolean;
        if (const auto* list = dyn_cast<InitListExpr>(expr); list && list->getNumInits() == 1)
            return expr_range_impl(list->getInit(0), type, next_depth, budget);
        if (const auto* cast = dyn_cast<CastExpr>(expr)) {
            const auto* input = cast->getSubExpr();
            if (input->getType()->isIntegralOrEnumerationType()) {
                const auto narrower = expr_range_impl(input, input->getType(), next_depth, budget);
                if (fits(narrower, type_range(expr->getType())) && fits(narrower, limits))
                    return narrower;
            }
        } else if (expr->getType()->isIntegerType()) {
            // A const local owns its captured value. Reference aliases and mutable
            // snapshots keep their full type range; no control-flow assumption is
            // needed to retain a nondependent initializer's proven bounds.
            if (const auto* local = variable(expr);
                local && !isa<ParmVarDecl>(local) && local->hasLocalStorage() && local->hasInit() &&
                local->getType()->isIntegerType() && local->getType().isConstQualified() &&
                !local->getType().isVolatileQualified()) {
                const auto* initial = local->getInit();
                if (!initial->isTypeDependent() && !initial->isValueDependent() &&
                    initial->getType()->isIntegerType()) {
                    const auto captured =
                        expr_range_impl(initial, initial->getType(), next_depth, budget);
                    if (fits(captured, type_range(expr->getType())) && fits(captured, limits))
                        return captured;
                }
            }
            if (const auto* choice = dyn_cast<AbstractConditionalOperator>(expr)) {
                const auto* yes = choice->getTrueExpr();
                const auto* no = choice->getFalseExpr();
                if (yes->getType()->isIntegerType() && no->getType()->isIntegerType()) {
                    const auto a = expr_range_impl(yes, yes->getType(), next_depth, budget);
                    const auto b = expr_range_impl(no, no->getType(), next_depth, budget);
                    const Range result{llvm::APIntOps::smin(a.min, b.min),
                                       llvm::APIntOps::smax(a.max, b.max)};
                    if (fits(result, limits)) return result;
                }
            }
            if (const auto* comma = dyn_cast<BinaryOperator>(expr);
                comma && comma->getOpcode() == BO_Comma &&
                comma->getRHS()->getType()->isIntegerType())
                return expr_range_impl(comma->getRHS(), type, next_depth, budget);
            if (const auto* assignment = dyn_cast<BinaryOperator>(expr);
                assignment && assignment->getOpcode() == BO_Assign &&
                !assignment->getLHS()->getType().isVolatileQualified() &&
                !assignment->getLHS()->refersToBitField() &&
                assignment->getRHS()->getType()->isIntegerType()) {
                const auto value = expr_range_impl(
                    assignment->getRHS(), assignment->getRHS()->getType(), next_depth, budget);
                if (fits(value, type_range(expr->getType())) && fits(value, limits)) return value;
            }
            // A range getter retains the interval enforced by its specialization,
            // including when its value is the count or input of a native shift.
            if (const auto* call = dyn_cast<CXXMemberCallExpr>(expr)) {
                const auto* method = call->getMethodDecl();
                Range source;
                if (method && method->getIdentifier() && call->getNumArgs() == 0 &&
                    (method->getName() == "value" || method->getName() == "index" ||
                     method->getName() == "to" || method->getName() == "to_u64") &&
                    range_record_bounds(method->getParent(), &source) &&
                    fits(source, type_range(expr->getType())) && fits(source, limits))
                    return source;
            }
            if (const auto* op = dyn_cast<UnaryOperator>(expr);
                op &&
                (op->getOpcode() == UO_Plus || op->getOpcode() == UO_Minus ||
                 op->isIncrementDecrementOp()) &&
                op->getSubExpr()->getType()->isIntegerType()) {
                const auto value = expr_range_impl(
                    op->getSubExpr(), op->getSubExpr()->getType(), next_depth, budget);
                const auto result = unary_result(*op, value, true);
                if (fits(result, type_range(expr->getType())) && fits(result, limits))
                    return result;
            }
            if (const auto* op = dyn_cast<BinaryOperator>(expr);
                op &&
                (arithmetic(op->getOpcode()) || op->getOpcode() == BO_And ||
                 op->getOpcode() == BO_Or || op->getOpcode() == BO_Rem ||
                 op->getOpcode() == BO_Div || op->isShiftOp()) &&
                op->getLHS()->getType()->isIntegerType() &&
                op->getRHS()->getType()->isIntegerType()) {
                const auto* lhs = op->getLHS();
                const auto* rhs = op->getRHS();
                const auto a = expr_range_impl(lhs, lhs->getType(), next_depth, budget);
                const auto b = expr_range_impl(rhs, rhs->getType(), next_depth, budget);
                Range result = type_range(expr->getType());
                if (arithmetic(op->getOpcode())) {
                    result = calculate(op->getOpcode(), a, b);
                } else if (op->getOpcode() == BO_Shl) {
                    const auto bits = context.getIntWidth(expr->getType());
                    if (!a.min.isNegative() && !b.min.isNegative() && b.max.slt(Int(Width, bits)))
                        result = product(a,
                                         {Int::getOneBitSet(Width, b.min.getZExtValue()),
                                          Int::getOneBitSet(Width, b.max.getZExtValue())});
                } else if (op->getOpcode() == BO_Shr) {
                    // Sign-extended endpoints also represent unsigned operands
                    // exactly at Width. C leaves negative right shifts implementation-defined.
                    const auto bits = context.getIntWidth(expr->getType());
                    if (b.min == b.max && !b.min.isNegative() && b.max.slt(Int(Width, bits)) &&
                        (!a.min.isNegative() || context.getLangOpts().CPlusPlus20)) {
                        const auto count = b.min.getZExtValue();
                        result = {a.min.ashr(count), a.max.ashr(count)};
                    }
                } else if (op->getOpcode() == BO_Div || op->getOpcode() == BO_Rem) {
                    // The widened endpoints cover the full unsigned domain too.
                    // Only a fixed nonzero divisor permits these monotone bounds.
                    if (b.min == b.max && !b.min.isZero()) {
                        const auto& divisor = b.min;
                        if (op->getOpcode() == BO_Div) {
                            result = divisor.isNegative()
                                         ? Range{a.max.sdiv(divisor), a.min.sdiv(divisor)}
                                         : Range{a.min.sdiv(divisor), a.max.sdiv(divisor)};
                        } else {
                            const Int bound = divisor.abs() - Int(Width, 1);
                            const Int zero(Width, 0);
                            result = {
                                a.min.isNegative() ? llvm::APIntOps::smax(a.min, -bound) : zero,
                                a.max.isNegative() ? zero : llvm::APIntOps::smin(a.max, bound)};
                        }
                    }
                } else if (op->getOpcode() == BO_Or) {
                    // max(a)|max(b) is not an upper bound (3|4 > 4|4).
                    // Cover all bits available to either nonnegative operand.
                    if (!a.min.isNegative() && !b.min.isNegative() && !a.max.isNegative() &&
                        !b.max.isNegative()) {
                        const auto bits =
                            a.max.ugt(b.max) ? a.max.getActiveBits() : b.max.getActiveBits();
                        if (bits < Width) result = {Int(Width, 0), Int::getLowBitsSet(Width, bits)};
                    }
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

    bool arithmetic_result(const Expr* expr, unsigned& budget, unsigned depth = 0) const {
        if (expr->isTypeDependent() || expr->isValueDependent()) return false;
        if (depth == 256 || !take_analysis_budget(&budget)) return true;
        unsigned next_depth;
        if (SAFECPP_ADD_OVERFLOW(depth, 1u, &next_depth)) return false;
        expr = expr->IgnoreParens();
        if (const auto* cleanups = dyn_cast<ExprWithCleanups>(expr))
            return arithmetic_result(cleanups->getSubExpr(), budget, next_depth);
        if (const auto* list = dyn_cast<InitListExpr>(expr); list && list->getNumInits() == 1)
            return arithmetic_result(list->getInit(0), budget, next_depth);
        if (const auto* cast = dyn_cast<CastExpr>(expr)) {
            const auto* input = cast->getSubExpr();
            if (!input->getType()->isIntegerType() || !cast->getType()->isIntegerType())
                return false;
            if (!fits(expr_range(input, input->getType()), type_range(cast->getType())))
                return false;
            return arithmetic_result(input, budget, next_depth);
        }
        if (const auto* op = dyn_cast<BinaryOperator>(expr)) {
            if (arithmetic(op->getOpcode()) || op->isShiftOp() || op->getOpcode() == BO_Div ||
                op->getOpcode() == BO_Rem)
                return true;
            if (op->getOpcode() == BO_Comma || op->getOpcode() == BO_Assign)
                return arithmetic_result(op->getRHS(), budget, next_depth);
        }
        if (const auto* op = dyn_cast<UnaryOperator>(expr))
            return op->getOpcode() == UO_Plus || op->getOpcode() == UO_Minus ||
                   op->isIncrementDecrementOp();
        if (const auto* choice = dyn_cast<BinaryConditionalOperator>(expr))
            return arithmetic_result(choice->getCommon(), budget, next_depth) ||
                   arithmetic_result(choice->getFalseExpr(), budget, next_depth);
        if (const auto* choice = dyn_cast<ConditionalOperator>(expr))
            return arithmetic_result(choice->getTrueExpr(), budget, next_depth) ||
                   arithmetic_result(choice->getFalseExpr(), budget, next_depth);
        if (const auto* local = variable(expr);
            local && !isa<ParmVarDecl>(local) && local->hasLocalStorage() && local->hasInit() &&
            local->getType()->isIntegerType() && local->getType().isConstQualified() &&
            !local->getType().isVolatileQualified())
            return arithmetic_result(local->getInit(), budget, next_depth);
        return false;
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
        unsigned next_depth;
        if (SAFECPP_ADD_OVERFLOW(depth, 1u, &next_depth)) return false;
        index = index->IgnoreParens();
        if (const auto* cast = dyn_cast<CastExpr>(index)) {
            if (cast->getCastKind() == CK_IntegralCast ||
                cast->getCastKind() == CK_LValueToRValue || cast->getCastKind() == CK_NoOp)
                return uses_range_value(cast->getSubExpr(), next_depth);
        }
        if (const auto* list = dyn_cast<InitListExpr>(index); list && list->getNumInits() == 1)
            return uses_range_value(list->getInit(0), next_depth);
        if (const auto* op = dyn_cast<BinaryOperator>(index)) {
            if (op->getOpcode() == BO_Comma) return uses_range_value(op->getRHS(), next_depth);
            return uses_range_value(op->getLHS(), next_depth) ||
                   uses_range_value(op->getRHS(), next_depth);
        }
        if (const auto* op = dyn_cast<UnaryOperator>(index))
            return uses_range_value(op->getSubExpr(), next_depth);
        if (const auto* choice = dyn_cast<ConditionalOperator>(index))
            return uses_range_value(choice->getTrueExpr(), next_depth) ||
                   uses_range_value(choice->getFalseExpr(), next_depth);
        if (const auto* source = variable(index);
            source && source->hasInit() && uses_range_value(source->getInit(), next_depth)) {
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
               (spec->getSpecializedTemplate()->getQualifiedNameAsString() == "rut::range_int" ||
                spec->getSpecializedTemplate()->getQualifiedNameAsString() == "safecpp::range_int");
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
        if (!spec ||
            (spec->getSpecializedTemplate()->getQualifiedNameAsString() != "rut::range_int" &&
             spec->getSpecializedTemplate()->getQualifiedNameAsString() != "safecpp::range_int"))
            return false;
        const auto& arguments = spec->getTemplateArgs();
        if ((arguments.size() != 2 && arguments.size() != 3) ||
            arguments[0].getKind() != TemplateArgument::Integral ||
            arguments[1].getKind() != TemplateArgument::Integral ||
            (arguments.size() == 3 && arguments[2].getKind() != TemplateArgument::Type))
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
        unsigned next_depth;
        if (SAFECPP_ADD_OVERFLOW(depth, 1u, &next_depth)) return false;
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
                step_bound_range(cast->getSubExpr(), &source, next_depth) && fits(source, limits))
                *out = source;
        } else if (const auto* var = variable(expr); var && !isa<ParmVarDecl>(var) &&
                                                     var->hasInit() &&
                                                     !var->getType().isVolatileQualified()) {
            bool stable = var->getType().isConstQualified();
            if (!stable && var->hasLocalStorage() && !var->isStaticLocal()) {
                const auto* function = enclosing_function(context, *expr);
                stable = function && var->getDeclContext() == function && function->hasBody() &&
                         LocalReads(context, var, false).TraverseStmt(function->getBody());
            }
            if (stable && step_bound_range(var->getInit(), &source, next_depth) &&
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
        unsigned next_depth;
        if (SAFECPP_ADD_OVERFLOW(depth, 1u, &next_depth)) return false;
        condition = condition->IgnoreParenImpCasts();
        if (const auto* negation = dyn_cast<UnaryOperator>(condition);
            negation && negation->getOpcode() == UO_LNot)
            return condition_counter_range(
                negation->getSubExpr(), counter, !taken, reachable, next_depth);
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
                    condition_counter_range(cursor, counter, taken, reachable, next_depth);
                const bool right =
                    condition_counter_range(bound, counter, taken, reachable, next_depth);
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
        unsigned next_depth;
        if (SAFECPP_ADD_OVERFLOW(depth, 1u, &next_depth)) return false;
        condition = condition->IgnoreParenImpCasts();
        if (const auto* negation = dyn_cast<UnaryOperator>(condition);
            negation && negation->getOpcode() == UO_LNot)
            return condition_bounds_subtraction(
                negation->getSubExpr(), counter, amount, !taken, next_depth);
        const auto* comparison = dyn_cast<BinaryOperator>(condition);
        if (!comparison) return false;
        auto code = comparison->getOpcode();
        const Expr* lhs = comparison->getLHS();
        const Expr* rhs = comparison->getRHS();
        if ((code == BO_LAnd && taken) || (code == BO_LOr && !taken))
            return condition_bounds_subtraction(lhs, counter, amount, taken, next_depth) ||
                   condition_bounds_subtraction(rhs, counter, amount, taken, next_depth);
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
                   StepControlFlow{isa<ForStmt>(scope) || isa<WhileStmt>(scope)}.TraverseStmt(
                       const_cast<Stmt*>(scope)) &&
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

    // Guard and update must name the same ordinary object without calls or
    // intervening statements. Preserve base casts, including diamond paths.
    bool same_stable_object(const Expr* a, const Expr* b, unsigned depth = 0) const {
        if (!a || !b || depth >= 32) return false;
        a = a->IgnoreParens();
        b = b->IgnoreParens();
        if (a->getType().isVolatileQualified() || b->getType().isVolatileQualified() ||
            !context.hasSameType(a->getType(), b->getType()))
            return false;
        if (const auto* ca = dyn_cast<ImplicitCastExpr>(a)) {
            const auto* cb = dyn_cast<ImplicitCastExpr>(b);
            if (!cb || ca->getCastKind() != cb->getCastKind() || ca->path_size() != cb->path_size())
                return false;
            const auto kind = ca->getCastKind();
            if (kind != CK_LValueToRValue && kind != CK_NoOp && kind != CK_DerivedToBase &&
                kind != CK_UncheckedDerivedToBase)
                return false;
            auto ia = ca->path_begin(), ib = cb->path_begin();
            for (; ia != ca->path_end(); ++ia, ++ib)
                if (*ia != *ib) return false;
            return same_stable_object(ca->getSubExpr(), cb->getSubExpr(), depth + 1);
        }
        if (const auto* da = dyn_cast<DeclRefExpr>(a)) {
            const auto* db = dyn_cast<DeclRefExpr>(b);
            return db && da->getDecl()->getCanonicalDecl() == db->getDecl()->getCanonicalDecl() &&
                   !da->getDecl()->getType().isVolatileQualified();
        }
        if (isa<CXXThisExpr>(a)) return isa<CXXThisExpr>(b);
        const auto* ma = dyn_cast<MemberExpr>(a);
        const auto* mb = dyn_cast<MemberExpr>(b);
        return ma && mb && isa<FieldDecl>(ma->getMemberDecl()) &&
               ma->getMemberDecl() == mb->getMemberDecl() && ma->isArrow() == mb->isArrow() &&
               !ma->getMemberDecl()->getType().isVolatileQualified() &&
               same_stable_object(ma->getBase(), mb->getBase(), depth + 1);
    }

    bool guarded_member_decrement(const UnaryOperator& step) const {
        if (!step.isDecrementOp()) return false;
        const auto* member = dyn_cast<MemberExpr>(step.getSubExpr()->IgnoreParens());
        if (!member || !isa<FieldDecl>(member->getMemberDecl()) ||
            !member->getType()->isIntegerType() || member->getType().isVolatileQualified())
            return false;
        auto node = DynTypedNode::create(step);
        const Stmt* child = &step;
        for (unsigned depth = 0; depth < 32; ++depth) {
            const auto parents = context.getParents(node);
            if (parents.size() != 1) return false;
            node = parents[0];
            if (const auto* parentheses = node.get<ParenExpr>()) {
                child = parentheses;
                continue;
            }
            if (const auto* block = node.get<CompoundStmt>()) {
                if (block->size() != 1 || *block->body_begin() != child) return false;
                child = block;
                continue;
            }
            const auto* branch = node.get<IfStmt>();
            if (!branch || branch->getThen() != child) return false;
            const auto* comparison = dyn_cast<BinaryOperator>(branch->getCond()->IgnoreParens());
            if (!comparison ||
                (comparison->getOpcode() != BO_GT && comparison->getOpcode() != BO_LT))
                return false;
            const auto* value =
                comparison->getOpcode() == BO_GT ? comparison->getLHS() : comparison->getRHS();
            const auto* zero =
                comparison->getOpcode() == BO_GT ? comparison->getRHS() : comparison->getLHS();
            const auto constant = zero->getIntegerConstantExpr(context);
            // Comparison conversion must preserve negative values as well.
            // A signed member compared with 0ULL cannot prove positivity.
            return constant && constant->isZero() && value->getType()->isIntegerType() &&
                   fits(type_range(member->getType()), type_range(value->getType())) &&
                   same_stable_object(member, value->IgnoreParenImpCasts());
        }
        return false;
    }

    bool bounded_step(const UnaryOperator& step) {
        if (!step.isIncrementDecrementOp()) return false;
        const Int one(Width, 1);
        const Int delta = step.isIncrementOp() ? one : -one;
        return guarded_member_decrement(step) ||
               bounded_update(step, variable(step.getSubExpr()), {delta, delta});
    }

    // A conservative, function-local range proof for negation and exact arithmetic.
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
                if (variable(member->getBase()) != target.first) return true;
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
            // A direct continue skips later statements in this loop body.
            // Guards inside nested loops are not predecessors of points outside
            // those loops. Break stays conservative because of switch targets.
            return statement && (isa<ReturnStmt>(statement) || isa<ContinueStmt>(statement));
        }

        void refine(const Expr* condition,
                    bool taken,
                    Key target,
                    Range* range,
                    const Stmt* point,
                    unsigned depth) {
            if (!condition || depth > 64 || !take_analysis_budget(&budget)) return;
            unsigned next_depth;
            if (SAFECPP_ADD_OVERFLOW(depth, 1u, &next_depth)) return;
            condition = condition->IgnoreParenImpCasts();
            if (const auto* unary = dyn_cast<UnaryOperator>(condition);
                unary && unary->getOpcode() == UO_LNot) {
                refine(unary->getSubExpr(), !taken, target, range, point, next_depth);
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
                    refine(lhs, taken, target, range, point, next_depth);
                    refine(rhs, taken, target, range, point, next_depth);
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
                rhs ? infer(rhs, point, next_depth) : Range{Int(Width, 0), Int(Width, 0)};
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
            unsigned next_depth;
            if (SAFECPP_ADD_OVERFLOW(depth, 1u, &next_depth)) return;
            context_conditions(point, [&](const Expr* condition, bool taken) {
                refine(condition, taken, target, range, point, next_depth);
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
            if (!condition || depth > 64 || !take_analysis_budget(&budget)) return;
            unsigned next_depth;
            if (SAFECPP_ADD_OVERFLOW(depth, 1u, &next_depth)) return;
            condition = condition->IgnoreParenImpCasts();
            if (const auto* unary = dyn_cast<UnaryOperator>(condition);
                unary && unary->getOpcode() == UO_LNot) {
                arithmetic_bound(unary->getSubExpr(), !taken, operation, a, b, result, next_depth);
                return;
            }
            const auto* comparison = dyn_cast<BinaryOperator>(condition);
            if (!comparison) return;
            auto code = comparison->getOpcode();
            if ((code == BO_LAnd && taken) || (code == BO_LOr && !taken)) {
                arithmetic_bound(comparison->getLHS(), taken, operation, a, b, result, next_depth);
                arithmetic_bound(comparison->getRHS(), taken, operation, a, b, result, next_depth);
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
            if (!arithmetic(code)) return false;
            const auto* lhs = operation.getLHS();
            const auto* rhs = operation.getRHS();
            if (!lhs->getType()->isIntegerType() || !rhs->getType()->isIntegerType()) return false;
            const auto lhs_range = infer(lhs, &operation), rhs_range = infer(rhs, &operation);
            if (lhs_range.min.sgt(lhs_range.max) || rhs_range.min.sgt(rhs_range.max)) return false;
            auto result = calculate(code, lhs_range, rhs_range);
            const auto limits = owner.type_range(operation.getType());
            if (code == BO_Mul) return fits(result, limits);

            const auto a = key(lhs), b = key(rhs);
            if (immutable(a) && immutable(b)) {
                const auto type_a = a.second ? a.second->getType() : a.first->getType();
                const auto type_b = b.second ? b.second->getType() : b.first->getType();
                if (fits(owner.type_range(type_a), limits) &&
                    fits(owner.type_range(type_b), limits)) {
                    if (code == BO_Sub && a == b) result = {Int(Width, 0), Int(Width, 0)};
                    context_conditions(&operation, [&](const Expr* condition, bool taken) {
                        arithmetic_bound(condition, taken, code, a, b, &result);
                        if (code == BO_Add) arithmetic_bound(condition, taken, code, b, a, &result);
                    });
                }
            }
            return result.min.sle(result.max) && fits(result, limits);
        }

        bool equals_constant(const Expr* expression, Key target, const Int& value, bool equal) {
            expression = expression->IgnoreParenImpCasts();
            if (const auto* negation = dyn_cast<UnaryOperator>(expression);
                negation && negation->getOpcode() == UO_LNot)
                return equals_constant(negation->getSubExpr(), target, value, !equal);
            const auto* comparison = dyn_cast<BinaryOperator>(expression);
            if (!comparison || comparison->getOpcode() != (equal ? BO_EQ : BO_NE)) return false;
            const Expr* lhs = comparison->getLHS();
            const Expr* rhs = comparison->getRHS();
            if (key(lhs) != target) std::swap(lhs, rhs);
            if (key(lhs) != target || !lhs->getType()->isIntegerType() ||
                !rhs->getType()->isIntegerType() ||
                !fits(owner.type_range(target.first->getType()), owner.type_range(lhs->getType())))
                return false;
            if (rhs->isValueDependent()) return false;
            const auto exact = rhs->getIntegerConstantExpr(owner.context);
            if (!exact) return false;
            const Int actual = exact->extend(Width);
            return actual == value;
        }

        void division_condition(const Expr* condition,
                                bool taken,
                                Key numerator,
                                Key denominator,
                                const Int& minimum,
                                bool* nonzero,
                                bool* no_exception,
                                unsigned depth = 0) {
            if (!condition || depth == 32) return;
            unsigned next_depth;
            if (SAFECPP_ADD_OVERFLOW(depth, 1u, &next_depth)) return;
            condition = condition->IgnoreParenImpCasts();
            if (const auto* negation = dyn_cast<UnaryOperator>(condition);
                negation && negation->getOpcode() == UO_LNot) {
                division_condition(negation->getSubExpr(),
                                   !taken,
                                   numerator,
                                   denominator,
                                   minimum,
                                   nonzero,
                                   no_exception,
                                   next_depth);
                return;
            }
            const Int zero(Width, 0), negative_one = Int::getAllOnes(Width);
            if ((taken && key(condition) == denominator && condition->getType()->isIntegerType() &&
                 fits(owner.type_range(denominator.first->getType()),
                      owner.type_range(condition->getType()))) ||
                equals_constant(condition, denominator, zero, !taken))
                *nonzero = true;
            // Excluding either member of the exceptional MIN/-1 pair is
            // enough, even when -1 is an interior hole in the divisor range.
            if (equals_constant(condition, denominator, negative_one, !taken) ||
                equals_constant(condition, numerator, minimum, !taken))
                *no_exception = true;
            const auto* logical = dyn_cast<BinaryOperator>(condition);
            if (!logical) return;
            const auto kind = logical->getOpcode();
            if ((kind == BO_LAnd && taken) || (kind == BO_LOr && !taken)) {
                division_condition(logical->getLHS(),
                                   taken,
                                   numerator,
                                   denominator,
                                   minimum,
                                   nonzero,
                                   no_exception,
                                   next_depth);
                division_condition(logical->getRHS(),
                                   taken,
                                   numerator,
                                   denominator,
                                   minimum,
                                   nonzero,
                                   no_exception,
                                   next_depth);
            } else if ((kind == BO_LAnd && !taken) || (kind == BO_LOr && taken)) {
                const bool equal = !taken;
                const auto pair = [&](const Expr* first, const Expr* second) {
                    return equals_constant(first, numerator, minimum, equal) &&
                           equals_constant(second, denominator, negative_one, equal);
                };
                if (pair(logical->getLHS(), logical->getRHS()) ||
                    pair(logical->getRHS(), logical->getLHS()))
                    *no_exception = true;
            }
        }

        bool division_safe(const BinaryOperator& operation) {
            const auto a = key(operation.getLHS()), b = key(operation.getRHS());
            // Only captured native values are handled here. Reference aliases,
            // members, escaped addresses and mutation remain diagnostic.
            if (!a.first || !b.first || a.second || b.second || !immutable(a) || !immutable(b))
                return false;
            const auto limits = owner.type_range(operation.getType());
            if (!fits(owner.type_range(a.first->getType()), limits) ||
                !fits(owner.type_range(b.first->getType()), limits))
                return false;
            const auto lhs = infer(operation.getLHS(), &operation);
            const auto rhs = infer(operation.getRHS(), &operation);
            const Int negative_one = Int::getAllOnes(Width);
            bool nonzero = rhs.min.isStrictlyPositive() || rhs.max.isNegative();
            bool no_exception = !operation.getType()->isSignedIntegerType() ||
                                lhs.min.sgt(limits.min) || rhs.min.sgt(negative_one) ||
                                rhs.max.slt(negative_one);
            context_conditions(&operation, [&](const Expr* condition, bool taken) {
                division_condition(condition, taken, a, b, limits.min, &nonzero, &no_exception);
            });
            return nonzero && no_exception;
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
            if (depth > 64 || owner.context.getIntWidth(expression->getType()) > 128 ||
                !take_analysis_budget(&budget))
                return limits;
            unsigned next_depth;
            if (SAFECPP_ADD_OVERFLOW(depth, 1u, &next_depth)) return limits;
            expression = expression->IgnoreParens();
            if (auto value = expression->getIntegerConstantExpr(owner.context)) {
                const Int exact = value->extend(Width);
                return {exact, exact};
            }
            if (const auto* cast = dyn_cast<CastExpr>(expression)) {
                if (!cast->getSubExpr()->getType()->isIntegerType()) return limits;
                auto source = infer(cast->getSubExpr(), point, next_depth);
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
                        result = infer(initial, initial, next_depth);
                        for (const auto* value : writes.values) {
                            const auto next = infer(value, value, next_depth);
                            if (next.min.slt(result.min)) result.min = next.min;
                            if (next.max.sgt(result.max)) result.max = next.max;
                        }
                        if (!fits(result, limits)) result = limits;
                    }
                }
                if (immutable(target)) context_bounds(target, &result, point, next_depth);
                active.erase(site);
                // Contradictory constraints represent an unreachable path;
                // keep the full type instead of allowing it to pollute unions.
                if (result.min.sgt(result.max)) result = limits;
                cache.emplace(site, result);
                return result;
            }
            if (const auto* unary = dyn_cast<UnaryOperator>(expression);
                unary && (unary->getOpcode() == UO_Minus || unary->getOpcode() == UO_Plus)) {
                const auto source = infer(unary->getSubExpr(), point, next_depth);
                const auto result = unary_result(*unary, source, true);
                return fits(result, limits) ? result : limits;
            }
            if (const auto* choice = dyn_cast<ConditionalOperator>(expression)) {
                const auto a = infer(choice->getTrueExpr(), choice->getTrueExpr(), next_depth);
                const auto b = infer(choice->getFalseExpr(), choice->getFalseExpr(), next_depth);
                return {a.min.slt(b.min) ? a.min : b.min, a.max.sgt(b.max) ? a.max : b.max};
            }
            if (const auto* binary = dyn_cast<BinaryOperator>(expression)) {
                if (!binary->getLHS()->getType()->isIntegerType() ||
                    !binary->getRHS()->getType()->isIntegerType())
                    return limits;
                const auto a = infer(binary->getLHS(), point, next_depth);
                const auto b = infer(binary->getRHS(), point, next_depth);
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
        if (!arithmetic(operation.getOpcode())) return false;
        const auto* function = enclosing_function(context, operation);
        if (!guarded_function(function, true)) return false;
        GuardedRanges ranges{*this, function};
        return ranges.binary_safe(operation);
    }

    bool bounded_division(const BinaryOperator& operation) {
        const auto* function = enclosing_function(context, operation);
        if (!guarded_function(function, true)) return false;
        GuardedRanges ranges{*this, function};
        return ranges.division_safe(operation);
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
    IntegerArithmeticVisitor(ASTContext& context, bool require_checked_operands)
        : context(context), require_checked_operands(require_checked_operands) {}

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
        // Distinguish a proven native expression from an API that preserves
        // the proof. Apply this extra policy only to the requested operators.
        const auto& sm = context.getSourceManager();
        if (require_checked_operands &&
            (op->isShiftOp() || op->isShiftAssignOp() || kind == BO_Div || kind == BO_Rem ||
             kind == BO_DivAssign || kind == BO_RemAssign) &&
            !sm.isInSystemHeader(sm.getSpellingLoc(op->getOperatorLoc())) &&
            !sm.getFilename(sm.getSpellingLoc(op->getOperatorLoc()))
                 .ends_with("safecpp/checked_arithmetic_c.h") &&
            !op->isIntegerConstantExpr(context)) {
            auto& diagnostics = context.getDiagnostics();
            const auto id = diagnostics.getCustomDiagID(
                DiagnosticsEngine::Warning, "use a checked operation for shifts and divisors");
            diagnostics.Report(op->getOperatorLoc(), id);
        }
        const auto a = expr_range(op->getLHS(), lhs_type);
        const auto b = expr_range(op->getRHS(), rhs_type);
        const auto limits = type_range(arithmetic_type);
        if (kind == BO_Div || kind == BO_Rem || kind == BO_DivAssign || kind == BO_RemAssign) {
            const Int negative_one = Int::getAllOnes(Width);
            if ((b.min.isNonPositive() && !b.max.isNegative()) ||
                (arithmetic_type->isSignedIntegerType() && a.min == limits.min &&
                 b.min.sle(negative_one) && b.max.sge(negative_one)) ||
                (compound && !fits(limits, type_range(op->getType())))) {
                if (compound || !bounded_division(*op)) report(op->getOperatorLoc());
            }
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
                // In C and pre-C++20, a negative left operand is undefined
                // even if multiplying by the power of two would fit.
                if ((!context.getLangOpts().CPlusPlus20 && a.min.isNegative()) ||
                    !fits(result, limits) || !fits(result, type_range(op->getType())))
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
        const auto* operand = cast->getSubExpr()->IgnoreParenLValueCasts();
        if (!operand->getType()->isIntegerType() || !cast->getType()->isIntegerType()) return true;
        const auto destination = type_range(cast->getType());
        if (fits(type_range(operand->getType()), destination)) return true;
        const auto* unary = dyn_cast<UnaryOperator>(operand);
        unsigned budget = 1024;
        if (!arithmetic_result(operand, budget)) return true;
        // AVX-512 intrinsics and RLIM_INFINITY spell all-ones masks as
        // (unsigned_type)-1. Keep checking arguments supplied by the caller.
        if (unary && unary->getOpcode() == UO_Minus && cast->getType()->isUnsignedIntegerType()) {
            const auto& sm = context.getSourceManager();
            const auto* literal = dyn_cast<IntegerLiteral>(unary->getSubExpr()->IgnoreParens());
            if (literal && literal->getValue().isOne() &&
                sm.isInSystemHeader(sm.getSpellingLoc(unary->getOperatorLoc())) &&
                sm.isInSystemHeader(sm.getSpellingLoc(literal->getLocation()))) {
                // In C++ the integral conversion may sit inside a no-op cast.
                const auto* written = dyn_cast<ExplicitCastExpr>(cast);
                if (const auto* implicit = dyn_cast<ImplicitCastExpr>(cast);
                    implicit && implicit->isPartOfExplicitCast()) {
                    const auto parents = context.getParents(*implicit);
                    if (parents.size() == 1) written = parents[0].get<ExplicitCastExpr>();
                }
                if (written && sm.isInSystemHeader(sm.getSpellingLoc(written->getBeginLoc())))
                    return true;
            }
        }
        if (!fits(expr_range(operand, operand->getType()), destination)) {
            if (unary && !unary->isIncrementDecrementOp()) {
                const auto* function = enclosing_function(context, *unary);
                if (guarded_function(function)) {
                    GuardedRanges ranges{*this, function};
                    if (fits(ranges.infer(unary, unary), destination)) return true;
                }
            }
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
        const auto result = unary_result(*op, value, false);
        if (!fits(result, type_range(op->getType())) && !bounded_step(*op) &&
            !bounded_negation(*op))
            report(op->getOperatorLoc());
        return true;
    }
};

class IntegerArithmeticConsumer : public ASTConsumer {
    bool require_checked_operands;

public:
    explicit IntegerArithmeticConsumer(bool enabled) : require_checked_operands(enabled) {}

    void HandleTranslationUnit(ASTContext& context) override {
        IntegerArithmeticVisitor(context, require_checked_operands)
            .TraverseDecl(context.getTranslationUnitDecl());
    }
};

class IntegerArithmeticAction : public PluginASTAction {
    bool require_checked_operands = false;

    std::unique_ptr<ASTConsumer> CreateASTConsumer(CompilerInstance&, llvm::StringRef) override {
        return std::make_unique<IntegerArithmeticConsumer>(require_checked_operands);
    }

    bool ParseArgs(const CompilerInstance&, const std::vector<std::string>& args) override {
        require_checked_operands = llvm::is_contained(args, "require-checked-operands");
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
        // Lvalue counter mutations return their operand or its old value.
        // Const/by-value operations and separate status/result types retain
        // the ordinary [[nodiscard]] requirement.
        if (decl->getOverloadedOperator() == OO_PlusPlus ||
            decl->getOverloadedOperator() == OO_MinusMinus) {
            QualType parameter;
            if (const auto* method = dyn_cast<CXXMethodDecl>(decl)) {
                if (method->isImplicitObjectMemberFunction())
                    parameter = method->getFunctionObjectParameterReferenceType();
                else if (method->isExplicitObjectMemberFunction())
                    parameter = method->getParamDecl(0)->getType();
            } else if (decl->getNumParams() != 0) {
                parameter = decl->getParamDecl(0)->getType();
            }
            const auto* reference =
                parameter.isNull() ? nullptr : parameter->getAs<LValueReferenceType>();
            if (reference && !reference->getPointeeType().isConstQualified() &&
                context.hasSameType(result.getNonReferenceType().getUnqualifiedType(),
                                    reference->getPointeeType().getUnqualifiedType()))
                return true;
        }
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
               (spec->getSpecializedTemplate()->getQualifiedNameAsString() == "rut::range_int" ||
                spec->getSpecializedTemplate()->getQualifiedNameAsString() == "safecpp::range_int");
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
    return spec &&
           (spec->getSpecializedTemplate()->getQualifiedNameAsString() == "rut::range_int" ||
            spec->getSpecializedTemplate()->getQualifiedNameAsString() == "safecpp::range_int");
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
        if (spec &&
            (spec->getSpecializedTemplate()->getQualifiedNameAsString() == "rut::range_int" ||
             spec->getSpecializedTemplate()->getQualifiedNameAsString() == "safecpp::range_int"))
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
                (range->getSpecializedTemplate()->getQualifiedNameAsString() == "rut::range_int" ||
                 range->getSpecializedTemplate()->getQualifiedNameAsString() ==
                     "safecpp::range_int"))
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
    bool report_integer_static_cast = false;

public:
    explicit ExplicitCastStyleVisitor(ASTContext& context, bool report_integer_static_cast = false)
        : context(context), report_integer_static_cast(report_integer_static_cast) {}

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
        else if (isa<CXXStaticCastExpr>(cast)) {
            const QualType target_type = cast->getType().getCanonicalType();
            const bool integer_target = !cast->isTypeDependent() && target_type->isIntegerType() &&
                                        !target_type->isBooleanType() &&
                                        !target_type->isEnumeralType();
            message = (report_integer_static_cast && integer_target)
                          ? "integer static_cast is prohibited"
                          : "static_cast is prohibited";
        } else if (isa<CStyleCastExpr>(cast))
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
    bool report_integer_static_cast = false;

public:
    explicit ExplicitCastStyleConsumer(bool report_integer_static_cast = false)
        : report_integer_static_cast(report_integer_static_cast) {}

    void HandleTranslationUnit(ASTContext& context) override {
        ExplicitCastStyleVisitor(context, report_integer_static_cast)
            .TraverseDecl(context.getTranslationUnitDecl());
    }
};

class ExplicitCastStyleAction : public PluginASTAction {
    bool report_integer_static_cast = false;

    std::unique_ptr<ASTConsumer> CreateASTConsumer(CompilerInstance&, llvm::StringRef) override {
        return std::make_unique<ExplicitCastStyleConsumer>(report_integer_static_cast);
    }

    bool ParseArgs(const CompilerInstance&, const std::vector<std::string>& args) override {
        for (const auto& arg : args) {
            if (arg == "integer-static-cast") report_integer_static_cast = true;
        }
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

template <typename T>
static T type_loc_as(TypeLoc tl) {
    return tl.isNull() ? T{} : tl.getAs<T>();
}

static TypeLoc unwrap_sugar_type_loc(TypeLoc tl,
                                     llvm::SmallVectorImpl<SourceLocation>* macros = nullptr,
                                     NestedNameSpecifierLoc* qualifier = nullptr) {
    while (!tl.isNull()) {
        if (macros && tl.getBeginLoc().isMacroID()) macros->push_back(tl.getBeginLoc());
        if (const auto q = tl.getAs<QualifiedTypeLoc>()) {
            tl = q.getUnqualifiedLoc();
        } else if (const auto mq = tl.getAs<MacroQualifiedTypeLoc>()) {
            if (macros && mq.getExpansionLoc().isMacroID()) macros->push_back(mq.getExpansionLoc());
            tl = mq.getInnerLoc();
        } else if (const auto p = tl.getAs<ParenTypeLoc>()) {
            tl = p.getInnerLoc();
        } else if (const auto a = tl.getAs<AttributedTypeLoc>()) {
            tl = a.getModifiedLoc();
        } else if (const auto d = tl.getAs<DecayedTypeLoc>()) {
            tl = d.getOriginalLoc();
#if LLVM_VERSION_MAJOR < 22
        } else if (const auto e = tl.getAs<ElaboratedTypeLoc>()) {
            if (qualifier && !*qualifier) *qualifier = e.getQualifierLoc();
            tl = e.getNamedTypeLoc();
#endif
        } else {
            break;
        }
    }
#if LLVM_VERSION_MAJOR >= 22
    if (qualifier && !*qualifier && !tl.isNull()) {
        if (const auto td = tl.getAs<TypedefTypeLoc>()) {
            *qualifier = td.getQualifierLoc();
        } else if (const auto tst = tl.getAs<TemplateSpecializationTypeLoc>()) {
            *qualifier = tst.getQualifierLoc();
        }
    }
#endif
    return tl;
}

static void collect_type_loc_macros(TypeLoc tl, llvm::SmallVectorImpl<SourceLocation>& macros) {
    while (!tl.isNull()) {
        tl = unwrap_sugar_type_loc(tl, &macros);
        if (tl.isNull()) break;
        if (tl.getBeginLoc().isMacroID()) macros.push_back(tl.getBeginLoc());
        if (const auto ptr = tl.getAs<PointerTypeLoc>()) {
            if (ptr.getStarLoc().isMacroID()) macros.push_back(ptr.getStarLoc());
            tl = ptr.getPointeeLoc();
        } else if (const auto arr = tl.getAs<ArrayTypeLoc>()) {
            tl = arr.getElementLoc();
        } else if (const auto atom = tl.getAs<AtomicTypeLoc>()) {
            tl = atom.getValueLoc();
        } else if (const auto tst = tl.getAs<TemplateSpecializationTypeLoc>()) {
            if (tst.getTemplateNameLoc().isMacroID()) macros.push_back(tst.getTemplateNameLoc());
            if (tst.getTypePtr()->isTypeAlias()) {
                for (unsigned i = 0; i < tst.getNumArgs(); ++i) {
                    const auto arg = tst.getArgLoc(i);
                    if (arg.getArgument().getKind() == TemplateArgument::Type &&
                        arg.getTypeSourceInfo()) {
                        collect_type_loc_macros(arg.getTypeSourceInfo()->getTypeLoc(), macros);
                    }
                }
            }
            break;
        } else {
            break;
        }
    }
}

struct MemberTemplate {
    const ClassTemplateSpecializationDecl* owner;
    TemplateSpecializationTypeLoc qualifier;
    const TemplateSpecializationType* written_tst = nullptr;

    static TypeLoc strip_pointer_loc(TypeLoc tl) {
        tl = unwrap_sugar_type_loc(tl);
        if (const auto ptr = type_loc_as<PointerTypeLoc>(tl)) return ptr.getPointeeLoc();
        return {};
    }

    QualType written_type(const SubstTemplateTypeParmType& parameter,
                          TypeLoc* written_loc = nullptr,
                          llvm::SmallVectorImpl<const TypedefNameDecl*>* aliases = nullptr,
                          llvm::SmallVectorImpl<SourceLocation>* macro_locs = nullptr) const {
        if (!owner || (!qualifier && !written_tst)) return {};
        ASTContext& ctx = owner->getASTContext();
        const auto written_arg = [&](unsigned i, TypeLoc* out_loc) -> QualType {
            QualType arg_type;
            if (written_tst) {
                const auto args = written_tst->template_arguments();
                if (i < args.size() && args[i].getKind() == TemplateArgument::Type)
                    arg_type = args[i].getAsType();
            }
            if (qualifier && i < qualifier.getNumArgs()) {
                const auto arg_loc = qualifier.getArgLoc(i);
                const auto argument = arg_loc.getArgument();
                if (argument.getKind() == TemplateArgument::Type) {
                    if (arg_type.isNull()) arg_type = argument.getAsType();
                    if (arg_loc.getTypeSourceInfo()) {
                        const TypeLoc tl = arg_loc.getTypeSourceInfo()->getTypeLoc();
                        if (!argument.getAsType()->isDependentType()) {
                            if (out_loc) *out_loc = tl;
                        } else if (macro_locs) {
                            collect_type_loc_macros(tl, *macro_locs);
                        }
                    }
                }
            }
            return arg_type;
        };
        if (const auto* partial = owner->getSpecializedTemplateOrPartial()
                                      .dyn_cast<ClassTemplatePartialSpecializationDecl*>()) {
            // Recover an unambiguous direct parameter with plain pointer
            // layers. Qualifier deduction and nested types need a different
            // provenance mapping, so leave those patterns unaudited.
            QualType result;
            TypeLoc result_loc;
            const auto& patterns = partial->getTemplateArgs();
            for (unsigned i = 0; i < patterns.size(); ++i) {
                const auto& pattern = patterns.get(i);
                if (pattern.getKind() != TemplateArgument::Type) continue;
                QualType type = pattern.getAsType();
                if (!type->isDependentType()) continue;
                if (!result.isNull()) return {};
                TypeLoc candidate_loc;
                QualType written = written_arg(i, &candidate_loc);
                if (written.isNull()) return {};
                while (const auto* pointer = dyn_cast<PointerType>(type.getTypePtr())) {
                    if (type.hasLocalQualifiers() || written.isConstQualified() ||
                        written.isVolatileQualified() || written.isRestrictQualified())
                        return {};
                    while (!isa<PointerType>(written.getLocalUnqualifiedType().getTypePtr())) {
                        const QualType unqual = written.getLocalUnqualifiedType();
                        if (aliases) {
                            if (const auto* tt = dyn_cast<TypedefType>(unqual.getTypePtr())) {
                                if (const auto* decl = tt->getDecl()) aliases->push_back(decl);
                            } else if (const auto* tst = dyn_cast<TemplateSpecializationType>(
                                           unqual.getTypePtr());
                                       tst && tst->isTypeAlias()) {
                                if (const auto* tatd = dyn_cast_or_null<TypeAliasTemplateDecl>(
                                        tst->getTemplateName().getAsTemplateDecl())) {
                                    if (const auto* td = tatd->getTemplatedDecl())
                                        aliases->push_back(td);
                                }
                            }
                        }
                        const QualType next = written.getSingleStepDesugaredType(ctx);
                        if (next == written) break;
                        written = next;
                    }
                    const auto* written_pointer =
                        dyn_cast<PointerType>(written.getLocalUnqualifiedType().getTypePtr());
                    if (!written_pointer) return {};
                    type = pointer->getPointeeType();
                    written = written_pointer->getPointeeType();
                    if (!candidate_loc.isNull()) candidate_loc = strip_pointer_loc(candidate_loc);
                }
                const auto* parm = dyn_cast<TemplateTypeParmType>(type.getTypePtr());
                const auto* replaced = parameter.getReplacedParameter();
                if (type.hasLocalQualifiers() || !parm || !replaced ||
                    replaced->isParameterPack() || parameter.getPackIndex() ||
                    parm->getIndex() != parameter.getIndex() ||
                    parm->getDepth() != replaced->getDepth())
                    return {};
                result = written;
                result_loc = candidate_loc;
            }
            if (written_loc) *written_loc = result_loc;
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
        TypeLoc candidate_loc;
        const QualType candidate = written_arg(index, &candidate_loc);
        if (!candidate.isNull()) {
            if (written_loc) *written_loc = candidate_loc;
            return candidate;
        }
        if (const auto* replaced = parameter.getReplacedParameter();
            replaced && replaced->hasDefaultArgument()) {
            const auto& arg_loc = replaced->getDefaultArgument();
            const auto& argument = arg_loc.getArgument();
            if (argument.getKind() == TemplateArgument::Type) {
                if (written_loc && arg_loc.getTypeSourceInfo())
                    *written_loc = arg_loc.getTypeSourceInfo()->getTypeLoc();
                return argument.getAsType();
            }
        }
        return {};
    }
};

static QualType atomic_value_type(QualType type) {
    // The standard library may implement integral atomics with explicit specializations.
    // Prefer written arguments so an ABI or protocol alias survives that implementation.
    if (const auto* written = dyn_cast<TemplateSpecializationType>(type.getTypePtr());
        written && !written->isTypeAlias() && !written->template_arguments().empty() &&
        written->template_arguments().front().getKind() == TemplateArgument::Type) {
        const auto* declaration = written->getTemplateName().getAsTemplateDecl();
        if (declaration && declaration->getIdentifier() && declaration->getName() == "atomic" &&
            declaration->isInStdNamespace())
            return written->template_arguments().front().getAsType();
    }
    if (const auto* record = dyn_cast<RecordType>(type.getTypePtr())) {
        const auto* specialization = dyn_cast<ClassTemplateSpecializationDecl>(record->getDecl());
        if (specialization && specialization->getName() == "atomic" &&
            specialization->isInStdNamespace() && specialization->getTemplateArgs().size() > 0 &&
            specialization->getTemplateArgs().get(0).getKind() == TemplateArgument::Type)
            return specialization->getTemplateArgs().get(0).getAsType();
    }
    return {};
}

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
        if (!suffix.consume_front("RUT_32BIT:") && !suffix.consume_front("SAFECPP_32BIT:"))
            return false;
        suffix = suffix.ltrim();
        const auto separator = suffix.find_first_of(" \t");
        const auto category = suffix.take_front(separator);
        return (category == "ABI" || category == "PROTOCOL") &&
               !suffix.drop_front(category.size()).trim().empty();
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

#if LLVM_VERSION_MAJOR >= 23
    // Clang 23 added ExplicitInstantiationDecl, whose TypeAsWritten holds
    // unattached ParmVarDecls without a FunctionDecl context; the template
    // definition itself is already audited.
    bool TraverseExplicitInstantiationDecl(ExplicitInstantiationDecl*) { return true; }
#endif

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

// Count each warning after visitor deduplication but before Clang decides
// whether and how to print it. Hard errors already fail the compilation.
class UafWarnings {
    int64_t count = 0;

public:
    void report(ASTContext& context,
                SourceLocation loc,
                const char* message,
                CharSourceRange range) {
        ++count;
        auto& diagnostics = context.getDiagnostics();
        const auto id = diagnostics.getCustomDiagID(DiagnosticsEngine::Warning, "%0");
        diagnostics.Report(loc, id) << message << range;
    }

    int64_t size() const { return count; }
};

class UafPointerGateVisitor : public RecursiveASTVisitor<UafPointerGateVisitor> {
    ASTContext& context;
    std::string checkout;
    llvm::DenseSet<std::pair<unsigned, unsigned>> reported;
    llvm::DenseSet<unsigned> reported_origins;
    llvm::DenseSet<std::pair<unsigned, unsigned>> reported_macro_lines;
    using Aliases = llvm::SmallVector<const TypedefNameDecl*, 4>;
    using MacroLocs = llvm::SmallVector<SourceLocation, 4>;
    using OriginDecls = llvm::SmallVector<std::pair<SourceLocation, SourceRange>, 2>;

    struct OriginInfo {
        Aliases aliases;
        MacroLocs macro_locs;
        OriginDecls decls;
    };

    struct MemberTemplateNode {
        MemberTemplate frame;
        int parent = -1;
    };
    using TemplateFrames = llvm::SmallVector<MemberTemplateNode, 8>;

    static bool is_tcb_record_name(llvm::StringRef name) {
        return name == "rut::SliceLease" || name == "rut::SliceSlot" || name == "rut::SlicePool" ||
               name == "rut::EpochLease" || name == "rut::PinnedConfigSlot" ||
               name == "rut::QuiescentProof" || name == "rut::FlightLedger" ||
               name == "rut::SlabPool" || name == "rut::SlabLease" || name == "rut::PoolHandle" ||
               name == "rut::MappedArray" || name == "rut::Arena" || name == "rut::BasicBuffer" ||
               name == "rut::BasicView" || name == "rut::BufferedSendVector" ||
               name == "rut::TimerWheel" || name == "rut::TimerNode" || name == "rut::IoEvent" ||
               name == "rut::ScopedH2Dispatch" || name == "rut::ResponseBodyChain";
    }

    static bool is_pooled_object_name(llvm::StringRef name) {
        return name == "rut::Connection" || name == "rut::ConnectionBase" ||
               name == "rut::Http2Conn" || name == "rut::H1TlsUpstream" ||
               name == "rut::TimerNode" || name == "rut::WsDeflateCodec" ||
               name == "rut::WsH2Session" || name == "rut::GrpcExchange" ||
               name == "rut::CaptureSlice" || name == "rut::ResponseBodyChain::Node";
    }

    static bool is_rcu_config_name(llvm::StringRef name) {
        return name == "rut::RouteConfig" || name == "rut::RouteEntry" ||
               name == "rut::WsTextRewrite" || name == "rut::WsClosePolicy";
    }

    static bool record_in_tcb_or_local(const CXXRecordDecl* record) {
        for (const DeclContext* dc = record; dc != nullptr; dc = dc->getParent()) {
            const auto* cur = dyn_cast<CXXRecordDecl>(dc);
            if (!cur) continue;
            if (cur->isLocalClass() || cur->isLambda()) return true;
            if (is_tcb_record_name(cur->getQualifiedNameAsString())) return true;
        }
        return false;
    }

    bool path_has_prefix(llvm::StringRef path, llvm::StringRef sub) const {
        if (checkout.empty()) return false;
        if (!path.consume_front(checkout)) return false;
        if (!path.consume_front("/")) return false;
        return path.starts_with(sub);
    }

    bool location_has_prefix(SourceLocation loc,
                             llvm::StringRef prefix_a,
                             llvm::StringRef prefix_b) const {
        if (loc.isInvalid()) return false;
        const auto& source = context.getSourceManager();
        const auto file = source.getFileEntryRefForID(source.getFileID(loc));
        if (!file) return false;
        if (checkout.empty()) return !source.isInSystemHeader(loc);
        const llvm::StringRef name = file->getName();
        const llvm::StringRef real_path = file->getFileEntry().tryGetRealPathName();
        return path_has_prefix(name, prefix_a) || path_has_prefix(name, prefix_b) ||
               path_has_prefix(real_path, prefix_a) || path_has_prefix(real_path, prefix_b);
    }

    bool is_first_party_location(SourceLocation loc) const {
        return location_has_prefix(loc, "include/", "src/");
    }

    bool is_runtime_location(SourceLocation loc) const {
        return location_has_prefix(loc, "include/rut/runtime/", "src/runtime/");
    }

    bool is_first_party_definition(const ClassTemplateSpecializationDecl& owner) const {
        return is_first_party_location(
            context.getSourceManager().getExpansionLoc(owner.getLocation()));
    }

    struct QualifierTemplate {
        TemplateSpecializationTypeLoc tl;
        const TemplateSpecializationType* tst = nullptr;
    };

    QualifierTemplate qualifier_specialization(NestedNameSpecifierLoc qualifier,
                                               OriginInfo& origins) const {
        if (!qualifier) return {};
#if LLVM_VERSION_MAJOR >= 22
        TypeLoc type = qualifier.getAsTypeLoc();
#else
        TypeLoc type = qualifier.getTypeLoc();
#endif
        QualType qtype = type.isNull() ? QualType{} : type.getType();
        while (!qtype.isNull() && !qtype->isDependentType()) {
            type = unwrap_sugar_type_loc(type, &origins.macro_locs);
            qtype = qtype.getLocalUnqualifiedType();
            if (const auto* tst = dyn_cast<TemplateSpecializationType>(qtype.getTypePtr())) {
                const auto tstl = type_loc_as<TemplateSpecializationTypeLoc>(type);
                if (!tst->isTypeAlias()) return {tstl, tst};
                if (tstl) collect_type_loc_macros(tstl, origins.macro_locs);
                if (const auto* tatd = dyn_cast_or_null<TypeAliasTemplateDecl>(
                        tst->getTemplateName().getAsTemplateDecl())) {
                    if (const auto* td = tatd->getTemplatedDecl()) {
                        origins.aliases.push_back(td);
                        type = td->getTypeSourceInfo() ? td->getTypeSourceInfo()->getTypeLoc()
                                                       : TypeLoc{};
                    } else {
                        type = TypeLoc{};
                    }
                } else {
                    type = TypeLoc{};
                }
                qtype = tst->desugar();
                continue;
            }
            if (const auto* tt = dyn_cast<TypedefType>(qtype.getTypePtr())) {
                if (const auto* decl = tt->getDecl()) {
                    origins.aliases.push_back(decl);
                    type = decl->getTypeSourceInfo() ? decl->getTypeSourceInfo()->getTypeLoc()
                                                     : TypeLoc{};
                    qtype = tt->desugar();
                    continue;
                }
            }
            const QualType inner = qtype.getSingleStepDesugaredType(context);
            if (inner != qtype) {
                qtype = inner;
                continue;
            }
            break;
        }
        return {};
    }

    bool resolve_template_arg(const SubstTemplateTypeParmType& arg,
                              const TemplateFrames& frames,
                              int& member_idx,
                              QualType& type,
                              TypeLoc& type_loc,
                              OriginInfo& origins,
                              bool& substituted) const {
        int matched = -1;
        for (int idx = member_idx; idx >= 0; idx = frames[idx].parent) {
            if (arg.getAssociatedDecl() && frames[idx].frame.owner &&
                arg.getAssociatedDecl()->getCanonicalDecl() ==
                    frames[idx].frame.owner->getCanonicalDecl()) {
                matched = idx;
                break;
            }
        }
        if (matched < 0) return false;
        substituted = true;
        TypeLoc written_loc;
        const QualType written = frames[matched].frame.written_type(
            arg, &written_loc, &origins.aliases, &origins.macro_locs);
        if (written.isNull() || written->isDependentType() ||
            !context.hasSameType(written, arg.getReplacementType()))
            return false;
        type = written;
        type_loc = written_loc;
        member_idx = frames[matched].parent;
        return true;
    }

    bool advance_type_origin(QualType& type,
                             TypeLoc& type_loc,
                             NestedNameSpecifierLoc& qualifier_loc,
                             OriginInfo& origins,
                             TemplateFrames& frames,
                             int& member_idx,
                             bool& substituted,
                             bool allow_atomic_and_array) const {
        type = type.getLocalUnqualifiedType();
        type_loc = unwrap_sugar_type_loc(type_loc, &origins.macro_locs, &qualifier_loc);

        if (const auto* arg = dyn_cast<SubstTemplateTypeParmType>(type.getTypePtr())) {
            if (resolve_template_arg(
                    *arg, frames, member_idx, type, type_loc, origins, substituted)) {
                qualifier_loc = {};
                return true;
            }
        }

        if (const auto* tt = dyn_cast<TypedefType>(type.getTypePtr())) {
            if (const TypedefNameDecl* decl = tt->getDecl()) {
                origins.aliases.push_back(decl);
                const TypeLoc inner_tl =
                    decl->getTypeSourceInfo() ? decl->getTypeSourceInfo()->getTypeLoc() : TypeLoc{};
                if (const auto* spec_owner =
                        dyn_cast<ClassTemplateSpecializationDecl>(decl->getDeclContext())) {
                    const auto spec_q = qualifier_specialization(qualifier_loc, origins);
                    const auto* q_record = spec_q.tst ? spec_q.tst->getAsCXXRecordDecl() : nullptr;
                    if (q_record &&
                        q_record->getCanonicalDecl() == spec_owner->getCanonicalDecl()) {
                        frames.push_back({{spec_owner, spec_q.tl, spec_q.tst}, member_idx});
                        member_idx = static_cast<int>(frames.size()) - 1;
                    }
                }
                type = tt->desugar();
                type_loc = inner_tl;
                qualifier_loc = {};
                return true;
            }
        }

        if (const auto* tst = dyn_cast<TemplateSpecializationType>(type.getTypePtr());
            tst && tst->isTypeAlias()) {
            const TypedefNameDecl* td = nullptr;
            if (const auto* tatd = dyn_cast_or_null<TypeAliasTemplateDecl>(
                    tst->getTemplateName().getAsTemplateDecl())) {
                td = tatd->getTemplatedDecl();
                if (td) origins.aliases.push_back(td);
            }
            if (const auto tstl = type_loc_as<TemplateSpecializationTypeLoc>(type_loc))
                collect_type_loc_macros(tstl, origins.macro_locs);
            type = tst->desugar();
            type_loc =
                td && td->getTypeSourceInfo() ? td->getTypeSourceInfo()->getTypeLoc() : TypeLoc{};
            qualifier_loc = {};
            return true;
        }

        if (allow_atomic_and_array) {
            if (const QualType value = atomic_value_type(type); !value.isNull()) {
                type = value;
                if (const auto tstl = type_loc_as<TemplateSpecializationTypeLoc>(type_loc);
                    tstl && tstl.getNumArgs() > 0 && tstl.getArgLoc(0).getTypeSourceInfo()) {
                    type_loc = tstl.getArgLoc(0).getTypeSourceInfo()->getTypeLoc();
                } else {
                    type_loc = TypeLoc{};
                }
                qualifier_loc = {};
                return true;
            }
            if (const auto* array = dyn_cast<ArrayType>(type.getTypePtr())) {
                type = array->getElementType();
                const auto atl = type_loc_as<ArrayTypeLoc>(type_loc);
                type_loc = atl ? atl.getElementLoc() : TypeLoc{};
                qualifier_loc = {};
                return true;
            }
            if (const auto* atomic = dyn_cast<AtomicType>(type.getTypePtr())) {
                type = atomic->getValueType();
                const auto atom = type_loc_as<AtomicTypeLoc>(type_loc);
                type_loc = atom ? atom.getValueLoc() : TypeLoc{};
                qualifier_loc = {};
                return true;
            }
        }

        if (const auto* dt = dyn_cast<DecltypeType>(type.getTypePtr())) {
            if (const Expr* expr = dt->getUnderlyingExpr()) {
                expr = expr->IgnoreParenImpCasts();
                if (const auto* call = dyn_cast<CallExpr>(expr)) {
                    if (const auto* fn = dyn_cast_or_null<FunctionDecl>(call->getCalleeDecl()))
                        origins.decls.push_back({fn->getLocation(), fn->getSourceRange()});
                }
            }
        }

        const auto inner = type.getSingleStepDesugaredType(context);
        if (inner != type) {
            type = inner;
            return true;
        }
        return false;
    }

    // The v1 C ABI carries a caller-owned byte range for one synchronous call.
    // Audit storage of the whole descriptor, including by value. Only its exact
    // ABI member is allowed to hold the address, never the surrounding header.
    static constexpr const char* kStoredCryptoSpan =
        "persistent runtime storage retains rut_crypto_span_v1; keep borrowed spans local to the "
        "call";

    static bool is_crypto_span(const CXXRecordDecl* record) {
        return record && record->getIdentifier() && record->getName() == "rut_crypto_span_v1" &&
               record->getDeclContext()->getRedeclContext()->isTranslationUnit();
    }

    // Narrow TCB for reviewed safecpp view primitives whose private pointer is
    // bound to an explicit extent, input_version, or redaction contract.
    bool is_safecpp_reviewed_view_field(const DeclaratorDecl& member,
                                        const CXXRecordDecl& owner) const {
        if (!isa<FieldDecl>(member) || !member.getIdentifier()) return false;
        const auto& source = context.getSourceManager();
        const auto loc = source.getExpansionLoc(member.getLocation());
        const auto file = source.getFileEntryRefForID(source.getFileID(loc));
        if (!file) return false;
        const llvm::StringRef path = file->getFileEntry().tryGetRealPathName();
        const std::string qname = owner.getQualifiedNameAsString();
        const llvm::StringRef fname = member.getName();
        if (path.ends_with("/safecpp/validated_view.h") && member.getAccess() == AS_private &&
            fname == "data_" &&
            (qname == "safecpp::raw_view" || qname == "safecpp::parsed_view" ||
             qname == "safecpp::normalized_view" || qname == "safecpp::authorized_view"))
            return true;
        if (path.ends_with("/safecpp/sensitive_context.h") &&
            ((member.getAccess() == AS_private && fname == "data_" &&
              qname == "safecpp::sensitive_value") ||
             (fname == "text" && qname == "safecpp::redacted_log_view")))
            return true;
        return false;
    }

    // The cursor advances this private pointer together with its remaining extent.
    // Do not exempt the rest of the record or similarly named application types.
    bool is_byte_cursor_address(const DeclaratorDecl& member, const CXXRecordDecl& owner) const {
        if (!isa<FieldDecl>(member) || member.getAccess() != AS_private ||
            !member.getIdentifier() || member.getName() != "next_" ||
            owner.getQualifiedNameAsString() != "safecpp::detail::byte_cursor")
            return false;
        const auto* ptr = member.getType()->getAs<PointerType>();
        if (!ptr || !ptr->getPointeeType()->isSpecificBuiltinType(BuiltinType::UChar)) return false;
        const auto& source = context.getSourceManager();
        const auto loc = source.getExpansionLoc(member.getLocation());
        const auto file = source.getFileEntryRefForID(source.getFileID(loc));
        return file && file->getFileEntry().tryGetRealPathName().ends_with("/safecpp/bounded_io.h");
    }

    bool is_crypto_span_data(const DeclaratorDecl& member, const CXXRecordDecl& owner) const {
        if (!isa<FieldDecl>(member) || !member.getIdentifier() || member.getName() != "data" ||
            !is_crypto_span(&owner) ||
            !context.hasSameType(member.getType(),
                                 context.getPointerType(context.UnsignedCharTy.withConst())))
            return false;
        const auto& source = context.getSourceManager();
        const auto loc = source.getExpansionLoc(member.getLocation());
        const auto file = source.getFileEntryRefForID(source.getFileID(loc));
        if (!file || checkout.empty()) return false;
        const auto header = checkout + "/include/rut/runtime/crypto_c.h";
        return file->getName() == header || file->getFileEntry().tryGetRealPathName() == header;
    }

    const char* classify_forbidden_pointer(QualType type,
                                           TypeLoc type_loc,
                                           OriginInfo& origins,
                                           TemplateFrames& frames,
                                           int member_idx,
                                           bool& substituted) const {
        bool seen_pointer = false;
        NestedNameSpecifierLoc qualifier_loc;
        while (!type.isNull() && !type->isDependentType()) {
            if (advance_type_origin(type,
                                    type_loc,
                                    qualifier_loc,
                                    origins,
                                    frames,
                                    member_idx,
                                    substituted,
                                    !seen_pointer))
                continue;

            if (const auto* pointer = dyn_cast<PointerType>(type.getTypePtr())) {
                const QualType pointee = pointer->getPointeeType();
                if (pointee.getCanonicalType()->isFunctionType()) return nullptr;
                seen_pointer = true;
                if (const auto ptl = type_loc_as<PointerTypeLoc>(type_loc)) {
                    if (ptl.getStarLoc().isMacroID())
                        origins.macro_locs.push_back(ptl.getStarLoc());
                    type_loc = ptl.getPointeeLoc();
                } else {
                    type_loc = TypeLoc{};
                }
                qualifier_loc = {};
                type = pointee;
                continue;
            }

            if (const auto* reference = dyn_cast<ReferenceType>(type.getTypePtr())) {
                const QualType pointee = reference->getPointeeType();
                if (pointee.getCanonicalType()->isFunctionType()) return nullptr;
                seen_pointer = true;
                if (const auto rtl = type_loc_as<ReferenceTypeLoc>(type_loc)) {
                    if (rtl.getSigilLoc().isMacroID())
                        origins.macro_locs.push_back(rtl.getSigilLoc());
                    type_loc = rtl.getPointeeLoc();
                } else {
                    type_loc = TypeLoc{};
                }
                qualifier_loc = {};
                type = pointee;
                continue;
            }

            if (is_crypto_span(type->getAsCXXRecordDecl())) return kStoredCryptoSpan;
            if (!seen_pointer) return nullptr;

            collect_type_loc_macros(type_loc, origins.macro_locs);
            const QualType pointee = type.getCanonicalType().getUnqualifiedType();
            if (pointee->isVoidType()) {
                return "persistent runtime field stores raw void* pointer; "
                       "use typed handle or ownership slot";
            }
            if (pointee->isSpecificBuiltinType(BuiltinType::UChar)) {
                return "persistent runtime field stores raw byte-slice pointer; "
                       "use SliceSlot, SliceLease, or BufSpan";
            }
            if (const auto* target = pointee->getAsCXXRecordDecl()) {
                const std::string qname = target->getQualifiedNameAsString();
                if (is_pooled_object_name(qname)) {
                    return "persistent runtime field stores raw pooled-object pointer; "
                           "use ConnHandle or PoolHandle";
                }
                if (is_rcu_config_name(qname)) {
                    return "persistent runtime field stores raw RCU config pointer; "
                           "use PinnedConfigSlot or EpochLease";
                }
            }
            return nullptr;
        }
        return nullptr;
    }

    void report_origin(SourceLocation loc, CharSourceRange range) {
        if (!is_first_party_location(loc) || !reported_origins.insert(loc.getRawEncoding()).second)
            return;
        warnings.report(
            context, loc, "type source introduces a raw UAF-prone pointer field", range);
    }

    void report_macro_spelling(SourceLocation spelling) {
        if (!is_first_party_location(spelling)) return;
        const auto& source = context.getSourceManager();
        const auto key = std::make_pair(source.getFileID(spelling).getHashValue(),
                                        source.getSpellingLineNumber(spelling));
        if (!reported_macro_lines.insert(key).second) return;
        warnings.report(context,
                        spelling,
                        "type source introduces a raw UAF-prone pointer field",
                        CharSourceRange::getTokenRange(spelling));
    }

    void report_type_macro(SourceLocation loc) {
        const auto& source = context.getSourceManager();
        while (loc.isMacroID()) {
            report_macro_spelling(source.getSpellingLoc(loc));
            const auto caller = source.getImmediateExpansionRange(loc).getBegin();
            if (caller == loc) break;
            loc = caller;
        }
    }

    void report_origins(const OriginInfo& origins) {
        const auto& source = context.getSourceManager();
        for (const auto* alias : origins.aliases) {
            report_origin(source.getExpansionLoc(alias->getLocation()),
                          source.getExpansionRange(alias->getSourceRange()));
            if (alias->getLocation().isMacroID()) report_type_macro(alias->getLocation());
            if (const auto* info = alias->getTypeSourceInfo()) {
                MacroLocs alias_macros;
                collect_type_loc_macros(info->getTypeLoc(), alias_macros);
                for (const SourceLocation macro_loc : alias_macros) report_type_macro(macro_loc);
            }
        }
        for (const auto& [loc, range] : origins.decls) {
            report_origin(source.getExpansionLoc(loc), source.getExpansionRange(range));
            if (loc.isMacroID()) report_type_macro(loc);
        }
        for (const SourceLocation macro_loc : origins.macro_locs) {
            report_type_macro(macro_loc);
        }
    }

    void report_field(SourceLocation exp_loc,
                      SourceRange range,
                      SourceLocation field_loc,
                      const char* message,
                      const OriginInfo& origins) {
        const auto& source = context.getSourceManager();
        if (reported.insert({exp_loc.getRawEncoding(), field_loc.getRawEncoding()}).second) {
            warnings.report(context, exp_loc, message, source.getExpansionRange(range));
        }
        report_origins(origins);
    }

    void audit_instantiated_fields(const ClassTemplateSpecializationDecl& spec,
                                   TemplateSpecializationTypeLoc tstl,
                                   const TemplateSpecializationType* written_tst,
                                   const OriginInfo& outer_origins,
                                   TemplateFrames& frames,
                                   int parent_idx,
                                   SourceLocation report_loc,
                                   SourceRange report_range,
                                   unsigned depth) {
        if (depth > 16 || record_in_tcb_or_local(&spec) || !is_first_party_definition(spec)) return;
        const auto& source = context.getSourceManager();
        frames.push_back({{&spec, tstl, written_tst}, parent_idx});
        const int mt_idx = static_cast<int>(frames.size()) - 1;
        for (const auto* declaration : spec.decls()) {
            const auto* field = dyn_cast<FieldDecl>(declaration);
            const auto* storage = dyn_cast<VarDecl>(declaration);
            const DeclaratorDecl* member_field = field;
            if (storage && storage->isStaticDataMember()) member_field = storage;
            if (!member_field || member_field->isImplicit()) continue;

            OriginInfo origins = outer_origins;
            bool substituted = false;
            const TypeLoc inner_tl = member_field->getTypeSourceInfo()
                                         ? member_field->getTypeSourceInfo()->getTypeLoc()
                                         : TypeLoc{};
            const auto base_frames = frames.size();
            if (const char* message = classify_forbidden_pointer(
                    member_field->getType(), inner_tl, origins, frames, mt_idx, substituted)) {
                const auto member_loc = source.getExpansionLoc(member_field->getLocation());
                if (substituted || !is_runtime_location(member_loc)) {
                    report_field(report_loc,
                                 report_range,
                                 source.getSpellingLoc(member_field->getLocation()),
                                 message,
                                 origins);
                }
            } else {
                audit_member_templates(member_field->getType(),
                                       inner_tl,
                                       origins,
                                       frames,
                                       mt_idx,
                                       report_loc,
                                       report_range,
                                       depth + 1);
            }
            frames.truncate(base_frames);
        }
    }

    void audit_member_templates(QualType type,
                                TypeLoc tl,
                                OriginInfo origins,
                                TemplateFrames& frames,
                                int parent_idx,
                                SourceLocation report_loc,
                                SourceRange report_range,
                                unsigned depth = 0) {
        if (depth > 16) return;
        bool substituted_outer = parent_idx < 0;
        NestedNameSpecifierLoc qualifier_loc;
        while (!type.isNull() && !type->isDependentType()) {
            const QualType unqual = type.getLocalUnqualifiedType();
            if (const auto* tst = dyn_cast<TemplateSpecializationType>(unqual.getTypePtr());
                tst && !tst->isTypeAlias() && atomic_value_type(unqual).isNull()) {
                type = unqual;
                tl = unwrap_sugar_type_loc(tl, &origins.macro_locs, &qualifier_loc);
                break;
            }
            if (advance_type_origin(
                    type, tl, qualifier_loc, origins, frames, parent_idx, substituted_outer, true))
                continue;
            break;
        }
        if (!substituted_outer || type.isNull()) return;
        const auto* record = type->getAsCXXRecordDecl();
        const auto* spec = dyn_cast_or_null<ClassTemplateSpecializationDecl>(
            record ? record->getDefinition() : nullptr);
        if (!spec) return;
        const auto* written_tst = dyn_cast<TemplateSpecializationType>(type.getTypePtr());
        if (written_tst && written_tst->isTypeAlias()) written_tst = nullptr;
        const auto tstl = type_loc_as<TemplateSpecializationTypeLoc>(tl);
        const auto* tstl_decl =
            tstl ? tstl.getTypePtr()->getTemplateName().getAsTemplateDecl() : nullptr;
        const bool valid_tl = tstl && !tstl.getTypePtr()->isTypeAlias() &&
                              (tstl.getType()->getAsCXXRecordDecl() == spec ||
                               tstl_decl == spec->getSpecializedTemplate());
        if (!valid_tl && !written_tst) return;
        audit_instantiated_fields(*spec,
                                  valid_tl ? tstl : TemplateSpecializationTypeLoc{},
                                  written_tst,
                                  origins,
                                  frames,
                                  parent_idx,
                                  report_loc,
                                  report_range,
                                  depth);
    }

    void audit_member(const DeclaratorDecl& member, const CXXRecordDecl* owner) {
        if (!owner || member.isImplicit() || record_in_tcb_or_local(owner)) return;
        const auto& source = context.getSourceManager();
        const auto loc = source.getExpansionLoc(member.getLocation());
        if (!is_runtime_location(loc) || is_crypto_span_data(member, *owner) ||
            is_byte_cursor_address(member, *owner) ||
            is_safecpp_reviewed_view_field(member, *owner))
            return;
        OriginInfo origins;
        TemplateFrames frames;
        bool substituted = false;
        const TypeLoc member_tl =
            member.getTypeSourceInfo() ? member.getTypeSourceInfo()->getTypeLoc() : TypeLoc{};
        const SourceRange member_range(member.getBeginLoc(), member.getLocation());
        if (const char* message = classify_forbidden_pointer(
                member.getType(), member_tl, origins, frames, -1, substituted)) {
            report_field(
                loc, member_range, source.getSpellingLoc(member.getLocation()), message, origins);
            return;
        }
        frames.clear();
        audit_member_templates(
            member.getType(), member_tl, OriginInfo{}, frames, -1, loc, member_range);
    }

public:
    static constexpr llvm::StringLiteral gate_name = "pointer";
    UafWarnings warnings;

    UafPointerGateVisitor(ASTContext& context, std::string checkout)
        : context(context), checkout(std::move(checkout)) {}

    bool shouldVisitTemplateInstantiations() const { return true; }

    bool VisitCXXRecordDecl(const CXXRecordDecl* record) {
        if (!record || !record->isThisDeclarationADefinition() || record_in_tcb_or_local(record))
            return true;
        const auto& source = context.getSourceManager();
        if (!is_runtime_location(source.getExpansionLoc(record->getLocation()))) return true;
        for (const auto& base : record->bases()) {
            if (!base.getType()->isDependentType() &&
                is_crypto_span(base.getType()->getAsCXXRecordDecl())) {
                report_field(source.getExpansionLoc(base.getBeginLoc()),
                             base.getSourceRange(),
                             source.getSpellingLoc(base.getBeginLoc()),
                             kStoredCryptoSpan,
                             OriginInfo{});
                continue;
            }
            const TypeLoc base_tl =
                base.getTypeSourceInfo() ? base.getTypeSourceInfo()->getTypeLoc() : TypeLoc{};
            TemplateFrames frames;
            audit_member_templates(base.getType(),
                                   base_tl,
                                   OriginInfo{},
                                   frames,
                                   -1,
                                   source.getExpansionLoc(base.getBeginLoc()),
                                   base.getSourceRange());
        }
        return true;
    }

    bool VisitFieldDecl(const FieldDecl* field) {
        audit_member(*field, dyn_cast<CXXRecordDecl>(field->getParent()));
        return true;
    }

    void audit_global_var(const VarDecl& var) {
        if (var.isImplicit() || isa<ParmVarDecl>(var)) return;
        for (const DeclContext* dc = var.getDeclContext(); dc != nullptr; dc = dc->getParent()) {
            if (const auto* cur = dyn_cast<CXXRecordDecl>(dc)) {
                if (is_tcb_record_name(cur->getQualifiedNameAsString())) return;
            }
        }
        const auto& source = context.getSourceManager();
        const auto loc = source.getExpansionLoc(var.getLocation());
        if (!is_runtime_location(loc)) return;
        OriginInfo origins;
        TemplateFrames frames;
        bool substituted = false;
        const TypeLoc var_tl =
            var.getTypeSourceInfo() ? var.getTypeSourceInfo()->getTypeLoc() : TypeLoc{};
        const SourceRange var_range(var.getBeginLoc(), var.getLocation());
        if (const char* message = classify_forbidden_pointer(
                var.getType(), var_tl, origins, frames, -1, substituted)) {
            report_field(
                loc, var_range, source.getSpellingLoc(var.getLocation()), message, origins);
            return;
        }
        frames.clear();
        audit_member_templates(var.getType(), var_tl, OriginInfo{}, frames, -1, loc, var_range);
    }

    bool VisitVarDecl(const VarDecl* declaration) {
        if (declaration->isStaticDataMember())
            audit_member(*declaration, dyn_cast<CXXRecordDecl>(declaration->getDeclContext()));
        else if (declaration->hasGlobalStorage())
            audit_global_var(*declaration);
        return true;
    }
};

class UafAllocatorGateVisitor : public RecursiveASTVisitor<UafAllocatorGateVisitor> {
    ASTContext& context;
    std::string checkout;
    unsigned tcb_depth = 0;
    llvm::DenseSet<std::pair<unsigned, unsigned>> reported;

    static bool is_allocator_tcb_record(llvm::StringRef name) {
        return name == "rut::SlicePool" || name == "rut::SliceLease" || name == "rut::SliceSlot" ||
               name == "rut::SlabPool" || name == "rut::SlabLease" || name == "rut::SlabSlot" ||
               name == "rut::PoolHandle";
    }

    static bool decl_in_allocator_tcb(const Decl* decl) {
        for (const DeclContext* dc = decl ? decl->getDeclContext() : nullptr; dc != nullptr;
             dc = dc->getParent()) {
            const auto* record = dyn_cast<CXXRecordDecl>(dc);
            if (!record) continue;
            if (is_allocator_tcb_record(record->getQualifiedNameAsString())) return true;
        }
        return false;
    }

    bool path_has_prefix(llvm::StringRef path, llvm::StringRef sub) const {
        if (checkout.empty()) return false;
        if (!path.consume_front(checkout)) return false;
        if (!path.consume_front("/")) return false;
        return path.starts_with(sub);
    }

    bool is_runtime_location(SourceLocation loc) const {
        if (loc.isInvalid()) return false;
        const auto& source = context.getSourceManager();
        const auto file = source.getFileEntryRefForID(source.getFileID(loc));
        if (!file) return false;
        if (checkout.empty()) return !source.isInSystemHeader(loc);
        const llvm::StringRef name = file->getName();
        const llvm::StringRef real_path = file->getFileEntry().tryGetRealPathName();
        return path_has_prefix(name, "include/rut/runtime/") ||
               path_has_prefix(name, "src/runtime/") ||
               path_has_prefix(real_path, "include/rut/runtime/") ||
               path_has_prefix(real_path, "src/runtime/");
    }

    static const char* classify_forbidden_method(const CXXMethodDecl* method, unsigned& kind_id) {
        if (!method || !method->getIdentifier()) return nullptr;
        const auto* parent = method->getParent();
        if (!parent) return nullptr;
        const std::string owner = parent->getQualifiedNameAsString();
        const llvm::StringRef name = method->getName();
        if (owner == "rut::SlicePool") {
            if (name == "alloc" || name == "free" || name == "alloc_bulk" || name == "free_bulk" ||
                name == "alloc_bulk_for_overwrite" || name == "free_bulk_after_overwrite") {
                kind_id = 1;
                return "runtime calls raw SlicePool allocator/deallocator; "
                       "use SliceLease or SliceSlot";
            }
            return nullptr;
        }
        if (owner == "rut::SlabPool") {
            if (name == "alloc" || name == "alloc_with_id" || name == "free" ||
                name == "free_slot") {
                kind_id = 2;
                return "runtime calls raw SlabPool allocator/deallocator; "
                       "use SlabLease or SlabSlot";
            }
            return nullptr;
        }
        if ((owner == "rut::SliceLease" && (name == "adopt_raw" || name == "release_ownership" ||
                                            name == "release_ownership_as")) ||
            (owner == "rut::SliceSlot" && name == "from_raw") ||
            (owner == "rut::SlabLease" && name == "release_ownership")) {
            kind_id = 3;
            return "runtime calls raw linear-lease escape hatch; "
                   "keep ownership in SliceLease, SliceSlot, or SlabLease";
        }
        return nullptr;
    }

    void check_method_use(const CXXMethodDecl* method, SourceLocation loc, SourceRange range) {
        if (tcb_depth > 0 || !method) return;
        unsigned kind_id = 0;
        const char* message = classify_forbidden_method(method, kind_id);
        if (!message) return;
        const auto& source = context.getSourceManager();
        const SourceLocation exp_loc = source.getExpansionLoc(loc);
        if (!is_runtime_location(exp_loc)) return;
        if (!reported.insert({exp_loc.getRawEncoding(), kind_id}).second) return;
        warnings.report(context, exp_loc, message, source.getExpansionRange(range));
    }

public:
    static constexpr llvm::StringLiteral gate_name = "allocator";
    UafWarnings warnings;

    UafAllocatorGateVisitor(ASTContext& context, std::string checkout)
        : context(context), checkout(std::move(checkout)) {}

    bool shouldVisitTemplateInstantiations() const { return true; }

    bool TraverseCXXRecordDecl(CXXRecordDecl* record) {
        const bool tcb = record && is_allocator_tcb_record(record->getQualifiedNameAsString());
        if (tcb) ++tcb_depth;
        const bool ok = RecursiveASTVisitor::TraverseCXXRecordDecl(record);
        if (tcb) --tcb_depth;
        return ok;
    }

    bool TraverseCXXMethodDecl(CXXMethodDecl* method) {
        const bool tcb = decl_in_allocator_tcb(method);
        if (tcb) ++tcb_depth;
        const bool ok = RecursiveASTVisitor::TraverseCXXMethodDecl(method);
        if (tcb) --tcb_depth;
        return ok;
    }

    bool TraverseCXXConstructorDecl(CXXConstructorDecl* ctor) {
        const bool tcb = decl_in_allocator_tcb(ctor);
        if (tcb) ++tcb_depth;
        const bool ok = RecursiveASTVisitor::TraverseCXXConstructorDecl(ctor);
        if (tcb) --tcb_depth;
        return ok;
    }

    bool TraverseCXXDestructorDecl(CXXDestructorDecl* dtor) {
        const bool tcb = decl_in_allocator_tcb(dtor);
        if (tcb) ++tcb_depth;
        const bool ok = RecursiveASTVisitor::TraverseCXXDestructorDecl(dtor);
        if (tcb) --tcb_depth;
        return ok;
    }

    bool VisitMemberExpr(const MemberExpr* member) {
        if (const auto* method = dyn_cast_or_null<CXXMethodDecl>(member->getMemberDecl())) {
            check_method_use(method, member->getMemberLoc(), member->getSourceRange());
        }
        return true;
    }

    bool VisitDeclRefExpr(const DeclRefExpr* ref) {
        if (const auto* method = dyn_cast_or_null<CXXMethodDecl>(ref->getDecl())) {
            check_method_use(method, ref->getLocation(), ref->getSourceRange());
        }
        return true;
    }
};

class UafHeapGateVisitor : public RecursiveASTVisitor<UafHeapGateVisitor> {
    ASTContext& context;
    std::string checkout;
    llvm::DenseSet<std::pair<unsigned, unsigned>> reported;

    bool path_has_prefix(llvm::StringRef path, llvm::StringRef sub) const {
        if (checkout.empty()) return false;
        if (!path.consume_front(checkout)) return false;
        if (!path.consume_front("/")) return false;
        return path.starts_with(sub);
    }

    bool is_runtime_location(SourceLocation loc) const {
        if (loc.isInvalid()) return false;
        const auto& source = context.getSourceManager();
        const auto file = source.getFileEntryRefForID(source.getFileID(loc));
        if (!file) return false;
        if (checkout.empty()) return !source.isInSystemHeader(loc);
        const llvm::StringRef name = file->getName();
        const llvm::StringRef real_path = file->getFileEntry().tryGetRealPathName();
        return path_has_prefix(name, "include/rut/runtime/") ||
               path_has_prefix(name, "src/runtime/") ||
               path_has_prefix(real_path, "include/rut/runtime/") ||
               path_has_prefix(real_path, "src/runtime/");
    }

    static bool is_global_or_std_context(const DeclContext* dc) {
        while (dc) {
            if (dc->isTranslationUnit()) return true;
            if (const auto* ls = dyn_cast<LinkageSpecDecl>(dc)) {
                dc = ls->getParent();
                continue;
            }
            if (const auto* ns = dyn_cast<NamespaceDecl>(dc)) {
                if (ns->isStdNamespace() || ns->isInline()) {
                    dc = ns->getParent();
                    continue;
                }
                return false;
            }
            return false;
        }
        return false;
    }

    void report(SourceLocation loc, SourceRange range, unsigned kind_id, const char* message) {
        const auto& source = context.getSourceManager();
        const SourceLocation exp_loc = source.getExpansionLoc(loc);
        if (!is_runtime_location(exp_loc)) return;
        if (!reported.insert({exp_loc.getRawEncoding(), kind_id}).second) return;
        warnings.report(context, exp_loc, message, source.getExpansionRange(range));
    }

public:
    static constexpr llvm::StringLiteral gate_name = "heap";
    UafWarnings warnings;

    UafHeapGateVisitor(ASTContext& context, std::string checkout)
        : context(context), checkout(std::move(checkout)) {}

    bool shouldVisitTemplateInstantiations() const { return true; }

    bool VisitCallExpr(const CallExpr* call) {
        const auto* fn = call->getDirectCallee();
        if (!fn || isa<CXXMethodDecl>(fn) || !fn->getIdentifier()) return true;
        if (!is_global_or_std_context(fn->getDeclContext())) return true;
        const llvm::StringRef name = fn->getName();
        if (name == "malloc" || name == "calloc" || name == "realloc" || name == "aligned_alloc" ||
            name == "free") {
            report(
                call->getExprLoc(),
                call->getSourceRange(),
                1,
                "runtime calls raw heap allocator/deallocator; use Arena, SlicePool, or SlabPool");
        }
        return true;
    }

    bool VisitCXXNewExpr(const CXXNewExpr* expr) {
        // Only single-pointer placement new (`new (storage) T(...)`) constructs inside
        // Arena/SlicePool/SlabPool memory; `new (std::nothrow)` is still a raw heap allocation.
        if (expr->getNumPlacementArgs() == 1) {
            const Expr* arg = expr->getPlacementArg(0);
            if (arg->isTypeDependent() || arg->getType()->isPointerType()) return true;
        }
        report(expr->getBeginLoc(),
               expr->getSourceRange(),
               2,
               "runtime uses raw heap new/delete; use Arena, SlicePool, or SlabPool");
        return true;
    }

    bool VisitCXXDeleteExpr(const CXXDeleteExpr* expr) {
        report(expr->getBeginLoc(),
               expr->getSourceRange(),
               2,
               "runtime uses raw heap new/delete; use Arena, SlicePool, or SlabPool");
        return true;
    }
};

#include "initialized_memory.inc"

class UafCfgGateVisitor : public RecursiveASTVisitor<UafCfgGateVisitor> {
    llvm::DenseSet<const FunctionDecl*> checked_init_functions;
    llvm::DenseSet<const CXXRecordDecl*> tracked_records;
    ASTContext& context;
    std::string checkout;
    llvm::DenseSet<std::pair<unsigned, unsigned>> reported;
    llvm::DenseSet<const FunctionDecl*> analyzed_functions;
    const FunctionDecl* current_function = nullptr;
    std::map<const FunctionDecl*, std::set<std::string>> reenter_summary_cache;

    struct OwnerKey {
        const VarDecl* base = nullptr;
        const Stmt* base_origin = nullptr;
        const FieldDecl* field1 = nullptr;
        const FieldDecl* field2 = nullptr;
        bool valid = false;
        // Empty region represents the whole owner ("*"). A non-empty region
        // represents a proven disjoint sub-region (e.g. "head" vs "tail").
        llvm::StringRef region;

        OwnerKey without_region() const {
            OwnerKey copy = *this;
            copy.region = {};
            return copy;
        }

        bool same_base(const OwnerKey& other) const {
            return std::tie(valid, base, base_origin, field1, field2) ==
                   std::tie(other.valid, other.base, other.base_origin, other.field1, other.field2);
        }

        bool operator==(const OwnerKey& other) const {
            return std::tie(valid, base, base_origin, field1, field2, region) ==
                   std::tie(other.valid,
                            other.base,
                            other.base_origin,
                            other.field1,
                            other.field2,
                            other.region);
        }
        bool operator<(const OwnerKey& other) const {
            return std::tie(valid, base, base_origin, field1, field2, region) <
                   std::tie(other.valid,
                            other.base,
                            other.base_origin,
                            other.field1,
                            other.field2,
                            other.region);
        }
    };

    struct InvalidationRegions {
        bool all = false;
        // Sorted, deduplicated region names; empty when `all` is true.
        llvm::SmallVector<std::string, 2> regions;

        static InvalidationRegions whole_owner() {
            InvalidationRegions out;
            out.all = true;
            return out;
        }

        bool is_all() const { return all; }
        bool empty() const { return !all && regions.empty(); }

        void add_region(llvm::StringRef region) {
            if (all) return;
            if (region.empty() || region == "all") {
                all = true;
                regions.clear();
                return;
            }
            auto it = std::lower_bound(
                regions.begin(),
                regions.end(),
                region,
                [](const std::string& a, llvm::StringRef b) { return llvm::StringRef(a) < b; });
            if (it == regions.end() || llvm::StringRef(*it) != region)
                regions.insert(it, region.str());
        }

        void merge(const InvalidationRegions& other) {
            if (all) return;
            if (other.all) {
                all = true;
                regions.clear();
                return;
            }
            for (const std::string& region : other.regions) add_region(region);
        }

        bool covers(const InvalidationRegions& other) const {
            if (all) return true;
            if (other.all) return false;
            for (const std::string& region : other.regions) {
                if (!llvm::binary_search(regions, region)) return false;
            }
            return true;
        }

        bool matches_region(llvm::StringRef held_region) const {
            if (all) return true;
            if (held_region.empty() || held_region == "all") return true;
            return llvm::binary_search(regions, held_region.str());
        }

        bool operator==(const InvalidationRegions& other) const {
            return all == other.all && regions == other.regions;
        }
    };

    static bool owner_matches_invalidation(const OwnerKey& held,
                                           const OwnerKey& target,
                                           const InvalidationRegions& inv_regions) {
        if (!held.same_base(target)) return false;
        if (inv_regions.is_all()) return true;
        if (held.region.empty() || held.region == "all") return true;
        return inv_regions.matches_region(held.region);
    }

    static llvm::StringRef annotation_suffix(const Decl* decl, llvm::StringRef prefix) {
        if (!decl) return {};
        for (const auto* attr : decl->specific_attrs<AnnotateAttr>()) {
            llvm::StringRef name = attr->getAnnotation();
            if (name.consume_front(prefix)) return name;
        }
        return {};
    }

    static bool has_view_attr(const Decl* decl) {
        return annotated(decl, "safecpp.view") ||
               !annotation_suffix(decl, "safecpp.view_region.").empty();
    }

    static llvm::StringRef view_region_attr(const Decl* decl) {
        if (!decl) return {};
        llvm::StringRef result;
        for (const auto* attr : decl->specific_attrs<AnnotateAttr>()) {
            llvm::StringRef name = attr->getAnnotation();
            if (!name.consume_front("safecpp.view_region.")) continue;
            if (name.empty() || name == "all") return {};
            if (!result.empty() && result != name) return {};
            result = name;
        }
        return result;
    }

    static bool has_invalidation_attr(const Decl* decl) {
        return annotated(decl, "safecpp.invalidates") || annotated(decl, "safecpp.rebinds") ||
               !annotation_suffix(decl, "safecpp.invalidates_region.").empty();
    }

    static InvalidationRegions invalidation_regions_attr(const Decl* decl) {
        InvalidationRegions out;
        if (!decl) return out;
        if (annotated(decl, "safecpp.invalidates") || annotated(decl, "safecpp.rebinds"))
            return InvalidationRegions::whole_owner();
        for (const auto* attr : decl->specific_attrs<AnnotateAttr>()) {
            llvm::StringRef name = attr->getAnnotation();
            if (!name.consume_front("safecpp.invalidates_region.")) continue;
            if (name.empty()) continue;
            out.add_region(name);
            if (out.is_all()) return out;
        }
        return out;
    }

    struct ConnKey {
        const VarDecl* root = nullptr;
        OwnerKey owner;
        const Stmt* origin = nullptr;

        bool is_valid() const { return root != nullptr || owner.valid; }

        bool operator==(const ConnKey& other) const {
            return is_valid() && other.is_valid() && root == other.root && owner == other.owner &&
                   origin == other.origin;
        }
        bool operator<(const ConnKey& other) const {
            return std::tie(root, owner, origin) < std::tie(other.root, other.owner, other.origin);
        }
    };

#include "borrow_views.inc"

    struct CfgState {
        std::map<const VarDecl*, ViewTree> views;
        bool initialized = false;
        std::map<const VarDecl*, std::set<OwnerKey>> aliases;
        std::map<const VarDecl*, std::set<OwnerKey>> owner_aliases;
        std::map<const VarDecl*, std::set<OwnerKey>> buffer_slot_aliases;
        std::map<const VarDecl*, std::set<ConnKey>> conn_aliases;
        std::map<const VarDecl*, std::set<ConnKey>> conn_subobject_aliases;
        std::map<const VarDecl*, std::set<ConnKey>> record_aliases;
        std::map<const VarDecl*, std::set<const VarDecl*>> ptr_ref_targets;
        std::map<const VarDecl*, std::set<const VarDecl*>> ptr_storage_targets;
        std::map<OwnerKey, std::set<const Stmt*>> owner_epochs;
        std::map<const VarDecl*, std::set<OwnerKey>> stable_leases;
        std::map<const VarDecl*, std::set<ConnKey>> stable_conn_leases;
        std::set<ConnKey> dead_owner_conns;
        std::set<const VarDecl*> dead_aliases;
        std::set<const VarDecl*> dead_conns;

        static bool join_var_set_map(
            std::map<const VarDecl*, std::set<const VarDecl*>>& dst_map,
            const std::map<const VarDecl*, std::set<const VarDecl*>>& src_map) {
            bool changed = false;
            for (const auto& [var, targets] : src_map) {
                if (targets.empty()) continue;
                auto& dst = dst_map[var];
                for (const VarDecl* target : targets) {
                    if (target && dst.insert(target).second) changed = true;
                }
            }
            return changed;
        }

        static bool join_owner_map(std::map<const VarDecl*, std::set<OwnerKey>>& dst_map,
                                   const std::map<const VarDecl*, std::set<OwnerKey>>& src_map) {
            bool changed = false;
            for (const auto& [var, owners] : src_map) {
                if (owners.empty()) continue;
                auto& dst = dst_map[var];
                for (const OwnerKey& owner : owners) {
                    if (owner.valid && dst.insert(owner).second) changed = true;
                }
            }
            return changed;
        }

        static bool join_conn_map(std::map<const VarDecl*, std::set<ConnKey>>& dst_map,
                                  const std::map<const VarDecl*, std::set<ConnKey>>& src_map) {
            bool changed = false;
            for (const auto& [var, targets] : src_map) {
                if (targets.empty()) continue;
                auto& dst = dst_map[var];
                for (const ConnKey& target : targets) {
                    if (target.is_valid() && dst.insert(target).second) changed = true;
                }
            }
            return changed;
        }

        bool join_from(const CfgState& pred) {
            if (!pred.initialized) return false;
            if (!initialized) {
                *this = pred;
                return true;
            }
            bool changed = join_owner_map(aliases, pred.aliases);
            for (const auto& [var, tree] : pred.views) changed |= merge_views(views[var], tree);
            if (join_owner_map(owner_aliases, pred.owner_aliases)) changed = true;
            if (join_owner_map(buffer_slot_aliases, pred.buffer_slot_aliases)) changed = true;
            if (join_conn_map(conn_aliases, pred.conn_aliases)) changed = true;
            if (join_conn_map(conn_subobject_aliases, pred.conn_subobject_aliases)) changed = true;
            if (join_conn_map(record_aliases, pred.record_aliases)) changed = true;
            if (join_var_set_map(ptr_ref_targets, pred.ptr_ref_targets)) changed = true;
            if (join_var_set_map(ptr_storage_targets, pred.ptr_storage_targets)) changed = true;
            // Stable leases must hold on ALL incoming paths (intersection).
            for (auto it = stable_leases.begin(); it != stable_leases.end();) {
                auto pit = pred.stable_leases.find(it->first);
                if (pit == pred.stable_leases.end()) {
                    it = stable_leases.erase(it);
                    changed = true;
                } else {
                    for (auto oit = it->second.begin(); oit != it->second.end();) {
                        if (!pit->second.count(*oit)) {
                            oit = it->second.erase(oit);
                            changed = true;
                        } else {
                            ++oit;
                        }
                    }
                    if (it->second.empty()) {
                        it = stable_leases.erase(it);
                        changed = true;
                    } else {
                        ++it;
                    }
                }
            }
            for (auto it = stable_conn_leases.begin(); it != stable_conn_leases.end();) {
                auto pit = pred.stable_conn_leases.find(it->first);
                if (pit == pred.stable_conn_leases.end()) {
                    it = stable_conn_leases.erase(it);
                    changed = true;
                } else {
                    for (auto cit = it->second.begin(); cit != it->second.end();) {
                        if (!pit->second.count(*cit)) {
                            cit = it->second.erase(cit);
                            changed = true;
                        } else {
                            ++cit;
                        }
                    }
                    if (it->second.empty()) {
                        it = stable_conn_leases.erase(it);
                        changed = true;
                    } else {
                        ++it;
                    }
                }
            }
            for (auto& [key, epochs] : owner_epochs) {
                if (!pred.owner_epochs.count(key) && epochs.insert(nullptr).second) changed = true;
            }
            for (const auto& [key, pred_epochs] : pred.owner_epochs) {
                if (!key.valid || pred_epochs.empty()) continue;
                auto [it, inserted] = owner_epochs.try_emplace(key);
                if (inserted) {
                    it->second.insert(nullptr);
                    changed = true;
                }
                for (const Stmt* ep : pred_epochs) {
                    if (it->second.insert(ep).second) changed = true;
                }
            }
            for (const ConnKey& ck : pred.dead_owner_conns) {
                if (ck.is_valid() && dead_owner_conns.insert(ck).second) changed = true;
            }
            for (const VarDecl* v : pred.dead_aliases) {
                if (dead_aliases.insert(v).second) changed = true;
            }
            for (const VarDecl* v : pred.dead_conns) {
                if (dead_conns.insert(v).second) changed = true;
            }
            return changed;
        }
    };

    static bool is_cfg_tcb_record(llvm::StringRef name) {
        return name == "rut::SlicePool" || name == "rut::SliceLease" || name == "rut::SliceSlot" ||
               name == "rut::SlabPool" || name == "rut::SlabLease" || name == "rut::SlabSlot" ||
               name == "rut::PoolHandle" || name == "rut::EpochLease" ||
               name == "rut::PinnedConfigSlot";
    }

    static bool annotated(const Decl* decl, llvm::StringRef tag) {
        if (!decl || !decl->hasAttrs()) return false;
        for (const auto* attr : decl->specific_attrs<AnnotateAttr>()) {
            if (attr->getAnnotation() == tag) return true;
        }
        return false;
    }

    static bool annotated_record(const CXXRecordDecl* record, llvm::StringRef tag) {
        if (const auto* definition = record->getDefinition()) record = definition;
        if (annotated(record, tag)) return true;
        // Explicit specializations need not inherit the primary template's attributes.
        const auto* spec = dyn_cast<ClassTemplateSpecializationDecl>(record);
        if (!spec) return false;
        const auto* primary = spec->getSpecializedTemplate()->getTemplatedDecl();
        if (const auto* definition = primary->getDefinition()) primary = definition;
        return annotated(primary, tag);
    }

    static bool is_tracked_lease_type(QualType type) {
        if (type.isNull()) return false;
        type = type.getNonReferenceType().getCanonicalType().getUnqualifiedType();
        const auto* record = type->getAsCXXRecordDecl();
        if (!record) return false;
        if (annotated_record(record, "safecpp.lease")) return true;
        const std::string name = record->getQualifiedNameAsString();
        return name == "rut::SliceLease" || name == "rut::SlabLease" || name == "rut::EpochLease";
    }

    static bool is_tracked_owner_type(QualType type) {
        if (type.isNull()) return false;
        type = type.getNonReferenceType().getCanonicalType().getUnqualifiedType();
        if (const auto* ptr = dyn_cast<PointerType>(type.getTypePtr()))
            type = ptr->getPointeeType().getCanonicalType().getUnqualifiedType();
        const auto* record = type->getAsCXXRecordDecl();
        if (!record) return false;
        if (annotated_record(record, "safecpp.lease") || annotated_record(record, "safecpp.slot"))
            return true;
        const std::string name = record->getQualifiedNameAsString();
        return name == "rut::SliceLease" || name == "rut::SliceSlot" ||
               name == "rut::ReceiveSlice" || name == "rut::SliceSlot::Link" ||
               name == "rut::SlabLease" || name == "rut::SlabSlot" || name == "rut::EpochLease" ||
               name == "rut::PinnedConfigSlot";
    }

    static bool is_tracked_conn_type(QualType type) {
        if (type.isNull()) return false;
        type = type.getNonReferenceType().getCanonicalType().getUnqualifiedType();
        if (const auto* ptr = dyn_cast<PointerType>(type.getTypePtr()))
            type = ptr->getPointeeType().getCanonicalType().getUnqualifiedType();
        const auto* record = type->getAsCXXRecordDecl();
        if (!record) return false;
        if (annotated_record(record, "safecpp.pooled_object")) return true;
        const std::string name = record->getQualifiedNameAsString();
        return name == "rut::Connection" || name == "rut::ConnectionBase" ||
               name == "rut::Http2Conn";
    }

    static bool is_untracked_record_type(QualType type) {
        if (type.isNull() || is_tracked_owner_type(type) || is_tracked_conn_type(type))
            return false;
        type = type.getNonReferenceType().getCanonicalType().getUnqualifiedType();
        if (const auto* ptr = dyn_cast<PointerType>(type.getTypePtr()))
            type = ptr->getPointeeType().getCanonicalType().getUnqualifiedType();
        return type->getAsCXXRecordDecl() != nullptr;
    }

    static bool is_record_ptr_or_ref_type(QualType type) {
        if (type.isNull() || (!type->isPointerType() && !type->isReferenceType())) return false;
        return is_untracked_record_type(type);
    }

    static bool is_conn_buffer_record_type(QualType type) {
        if (type.isNull()) return false;
        type = type.getNonReferenceType().getCanonicalType().getUnqualifiedType();
        if (const auto* ptr = dyn_cast<PointerType>(type.getTypePtr()))
            type = ptr->getPointeeType().getCanonicalType().getUnqualifiedType();
        const auto* record = type->getAsCXXRecordDecl();
        if (!record) return false;
        const std::string rname = record->getQualifiedNameAsString();
        return rname == "rut::BasicBuffer" || rname == "rut::SliceBuffer" || rname == "rut::Buffer";
    }

    static bool is_conn_buffer_getter_call(const CXXMemberCallExpr* mcall) {
        if (!mcall || !mcall->getType()->isPointerType()) return false;
        const auto* method = mcall->getMethodDecl();
        const Expr* obj = mcall->getImplicitObjectArgument();
        if (!method || !method->getIdentifier() || !obj) return false;
        const llvm::StringRef mname = method->getName();
        QualType type =
            obj->getType().getNonReferenceType().getCanonicalType().getUnqualifiedType();
        if (const auto* ptr = dyn_cast<PointerType>(type.getTypePtr()))
            type = ptr->getPointeeType().getCanonicalType().getUnqualifiedType();
        const auto* record = type->getAsCXXRecordDecl();
        if (!record) return false;
        const std::string rname = record->getQualifiedNameAsString();
        if (rname == "rut::BasicBuffer" || rname == "rut::SliceBuffer" || rname == "rut::Buffer") {
            return mname == "data" || mname == "mutable_data" || mname == "write_ptr" ||
                   mname == "read_ptr";
        }
        if (rname == "rut::ResponseBodyChain") {
            return mname == "data" || mname == "write_ptr";
        }
        if (is_tracked_conn_type(type)) {
            return mname == "buffered_response_data";
        }
        return false;
    }

    static llvm::StringRef backing_slot_name_for_buffer(llvm::StringRef name) {
        if (name == "recv_buf") return "recv_slice";
        if (name == "send_buf") return "send_slice";
        if (name == "upstream_recv_buf") return "upstream_recv_slice";
        if (name == "response_header_buf") return "response_header_slice";
        if (name == "tls_in_buf") return "tls_in_slice";
        if (name == "tls_out_buf") return "tls_out_slice";
        return {};
    }

    static const FieldDecl* find_field_named(const RecordDecl* record, llvm::StringRef name) {
        if (!record) return nullptr;
        for (const FieldDecl* field : record->fields()) {
            if (field && field->getIdentifier() && field->getName() == name) return field;
        }
        if (const auto* cxx = dyn_cast<CXXRecordDecl>(record)) {
            for (const auto& base : cxx->bases()) {
                if (const auto* base_rec = base.getType()->getAsCXXRecordDecl()) {
                    if (const FieldDecl* found = find_field_named(base_rec, name)) return found;
                }
            }
        }
        return nullptr;
    }

    // Recover all possible owners of a returned view from the visible declaration,
    // together with any proven disjoint region tag.
    static llvm::SmallVector<std::pair<const Expr*, llvm::StringRef>, 2> view_region_sources(
        const CallExpr* call) {
        llvm::SmallVector<std::pair<const Expr*, llvm::StringRef>, 2> sources;
        const auto* callee = call->getDirectCallee();
        if (!callee) return sources;
        auto add = [&](const Expr* source, llvm::StringRef region) {
            if (source && is_tracked_owner_type(source->getType()))
                sources.emplace_back(source, region);
        };
        const unsigned offset = call_arg_offset(call, callee);
        for (unsigned i = 0; i < callee->getNumParams() && i + offset < call->getNumArgs(); ++i) {
            const auto* param = callee->getParamDecl(i);
            if (has_view_attr(param)) {
                llvm::StringRef r = view_region_attr(param);
                if (r.empty()) r = view_region_attr(callee);
                add(call->getArg(i + offset), r);
            }
        }

        // An explicit parameter contract takes precedence over legacy getter names.
        const auto* member = dyn_cast<CXXMemberCallExpr>(call);
        const auto* op = dyn_cast<CXXOperatorCallExpr>(call);
        const auto name = callee->getIdentifier() ? callee->getName() : llvm::StringRef();
        if (member) {
            if (has_view_attr(callee) ||
                (sources.empty() &&
                 (name == "data" || name == "as" || name == "get" || name == "resolve" ||
                  name == "config_ptr" || name == "config")))
                add(member->getImplicitObjectArgument(), view_region_attr(callee));
        } else if (op && op->getNumArgs()) {
            if ((offset && has_view_attr(callee)) ||
                (sources.empty() &&
                 (op->getOperator() == OO_Star || op->getOperator() == OO_Arrow)))
                add(op->getArg(0), view_region_attr(callee));
        } else if (sources.empty() && name == "pinned_config_ptr" && call->getNumArgs() == 1) {
            add(call->getArg(0), {});
        }
        return sources;
    }

    static llvm::SmallVector<const Expr*, 2> view_sources(const CallExpr* call) {
        llvm::SmallVector<const Expr*, 2> sources;
        for (const auto& [expr, _] : view_region_sources(call)) sources.push_back(expr);
        return sources;
    }

    static bool is_invalidation_method(llvm::StringRef name) {
        return name == "release" || name == "release_written" ||
               name == "release_after_overwrite" || name == "release_ownership" ||
               name == "release_ownership_as" || name == "release_handle" || name == "detach_raw" ||
               name == "take" || name == "transfer" || name == "store" ||
               name == "store_into_empty" || name == "reset" || name == "unmap" ||
               name == "unpin" || name == "set_borrowed";
    }

    static bool uses_implicit_close_target(const FunctionDecl* callee) {
        if (!callee || !callee->getIdentifier()) return false;
        const auto name = callee->getName();
        if (name != "free_conn" && name != "free_conn_impl" && name != "close_conn" &&
            name != "close_conn_if_live" && name != "close_conn_after_complete_response")
            return false;
        // Only infer the first pooled argument when the contract leaves the target implicit.
        for (const auto* param : callee->parameters()) {
            if (annotated(param, "safecpp.invalidates") && is_tracked_conn_type(param->getType()))
                return false;
        }
        return true;
    }

    bool path_has_prefix(llvm::StringRef path, llvm::StringRef sub) const {
        if (checkout.empty()) return false;
        if (!path.consume_front(checkout)) return false;
        if (!path.consume_front("/")) return false;
        return path.starts_with(sub);
    }

    bool is_runtime_location(SourceLocation loc) const {
        if (loc.isInvalid()) return false;
        const auto& source = context.getSourceManager();
        const auto file = source.getFileEntryRefForID(source.getFileID(loc));
        if (!file) return false;
        if (checkout.empty()) return !source.isInSystemHeader(loc);
        const llvm::StringRef name = file->getName();
        const llvm::StringRef real_path = file->getFileEntry().tryGetRealPathName();
        return path_has_prefix(name, "include/rut/runtime/") ||
               path_has_prefix(name, "src/runtime/") ||
               path_has_prefix(real_path, "include/rut/runtime/") ||
               path_has_prefix(real_path, "src/runtime/");
    }

    static bool decl_in_cfg_tcb(const Decl* decl) {
        for (const DeclContext* dc = decl ? decl->getDeclContext() : nullptr; dc != nullptr;
             dc = dc->getParent()) {
            const auto* record = dyn_cast<CXXRecordDecl>(dc);
            if (!record) continue;
            if (is_cfg_tcb_record(record->getQualifiedNameAsString())) return true;
        }
        return false;
    }

    static const Expr* strip_wrappers(const Expr* expr) {
        while (expr) {
            expr = expr->IgnoreParenImpCasts();
            if (const auto* clean = dyn_cast<ExprWithCleanups>(expr)) {
                expr = clean->getSubExpr();
                continue;
            }
            if (const auto* mat = dyn_cast<MaterializeTemporaryExpr>(expr)) {
                expr = mat->getSubExpr();
                continue;
            }
            if (const auto* bind = dyn_cast<CXXBindTemporaryExpr>(expr)) {
                expr = bind->getSubExpr();
                continue;
            }
            break;
        }
        return expr;
    }

    static OwnerKey make_owner_key(const VarDecl* base,
                                   const Stmt* base_origin,
                                   const llvm::SmallVectorImpl<const FieldDecl*>& fields) {
        OwnerKey key;
        key.base = base;
        key.base_origin = base_origin;
        key.valid = true;
        if (fields.size() == 1) {
            key.field1 = fields[0];
        } else if (fields.size() == 2) {
            key.field1 = fields[1];
            key.field2 = fields[0];
        }
        return key;
    }

    static void append_member_owner_keys(const ConnKey& target,
                                         const llvm::SmallVectorImpl<const FieldDecl*>& fields,
                                         std::set<OwnerKey>& keys) {
        if (target.root) {
            keys.insert(make_owner_key(target.root, target.origin, fields));
            return;
        }
        if (!target.owner.valid) return;
        llvm::SmallVector<const FieldDecl*, 3> combined(fields.begin(), fields.end());
        if (target.owner.field1) combined.push_back(target.owner.field1);
        if (target.owner.field2) combined.push_back(target.owner.field2);
        if (combined.size() <= 2) {
            const Stmt* eff_origin = target.origin ? target.origin : target.owner.base_origin;
            keys.insert(make_owner_key(target.owner.base, eff_origin, combined));
        }
    }

    static std::set<OwnerKey> extract_member_owner_keys(
        const Expr* base_expr,
        const llvm::SmallVectorImpl<const FieldDecl*>& fields,
        const CfgState& state) {
        if (!base_expr || fields.empty()) return {};
        if (isa<CXXThisExpr>(base_expr)) return {make_owner_key(nullptr, nullptr, fields)};
        if (const auto* ref = dyn_cast<DeclRefExpr>(base_expr)) {
            const auto* var = dyn_cast<VarDecl>(ref->getDecl());
            if (!var) return {};
            std::set<ConnKey> roots = derive_conns_from_expr(base_expr, state);
            if (roots.empty()) roots = derive_record_bases_from_expr(base_expr, state);
            if (!roots.empty()) {
                std::set<OwnerKey> keys;
                for (const ConnKey& target : roots) append_member_owner_keys(target, fields, keys);
                return keys;
            }
            return {make_owner_key(var, nullptr, fields)};
        }
        std::set<ConnKey> roots = derive_conns_from_expr(base_expr, state);
        if (roots.empty()) roots = derive_record_bases_from_expr(base_expr, state);
        if (!roots.empty()) {
            std::set<OwnerKey> keys;
            for (const ConnKey& target : roots) append_member_owner_keys(target, fields, keys);
            return keys;
        }
        return {};
    }

    static std::set<OwnerKey> derive_buffer_backing_slot_keys(const Expr* expr,
                                                              const CfgState& state,
                                                              unsigned depth = 0) {
        if (!expr || depth > 6) return {};
        expr = strip_wrappers(expr);
        if (!expr) return {};
        if (const auto* cast = dyn_cast<ExplicitCastExpr>(expr))
            return derive_buffer_backing_slot_keys(cast->getSubExpr(), state, depth + 1);
        if (const auto* uop = dyn_cast<UnaryOperator>(expr)) {
            if (uop->getOpcode() == UO_Deref || uop->getOpcode() == UO_AddrOf) {
                return derive_buffer_backing_slot_keys(uop->getSubExpr(), state, depth + 1);
            }
            return {};
        }
        if (const auto* bop = dyn_cast<BinaryOperator>(expr)) {
            if (bop->getOpcode() == BO_Assign) {
                return derive_buffer_backing_slot_keys(
                    bop->getLHS()->getType()->isPointerType() ? bop->getRHS() : bop->getLHS(),
                    state,
                    depth + 1);
            }
            if (bop->getOpcode() == BO_Comma) {
                return derive_buffer_backing_slot_keys(bop->getRHS(), state, depth + 1);
            }
            return {};
        }
        if (const auto* cond = dyn_cast<ConditionalOperator>(expr)) {
            std::set<OwnerKey> keys =
                derive_buffer_backing_slot_keys(cond->getTrueExpr(), state, depth + 1);
            std::set<OwnerKey> false_keys =
                derive_buffer_backing_slot_keys(cond->getFalseExpr(), state, depth + 1);
            keys.insert(false_keys.begin(), false_keys.end());
            return keys;
        }
        if (const auto* mem = dyn_cast<MemberExpr>(expr)) {
            const auto* field = dyn_cast<FieldDecl>(mem->getMemberDecl());
            const llvm::StringRef slot_name = (field && field->getIdentifier())
                                                  ? backing_slot_name_for_buffer(field->getName())
                                                  : llvm::StringRef{};
            if (slot_name.empty()) return {};
            const FieldDecl* slot_field = find_field_named(field->getParent(), slot_name);
            if (!slot_field || !is_tracked_owner_type(slot_field->getType())) return {};
            llvm::SmallVector<const FieldDecl*, 3> fields{slot_field};
            return extract_member_owner_keys(strip_wrappers(mem->getBase()), fields, state);
        }
        if (const auto* ref = dyn_cast<DeclRefExpr>(expr)) {
            const auto* var = dyn_cast<VarDecl>(ref->getDecl());
            if (!var) return {};
            if (auto pt = state.ptr_ref_targets.find(var);
                pt != state.ptr_ref_targets.end() && !pt->second.empty()) {
                std::set<OwnerKey> keys;
                for (const VarDecl* target : pt->second) {
                    if (auto it = state.buffer_slot_aliases.find(target);
                        it != state.buffer_slot_aliases.end()) {
                        keys.insert(it->second.begin(), it->second.end());
                    }
                }
                return keys;
            }
            if (auto it = state.buffer_slot_aliases.find(var);
                it != state.buffer_slot_aliases.end()) {
                return it->second;
            }
        }
        return {};
    }

    static std::set<OwnerKey> extract_owner_keys(const Expr* expr,
                                                 const CfgState& state,
                                                 unsigned depth = 0) {
        if (!expr || depth > 8) return {};
        expr = strip_wrappers(expr);
        if (!expr) return {};
        if (const auto* cast = dyn_cast<ExplicitCastExpr>(expr))
            return extract_owner_keys(cast->getSubExpr(), state, depth + 1);
        if (const auto* cond = dyn_cast<ConditionalOperator>(expr)) {
            std::set<OwnerKey> keys = extract_owner_keys(cond->getTrueExpr(), state, depth + 1);
            std::set<OwnerKey> false_keys =
                extract_owner_keys(cond->getFalseExpr(), state, depth + 1);
            keys.insert(false_keys.begin(), false_keys.end());
            return keys;
        }
        llvm::SmallVector<const FieldDecl*, 3> fields;
        while (expr) {
            if (const auto* uop = dyn_cast<UnaryOperator>(expr)) {
                if (uop->getOpcode() == UO_Deref || uop->getOpcode() == UO_AddrOf) {
                    expr = strip_wrappers(uop->getSubExpr());
                    continue;
                }
            }
            if (fields.empty()) {
                if (const auto* bop = dyn_cast<BinaryOperator>(expr)) {
                    if (bop->getOpcode() == BO_Assign) {
                        expr = strip_wrappers(bop->getLHS()->getType()->isPointerType()
                                                  ? bop->getRHS()
                                                  : bop->getLHS());
                        continue;
                    }
                    if (bop->getOpcode() == BO_Comma) {
                        expr = strip_wrappers(bop->getRHS());
                        continue;
                    }
                }
            }
            if (const auto* mem = dyn_cast<MemberExpr>(expr)) {
                const auto* field = dyn_cast<FieldDecl>(mem->getMemberDecl());
                if (!field || fields.size() >= 2) return {};
                fields.push_back(field);
                expr = strip_wrappers(mem->getBase());
                continue;
            }
            break;
        }
        if (!expr) return {};
        if (fields.empty()) {
            if (isa<CXXThisExpr>(expr) && is_tracked_owner_type(expr->getType()))
                return {make_owner_key(nullptr, nullptr, fields)};
            if (const auto* ref = dyn_cast<DeclRefExpr>(expr)) {
                const auto* var = dyn_cast<VarDecl>(ref->getDecl());
                if (!var) return {};
                if (auto it = state.owner_aliases.find(var);
                    it != state.owner_aliases.end() && !it->second.empty()) {
                    return it->second;
                }
                if (auto pt = state.ptr_ref_targets.find(var);
                    pt != state.ptr_ref_targets.end() && !pt->second.empty()) {
                    std::set<OwnerKey> keys;
                    for (const VarDecl* target : pt->second) {
                        if (!target) continue;
                        if (auto oit = state.owner_aliases.find(target);
                            oit != state.owner_aliases.end() && !oit->second.empty()) {
                            keys.insert(oit->second.begin(), oit->second.end());
                        } else if (is_tracked_owner_type(target->getType())) {
                            keys.insert(make_owner_key(target, nullptr, fields));
                        }
                    }
                    return keys;
                }
                if (is_tracked_owner_type(var->getType())) {
                    return {make_owner_key(var, nullptr, fields)};
                }
            }
            return {};
        }
        return extract_member_owner_keys(expr, fields, state);
    }

    static const VarDecl* extract_direct_var(const Expr* expr) {
        expr = strip_wrappers(expr);
        while (const auto* uop = dyn_cast<UnaryOperator>(expr)) {
            if (uop->getOpcode() == UO_Deref || uop->getOpcode() == UO_AddrOf) {
                expr = strip_wrappers(uop->getSubExpr());
                continue;
            }
            break;
        }
        if (!expr) return nullptr;
        if (const auto* ref = dyn_cast<DeclRefExpr>(expr)) return dyn_cast<VarDecl>(ref->getDecl());
        return nullptr;
    }

    static const Expr* strip_syntax_wrappers(const Expr* expr) {
        while (expr) {
            if (const auto* paren = dyn_cast<ParenExpr>(expr)) {
                expr = paren->getSubExpr();
                continue;
            }
            if (const auto* clean = dyn_cast<ExprWithCleanups>(expr)) {
                expr = clean->getSubExpr();
                continue;
            }
            if (const auto* mat = dyn_cast<MaterializeTemporaryExpr>(expr)) {
                expr = mat->getSubExpr();
                continue;
            }
            if (const auto* bind = dyn_cast<CXXBindTemporaryExpr>(expr)) {
                expr = bind->getSubExpr();
                continue;
            }
            break;
        }
        return expr;
    }

    static const Expr* unwrap_deref_storage_base(const Expr* expr) {
        expr = strip_wrappers(expr);
        if (const auto* uop = dyn_cast_or_null<UnaryOperator>(expr)) {
            if (uop->getOpcode() == UO_Deref) return uop->getSubExpr();
        } else if (const auto* sub = dyn_cast_or_null<ArraySubscriptExpr>(expr)) {
            if (const auto* idx = dyn_cast_or_null<IntegerLiteral>(strip_wrappers(sub->getIdx()));
                idx && idx->getValue() == 0) {
                return sub->getBase();
            }
        }
        return nullptr;
    }

    static std::set<const VarDecl*> resolve_deref_ptr_storage_targets(const Expr* expr,
                                                                      const CfgState& state) {
        const Expr* base = strip_wrappers(unwrap_deref_storage_base(expr));
        const auto* ref = dyn_cast_or_null<DeclRefExpr>(base);
        if (!ref) return {};
        const auto* var = dyn_cast<VarDecl>(ref->getDecl());
        if (!var || state.dead_aliases.count(var) || state.dead_conns.count(var)) return {};
        if (auto it = state.ptr_storage_targets.find(var);
            it != state.ptr_storage_targets.end() && !it->second.empty()) {
            return it->second;
        }
        if (auto pt = state.ptr_ref_targets.find(var); pt != state.ptr_ref_targets.end()) {
            std::set<const VarDecl*> out;
            for (const VarDecl* ref_target : pt->second) {
                if (!ref_target || state.dead_aliases.count(ref_target) ||
                    state.dead_conns.count(ref_target)) {
                    continue;
                }
                if (auto it = state.ptr_storage_targets.find(ref_target);
                    it != state.ptr_storage_targets.end()) {
                    out.insert(it->second.begin(), it->second.end());
                }
            }
            return out;
        }
        return {};
    }

    static bool is_direct_pointer_var_expr(const Expr* expr, const CfgState& state) {
        if (!resolve_deref_ptr_storage_targets(expr, state).empty()) return true;
        expr = strip_wrappers(expr);
        if (const auto* ref = dyn_cast_or_null<DeclRefExpr>(expr)) {
            if (const auto* var = dyn_cast<VarDecl>(ref->getDecl())) {
                if (var->getType()->isPointerType()) return true;
                return !state.dead_aliases.count(var) && !state.dead_conns.count(var) &&
                       state.ptr_ref_targets.count(var) != 0;
            }
        }
        return false;
    }

    static bool is_addr_of_pointer_var(const UnaryOperator* uop, const CfgState& state) {
        return uop && uop->getOpcode() == UO_AddrOf &&
               is_direct_pointer_var_expr(uop->getSubExpr(), state);
    }

    static bool is_pointer_step_unary(const UnaryOperator* uop) {
        if (!uop || !uop->getType()->isPointerType()) return false;
        const auto op = uop->getOpcode();
        return op == UO_PreInc || op == UO_PostInc || op == UO_PreDec || op == UO_PostDec;
    }

    static bool is_pointer_step_assign(const BinaryOperator* bop) {
        if (!bop || !bop->getType()->isPointerType()) return false;
        const auto op = bop->getOpcode();
        return op == BO_AddAssign || op == BO_SubAssign;
    }

    static std::set<OwnerKey> owner_keys_with_enclosing(const Expr* obj,
                                                        const CfgState& state,
                                                        bool require_address,
                                                        unsigned depth) {
        std::set<OwnerKey> keys = extract_owner_keys(obj, state);
        std::set<OwnerKey> enclosing =
            derive_owners_from_expr(obj, state, require_address, depth + 1);
        keys.insert(enclosing.begin(), enclosing.end());
        return keys;
    }

#include "borrow_flow.inc"

    static std::set<OwnerKey> derive_owners_from_expr(const Expr* expr,
                                                      const CfgState& state,
                                                      bool require_address = false,
                                                      unsigned depth = 0) {
        if (!expr || depth > 8) return {};
        expr = strip_syntax_wrappers(expr);
        if (!expr) return {};
        if (isa<MemberExpr>(expr) || isa<CallExpr>(expr) ||
            (isa<DeclRefExpr>(expr) && expr->getType()->isPointerType())) {
            auto tree = projected_views(expr, state);
            if (auto it = tree.find({}); it != tree.end()) return it->second.owners;
        }
        if (const auto* cast = dyn_cast<CastExpr>(expr)) {
            const bool next_require =
                (cast->getCastKind() == CK_ArrayToPointerDecay)
                    ? false
                    : ((cast->getCastKind() == CK_LValueToRValue) ? true : require_address);
            return derive_owners_from_expr(cast->getSubExpr(), state, next_require, depth + 1);
        }
        if (std::set<const VarDecl*> deref_targets = resolve_deref_ptr_storage_targets(expr, state);
            !deref_targets.empty()) {
            std::set<OwnerKey> keys;
            for (const VarDecl* target : deref_targets) {
                if (auto it = state.aliases.find(target); it != state.aliases.end()) {
                    keys.insert(it->second.begin(), it->second.end());
                }
            }
            return keys;
        }
        if (const auto* uop = dyn_cast<UnaryOperator>(expr)) {
            if (is_addr_of_pointer_var(uop, state)) return {};
            if (uop->getOpcode() == UO_AddrOf) {
                return derive_owners_from_expr(uop->getSubExpr(), state, false, depth + 1);
            }
            if (uop->getOpcode() == UO_Deref) {
                return derive_owners_from_expr(uop->getSubExpr(), state, true, depth + 1);
            }
            if (is_pointer_step_unary(uop)) {
                return derive_owners_from_expr(
                    uop->getSubExpr(), state, require_address, depth + 1);
            }
        }
        if (const auto* bop = dyn_cast<BinaryOperator>(expr)) {
            if (bop->getOpcode() == BO_Add || bop->getOpcode() == BO_Sub) {
                std::set<OwnerKey> owners =
                    derive_owners_from_expr(bop->getLHS(), state, require_address, depth + 1);
                std::set<OwnerKey> rhs =
                    derive_owners_from_expr(bop->getRHS(), state, require_address, depth + 1);
                owners.insert(rhs.begin(), rhs.end());
                return owners;
            }
            if (is_pointer_step_assign(bop))
                return derive_owners_from_expr(bop->getLHS(), state, require_address, depth + 1);
            if (bop->getOpcode() == BO_Assign) {
                return derive_owners_from_expr(
                    bop->getLHS()->getType()->isPointerType() ? bop->getRHS() : bop->getLHS(),
                    state,
                    require_address,
                    depth + 1);
            }
            if (bop->getOpcode() == BO_Comma)
                return derive_owners_from_expr(bop->getRHS(), state, require_address, depth + 1);
        }
        if (const auto* cond = dyn_cast<ConditionalOperator>(expr)) {
            std::set<OwnerKey> owners =
                derive_owners_from_expr(cond->getTrueExpr(), state, require_address, depth + 1);
            std::set<OwnerKey> false_owners =
                derive_owners_from_expr(cond->getFalseExpr(), state, require_address, depth + 1);
            owners.insert(false_owners.begin(), false_owners.end());
            return owners;
        }
        if (const auto* sub = dyn_cast<ArraySubscriptExpr>(expr)) {
            if (require_address) return {};
            return derive_owners_from_expr(sub->getBase(), state, true, depth + 1);
        }
        if (const auto* mem = dyn_cast<MemberExpr>(expr)) {
            if (require_address) return {};
            if (is_tracked_owner_type(mem->getBase()->getType()))
                return owner_keys_with_enclosing(mem->getBase(), state, mem->isArrow(), depth);
            return derive_owners_from_expr(mem->getBase(), state, mem->isArrow(), depth + 1);
        }
        if (const auto* call = dyn_cast<CallExpr>(expr)) {
            std::set<OwnerKey> keys;
            for (const auto& [source, region] : view_region_sources(call)) {
                const auto direct = extract_owner_keys(source, state);
                const auto owners = owner_keys_with_enclosing(
                    source, state, source->getType()->isPointerType(), depth);
                for (OwnerKey k : owners) {
                    if (!region.empty() && direct.count(k)) k.region = region;
                    keys.insert(k);
                }
            }
            if (const auto* member = dyn_cast<CXXMemberCallExpr>(call);
                member && is_conn_buffer_getter_call(member)) {
                const Expr* obj = member->getImplicitObjectArgument();
                const auto backing = derive_buffer_backing_slot_keys(obj, state);
                keys.insert(backing.begin(), backing.end());
                const auto enclosing =
                    derive_owners_from_expr(obj, state, obj->getType()->isPointerType(), depth + 1);
                keys.insert(enclosing.begin(), enclosing.end());
            }
            return keys;
        }
        if (const auto* ref = dyn_cast<DeclRefExpr>(expr)) {
            if (const auto* var = dyn_cast<VarDecl>(ref->getDecl())) {
                if (auto it = state.aliases.find(var); it != state.aliases.end()) return it->second;
                if (auto pt = state.ptr_ref_targets.find(var);
                    pt != state.ptr_ref_targets.end() && !pt->second.empty()) {
                    std::set<OwnerKey> keys;
                    for (const VarDecl* target : pt->second) {
                        if (auto it = state.aliases.find(target); it != state.aliases.end()) {
                            keys.insert(it->second.begin(), it->second.end());
                        }
                    }
                    return keys;
                }
            }
        }
        return {};
    }

    static std::set<const Stmt*> resolve_owner_epochs(const OwnerKey& key, const CfgState& state) {
        if (auto it = state.owner_epochs.find(key);
            it != state.owner_epochs.end() && !it->second.empty()) {
            return it->second;
        }
        return {nullptr};
    }

    static std::set<ConnKey> derive_owner_conn_keys(const Expr* owner_expr, const CfgState& state) {
        std::set<ConnKey> out;
        for (const OwnerKey& key : extract_owner_keys(owner_expr, state)) {
            if (!key.valid) continue;
            for (const Stmt* ep : resolve_owner_epochs(key, state)) {
                ConnKey ck;
                ck.owner = key;
                ck.origin = ep;
                out.insert(ck);
            }
        }
        return out;
    }

    enum class IdentityMapKind { Conn, Record };

    static std::set<ConnKey> derive_identities_from_expr(const Expr* expr,
                                                         const CfgState& state,
                                                         IdentityMapKind kind,
                                                         unsigned depth = 0) {
        if (!expr || depth > 6) return {};
        expr = strip_wrappers(expr);
        if (!expr) return {};
        if (const auto* cast = dyn_cast<ExplicitCastExpr>(expr))
            return derive_identities_from_expr(cast->getSubExpr(), state, kind, depth + 1);
        const auto& alias_map =
            (kind == IdentityMapKind::Conn) ? state.conn_aliases : state.record_aliases;
        auto lookup_var = [&](const VarDecl* candidate) -> std::set<ConnKey> {
            if (!candidate) return {};
            if (auto it = alias_map.find(candidate); it != alias_map.end()) return it->second;
            const bool type_matches = (kind == IdentityMapKind::Conn)
                                          ? is_tracked_conn_type(candidate->getType())
                                          : is_untracked_record_type(candidate->getType());
            if (type_matches &&
                (!candidate->getType()->isPointerType() || !candidate->hasLocalStorage())) {
                return {ConnKey{candidate, OwnerKey{}, nullptr}};
            }
            return {};
        };
        if (std::set<const VarDecl*> deref_targets = resolve_deref_ptr_storage_targets(expr, state);
            !deref_targets.empty()) {
            std::set<ConnKey> keys;
            for (const VarDecl* target : deref_targets) {
                std::set<ConnKey> sub = lookup_var(target);
                keys.insert(sub.begin(), sub.end());
            }
            return keys;
        }
        if (const auto* uop = dyn_cast<UnaryOperator>(expr)) {
            if (is_addr_of_pointer_var(uop, state)) return {};
            if (uop->getOpcode() == UO_Deref || uop->getOpcode() == UO_AddrOf ||
                is_pointer_step_unary(uop)) {
                return derive_identities_from_expr(uop->getSubExpr(), state, kind, depth + 1);
            }
        }
        if (const auto* bop = dyn_cast<BinaryOperator>(expr)) {
            if (is_pointer_step_assign(bop))
                return derive_identities_from_expr(bop->getLHS(), state, kind, depth + 1);
            if (bop->getOpcode() == BO_Assign) {
                std::set<ConnKey> targets =
                    derive_identities_from_expr(bop->getRHS(), state, kind, depth + 1);
                if (!targets.empty()) return targets;
                return derive_identities_from_expr(bop->getLHS(), state, kind, depth + 1);
            }
            if (bop->getOpcode() == BO_Comma)
                return derive_identities_from_expr(bop->getRHS(), state, kind, depth + 1);
        }
        if (const auto* cond = dyn_cast<ConditionalOperator>(expr)) {
            std::set<ConnKey> targets =
                derive_identities_from_expr(cond->getTrueExpr(), state, kind, depth + 1);
            std::set<ConnKey> false_targets =
                derive_identities_from_expr(cond->getFalseExpr(), state, kind, depth + 1);
            targets.insert(false_targets.begin(), false_targets.end());
            return targets;
        }
        if (const auto* call = dyn_cast<CallExpr>(expr)) {
            std::set<ConnKey> keys;
            for (const auto* source : view_sources(call)) {
                const auto owners = derive_owner_conn_keys(source, state);
                keys.insert(owners.begin(), owners.end());
            }
            return keys;
        }
        if (const auto* ref = dyn_cast<DeclRefExpr>(expr)) {
            const auto* var = dyn_cast<VarDecl>(ref->getDecl());
            if (!var) return {};
            if (auto pt = state.ptr_ref_targets.find(var);
                pt != state.ptr_ref_targets.end() && !pt->second.empty()) {
                std::set<ConnKey> keys;
                for (const VarDecl* target : pt->second) {
                    std::set<ConnKey> sub = lookup_var(target);
                    keys.insert(sub.begin(), sub.end());
                }
                return keys;
            }
            return lookup_var(var);
        }
        return {};
    }

    static std::set<ConnKey> derive_conns_from_expr(const Expr* expr,
                                                    const CfgState& state,
                                                    unsigned depth = 0) {
        return derive_identities_from_expr(expr, state, IdentityMapKind::Conn, depth);
    }

    static std::set<ConnKey> derive_record_bases_from_expr(const Expr* expr,
                                                           const CfgState& state,
                                                           unsigned depth = 0) {
        return derive_identities_from_expr(expr, state, IdentityMapKind::Record, depth);
    }

    static std::set<ConnKey> derive_conn_subobjects_from_expr(const Expr* expr,
                                                              const CfgState& state,
                                                              bool require_address,
                                                              bool seen_subobject = false,
                                                              unsigned depth = 0) {
        if (!expr || depth > 8) return {};
        expr = strip_syntax_wrappers(expr);
        if (!expr) return {};
        if (const auto* cast = dyn_cast<CastExpr>(expr)) {
            const bool next_require =
                cast->getCastKind() == CK_ArrayToPointerDecay ? false : require_address;
            return derive_conn_subobjects_from_expr(
                cast->getSubExpr(), state, next_require, seen_subobject, depth + 1);
        }
        auto lookup_subobj = [&](const VarDecl* candidate) -> std::set<ConnKey> {
            if (!candidate) return {};
            if (auto it = state.conn_subobject_aliases.find(candidate);
                it != state.conn_subobject_aliases.end()) {
                return it->second;
            }
            if (seen_subobject) {
                if (auto it = state.conn_aliases.find(candidate); it != state.conn_aliases.end()) {
                    return it->second;
                }
                if (is_tracked_conn_type(candidate->getType()) &&
                    (!candidate->getType()->isPointerType() || !candidate->hasLocalStorage())) {
                    return {ConnKey{candidate, OwnerKey{}, nullptr}};
                }
            }
            return {};
        };
        if (std::set<const VarDecl*> deref_targets = resolve_deref_ptr_storage_targets(expr, state);
            !deref_targets.empty()) {
            std::set<ConnKey> keys;
            for (const VarDecl* target : deref_targets) {
                std::set<ConnKey> sub = lookup_subobj(target);
                keys.insert(sub.begin(), sub.end());
            }
            return keys;
        }
        if (const auto* uop = dyn_cast<UnaryOperator>(expr)) {
            if (is_addr_of_pointer_var(uop, state)) return {};
            if (uop->getOpcode() == UO_AddrOf) {
                return derive_conn_subobjects_from_expr(
                    uop->getSubExpr(), state, false, seen_subobject, depth + 1);
            }
            if (uop->getOpcode() == UO_Deref) {
                return derive_conn_subobjects_from_expr(
                    uop->getSubExpr(), state, true, seen_subobject, depth + 1);
            }
            if (is_pointer_step_unary(uop)) {
                return derive_conn_subobjects_from_expr(
                    uop->getSubExpr(), state, require_address, seen_subobject, depth + 1);
            }
            return {};
        }
        if (const auto* bop = dyn_cast<BinaryOperator>(expr)) {
            if (bop->getOpcode() == BO_Add || bop->getOpcode() == BO_Sub) {
                std::set<ConnKey> targets = derive_conn_subobjects_from_expr(
                    bop->getLHS(), state, require_address, seen_subobject, depth + 1);
                std::set<ConnKey> rhs = derive_conn_subobjects_from_expr(
                    bop->getRHS(), state, require_address, seen_subobject, depth + 1);
                targets.insert(rhs.begin(), rhs.end());
                return targets;
            }
            if (is_pointer_step_assign(bop)) {
                return derive_conn_subobjects_from_expr(
                    bop->getLHS(), state, require_address, seen_subobject, depth + 1);
            }
            if (bop->getOpcode() == BO_Assign) {
                return derive_conn_subobjects_from_expr(
                    bop->getLHS()->getType()->isPointerType() ? bop->getRHS() : bop->getLHS(),
                    state,
                    require_address,
                    seen_subobject,
                    depth + 1);
            }
            if (bop->getOpcode() == BO_Comma) {
                return derive_conn_subobjects_from_expr(
                    bop->getRHS(), state, require_address, seen_subobject, depth + 1);
            }
            return {};
        }
        if (const auto* cond = dyn_cast<ConditionalOperator>(expr)) {
            std::set<ConnKey> targets = derive_conn_subobjects_from_expr(
                cond->getTrueExpr(), state, require_address, seen_subobject, depth + 1);
            std::set<ConnKey> false_targets = derive_conn_subobjects_from_expr(
                cond->getFalseExpr(), state, require_address, seen_subobject, depth + 1);
            targets.insert(false_targets.begin(), false_targets.end());
            return targets;
        }
        if (const auto* sub = dyn_cast<ArraySubscriptExpr>(expr)) {
            if (require_address) return {};
            return derive_conn_subobjects_from_expr(sub->getBase(), state, true, true, depth + 1);
        }
        if (const auto* mem = dyn_cast<MemberExpr>(expr)) {
            if (require_address) return {};
            return derive_conn_subobjects_from_expr(
                mem->getBase(), state, mem->isArrow(), true, depth + 1);
        }
        if (const auto* mcall = dyn_cast<CXXMemberCallExpr>(expr)) {
            if (is_conn_buffer_getter_call(mcall)) {
                const Expr* obj = mcall->getImplicitObjectArgument();
                return derive_conn_subobjects_from_expr(
                    obj, state, obj->getType()->isPointerType(), true, depth + 1);
            }
            if (seen_subobject && is_tracked_conn_type(mcall->getType())) {
                return derive_conns_from_expr(mcall, state, depth + 1);
            }
            return {};
        }
        if (const auto* ocall = dyn_cast<CXXOperatorCallExpr>(expr)) {
            if (seen_subobject && is_tracked_conn_type(ocall->getType())) {
                return derive_conns_from_expr(ocall, state, depth + 1);
            }
            return {};
        }
        if (const auto* ref = dyn_cast<DeclRefExpr>(expr)) {
            const auto* var = dyn_cast<VarDecl>(ref->getDecl());
            if (!var) return {};
            if (auto pt = state.ptr_ref_targets.find(var);
                pt != state.ptr_ref_targets.end() && !pt->second.empty()) {
                std::set<ConnKey> keys;
                for (const VarDecl* target : pt->second) {
                    std::set<ConnKey> sub = lookup_subobj(target);
                    keys.insert(sub.begin(), sub.end());
                }
                return keys;
            }
            return lookup_subobj(var);
        }
        return {};
    }

    struct DeadFlags {
        bool alias = false;
        bool conn = false;
    };

    static DeadFlags expr_dead_deps(const Expr* expr,
                                    const CfgState& state,
                                    bool require_address = false,
                                    unsigned depth = 0) {
        DeadFlags flags;
        if (!expr || depth > 8) return flags;
        expr = strip_syntax_wrappers(expr);
        if (!expr) return flags;
        if (isa<MemberExpr>(expr) || isa<CallExpr>(expr) ||
            (isa<DeclRefExpr>(expr) && expr->getType()->isPointerType())) {
            auto tree = projected_views(expr, state);
            if (auto it = tree.find({}); it != tree.end()) return {it->second.dead, false};
        }
        if (const auto* cast = dyn_cast<CastExpr>(expr)) {
            const bool next_require =
                (cast->getCastKind() == CK_ArrayToPointerDecay)
                    ? false
                    : ((cast->getCastKind() == CK_LValueToRValue) ? true : require_address);
            return expr_dead_deps(cast->getSubExpr(), state, next_require, depth + 1);
        }
        if (std::set<const VarDecl*> deref_targets = resolve_deref_ptr_storage_targets(expr, state);
            !deref_targets.empty()) {
            for (const VarDecl* target : deref_targets) {
                if (state.dead_aliases.count(target)) flags.alias = true;
                if (state.dead_conns.count(target)) flags.conn = true;
            }
            return flags;
        }
        if (const auto* uop = dyn_cast<UnaryOperator>(expr)) {
            if (is_addr_of_pointer_var(uop, state)) return flags;
            if (uop->getOpcode() == UO_AddrOf) {
                return expr_dead_deps(uop->getSubExpr(), state, false, depth + 1);
            }
            if (uop->getOpcode() == UO_Deref) {
                return expr_dead_deps(uop->getSubExpr(), state, true, depth + 1);
            }
            if (is_pointer_step_unary(uop)) {
                return expr_dead_deps(uop->getSubExpr(), state, require_address, depth + 1);
            }
            return flags;
        }
        if (const auto* bop = dyn_cast<BinaryOperator>(expr)) {
            if (bop->getOpcode() == BO_Add || bop->getOpcode() == BO_Sub) {
                const DeadFlags lhs =
                    expr_dead_deps(bop->getLHS(), state, require_address, depth + 1);
                const DeadFlags rhs =
                    expr_dead_deps(bop->getRHS(), state, require_address, depth + 1);
                return {lhs.alias || rhs.alias, lhs.conn || rhs.conn};
            }
            if (is_pointer_step_assign(bop))
                return expr_dead_deps(bop->getLHS(), state, require_address, depth + 1);
            if (bop->getOpcode() == BO_Assign) {
                return expr_dead_deps(
                    bop->getLHS()->getType()->isPointerType() ? bop->getRHS() : bop->getLHS(),
                    state,
                    require_address,
                    depth + 1);
            }
            if (bop->getOpcode() == BO_Comma) {
                return expr_dead_deps(bop->getRHS(), state, require_address, depth + 1);
            }
            return flags;
        }
        if (const auto* cond = dyn_cast<ConditionalOperator>(expr)) {
            const DeadFlags t =
                expr_dead_deps(cond->getTrueExpr(), state, require_address, depth + 1);
            const DeadFlags f =
                expr_dead_deps(cond->getFalseExpr(), state, require_address, depth + 1);
            return {t.alias || f.alias, t.conn || f.conn};
        }
        if (const auto* sub = dyn_cast<ArraySubscriptExpr>(expr)) {
            if (require_address) return flags;
            return expr_dead_deps(sub->getBase(), state, true, depth + 1);
        }
        if (const auto* mem = dyn_cast<MemberExpr>(expr)) {
            if (require_address) return flags;
            return expr_dead_deps(mem->getBase(), state, mem->isArrow(), depth + 1);
        }
        if (const auto* call = dyn_cast<CallExpr>(expr)) {
            for (const auto* source : view_sources(call)) {
                const auto deps =
                    expr_dead_deps(source, state, source->getType()->isPointerType(), depth + 1);
                flags.alias |= deps.alias;
                flags.conn |= deps.conn;
                if (is_tracked_conn_type(call->getType()) ||
                    is_record_ptr_or_ref_type(call->getType())) {
                    for (const ConnKey& ck : derive_owner_conn_keys(source, state)) {
                        if (state.dead_owner_conns.count(ck)) flags.conn = true;
                    }
                }
            }
            if (const auto* member = dyn_cast<CXXMemberCallExpr>(call);
                member && is_conn_buffer_getter_call(member)) {
                const auto* obj = member->getImplicitObjectArgument();
                const auto deps =
                    expr_dead_deps(obj, state, obj->getType()->isPointerType(), depth + 1);
                flags.alias |= deps.alias;
                flags.conn |= deps.conn;
            }
            return flags;
        }
        if (const auto* ref = dyn_cast<DeclRefExpr>(expr)) {
            if (const auto* var = dyn_cast<VarDecl>(ref->getDecl())) {
                flags.alias = state.dead_aliases.count(var) != 0;
                flags.conn = state.dead_conns.count(var) != 0;
                if (auto pt = state.ptr_ref_targets.find(var); pt != state.ptr_ref_targets.end()) {
                    for (const VarDecl* target : pt->second) {
                        if (state.dead_aliases.count(target)) flags.alias = true;
                        if (state.dead_conns.count(target)) flags.conn = true;
                    }
                }
            }
        }
        return flags;
    }

    void report_uaf(SourceLocation loc, SourceRange range, unsigned kind_id, const char* message) {
        const auto& source = context.getSourceManager();
        const SourceLocation exp_loc = source.getExpansionLoc(loc);
        if (!is_runtime_location(exp_loc)) return;
        if (!reported.insert({exp_loc.getRawEncoding(), kind_id}).second) return;
        warnings.report(context, exp_loc, message, source.getExpansionRange(range));
    }

    static bool is_null_ptr_expr(const Expr* expr) {
        expr = strip_wrappers(expr);
        while (const auto* bop = dyn_cast_or_null<BinaryOperator>(expr)) {
            if (bop->getOpcode() == BO_Assign || bop->getOpcode() == BO_Comma) {
                expr = strip_wrappers(bop->getRHS());
                continue;
            }
            break;
        }
        if (!expr) return false;
        if (isa<CXXNullPtrLiteralExpr>(expr) || isa<GNUNullExpr>(expr)) return true;
        if (const auto* il = dyn_cast<IntegerLiteral>(expr)) return il->getValue() == 0;
        return false;
    }

    void check_var_use(const DeclRefExpr* ref, const CfgState& state, bool report_diagnostics) {
        if (!report_diagnostics || !ref) return;
        const auto* var = dyn_cast<VarDecl>(ref->getDecl());
        if (!var) return;
        auto check_one = [&](const VarDecl* candidate) -> bool {
            if (!candidate) return false;
            if (state.dead_aliases.count(candidate)) {
                report_uaf(
                    ref->getLocation(),
                    ref->getSourceRange(),
                    1,
                    "use of pointer or reference alias after owning lease/slot was released or "
                    "overwritten");
                return true;
            }
            if (state.dead_conns.count(candidate)) {
                report_uaf(ref->getLocation(),
                           ref->getSourceRange(),
                           2,
                           "use of connection or pooled object after close/free on this path");
                return true;
            }
            return false;
        };
        if (check_one(var)) return;
        if (auto pt = state.ptr_ref_targets.find(var); pt != state.ptr_ref_targets.end()) {
            for (const VarDecl* target : pt->second) {
                if (check_one(target)) return;
            }
        }
    }

    static bool is_stable_lease_type(QualType type) {
        type = type.getNonReferenceType();
        if (type->isPointerType()) type = type->getPointeeType();
        const auto* rec = type->getAsCXXRecordDecl();
        return rec && annotated_record(rec, "safecpp.stable_lease");
    }

    static void collect_direct_reenter_kinds(const Decl* decl, std::set<std::string>& out) {
        if (!decl) return;
        for (const auto* attr : decl->specific_attrs<AnnotateAttr>()) {
            llvm::StringRef name = attr->getAnnotation();
            if (name.consume_front("safecpp.may_reenter.")) out.insert(name.str());
        }
    }

    static bool is_nonthrowing_exception_spec(ExceptionSpecificationType spec) {
        return spec == EST_BasicNoexcept || spec == EST_NoexceptTrue || spec == EST_DynamicNone;
    }

    static bool dtor_may_throw(const CXXDestructorDecl* dtor) {
        if (!dtor || dtor->isTrivial()) return false;
        if (const auto* proto = dtor->getType()->getAs<FunctionProtoType>()) {
            if (proto->canThrow() == CT_Cannot) return false;
        }
        return !is_nonthrowing_exception_spec(dtor->getExceptionSpecType());
    }

    static bool type_dtor_may_throw(QualType type, const ASTContext& ctx) {
        if (type.isNull() || type->isReferenceType() || type->isDependentType()) return false;
        type = ctx.getBaseElementType(type);
        const auto* rec = type->getAsCXXRecordDecl();
        if (!rec || !rec->hasDefinition()) return false;
        return dtor_may_throw(rec->getDestructor());
    }

    static bool has_constant_evaluated_init(const VarDecl* var, const ASTContext& ctx) {
        if (!var || !var->hasInit() ||
            (var->getDeclContext() && var->getDeclContext()->isDependentContext()) ||
            var->getType()->isDependentType())
            return false;
        const Expr* init = var->getInit();
        if (!init || init->isTypeDependent() || init->isValueDependent()) return false;
        if (var->isConstexpr() || var->hasAttr<ConstInitAttr>()) return true;
        if (var->isStaticLocal() || var->hasGlobalStorage())
            return var->hasConstantInitialization();
        if (var->getType().isConstQualified() && var->mightBeUsableInConstantExpressions(ctx) &&
            var->isUsableInConstantExpressions(ctx))
            return true;
        return false;
    }

    static bool init_expr_may_throw(const Expr* expr, ASTContext& ctx, unsigned depth = 0) {
        if (!expr) return false;
        if (depth > 32) return true;
        if (isa<CXXThrowExpr>(expr)) return true;
        if (isa<CXXNoexceptExpr, UnaryExprOrTypeTraitExpr, RequiresExpr, ConstantExpr>(expr))
            return false;
        if (const auto* lambda = dyn_cast<LambdaExpr>(expr)) {
            for (const Expr* init : lambda->capture_inits()) {
                if (init_expr_may_throw(init, ctx, depth + 1)) return true;
            }
            return false;
        }
        if (const auto* list = dyn_cast<InitListExpr>(expr)) {
            const InitListExpr* sem = list->isSemanticForm() ? list : list->getSemanticForm();
            const InitListExpr* target = sem ? sem : list;
            for (const Expr* init : target->inits()) {
                if (init_expr_may_throw(init, ctx, depth + 1)) return true;
            }
            if (target->getType()->isArrayType() && target->hasArrayFiller() &&
                init_expr_may_throw(target->getArrayFiller(), ctx, depth + 1))
                return true;
            return false;
        }
        if (const auto* paren = dyn_cast<CXXParenListInitExpr>(expr)) {
            for (const Expr* init : paren->getInitExprs()) {
                if (init_expr_may_throw(init, ctx, depth + 1)) return true;
            }
            if (paren->getType()->isArrayType()) {
                if (const Expr* filler = paren->getArrayFiller();
                    filler && init_expr_may_throw(filler, ctx, depth + 1))
                    return true;
            }
            return false;
        }
        if (const auto* dc = dyn_cast<CXXDynamicCastExpr>(expr);
            dc && dc->getTypeAsWritten()->isReferenceType())
            return true;
        if (const auto* call = dyn_cast<CallExpr>(expr)) {
            if (call->isUnevaluatedBuiltinCall(ctx)) return false;
            const FunctionDecl* callee = call->getDirectCallee();
            QualType type = callee ? callee->getType() : call->getCallee()->getType();
            while (type->isPointerType() || type->isReferenceType()) type = type->getPointeeType();
            const auto* proto = type->getAs<FunctionProtoType>();
            if (!proto || !is_nonthrowing_exception_spec(proto->getExceptionSpecType()))
                return true;
        } else if (const auto* ctor = dyn_cast<CXXConstructExpr>(expr)) {
            const CXXConstructorDecl* decl = ctor->getConstructor();
            if (!decl || (!decl->isTrivial() &&
                          !is_nonthrowing_exception_spec(decl->getExceptionSpecType())))
                return true;
        } else if (const auto* alloc = dyn_cast<CXXNewExpr>(expr)) {
            const FunctionDecl* op_new = alloc->getOperatorNew();
            if (!op_new || !is_nonthrowing_exception_spec(op_new->getExceptionSpecType()))
                return true;
        } else if (const auto* del = dyn_cast<CXXDeleteExpr>(expr)) {
            if (type_dtor_may_throw(del->getDestroyedType(), ctx)) return true;
        } else if (const auto* ti = dyn_cast<CXXTypeidExpr>(expr)) {
            if (ti->isTypeOperand() || !ti->isPotentiallyEvaluated()) return false;
            const Expr* operand = ti->getExprOperand()->IgnoreParenImpCasts();
            if (const auto* deref = dyn_cast<UnaryOperator>(operand);
                deref && deref->getOpcode() == UO_Deref) {
                const auto* rec = deref->getType().getNonReferenceType()->getAsCXXRecordDecl();
                const Expr* ptr = deref->getSubExpr()->IgnoreParenImpCasts();
                const auto* addr = dyn_cast<UnaryOperator>(ptr);
                if (rec && rec->isPolymorphic() && !(addr && addr->getOpcode() == UO_AddrOf) &&
                    !isa<CXXThisExpr>(ptr))
                    return true;
            }
            return init_expr_may_throw(ti->getExprOperand(), ctx, depth + 1);
        } else if (const auto* gs = dyn_cast<GenericSelectionExpr>(expr);
                   gs && !gs->isResultDependent()) {
            return init_expr_may_throw(gs->getResultExpr(), ctx, depth + 1);
        } else if (const auto* se = dyn_cast<StmtExpr>(expr)) {
            return stmt_may_throw(se->getSubStmt(), ctx, depth + 1);
        } else if (const auto* bind = dyn_cast<CXXBindTemporaryExpr>(expr)) {
            if ((bind->getTemporary() && dtor_may_throw(bind->getTemporary()->getDestructor())) ||
                type_dtor_may_throw(bind->getType(), ctx))
                return true;
        } else if (const auto* def_arg = dyn_cast<CXXDefaultArgExpr>(expr)) {
            return init_expr_may_throw(def_arg->getExpr(), ctx, depth + 1);
        } else if (const auto* def_init = dyn_cast<CXXDefaultInitExpr>(expr)) {
            return init_expr_may_throw(def_init->getExpr(), ctx, depth + 1);
        }
        for (const Stmt* child : expr->children()) {
            if (const auto* child_expr = dyn_cast_or_null<Expr>(child);
                child_expr && init_expr_may_throw(child_expr, ctx, depth + 1))
                return true;
        }
        return false;
    }

    static bool array_type_may_have_multiple_elements(QualType type, const ASTContext& ctx) {
        type = type.getCanonicalType();
        if (!type->isArrayType()) return false;
        bool any_gt1 = false;
        while (const auto* arr = ctx.getAsArrayType(type)) {
            const auto* cat = dyn_cast<ConstantArrayType>(arr);
            if (!cat) return true;
            if (cat->getSize().isZero()) return false;
            if (cat->getSize().ugt(1)) any_gt1 = true;
            type = arr->getElementType();
        }
        return any_gt1;
    }

    static bool new_array_may_have_multiple_elements(const CXXNewExpr* expr,
                                                     const ASTContext& ctx) {
        if (!expr || !expr->isArray()) return false;
        if (const Expr* size_expr = expr->getArraySize().value_or(nullptr)) {
            auto val = size_expr->getIntegerConstantExpr(ctx);
            if (!val || val->isNegative() || val->getActiveBits() > 64) return true;
            const uint64_t outer = val->getZExtValue();
            if (outer == 0) return false;
            if (outer > 1) return true;
        } else {
            return true;
        }
        return array_type_may_have_multiple_elements(expr->getAllocatedType(), ctx);
    }

    static bool array_init_loop_may_have_multiple_elements(const ArrayInitLoopExpr* loop,
                                                           const ASTContext& ctx) {
        if (!loop) return false;
        if (loop->getArraySize().isZero()) return false;
        if (loop->getArraySize().ugt(1)) return true;
        return array_type_may_have_multiple_elements(loop->getType(), ctx);
    }

    static bool stmt_may_throw(const Stmt* stmt,
                               ASTContext& ctx,
                               unsigned depth = 0,
                               bool is_ctor_function_try = false) {
        if (!stmt) return false;
        if (depth > 32) return true;
        if (const auto* expr = dyn_cast<Expr>(stmt)) return init_expr_may_throw(expr, ctx, depth);
        if (const auto* try_stmt = dyn_cast<CXXTryStmt>(stmt)) {
            bool has_catch_all = false;
            for (unsigned i = 0; i < try_stmt->getNumHandlers(); ++i) {
                const CXXCatchStmt* handler = try_stmt->getHandler(i);
                if (!handler) continue;
                if (!handler->getExceptionDecl()) has_catch_all = true;
                if (stmt_may_throw(handler->getHandlerBlock(), ctx, depth + 1)) return true;
            }
            if ((is_ctor_function_try || !has_catch_all) &&
                stmt_may_throw(try_stmt->getTryBlock(), ctx, depth + 1))
                return true;
            return false;
        }
        if (const auto* if_stmt = dyn_cast<IfStmt>(stmt)) {
            if (if_stmt->isConsteval()) {
                const Stmt* runtime_branch =
                    if_stmt->isNonNegatedConsteval() ? if_stmt->getElse() : if_stmt->getThen();
                return runtime_branch && stmt_may_throw(runtime_branch, ctx, depth + 1);
            }
            if (if_stmt->isConstexpr()) {
                if (auto selected = if_stmt->getNondiscardedCase(ctx)) {
                    if (if_stmt->getInit() && stmt_may_throw(if_stmt->getInit(), ctx, depth + 1))
                        return true;
                    if (if_stmt->getConditionVariableDeclStmt() &&
                        stmt_may_throw(if_stmt->getConditionVariableDeclStmt(), ctx, depth + 1))
                        return true;
                    return *selected && stmt_may_throw(*selected, ctx, depth + 1);
                }
            }
        }
        if (const auto* decl_stmt = dyn_cast<DeclStmt>(stmt)) {
            for (const Decl* d : decl_stmt->decls()) {
                if (const auto* var = dyn_cast<VarDecl>(d)) {
                    if (var->hasInit() && !has_constant_evaluated_init(var, ctx) &&
                        init_expr_may_throw(var->getInit(), ctx, depth + 1))
                        return true;
                    if (var->hasLocalStorage() && !var->getType()->isReferenceType() &&
                        type_dtor_may_throw(var->getType(), ctx))
                        return true;
                }
            }
            return false;
        }
        for (const Stmt* child : stmt->children()) {
            if (child && stmt_may_throw(child, ctx, depth + 1)) return true;
        }
        return false;
    }

    static bool new_cleanup_delete_reachable(const CXXNewExpr* expr, ASTContext& ctx) {
        if (!expr || !expr->getOperatorDelete() || !ctx.getLangOpts().CXXExceptions) return false;
        if (!expr->hasInitializer() || !expr->getInitializer()) return false;
        return init_expr_may_throw(expr->getInitializer(), ctx);
    }

    struct DirectCallCollector : RecursiveASTVisitor<DirectCallCollector> {
        ASTContext& ctx;
        std::set<const FunctionDecl*>& callees;
        std::set<std::string>& direct_kinds;
        unsigned default_depth = 0;
        DirectCallCollector(ASTContext& ctx,
                            std::set<const FunctionDecl*>& callees,
                            std::set<std::string>& direct_kinds)
            : ctx(ctx), callees(callees), direct_kinds(direct_kinds) {}
        static bool collector_dtor_may_matter(const CXXDestructorDecl* dtor) {
            if (!dtor) return false;
            if (!dtor->isTrivial()) return true;
            std::set<std::string> probe;
            for (const FunctionDecl* redecl : dtor->redecls())
                collect_direct_reenter_kinds(redecl, probe);
            return !probe.empty();
        }
        void add_record_dtor(QualType type) {
            if (type.isNull() || type->isReferenceType() || type->isDependentType()) return;
            type = ctx.getBaseElementType(type);
            if (const auto* rec = type->getAsCXXRecordDecl(); rec && rec->hasDefinition()) {
                if (const auto* dtor = rec->getDestructor(); collector_dtor_may_matter(dtor))
                    callees.insert(dtor->getCanonicalDecl());
            }
        }
        bool TraverseCXXRecordDecl(CXXRecordDecl*) { return true; }
        bool TraverseRecordDecl(RecordDecl*) { return true; }
        bool TraverseFunctionDecl(FunctionDecl*) { return true; }
        bool TraverseLambdaExpr(LambdaExpr* lambda) {
            if (!lambda) return true;
            // Capture initializers execute when constructing the lambda, whereas
            // the lambda body only runs when its call operator is invoked.
            for (Expr* init : lambda->capture_inits()) {
                if (init && !TraverseStmt(init)) return false;
            }
            return true;
        }
        bool TraverseUnaryExprOrTypeTraitExpr(UnaryExprOrTypeTraitExpr*) { return true; }
        bool TraverseCXXNoexceptExpr(CXXNoexceptExpr*) { return true; }
        bool TraverseRequiresExpr(RequiresExpr*) { return true; }
        bool TraverseConstantExpr(ConstantExpr*) { return true; }
        bool TraverseVarDecl(VarDecl* var) {
            if (!var) return true;
            if (has_constant_evaluated_init(var, ctx)) return VisitVarDecl(var);
            return RecursiveASTVisitor<DirectCallCollector>::TraverseVarDecl(var);
        }
        bool TraverseDecltypeTypeLoc(DecltypeTypeLoc, bool = true) { return true; }
        bool TraverseDecltypeType(DecltypeType*, bool = true) { return true; }
        bool TraverseTypeOfExprTypeLoc(TypeOfExprTypeLoc, bool = true) { return true; }
        bool TraverseTypeOfExprType(TypeOfExprType*, bool = true) { return true; }
        bool TraverseCXXTypeidExpr(CXXTypeidExpr* expr) {
            if (!expr || expr->isTypeOperand() || !expr->isPotentiallyEvaluated()) return true;
            return TraverseStmt(expr->getExprOperand());
        }
        bool TraverseCXXDefaultArgExpr(CXXDefaultArgExpr* expr) {
            if (!expr || !expr->getExpr() || default_depth > 16) return true;
            llvm::SaveAndRestore<unsigned> guard(default_depth, default_depth + 1);
            return TraverseStmt(const_cast<Expr*>(expr->getExpr()));
        }
        bool TraverseCXXDefaultInitExpr(CXXDefaultInitExpr* expr) {
            if (!expr || !expr->getExpr() || default_depth > 16) return true;
            llvm::SaveAndRestore<unsigned> guard(default_depth, default_depth + 1);
            return TraverseStmt(const_cast<Expr*>(expr->getExpr()));
        }
        void collect_agg_unwind_dtors(llvm::ArrayRef<const Expr*> inits,
                                      QualType type,
                                      const Expr* filler = nullptr) {
            if (!ctx.getLangOpts().CXXExceptions) return;
            bool later_may_throw = false;
            if (filler && init_expr_may_throw(filler, ctx)) {
                later_may_throw = true;
                const auto* cat = ctx.getAsConstantArrayType(type.getCanonicalType());
                if (!cat || cat->getSize().ugt(1)) add_record_dtor(filler->getType());
            }
            for (auto it = inits.rbegin(); it != inits.rend(); ++it) {
                const Expr* elem = *it;
                if (!elem) continue;
                if (later_may_throw) add_record_dtor(elem->getType());
                if (init_expr_may_throw(elem, ctx)) later_may_throw = true;
            }
        }
        bool TraverseInitListExpr(InitListExpr* list, DataRecursionQueue* queue = nullptr) {
            if (!list) return true;
            // Visit the semantic form so compiler-synthesized CXXDefaultInitExpr
            // elements in aggregate initializers like `Agg a{};` are collected.
            InitListExpr* semantic = list->isSemanticForm() ? list : list->getSemanticForm();
            InitListExpr* target = semantic ? semantic : list;
            Expr* filler = target->getType()->isArrayType() && target->hasArrayFiller()
                               ? target->getArrayFiller()
                               : nullptr;
            if (target->getType()->isRecordType() || target->getType()->isArrayType())
                collect_agg_unwind_dtors(
                    {target->getInits(), target->getNumInits()}, target->getType(), filler);
            if (!TraverseSynOrSemInitListExpr(target, queue)) return false;
            // InitListExpr::children() does not include the array filler expression.
            return !filler || TraverseStmt(filler);
        }
        bool TraverseCXXParenListInitExpr(CXXParenListInitExpr* expr) {
            if (!expr) return true;
            Expr* filler = expr->getType()->isArrayType() ? expr->getArrayFiller() : nullptr;
            if (expr->getType()->isRecordType() || expr->getType()->isArrayType())
                collect_agg_unwind_dtors(expr->getInitExprs(), expr->getType(), filler);
            if (!RecursiveASTVisitor<DirectCallCollector>::TraverseCXXParenListInitExpr(expr))
                return false;
            // CXXParenListInitExpr::children() does not include the array filler expression.
            return !filler || TraverseStmt(filler);
        }
        bool TraverseIfStmt(IfStmt* stmt) {
            if (!stmt) return true;
            if (stmt->isConsteval()) {
                Stmt* runtime_branch =
                    stmt->isNonNegatedConsteval() ? stmt->getElse() : stmt->getThen();
                return !runtime_branch || TraverseStmt(runtime_branch);
            }
            if (stmt->isConstexpr()) {
                if (auto selected = stmt->getNondiscardedCase(ctx)) {
                    if (stmt->getInit() && !TraverseStmt(stmt->getInit())) return false;
                    if (stmt->getConditionVariableDeclStmt() &&
                        !TraverseStmt(stmt->getConditionVariableDeclStmt()))
                        return false;
                    return !*selected || TraverseStmt(*selected);
                }
            }
            return RecursiveASTVisitor<DirectCallCollector>::TraverseIfStmt(stmt);
        }
        bool VisitCXXConstructExpr(const CXXConstructExpr* ctor) {
            if (const CXXConstructorDecl* decl = ctor->getConstructor())
                callees.insert(decl->getCanonicalDecl());
            if (ctx.getLangOpts().CXXExceptions && init_expr_may_throw(ctor, ctx) &&
                array_type_may_have_multiple_elements(ctor->getType(), ctx))
                add_record_dtor(ctor->getType());
            return true;
        }
        bool VisitArrayInitLoopExpr(const ArrayInitLoopExpr* loop) {
            if (loop && ctx.getLangOpts().CXXExceptions &&
                init_expr_may_throw(loop->getSubExpr(), ctx) &&
                array_init_loop_may_have_multiple_elements(loop, ctx))
                add_record_dtor(loop->getType());
            return true;
        }
        bool VisitVarDecl(const VarDecl* var) {
            if (var && !var->hasGlobalStorage() && !var->isImplicit() && !isa<ParmVarDecl>(var))
                add_record_dtor(var->getType());
            return true;
        }
        bool VisitCXXBindTemporaryExpr(const CXXBindTemporaryExpr* expr) {
            if (expr && expr->getTemporary()) {
                if (const auto* dtor = expr->getTemporary()->getDestructor();
                    collector_dtor_may_matter(dtor))
                    callees.insert(dtor->getCanonicalDecl());
            }
            return true;
        }
        bool VisitCXXNewExpr(const CXXNewExpr* expr) {
            if (!expr) return true;
            if (const FunctionDecl* op_new = expr->getOperatorNew())
                callees.insert(op_new->getCanonicalDecl());
            if (new_cleanup_delete_reachable(expr, ctx))
                callees.insert(expr->getOperatorDelete()->getCanonicalDecl());
            if (ctx.getLangOpts().CXXExceptions && expr->isArray() && expr->getInitializer() &&
                init_expr_may_throw(expr->getInitializer(), ctx) &&
                new_array_may_have_multiple_elements(expr, ctx))
                add_record_dtor(expr->getAllocatedType());
            return true;
        }
        bool VisitCXXDeleteExpr(const CXXDeleteExpr* expr) {
            if (!expr) return true;
            add_record_dtor(expr->getDestroyedType());
            if (const FunctionDecl* op_del = expr->getOperatorDelete())
                callees.insert(op_del->getCanonicalDecl());
            return true;
        }
        bool TraverseCallExpr(CallExpr* call) {
            if (!call) return true;
            if (call->isUnevaluatedBuiltinCall(ctx)) return true;
            return RecursiveASTVisitor<DirectCallCollector>::TraverseCallExpr(call);
        }
        bool VisitCallExpr(const CallExpr* call) {
            if (const auto* callee = call->getDirectCallee()) {
                callees.insert(callee->getCanonicalDecl());
            } else if (const auto* callee_expr = call->getCallee()) {
                const Expr* base = strip_wrappers(callee_expr);
                if (const auto* uop = dyn_cast_or_null<UnaryOperator>(base);
                    uop && uop->getOpcode() == UO_Deref)
                    base = strip_wrappers(uop->getSubExpr());
                if (const auto* ref = dyn_cast_or_null<DeclRefExpr>(base))
                    collect_direct_reenter_kinds(ref->getDecl(), direct_kinds);
                else if (const auto* mem = dyn_cast_or_null<MemberExpr>(base))
                    collect_direct_reenter_kinds(mem->getMemberDecl(), direct_kinds);
            }
            return true;
        }
    };

    void collect_default_reenter_kinds(const Expr* expr, std::set<std::string>& kinds) {
        if (!expr) return;
        std::set<const FunctionDecl*> callees;
        DirectCallCollector collector(context, callees, kinds);
        collector.TraverseStmt(const_cast<Expr*>(expr));
        for (const FunctionDecl* target : callees) {
            const auto& sub = function_reenter_kinds(target);
            kinds.insert(sub.begin(), sub.end());
        }
    }

    static const CXXDefaultArgExpr* unwrap_default_arg(const Expr* arg) {
        while (arg) {
            arg = arg->IgnoreParenImpCasts();
            if (const auto* mat = dyn_cast<MaterializeTemporaryExpr>(arg)) {
                arg = mat->getSubExpr();
            } else if (const auto* bind = dyn_cast<CXXBindTemporaryExpr>(arg)) {
                arg = bind->getSubExpr();
            } else if (const auto* cleanups = dyn_cast<ExprWithCleanups>(arg)) {
                arg = cleanups->getSubExpr();
            } else {
                break;
            }
        }
        return dyn_cast_or_null<CXXDefaultArgExpr>(arg);
    }

    const std::set<std::string>& function_reenter_kinds(const FunctionDecl* fn) {
        static const std::set<std::string> empty;
        if (!fn) return empty;
        fn = fn->getCanonicalDecl();
        if (auto it = reenter_summary_cache.find(fn); it != reenter_summary_cache.end())
            return it->second;

        // Collect reachable uncached call-graph component and solve to fixed point
        // so mutual recursion cycles (a <-> b) always receive identical summaries.
        std::map<const FunctionDecl*, std::set<std::string>> local_kinds;
        std::map<const FunctionDecl*, std::set<const FunctionDecl*>> edges;
        std::deque<const FunctionDecl*> queue{fn};
        local_kinds.try_emplace(fn);

        auto dtor_may_matter = [](const CXXDestructorDecl* dtor) {
            if (!dtor) return false;
            if (!dtor->isTrivial()) return true;
            std::set<std::string> probe;
            for (const FunctionDecl* redecl : dtor->redecls())
                collect_direct_reenter_kinds(redecl, probe);
            return !probe.empty();
        };

        auto record_edge = [&](const FunctionDecl* caller,
                               const FunctionDecl* target,
                               std::set<std::string>& kinds) {
            if (!target) return;
            target = target->getCanonicalDecl();
            if (auto cached = reenter_summary_cache.find(target);
                cached != reenter_summary_cache.end()) {
                kinds.insert(cached->second.begin(), cached->second.end());
            } else {
                edges[caller].insert(target);
                if (local_kinds.try_emplace(target).second) queue.push_back(target);
            }
        };

        while (!queue.empty()) {
            const FunctionDecl* cur = queue.front();
            queue.pop_front();
            auto& kinds = local_kinds[cur];
            for (const FunctionDecl* redecl : cur->redecls())
                collect_direct_reenter_kinds(redecl, kinds);
            if (const auto* dtor = dyn_cast<CXXDestructorDecl>(cur)) {
                if (const auto* rec = dtor->getParent(); rec && rec->hasDefinition()) {
                    for (const auto& base : rec->bases()) {
                        QualType bt = context.getBaseElementType(base.getType());
                        if (const auto* brec = bt->getAsCXXRecordDecl();
                            brec && brec->hasDefinition()) {
                            if (const auto* bdtor = brec->getDestructor(); dtor_may_matter(bdtor))
                                record_edge(cur, bdtor, kinds);
                        }
                    }
                    if (!rec->isUnion()) {
                        for (const auto* field : rec->fields()) {
                            QualType ft = field->getType();
                            if (ft->isReferenceType() || ft->isDependentType()) continue;
                            ft = context.getBaseElementType(ft);
                            if (const auto* frec = ft->getAsCXXRecordDecl();
                                frec && frec->hasDefinition()) {
                                if (const auto* fdtor = frec->getDestructor();
                                    dtor_may_matter(fdtor))
                                    record_edge(cur, fdtor, kinds);
                            }
                        }
                    }
                }
            }
            const FunctionDecl* def = nullptr;
            if (!cur->hasBody(def) || !def || !def->getBody()) continue;
            std::set<const FunctionDecl*> callees;
            DirectCallCollector collector(context, callees, kinds);
            collector.TraverseStmt(def->getBody());
            if (const auto* ctor = dyn_cast<CXXConstructorDecl>(def)) {
                for (const CXXCtorInitializer* init : ctor->inits()) {
                    if (!init || !init->getInit()) continue;
                    if (const auto* die = dyn_cast<CXXDefaultInitExpr>(init->getInit()))
                        collector.TraverseStmt(const_cast<Expr*>(die->getExpr()));
                    else
                        collector.TraverseStmt(init->getInit());
                }
                if (context.getLangOpts().CXXExceptions) {
                    bool later_may_throw =
                        def->getBody() &&
                        stmt_may_throw(def->getBody(), context, 0, /*is_ctor_function_try=*/true);
                    llvm::SmallVector<const CXXCtorInitializer*, 8> inits(ctor->inits().begin(),
                                                                          ctor->inits().end());
                    for (auto it = inits.rbegin(); it != inits.rend(); ++it) {
                        const CXXCtorInitializer* init = *it;
                        if (!init) continue;
                        if (later_may_throw) {
                            if (init->isBaseInitializer()) {
                                collector.add_record_dtor(QualType(init->getBaseClass(), 0));
                            } else if (init->isAnyMemberInitializer()) {
                                collector.add_record_dtor(init->getAnyMember()->getType());
                            } else if (init->isDelegatingInitializer()) {
                                if (const auto* rec = ctor->getParent();
                                    rec && rec->hasDefinition()) {
                                    if (const auto* dtor = rec->getDestructor();
                                        DirectCallCollector::collector_dtor_may_matter(dtor))
                                        callees.insert(dtor->getCanonicalDecl());
                                }
                            }
                        }
                        if (const Expr* ie = init->getInit()) {
                            if (init_expr_may_throw(ie, context)) later_may_throw = true;
                        }
                    }
                }
            }
            for (const FunctionDecl* target : callees) record_edge(cur, target, kinds);
        }

        bool changed = true;
        while (changed) {
            changed = false;
            for (const auto& [caller, targets] : edges) {
                auto& caller_kinds = local_kinds[caller];
                const size_t before = caller_kinds.size();
                for (const FunctionDecl* target : targets) {
                    const auto& tk = local_kinds[target];
                    caller_kinds.insert(tk.begin(), tk.end());
                }
                if (caller_kinds.size() != before) changed = true;
            }
        }

        for (auto& [node, kinds] : local_kinds) reenter_summary_cache[node] = std::move(kinds);
        return reenter_summary_cache[fn];
    }

    std::set<std::string> call_reenter_kinds(const CallExpr* call) {
        std::set<std::string> kinds;
        if (!call) return kinds;
        if (const auto* callee = call->getDirectCallee()) {
            const auto& sub = function_reenter_kinds(callee);
            kinds.insert(sub.begin(), sub.end());
        }
        for (const Expr* arg : call->arguments()) {
            if (const auto* def_arg = unwrap_default_arg(arg))
                collect_default_reenter_kinds(def_arg->getExpr(), kinds);
        }
        if (const Expr* callee_expr = call->getCallee()) {
            const Expr* base = strip_wrappers(callee_expr);
            if (const auto* uop = dyn_cast_or_null<UnaryOperator>(base);
                uop && uop->getOpcode() == UO_Deref)
                base = strip_wrappers(uop->getSubExpr());
            if (const auto* ref = dyn_cast_or_null<DeclRefExpr>(base))
                collect_direct_reenter_kinds(ref->getDecl(), kinds);
            else if (const auto* mem = dyn_cast_or_null<MemberExpr>(base))
                collect_direct_reenter_kinds(mem->getMemberDecl(), kinds);
        }
        return kinds;
    }

    static const CXXRecordDecl* record_for_owner_key(const OwnerKey& key,
                                                     const FunctionDecl* current_fn) {
        QualType t;
        if (key.field2)
            t = key.field2->getType();
        else if (key.field1)
            t = key.field1->getType();
        else if (key.base)
            t = key.base->getType();
        else if (const auto* method = dyn_cast_or_null<CXXMethodDecl>(current_fn))
            return method->getParent();
        if (t.isNull()) return nullptr;
        t = t.getNonReferenceType();
        if (t->isPointerType()) t = t->getPointeeType();
        return t->getAsCXXRecordDecl();
    }

    static bool record_matches_reenter(const CXXRecordDecl* rec,
                                       const std::set<std::string>& kinds) {
        if (kinds.count("all")) return true;
        if (!rec) return false;
        const auto* def = rec->getDefinition();
        const auto* target = def ? def : rec;
        for (const auto* attr : target->specific_attrs<AnnotateAttr>()) {
            llvm::StringRef name = attr->getAnnotation();
            if (name.consume_front("safecpp.owner_kind.") && kinds.count(name.str())) return true;
        }
        return false;
    }

    bool var_in_lexical_scope_of(const VarDecl* var, const Stmt* stmt) const {
        if (!var || !stmt) return false;
        if (isa<ParmVarDecl>(var)) return true;
        const auto decl_parents = context.getParents(*var);
        if (decl_parents.empty()) return false;
        const Stmt* decl_stmt = decl_parents[0].get<DeclStmt>();
        if (!decl_stmt) return false;
        const auto scope_parents = context.getParents(*decl_stmt);
        if (scope_parents.empty()) return false;
        const Stmt* scope = scope_parents[0].get<Stmt>();
        if (!scope) return false;
        DynTypedNode cur = DynTypedNode::create(*stmt);
        for (unsigned depth = 0; depth < 128; ++depth) {
            if (cur.get<Stmt>() == scope) return true;
            const auto parents = context.getParents(cur);
            if (parents.empty()) break;
            cur = parents[0];
        }
        return false;
    }

    bool owner_pinned_by_stable_lease(const OwnerKey& owner,
                                      const CfgState& state,
                                      const Stmt* site) const {
        for (const auto& [lease_var, pinned] : state.stable_leases) {
            if (!var_in_lexical_scope_of(lease_var, site)) continue;
            for (const OwnerKey& p : pinned) {
                if (owner.same_base(p)) return true;
            }
        }
        return false;
    }

    bool conn_pinned_by_stable_lease(const ConnKey& ck,
                                     const CfgState& state,
                                     const Stmt* site) const {
        for (const auto& [lease_var, pinned] : state.stable_conn_leases) {
            if (!var_in_lexical_scope_of(lease_var, site)) continue;
            if (pinned.count(ck)) return true;
        }
        return false;
    }

    void bind_stable_lease_from_init(const VarDecl* var, const Expr* init, CfgState& state) const {
        if (!var || !init || !is_stable_lease_type(var->getType())) return;
        std::set<OwnerKey> pinned_owners;
        std::set<ConnKey> pinned_conns;
        auto inspect_arg = [&](const Expr* arg) {
            if (!arg) return;
            for (OwnerKey k : extract_owner_keys(arg, state))
                pinned_owners.insert(k.without_region());
            for (const ConnKey& ck : derive_conns_from_expr(arg, state)) pinned_conns.insert(ck);
        };
        const Expr* e = strip_wrappers(init);
        if (const auto* ctor = dyn_cast_or_null<CXXConstructExpr>(e)) {
            for (const Expr* arg : ctor->arguments()) inspect_arg(arg);
        } else if (const auto* mcall = dyn_cast_or_null<CXXMemberCallExpr>(e)) {
            inspect_arg(mcall->getImplicitObjectArgument());
            for (const Expr* arg : mcall->arguments()) inspect_arg(arg);
        } else if (const auto* call = dyn_cast_or_null<CallExpr>(e)) {
            for (const Expr* arg : call->arguments()) inspect_arg(arg);
        }
        if (!pinned_owners.empty()) state.stable_leases[var] = std::move(pinned_owners);
        if (!pinned_conns.empty()) state.stable_conn_leases[var] = std::move(pinned_conns);
    }

    static void erase_stable_lease_pins(const Expr* obj, CfgState& state) {
        if (!obj) return;
        auto erase_var = [&](const VarDecl* lease_var) {
            if (!lease_var) return;
            state.stable_leases.erase(lease_var);
            state.stable_conn_leases.erase(lease_var);
        };
        erase_var(extract_direct_var(obj));
        if (is_tracked_conn_type(obj->getType())) {
            for (const ConnKey& ck : derive_conns_from_expr(obj, state)) {
                if (ck.root && !ck.owner.valid) erase_var(ck.root);
            }
        } else if (is_tracked_owner_type(obj->getType())) {
            for (const OwnerKey& ok : extract_owner_keys(obj, state)) {
                if (ok.valid && ok.base && !ok.field1 && !ok.field2) erase_var(ok.base);
            }
        } else {
            for (const ConnKey& ck : derive_record_bases_from_expr(obj, state)) {
                if (ck.root && !ck.owner.valid) erase_var(ck.root);
            }
        }
    }

    void apply_reenter_kinds(const Stmt* origin,
                             const std::set<std::string>& kinds,
                             CfgState& state,
                             bool report_diagnostics,
                             SourceLocation diag_loc = {},
                             SourceRange diag_range = {}) {
        if (!origin || kinds.empty()) return;
        if (report_diagnostics && current_function &&
            annotated(current_function, "safecpp.no_reenter")) {
            if (diag_loc.isInvalid()) {
                if (const auto* expr = dyn_cast<Expr>(origin))
                    diag_loc = expr->getExprLoc();
                else
                    diag_loc = origin->getBeginLoc();
            }
            if (diag_range.isInvalid()) diag_range = origin->getSourceRange();
            report_uaf(
                diag_loc, diag_range, 4, "SAFECPP_NO_REENTER function invokes reentrant call");
        }
        for (const auto& [var, owners] : state.aliases) {
            for (const OwnerKey& held : owners) {
                if (record_matches_reenter(record_for_owner_key(held, current_function), kinds) &&
                    !owner_pinned_by_stable_lease(held, state, origin)) {
                    state.dead_aliases.insert(var);
                    break;
                }
            }
        }
        invalidate_views(state, [&](const OwnerKey& owner) {
            return record_matches_reenter(record_for_owner_key(owner, current_function), kinds) &&
                   !owner_pinned_by_stable_lease(owner, state, origin);
        });
        for (const auto& [var, targets] : state.conn_aliases) {
            for (const ConnKey& ck : targets) {
                const CXXRecordDecl* rec = nullptr;
                if (ck.root) {
                    QualType t = ck.root->getType().getNonReferenceType();
                    if (t->isPointerType()) t = t->getPointeeType();
                    rec = t->getAsCXXRecordDecl();
                } else if (ck.owner.valid) {
                    rec = record_for_owner_key(ck.owner, current_function);
                }
                if (record_matches_reenter(rec, kinds) &&
                    !conn_pinned_by_stable_lease(ck, state, origin)) {
                    state.dead_conns.insert(var);
                    break;
                }
            }
        }
    }

    void apply_reentrant_call(const CallExpr* call, CfgState& state, bool report_diagnostics) {
        apply_reenter_kinds(call, call_reenter_kinds(call), state, report_diagnostics);
    }

    void add_unwind_dtor_kinds(QualType type, std::set<std::string>& kinds) {
        QualType bt = context.getBaseElementType(type);
        if (const auto* rec = bt->getAsCXXRecordDecl(); rec && rec->hasDefinition()) {
            if (const auto* dtor = rec->getDestructor();
                DirectCallCollector::collector_dtor_may_matter(dtor)) {
                const auto& sub = function_reenter_kinds(dtor);
                kinds.insert(sub.begin(), sub.end());
            }
        }
    }

    void apply_reentrant_ctor(const CXXConstructExpr* ctor_expr,
                              CfgState& state,
                              bool report_diagnostics) {
        if (!ctor_expr) return;
        std::set<std::string> kinds;
        if (const CXXConstructorDecl* ctor = ctor_expr->getConstructor()) {
            const auto& sub = function_reenter_kinds(ctor);
            kinds.insert(sub.begin(), sub.end());
        }
        for (const Expr* arg : ctor_expr->arguments()) {
            if (const auto* def_arg = unwrap_default_arg(arg))
                collect_default_reenter_kinds(def_arg->getExpr(), kinds);
        }
        if (context.getLangOpts().CXXExceptions && init_expr_may_throw(ctor_expr, context) &&
            array_type_may_have_multiple_elements(ctor_expr->getType(), context)) {
            add_unwind_dtor_kinds(ctor_expr->getType(), kinds);
        }
        apply_reenter_kinds(ctor_expr, kinds, state, report_diagnostics);
    }

    void apply_reentrant_implicit_dtor(const CFGElement& elem,
                                       const llvm::DenseSet<const Stmt*>& unevaluated_stmts,
                                       CfgState& state,
                                       bool report_diagnostics) {
        if (const auto auto_dtor = elem.getAs<CFGAutomaticObjDtor>()) {
            const VarDecl* var = auto_dtor->getVarDecl();
            const Stmt* trigger = auto_dtor->getTriggerStmt();
            if (!trigger || unevaluated_stmts.count(trigger)) return;
            // End stable-lease pins in LIFO destruction order so later destructors
            // in the same scope exit do not observe an already-destroyed pin.
            if (var && is_stable_lease_type(var->getType())) {
                state.stable_leases.erase(var);
                state.stable_conn_leases.erase(var);
            }
            const CXXDestructorDecl* dtor = auto_dtor->getDestructorDecl(context);
            if (!dtor) return;
            const SourceLocation loc = var ? var->getLocation() : trigger->getEndLoc();
            const SourceRange range = var ? var->getSourceRange() : trigger->getSourceRange();
            apply_reenter_kinds(
                trigger, function_reenter_kinds(dtor), state, report_diagnostics, loc, range);
            return;
        }
        if (const auto temp_dtor = elem.getAs<CFGTemporaryDtor>()) {
            const CXXDestructorDecl* dtor = temp_dtor->getDestructorDecl(context);
            const CXXBindTemporaryExpr* bind = temp_dtor->getBindTemporaryExpr();
            if (!dtor || !bind || unevaluated_stmts.count(bind)) return;
            apply_reenter_kinds(bind, function_reenter_kinds(dtor), state, report_diagnostics);
            return;
        }
        if (const auto del_dtor = elem.getAs<CFGDeleteDtor>()) {
            const CXXDestructorDecl* dtor = del_dtor->getDestructorDecl(context);
            const CXXDeleteExpr* del = del_dtor->getDeleteExpr();
            if (!dtor || !del || unevaluated_stmts.count(del)) return;
            apply_reenter_kinds(del, function_reenter_kinds(dtor), state, report_diagnostics);
            return;
        }
    }

    void invalidate_owner(
        const OwnerKey& key,
        CfgState& state,
        const Stmt* origin,
        const InvalidationRegions& inv_regions = InvalidationRegions::whole_owner()) {
        if (!key.valid || inv_regions.empty()) return;
        for (const auto& [var, owners] : state.aliases) {
            for (const OwnerKey& held : owners) {
                if (owner_matches_invalidation(held, key, inv_regions)) {
                    state.dead_aliases.insert(var);
                    break;
                }
            }
        }
        invalidate_views(state, [&](const OwnerKey& owner) {
            return owner_matches_invalidation(owner, key, inv_regions);
        });
        if (origin && inv_regions.is_all()) {
            const OwnerKey base_key = key.without_region();
            state.owner_epochs[base_key].clear();
            state.owner_epochs[base_key].insert(origin);
        }
    }

    void invalidate_owners(
        const std::set<OwnerKey>& keys,
        CfgState& state,
        const Stmt* origin,
        const InvalidationRegions& inv_regions = InvalidationRegions::whole_owner()) {
        for (const OwnerKey& key : keys) invalidate_owner(key, state, origin, inv_regions);
    }

    void invalidate_owners_from_expr(
        const Expr* expr,
        CfgState& state,
        const Stmt* origin,
        const InvalidationRegions& inv_regions = InvalidationRegions::whole_owner()) {
        if (!expr || inv_regions.empty()) return;
        // A view depends on both an embedded slot and its enclosing storage.
        // Releasing the slot only ends the lifetime of the slot's contents.
        auto keys = extract_owner_keys(expr, state);
        // A reference returned by a view helper can have its own local key.
        // Keep its source dependencies unless the target is a known field.
        if (keys.empty() || !llvm::all_of(keys, [](const OwnerKey& key) { return key.field1; })) {
            auto sources =
                derive_owners_from_expr(expr, state, expr->getType()->isPointerType(), 1);
            keys.insert(sources.begin(), sources.end());
        }
        invalidate_owners(keys, state, origin, inv_regions);
    }

    static bool owner_belongs_to_conn(const OwnerKey& owner, const ConnKey& key) {
        if (!owner.valid || !key.is_valid()) return false;
        if (key.root) return owner.base == key.root && owner.base_origin == key.origin;
        if (!key.owner.valid) return false;
        if (owner.base != key.owner.base) return false;
        const Stmt* expected_origin = key.origin ? key.origin : key.owner.base_origin;
        if (owner.base_origin != expected_origin) return false;
        if (key.owner.field1 == nullptr) return owner.field1 != nullptr;
        return owner.field1 == key.owner.field1 && owner.field2 != nullptr;
    }

    void invalidate_conn(const ConnKey& key, CfgState& state) {
        if (!key.is_valid()) return;
        if (key.root && !key.root->getType()->isPointerType()) state.dead_conns.insert(key.root);
        if (!key.root && key.owner.valid) state.dead_owner_conns.insert(key);
        for (const auto& [var, targets] : state.conn_aliases) {
            if (targets.count(key)) state.dead_conns.insert(var);
        }
        for (const auto& [var, targets] : state.conn_subobject_aliases) {
            if (targets.count(key)) state.dead_conns.insert(var);
        }
        for (const auto& [var, owners] : state.owner_aliases) {
            for (const OwnerKey& owner : owners) {
                if (owner_belongs_to_conn(owner, key)) {
                    state.dead_conns.insert(var);
                    break;
                }
            }
        }
        invalidate_views(state,
                         [&](const OwnerKey& owner) { return owner_belongs_to_conn(owner, key); });
        // Any slice/slab/config aliases anchored on fields of this connection also dangle.
        for (const auto& [var, owners] : state.aliases) {
            for (const OwnerKey& owner : owners) {
                if (owner_belongs_to_conn(owner, key)) {
                    state.dead_aliases.insert(var);
                    break;
                }
            }
        }
    }

    void invalidate_conns_from_expr(const Expr* expr, CfgState& state) {
        const std::set<ConnKey> roots = derive_conns_from_expr(expr, state);
        if (!roots.empty()) {
            for (const ConnKey& root : roots) invalidate_conn(root, state);
            return;
        }
        if (const VarDecl* direct = extract_direct_var(expr)) {
            invalidate_conn(ConnKey{direct, OwnerKey{}, nullptr}, state);
        }
    }

    static bool is_consuming_method(const CXXMethodDecl* method) {
        if (!method) return false;
        if (const auto* set = method->getAttr<SetTypestateAttr>()) {
            if (set->getNewState() == SetTypestateAttr::Consumed) return true;
        }
        return has_invalidation_attr(method) ||
               (method->getIdentifier() && is_invalidation_method(method->getName()));
    }

    static bool is_consuming_param(const ParmVarDecl* param) {
        if (!param) return false;
        if (has_invalidation_attr(param)) return true;
        if (const auto* ret = param->getAttr<ReturnTypestateAttr>()) {
            if (ret->getState() == ReturnTypestateAttr::Consumed) return true;
        }
        if (const auto* set = param->getAttr<SetTypestateAttr>()) {
            if (set->getNewState() == SetTypestateAttr::Consumed) return true;
        }
        return (is_tracked_lease_type(param->getType()) &&
                (param->getType()->isRValueReferenceType() ||
                 !param->getType()->isReferenceType())) ||
               (is_stable_lease_type(param->getType()) && !param->getType()->isPointerType() &&
                (param->getType()->isRValueReferenceType() ||
                 !param->getType()->isReferenceType()));
    }

    static const Expr* unwrap_consuming_arg(const Expr* expr) {
        while (expr) {
            expr = strip_wrappers(expr);
            if (!expr) break;
            if (const auto* cast = dyn_cast<ExplicitCastExpr>(expr)) {
                expr = cast->getSubExpr();
                continue;
            }
            if (const auto* ctor = dyn_cast<CXXConstructExpr>(expr)) {
                if (ctor->getNumArgs() == 1 && (is_tracked_lease_type(ctor->getType()) ||
                                                is_stable_lease_type(ctor->getType()))) {
                    expr = ctor->getArg(0);
                    continue;
                }
            }
            if (const auto* call = dyn_cast<CallExpr>(expr)) {
                if (const auto* fn = call->getDirectCallee(); fn && fn->getIdentifier() &&
                                                              fn->getName() == "move" &&
                                                              call->getNumArgs() == 1) {
                    expr = call->getArg(0);
                    continue;
                }
            }
            break;
        }
        return expr;
    }

    // Parameter positions survive redeclarations. A null flag denotes an
    // unconditional effect (true) or a statically unreachable arm (false).
    struct ForwardGuard {
        const ParmVarDecl* flag = nullptr;
        bool value = true;
        bool possible() const { return flag || value; }
    };
    struct ForwardedEffect {
        unsigned index = 0;
        // Each effect describes one path. All of its guards must hold.
        llvm::SmallVector<std::pair<unsigned, bool>, 2> guards;
        InvalidationRegions regions;

        bool require(ForwardGuard guard) {
            if (!guard.flag) return guard.value;
            const unsigned position = guard.flag->getFunctionScopeIndex();
            for (auto [i, value] : guards)
                if (i == position) return value == guard.value;
            guards.emplace_back(position, guard.value);
            return true;
        }

        bool operator==(const ForwardedEffect& other) const {
            return index == other.index && guards == other.guards && regions == other.regions;
        }
    };
    using ForwardedEffects = llvm::SmallVector<ForwardedEffect, 2>;
    llvm::DenseMap<const FunctionDecl*, ForwardedEffects> forwarded_effects;

    static unsigned call_arg_offset(const CallExpr* call, const FunctionDecl* callee) {
        const auto* method = dyn_cast_or_null<CXXMethodDecl>(callee);
        return isa<CXXOperatorCallExpr>(call) && method && method->isImplicitObjectMemberFunction()
                   ? 1
                   : 0;
    }

    // Return the receiver only when its call contract invalidates it. Clang
    // stores an implicit operator receiver at the same offset used by call
    // argument forwarding; keep this recognition shared by both paths.
    static const Expr* invalidated_receiver(const CallExpr* call,
                                            InvalidationRegions* out_regions = nullptr) {
        const CXXMethodDecl* method = nullptr;
        const Expr* receiver = nullptr;
        if (const auto* member = dyn_cast<CXXMemberCallExpr>(call)) {
            method = member->getMethodDecl();
            receiver = member->getImplicitObjectArgument();
        } else if (const auto* op = dyn_cast<CXXOperatorCallExpr>(call)) {
            method = dyn_cast_or_null<CXXMethodDecl>(op->getDirectCallee());
            const unsigned offset = call_arg_offset(call, method);
            if (offset == 0 || op->getNumArgs() < offset) return nullptr;
            receiver = op->getArg(offset - 1);
        }
        if (!method || !receiver) return nullptr;
        auto fill_regions = [&]() {
            if (!out_regions) return;
            *out_regions = invalidation_regions_attr(method);
            if (out_regions->empty()) *out_regions = InvalidationRegions::whole_owner();
        };
        if (is_tracked_owner_type(receiver->getType())) {
            if (!is_consuming_method(method)) return nullptr;
            fill_regions();
            return receiver;
        }
        if (has_invalidation_attr(method) && is_tracked_conn_type(receiver->getType())) {
            fill_regions();
            return receiver;
        }
        return nullptr;
    }

    // Preserve a bool parameter through reordered calls and negation. An
    // unknown condition keeps both arms possible, as at a CFG join.
    ForwardGuard forward_guard(const Expr* expr, bool value, const FunctionDecl* definition) {
        expr = strip_wrappers(expr);
        if (const auto* def = dyn_cast_or_null<CXXDefaultArgExpr>(expr))
            expr = strip_wrappers(def->getExpr());
        while (const auto* op = dyn_cast_or_null<UnaryOperator>(expr)) {
            if (op->getOpcode() != UO_LNot) break;
            expr = strip_wrappers(op->getSubExpr());
            value = !value;
        }
        if (!expr || expr->isValueDependent() || expr->isTypeDependent()) return {};
        if (const auto* ref = dyn_cast<DeclRefExpr>(expr)) {
            const auto* param = dyn_cast<ParmVarDecl>(ref->getDecl());
            if (param && param->getDeclContext() == definition && param->getType()->isBooleanType())
                return {param, value};
        }
        bool known = false;
        if (expr->EvaluateAsBooleanCondition(known, context)) return {nullptr, known == value};
        return {};
    }

    bool map_guards(const ForwardedEffect& effect,
                    llvm::ArrayRef<const Expr*> args,
                    unsigned offset,
                    const FunctionDecl* definition,
                    ForwardedEffect& mapped) {
        for (auto [i, value] : effect.guards) {
            if (i + offset >= args.size()) continue;
            if (!mapped.require(forward_guard(args[i + offset], value, definition))) return false;
        }
        return true;
    }

    static const Stmt* single_forward_stmt(const Stmt* stmt) {
        if (const auto* block = dyn_cast_or_null<CompoundStmt>(stmt)) {
            if (block->size() != 1) return nullptr;
            return block->body_front();
        }
        return stmt;
    }

    ForwardedEffects forwarding_effects(const FunctionDecl* fn) {
        const auto* key = fn->getCanonicalDecl();
        if (auto it = forwarded_effects.find(key); it != forwarded_effects.end()) return it->second;
        // Break recursive forwarding cycles before following the next call.
        forwarded_effects.try_emplace(key);
        const auto* method = dyn_cast<CXXMethodDecl>(fn);
        if (method && method->isVirtual()) return {};
        const FunctionDecl* definition = nullptr;
        const auto* body = dyn_cast_or_null<CompoundStmt>(fn->getBody(definition));
        if (!body || body->body_empty() || body->size() > 2) return {};
        ForwardedEffects effects;
        const auto* branch = dyn_cast<IfStmt>(body->body_front());
        if (!branch) {
            for (const Stmt* s : body->body()) {
                collect_forwarded_call(definition, s, {}, effects);
                if (isa<ReturnStmt>(s)) break;
            }
        } else if (!branch->getInit() && !branch->getConditionVariable() &&
                   !branch->isConsteval()) {
            const auto* yes = single_forward_stmt(branch->getThen());
            const auto* no = single_forward_stmt(branch->getElse());
            // A trailing call belongs to the false arm only after an early return.
            if (body->size() == 2) {
                if (branch->getElse() || !isa_and_nonnull<ReturnStmt>(yes)) return {};
                no = body->body_back();
            }
            collect_forwarded_call(
                definition, yes, forward_guard(branch->getCond(), true, definition), effects);
            collect_forwarded_call(
                definition, no, forward_guard(branch->getCond(), false, definition), effects);
        }
        forwarded_effects[key] = effects;
        return effects;
    }

    void collect_forwarded_call(const FunctionDecl* definition,
                                const Stmt* stmt,
                                ForwardGuard guard,
                                ForwardedEffects& effects) {
        if (!stmt || !guard.possible()) return;
        const auto* ret = dyn_cast<ReturnStmt>(stmt);
        const auto* expr = ret ? ret->getRetValue() : dyn_cast<Expr>(stmt);
        const auto* call = dyn_cast_or_null<CallExpr>(strip_wrappers(expr));
        if (!call) return;
        const auto* target = call->getDirectCallee();
        if (!target) return;

        const unsigned offset = call_arg_offset(call, target);
        const llvm::ArrayRef<const Expr*> args(call->getArgs(), call->getNumArgs());
        auto record = [&](const Expr* arg,
                          const InvalidationRegions& regions,
                          const ForwardedEffect* inner = nullptr) {
            if (regions.empty()) return;
            const auto* param = dyn_cast_or_null<ParmVarDecl>(extract_direct_var(arg));
            if (!param || param->getDeclContext() != definition) return;
            QualType type = param->getType();
            if (!type->isReferenceType() && !type->isPointerType()) return;
            if (!is_tracked_owner_type(type) && !is_tracked_conn_type(type)) return;
            ForwardedEffect effect{param->getFunctionScopeIndex(), {}, regions};
            if (!effect.require(guard)) return;
            if (inner && !map_guards(*inner, args, offset, definition, effect)) return;
            llvm::sort(effect.guards);
            for (ForwardedEffect& existing : effects) {
                if (existing.index == effect.index && existing.guards == effect.guards) {
                    existing.regions.merge(effect.regions);
                    return;
                }
            }
            effects.push_back(std::move(effect));
        };
        auto record_receiver = [&](const Expr* expr) {
            const auto* candidate = dyn_cast_or_null<CallExpr>(strip_wrappers(expr));
            if (candidate) {
                InvalidationRegions regions;
                if (const Expr* receiver = invalidated_receiver(candidate, &regions))
                    record(receiver, regions);
            }
        };
        record_receiver(call);
        const bool closes = uses_implicit_close_target(target);
        bool forwarded = false;
        for (unsigned i = 0; i < target->getNumParams() && i + offset < call->getNumArgs(); ++i) {
            const auto* arg = call->getArg(i + offset);
            // The input can itself be a consuming call, e.g. sink(lease.transfer()).
            record_receiver(arg);
            if (closes && is_tracked_conn_type(arg->getType())) {
                record(arg, InvalidationRegions::whole_owner());
                break;
            }
            if (const auto* param = target->getParamDecl(i); is_consuming_param(param)) {
                InvalidationRegions param_regions = invalidation_regions_attr(param);
                if (param_regions.empty()) param_regions = InvalidationRegions::whole_owner();
                record(unwrap_consuming_arg(arg), param_regions);
            }
            if (is_tracked_conn_type(arg->getType()) || is_tracked_owner_type(arg->getType()))
                forwarded = true;
        }
        if (!closes && forwarded) {
            for (const auto& effect : forwarding_effects(target))
                if (effect.index + offset < args.size())
                    record(args[effect.index + offset], effect.regions, &effect);
        }
    }

    void invalidate_consumed_args(const FunctionDecl* callee,
                                  llvm::ArrayRef<const Expr*> args,
                                  unsigned arg_offset,
                                  CfgState& state,
                                  const Stmt* origin) {
        if (!callee) return;
        for (const auto& effect : forwarding_effects(callee)) {
            ForwardedEffect mapped{};
            if (effect.index + arg_offset >= args.size() ||
                !map_guards(effect, args, arg_offset, nullptr, mapped))
                continue;
            const auto* arg = args[effect.index + arg_offset];
            if (is_tracked_conn_type(arg->getType()))
                invalidate_conns_from_expr(arg, state);
            else if (is_tracked_owner_type(arg->getType()))
                invalidate_owners_from_expr(arg, state, origin, effect.regions);
        }
        const unsigned num_params = callee->getNumParams();
        for (unsigned i = 0; i < num_params && (i + arg_offset) < args.size(); ++i) {
            const auto* param = callee->getParamDecl(i);
            if (!is_consuming_param(param)) continue;
            const Expr* raw_arg = unwrap_consuming_arg(args[i + arg_offset]);
            InvalidationRegions regions = invalidation_regions_attr(param);
            if (regions.empty()) regions = InvalidationRegions::whole_owner();
            if (raw_arg && is_tracked_owner_type(raw_arg->getType())) {
                invalidate_owners_from_expr(raw_arg, state, origin, regions);
            } else if (raw_arg && has_invalidation_attr(param) &&
                       is_tracked_conn_type(raw_arg->getType())) {
                invalidate_conns_from_expr(raw_arg, state);
            }
            if (raw_arg && is_stable_lease_type(raw_arg->getType())) {
                erase_stable_lease_pins(raw_arg, state);
            }
        }
    }

    static bool is_unevaluated_expr(const Stmt* stmt, const ASTContext* ctx = nullptr) {
        if (!stmt) return false;
        if (isa<CXXNoexceptExpr>(stmt) || isa<UnaryExprOrTypeTraitExpr>(stmt) ||
            isa<RequiresExpr>(stmt))
            return true;
        if (const auto* tid = dyn_cast<CXXTypeidExpr>(stmt)) return !tid->isPotentiallyEvaluated();
        if (ctx) {
            if (const auto* call = dyn_cast<CallExpr>(stmt))
                return call->isUnevaluatedBuiltinCall(*ctx);
        }
        return false;
    }

    class UnevaluatedStmtCollector : public RecursiveASTVisitor<UnevaluatedStmtCollector> {
        const ASTContext& ctx;
        llvm::DenseSet<const Stmt*>& out;
        bool inside_unevaluated = false;

    public:
        UnevaluatedStmtCollector(const ASTContext& ctx, llvm::DenseSet<const Stmt*>& out)
            : ctx(ctx), out(out) {}

        bool shouldVisitTemplateInstantiations() const { return true; }

        bool TraverseVarDecl(VarDecl* var) {
            if (!var) return true;
            if (has_constant_evaluated_init(var, ctx)) {
                llvm::SaveAndRestore<bool> guard(inside_unevaluated, true);
                return TraverseStmt(var->getInit());
            }
            return RecursiveASTVisitor<UnevaluatedStmtCollector>::TraverseVarDecl(var);
        }

        bool TraverseStmt(Stmt* stmt) {
            if (!stmt) return true;
            if (inside_unevaluated || isa<ConstantExpr>(stmt) || is_unevaluated_expr(stmt, &ctx)) {
                out.insert(stmt);
                llvm::SaveAndRestore<bool> guard(inside_unevaluated, true);
                return RecursiveASTVisitor<UnevaluatedStmtCollector>::TraverseStmt(stmt);
            }
            return RecursiveASTVisitor<UnevaluatedStmtCollector>::TraverseStmt(stmt);
        }
    };

    static std::set<const VarDecl*> derive_ptr_ref_targets(const Expr* expr,
                                                           const CfgState& state,
                                                           unsigned depth = 0) {
        if (!expr || depth > 6) return {};
        expr = strip_wrappers(expr);
        if (!expr) return {};
        if (std::set<const VarDecl*> deref_targets = resolve_deref_ptr_storage_targets(expr, state);
            !deref_targets.empty()) {
            return deref_targets;
        }
        if (const auto* cond = dyn_cast<ConditionalOperator>(expr)) {
            std::set<const VarDecl*> t =
                derive_ptr_ref_targets(cond->getTrueExpr(), state, depth + 1);
            std::set<const VarDecl*> f =
                derive_ptr_ref_targets(cond->getFalseExpr(), state, depth + 1);
            if (t.empty() || f.empty()) return {};
            t.insert(f.begin(), f.end());
            return t;
        }
        if (const auto* bop = dyn_cast<BinaryOperator>(expr)) {
            if (bop->getOpcode() == BO_Comma)
                return derive_ptr_ref_targets(bop->getRHS(), state, depth + 1);
        }
        if (const auto* ref = dyn_cast<DeclRefExpr>(expr)) {
            if (const auto* var = dyn_cast<VarDecl>(ref->getDecl())) {
                if (auto it = state.ptr_ref_targets.find(var); it != state.ptr_ref_targets.end())
                    return it->second;
                if (var->getType()->isPointerType()) return {var};
            }
        }
        return {};
    }

    static std::set<const VarDecl*> derive_ptr_storage_targets(const Expr* expr,
                                                               const CfgState& state,
                                                               unsigned depth = 0) {
        if (!expr || depth > 6) return {};
        expr = strip_wrappers(expr);
        if (!expr) return {};
        if (const auto* cast = dyn_cast<ExplicitCastExpr>(expr))
            return derive_ptr_storage_targets(cast->getSubExpr(), state, depth + 1);
        if (const auto* cond = dyn_cast<ConditionalOperator>(expr)) {
            std::set<const VarDecl*> t =
                derive_ptr_storage_targets(cond->getTrueExpr(), state, depth + 1);
            std::set<const VarDecl*> f =
                derive_ptr_storage_targets(cond->getFalseExpr(), state, depth + 1);
            if ((t.empty() && !is_null_ptr_expr(cond->getTrueExpr())) ||
                (f.empty() && !is_null_ptr_expr(cond->getFalseExpr()))) {
                return {};
            }
            t.insert(f.begin(), f.end());
            return t;
        }
        if (const auto* bop = dyn_cast<BinaryOperator>(expr)) {
            if (bop->getOpcode() == BO_Assign || bop->getOpcode() == BO_Comma)
                return derive_ptr_storage_targets(bop->getRHS(), state, depth + 1);
            return {};
        }
        if (const auto* uop = dyn_cast<UnaryOperator>(expr)) {
            if (uop->getOpcode() != UO_AddrOf) return {};
            const Expr* sub = strip_wrappers(uop->getSubExpr());
            if (!sub) return {};
            if (const auto* inner = dyn_cast<UnaryOperator>(sub);
                inner && inner->getOpcode() == UO_Deref) {
                return derive_ptr_storage_targets(inner->getSubExpr(), state, depth + 1);
            }
            if (const auto* ref = dyn_cast<DeclRefExpr>(sub)) {
                if (const auto* var = dyn_cast<VarDecl>(ref->getDecl())) {
                    if (auto it = state.ptr_ref_targets.find(var);
                        it != state.ptr_ref_targets.end() && !it->second.empty()) {
                        return it->second;
                    }
                    if (var->getType()->isPointerType()) return {var};
                }
            }
            return {};
        }
        if (const auto* ref = dyn_cast<DeclRefExpr>(expr)) {
            if (const auto* var = dyn_cast<VarDecl>(ref->getDecl())) {
                if (auto it = state.ptr_storage_targets.find(var);
                    it != state.ptr_storage_targets.end()) {
                    return it->second;
                }
                if (auto pt = state.ptr_ref_targets.find(var);
                    pt != state.ptr_ref_targets.end() && !pt->second.empty()) {
                    std::set<const VarDecl*> out;
                    for (const VarDecl* target : pt->second) {
                        if (auto it = state.ptr_storage_targets.find(target);
                            it != state.ptr_storage_targets.end()) {
                            out.insert(it->second.begin(), it->second.end());
                        }
                    }
                    return out;
                }
            }
        }
        return {};
    }

    struct ComputedBindings {
        std::set<OwnerKey> owner_targets;
        std::set<OwnerKey> buffer_slot_targets;
        std::set<OwnerKey> owners;
        std::set<ConnKey> conn_roots;
        std::set<ConnKey> conn_subobjects;
        std::set<ConnKey> record_roots;
        std::set<const VarDecl*> ptr_storage_targets;
        DeadFlags dead_deps;
        bool is_ptr_or_ref = false;
    };

    static ComputedBindings compute_var_bindings(const VarDecl* var,
                                                 const Expr* init,
                                                 const Stmt* origin,
                                                 const CfgState& state) {
        ComputedBindings b;
        b.is_ptr_or_ref = var->getType()->isPointerType() || var->getType()->isReferenceType();
        if (!init || !b.is_ptr_or_ref) return b;
        b.dead_deps = expr_dead_deps(init, state, var->getType()->isPointerType());
        b.owners = derive_owners_from_expr(init, state, var->getType()->isPointerType());
        if (var->getType()->isPointerType() && var->getType()->getPointeeType()->isPointerType()) {
            b.ptr_storage_targets = derive_ptr_storage_targets(init, state);
        }
        if (is_tracked_owner_type(var->getType())) {
            b.owner_targets = extract_owner_keys(init, state);
            for (const OwnerKey& target : b.owner_targets) b.owners.erase(target);
        } else if (is_tracked_conn_type(var->getType())) {
            b.conn_roots = derive_conns_from_expr(init, state);
            if (b.conn_roots.empty() && !is_null_ptr_expr(init)) {
                b.conn_roots.insert(
                    ConnKey{var, OwnerKey{}, var->getType()->isPointerType() ? origin : nullptr});
            }
        } else {
            b.conn_subobjects =
                derive_conn_subobjects_from_expr(init, state, var->getType()->isPointerType());
            if (is_conn_buffer_record_type(var->getType())) {
                b.buffer_slot_targets = derive_buffer_backing_slot_keys(init, state);
            }
            if (is_record_ptr_or_ref_type(var->getType())) {
                b.record_roots = derive_record_bases_from_expr(init, state);
                if (b.record_roots.empty() && !is_null_ptr_expr(init)) {
                    b.record_roots.insert(ConnKey{
                        var, OwnerKey{}, var->getType()->isPointerType() ? origin : nullptr});
                }
            }
        }
        return b;
    }

    static void apply_var_dead_deps(const VarDecl* var,
                                    const ComputedBindings& b,
                                    bool has_conn_subobjects,
                                    CfgState& state) {
        if (!b.is_ptr_or_ref) return;
        if (is_tracked_conn_type(var->getType()) || is_tracked_owner_type(var->getType()) ||
            has_conn_subobjects) {
            if (b.dead_deps.conn) state.dead_conns.insert(var);
            if (b.dead_deps.alias) state.dead_aliases.insert(var);
        } else if (b.dead_deps.alias || b.dead_deps.conn) {
            state.dead_aliases.insert(var);
        }
    }

    static void rebind_var_aliases(const VarDecl* var,
                                   const Expr* init,
                                   const Stmt* origin,
                                   CfgState& state) {
        if (origin && isa<DeclStmt>(origin) && var->getType()->isReferenceType() &&
            var->getType().getNonReferenceType()->isPointerType()) {
            auto tree = stored_views(init, state);
            if (!tree.empty()) {
                auto it = tree.find({});
                if (it != tree.end() && !it->second.references.empty()) {
                    state.views[var] = std::move(tree);
                    return;
                }
            }
            ViewFact deferred;
            bool has_field_path = false;
            for (const auto& [root, reference_path] : resolved_view_locations(init, state)) {
                deferred.references.emplace(root, reference_path);
                has_field_path |= !reference_path.empty();
            }
            if (has_field_path) {
                ViewTree deferred_tree;
                deferred_tree[ViewPath{}].merge(deferred);
                state.views[var] = std::move(deferred_tree);
                return;
            }
            std::set<const VarDecl*> ptr_targets = derive_ptr_ref_targets(init, state);
            if (!ptr_targets.empty()) {
                state.dead_aliases.erase(var);
                state.dead_conns.erase(var);
                state.aliases.erase(var);
                state.conn_aliases.erase(var);
                state.conn_subobject_aliases.erase(var);
                state.record_aliases.erase(var);
                state.owner_aliases.erase(var);
                state.buffer_slot_aliases.erase(var);
                state.ptr_ref_targets.erase(var);
                state.ptr_ref_targets.emplace(var, std::move(ptr_targets));
                return;
            }
        }
        ComputedBindings b = compute_var_bindings(var, init, origin, state);
        if (!b.is_ptr_or_ref && origin && isa<DeclStmt>(origin)) {
            for (auto it = state.owner_epochs.begin(); it != state.owner_epochs.end();) {
                if (it->first.base == var) {
                    it = state.owner_epochs.erase(it);
                } else {
                    ++it;
                }
            }
            for (auto it = state.dead_owner_conns.begin(); it != state.dead_owner_conns.end();) {
                if (it->root == var || (it->owner.valid && it->owner.base == var)) {
                    it = state.dead_owner_conns.erase(it);
                } else {
                    ++it;
                }
            }
        }
        state.dead_aliases.erase(var);
        state.dead_conns.erase(var);
        state.aliases.erase(var);
        state.conn_aliases.erase(var);
        state.conn_subobject_aliases.erase(var);
        state.record_aliases.erase(var);
        state.owner_aliases.erase(var);
        state.buffer_slot_aliases.erase(var);
        state.ptr_storage_targets.erase(var);
        const bool has_conn_subobjects = !b.conn_subobjects.empty();
        if (!b.owner_targets.empty()) state.owner_aliases.emplace(var, std::move(b.owner_targets));
        if (!b.buffer_slot_targets.empty()) {
            state.buffer_slot_aliases.emplace(var, std::move(b.buffer_slot_targets));
        }
        if (!b.owners.empty()) state.aliases.emplace(var, std::move(b.owners));
        if (!b.conn_roots.empty()) state.conn_aliases.emplace(var, std::move(b.conn_roots));
        if (has_conn_subobjects) {
            state.conn_subobject_aliases.emplace(var, std::move(b.conn_subobjects));
        }
        if (!b.record_roots.empty()) state.record_aliases.emplace(var, std::move(b.record_roots));
        if (!b.ptr_storage_targets.empty()) {
            state.ptr_storage_targets.emplace(var, std::move(b.ptr_storage_targets));
        }
        apply_var_dead_deps(var, b, has_conn_subobjects, state);
    }

    static void merge_var_aliases(const VarDecl* var, ComputedBindings b, CfgState& state) {
        const bool has_conn_subobjects = !b.conn_subobjects.empty();
        if (!b.owner_targets.empty()) {
            state.owner_aliases[var].insert(b.owner_targets.begin(), b.owner_targets.end());
        }
        if (!b.buffer_slot_targets.empty()) {
            state.buffer_slot_aliases[var].insert(b.buffer_slot_targets.begin(),
                                                  b.buffer_slot_targets.end());
        }
        if (!b.owners.empty()) state.aliases[var].insert(b.owners.begin(), b.owners.end());
        if (!b.conn_roots.empty()) {
            state.conn_aliases[var].insert(b.conn_roots.begin(), b.conn_roots.end());
        }
        if (has_conn_subobjects) {
            state.conn_subobject_aliases[var].insert(b.conn_subobjects.begin(),
                                                     b.conn_subobjects.end());
        }
        if (!b.record_roots.empty()) {
            state.record_aliases[var].insert(b.record_roots.begin(), b.record_roots.end());
        }
        if (!b.ptr_storage_targets.empty()) {
            state.ptr_storage_targets[var].insert(b.ptr_storage_targets.begin(),
                                                  b.ptr_storage_targets.end());
        }
        apply_var_dead_deps(var, b, has_conn_subobjects, state);
    }

    static void rebind_or_merge_targets(const std::set<const VarDecl*>& targets,
                                        const Expr* rhs,
                                        const Stmt* origin,
                                        CfgState& state) {
        if (targets.size() == 1) {
            rebind_var_aliases(*targets.begin(), rhs, origin, state);
            return;
        }
        llvm::SmallVector<std::pair<const VarDecl*, ComputedBindings>, 4> pending;
        for (const VarDecl* target : targets) {
            if (target) {
                pending.emplace_back(target, compute_var_bindings(target, rhs, origin, state));
            }
        }
        for (auto& [target, bindings] : pending) {
            merge_var_aliases(target, std::move(bindings), state);
        }
    }

    bool assign_view_reference_field(const VarDecl* root,
                                     const ViewPath& path,
                                     const Expr* rhs,
                                     const Stmt* origin,
                                     CfgState& state) {
        auto views = state.views.find(root);
        if (views == state.views.end()) return false;
        auto field = views->second.find(path);
        if (field == views->second.end() || field->second.references.empty()) return false;
        const auto references = field->second.references;
        std::set<ViewLocation> terminals;
        std::set<ViewLocation> visiting;
        auto resolve =
            [&](auto&& self, const VarDecl* target, const ViewPath& reference_path) -> void {
            if (!target || !visiting.insert({target, reference_path}).second) return;
            if (reference_path.size() > 64) return;
            auto nested = state.views.find(target);
            if (nested != state.views.end()) {
                for (const auto& [nested_path, nested_value] : nested->second) {
                    if (!under_path(reference_path, nested_path) || nested_value.references.empty())
                        continue;
                    const ViewPath suffix(reference_path.begin() + nested_path.size(),
                                          reference_path.end());
                    const auto next = nested_value.references;
                    for (const auto& [next_target, next_path] : next) {
                        auto combined = next_path;
                        combined.insert(combined.end(), suffix.begin(), suffix.end());
                        self(self, next_target, std::move(combined));
                    }
                    return;
                }
            }
            if (!reference_path.empty()) {
                terminals.emplace(target, reference_path);
            } else if (auto aliases = state.ptr_ref_targets.find(target);
                       aliases != state.ptr_ref_targets.end()) {
                for (const auto* next : aliases->second) self(self, next, {});
            } else {
                terminals.emplace(target, ViewPath{});
            }
        };
        for (const auto& [target, reference_path] : references)
            resolve(resolve, target, reference_path);
        auto apply = [&](const ViewLocation& location, CfgState& dest) {
            if (!location.first) return;
            if (!location.second.empty() || is_std_view(location.first->getType()))
                bind_views(location.first, location.second, rhs, dest);
            else
                rebind_var_aliases(location.first, rhs, origin, dest);
        };
        if (terminals.empty()) return true;
        if (terminals.size() == 1) {
            apply(*terminals.begin(), state);
            return true;
        }
        CfgState joined;
        for (const auto& terminal : terminals) {
            CfgState branch = state;
            apply(terminal, branch);
            joined.join_from(branch);
        }
        state = std::move(joined);
        return true;
    }

    void bind_resolved(const Expr* lhs, const Expr* rhs, const Stmt* origin, CfgState& state) {
        const auto targets = resolved_view_locations(lhs, state);
        auto apply = [&](const ViewLocation& location, CfgState& dest) {
            if (!assign_view_reference_field(location.first, location.second, rhs, origin, dest))
                bind_views(location.first, location.second, rhs, dest);
        };
        if (targets.empty()) return;
        if (targets.size() == 1) {
            apply(*targets.begin(), state);
            return;
        }
        CfgState joined;
        for (const auto& location : targets) {
            auto branch = state;
            apply(location, branch);
            joined.join_from(branch);
        }
        state = std::move(joined);
    }

    void invalidate_conn_destroy_call(const FunctionDecl* callee,
                                      llvm::ArrayRef<const Expr*> args,
                                      CfgState& state) {
        if (!uses_implicit_close_target(callee)) return;
        for (const Expr* arg : args) {
            if (arg && is_tracked_conn_type(arg->getType())) {
                invalidate_conns_from_expr(arg, state);
                break;
            }
        }
    }

    static bool is_harmless_void_discard(const CastExpr* cast, const CfgState& state) {
        if (!cast) return false;
        const Expr* raw_sub = cast->getSubExpr();
        if (!raw_sub || raw_sub->getType().isVolatileQualified()) return false;
        const Expr* sub = strip_wrappers(raw_sub);
        const auto* ref = dyn_cast_or_null<DeclRefExpr>(sub);
        if (!ref || sub->getType().isVolatileQualified()) return false;
        const auto* var = dyn_cast<VarDecl>(ref->getDecl());
        if (!var || var->getType().isVolatileQualified()) return false;
        return !var->getType()->isReferenceType() || is_direct_pointer_var_expr(sub, state);
    }

    void check_direct_owner_conn_deref(const Expr* base_expr,
                                       SourceRange range,
                                       const CfgState& state,
                                       bool report_diagnostics) {
        if (!report_diagnostics || !base_expr || state.dead_owner_conns.empty()) return;
        const Expr* stripped = strip_wrappers(base_expr);
        if (!stripped || (!isa<CXXMemberCallExpr>(stripped) && !isa<CXXOperatorCallExpr>(stripped)))
            return;
        for (const ConnKey& ck : derive_conns_from_expr(stripped, state)) {
            if (state.dead_owner_conns.count(ck)) {
                report_uaf(range.getBegin(),
                           range,
                           2,
                           "use of connection or pooled object after close/free on this path");
                return;
            }
        }
    }

    void check_deref_ptr_storage_use(const Expr* expr,
                                     const CfgState& state,
                                     bool report_diagnostics) {
        if (!report_diagnostics || !expr) return;
        for (const VarDecl* target : resolve_deref_ptr_storage_targets(expr, state)) {
            if (state.dead_aliases.count(target)) {
                report_uaf(
                    expr->getExprLoc(),
                    expr->getSourceRange(),
                    1,
                    "use of pointer or reference alias after owning lease/slot was released or "
                    "overwritten");
                return;
            }
            if (state.dead_conns.count(target)) {
                report_uaf(expr->getExprLoc(),
                           expr->getSourceRange(),
                           2,
                           "use of connection or pooled object after close/free on this path");
                return;
            }
        }
    }

    void eval_expr(const Stmt* stmt,
                   CfgState& state,
                   bool report_diagnostics,
                   const llvm::DenseSet<const Stmt*>& cfg_stmts,
                   const llvm::DenseSet<const Stmt*>& unevaluated_stmts,
                   bool is_top_cfg_stmt = false) {
        if (!stmt) return;
        if (!is_top_cfg_stmt && cfg_stmts.count(stmt)) return;
        if (is_unevaluated_expr(stmt, &context) || unevaluated_stmts.count(stmt)) return;

        // Short-circuit and ternary operators have their sub-expressions placed in
        // predecessor CFG blocks; do not re-evaluate them at the join node.
        if (is_top_cfg_stmt) {
            if (const auto* bop = dyn_cast<BinaryOperator>(stmt)) {
                if (bop->getOpcode() == BO_LAnd || bop->getOpcode() == BO_LOr ||
                    bop->getOpcode() == BO_Comma)
                    return;
            }
            if (isa<ConditionalOperator>(stmt) || isa<BinaryConditionalOperator>(stmt)) return;
        }

        if (report_diagnostics) {
            if (const auto* ret = dyn_cast<ReturnStmt>(stmt))
                check_view_escape(ret->getRetValue(), state);
            if (const auto* call = dyn_cast<CallExpr>(stmt)) {
                if (const auto* target = call->getDirectCallee()) {
                    const unsigned offset = call_arg_offset(call, target);
                    for (unsigned i = 0;
                         i < target->getNumParams() && i + offset < call->getNumArgs();
                         ++i)
                        if (retained_async(target->getParamDecl(i)))
                            check_view_escape(call->getArg(i + offset), state);
                }
            }
        }

        if (const auto* decl_stmt = dyn_cast<DeclStmt>(stmt)) {
            for (const Decl* d : decl_stmt->decls()) {
                const auto* var = dyn_cast<VarDecl>(d);
                if (!var) continue;
                const Expr* init = var->getInit();
                const bool is_local_ptr_ref =
                    var->getType()->isReferenceType() &&
                    var->getType().getNonReferenceType()->isPointerType() && init &&
                    !derive_ptr_ref_targets(init, state).empty();
                if (init && !is_local_ptr_ref) {
                    eval_expr(init, state, report_diagnostics, cfg_stmts, unevaluated_stmts);
                }
                if (var->getType()->isRecordType() && !is_tracked_owner_type(var->getType()))
                    bind_views(var, {}, init, state);
                if (var->getType()->isReferenceType() &&
                    var->getType().getNonReferenceType()->isRecordType() && init) {
                    ViewFact deferred;
                    for (const auto& [root, reference_path] : resolved_view_locations(init, state))
                        deferred.references.emplace(root, reference_path);
                    if (!deferred.references.empty()) {
                        ViewTree tree;
                        tree[ViewPath{}].merge(deferred);
                        state.views[var] = std::move(tree);
                    } else if (extends_view_temporary(var)) {
                        bind_views(var, {}, init, state);
                    }
                }
                rebind_var_aliases(var, init, decl_stmt, state);
                if (init && is_stable_lease_type(var->getType()))
                    bind_stable_lease_from_init(var, init, state);
            }
            return;
        }

        if (const auto* cast = dyn_cast<CastExpr>(stmt)) {
            if (isa<ExplicitCastExpr>(cast) && cast->getType()->isVoidType() &&
                is_harmless_void_discard(cast, state)) {
                // Explicit `(void)var;` discards of non-volatile direct vars do not dereference.
                return;
            }
            if (cast->getCastKind() == CK_PointerToBoolean &&
                is_direct_pointer_var_expr(cast->getSubExpr(), state)) {
                // Pointer-to-boolean conversion `if (p)` / `bool(p)` only inspects nullness.
                return;
            }
            eval_expr(cast->getSubExpr(), state, report_diagnostics, cfg_stmts, unevaluated_stmts);
            return;
        }

        if (const auto* mem = dyn_cast<MemberExpr>(stmt)) {
            if (report_diagnostics) check_view_use(mem, state);
            eval_expr(mem->getBase(), state, report_diagnostics, cfg_stmts, unevaluated_stmts);
            if (mem->isArrow()) {
                check_direct_owner_conn_deref(
                    mem->getBase(), mem->getSourceRange(), state, report_diagnostics);
            }
            return;
        }

        if (const auto* uop = dyn_cast<UnaryOperator>(stmt)) {
            if (is_addr_of_pointer_var(uop, state)) return;
            if (uop->getOpcode() == UO_LNot &&
                is_direct_pointer_var_expr(uop->getSubExpr(), state)) {
                // `!ptr` only inspects nullness, not pointee memory.
                return;
            }
            eval_expr(uop->getSubExpr(), state, report_diagnostics, cfg_stmts, unevaluated_stmts);
            if (uop->getOpcode() == UO_Deref) {
                check_deref_ptr_storage_use(uop, state, report_diagnostics);
                check_direct_owner_conn_deref(
                    uop->getSubExpr(), uop->getSourceRange(), state, report_diagnostics);
            }
            return;
        }

        if (const auto* sub = dyn_cast<ArraySubscriptExpr>(stmt)) {
            eval_expr(sub->getBase(), state, report_diagnostics, cfg_stmts, unevaluated_stmts);
            eval_expr(sub->getIdx(), state, report_diagnostics, cfg_stmts, unevaluated_stmts);
            check_deref_ptr_storage_use(sub, state, report_diagnostics);
            return;
        }

        if (const auto* bop = dyn_cast<BinaryOperator>(stmt)) {
            if (bop->getOpcode() == BO_EQ || bop->getOpcode() == BO_NE) {
                // Pointer null comparisons `p == nullptr` / `p != nullptr` do not dereference.
                if ((is_direct_pointer_var_expr(bop->getLHS(), state) &&
                     is_null_ptr_expr(bop->getRHS())) ||
                    (is_direct_pointer_var_expr(bop->getRHS(), state) &&
                     is_null_ptr_expr(bop->getLHS()))) {
                    return;
                }
            }
            if (bop->getOpcode() == BO_Assign) {
                eval_expr(bop->getRHS(), state, report_diagnostics, cfg_stmts, unevaluated_stmts);
                const Expr* lhs = strip_wrappers(bop->getLHS());
                if (isa_and_nonnull<MemberExpr>(lhs) &&
                    (lhs->getType()->isPointerType() || is_std_view(lhs->getType()))) {
                    ViewPath path;
                    const auto* root = view_location(lhs, path);
                    if ((root &&
                         (!root->getType()->isReferenceType() || extends_view_temporary(root))) ||
                        (!root && !resolved_view_locations(lhs, state).empty())) {
                        bind_resolved(lhs, bop->getRHS(), bop, state);
                        return;
                    }
                }
                if (const auto* ref = dyn_cast_or_null<DeclRefExpr>(lhs)) {
                    if (const auto* var = dyn_cast<VarDecl>(ref->getDecl())) {
                        if (var->getType()->isReferenceType() &&
                            assign_view_reference_field(var, {}, bop->getRHS(), bop, state))
                            return;
                        if (var->getType()->isPointerType()) {
                            rebind_var_aliases(var, bop->getRHS(), bop, state);
                            return;
                        }
                        if (auto it = state.ptr_ref_targets.find(var);
                            it != state.ptr_ref_targets.end() && !it->second.empty() &&
                            !state.dead_aliases.count(var) && !state.dead_conns.count(var)) {
                            rebind_or_merge_targets(it->second, bop->getRHS(), bop, state);
                            return;
                        }
                        if (isa<ParmVarDecl>(var) && var->getType()->isReferenceType() &&
                            var->getType().getNonReferenceType()->isPointerType() &&
                            !state.dead_aliases.count(var) && !state.dead_conns.count(var)) {
                            rebind_var_aliases(var, bop->getRHS(), bop, state);
                            return;
                        }
                    }
                }
                if (const Expr* sub = unwrap_deref_storage_base(lhs)) {
                    std::set<const VarDecl*> deref_targets = derive_ptr_storage_targets(sub, state);
                    if (!deref_targets.empty()) {
                        eval_expr(sub, state, report_diagnostics, cfg_stmts, unevaluated_stmts);
                        rebind_or_merge_targets(deref_targets, bop->getRHS(), bop, state);
                        return;
                    }
                }
                eval_expr(bop->getLHS(), state, report_diagnostics, cfg_stmts, unevaluated_stmts);
                return;
            }
            eval_expr(bop->getLHS(), state, report_diagnostics, cfg_stmts, unevaluated_stmts);
            eval_expr(bop->getRHS(), state, report_diagnostics, cfg_stmts, unevaluated_stmts);
            return;
        }

        auto bind_view_assignment = [&](const Expr* lhs,
                                        const Expr* rhs,
                                        const CXXMethodDecl* method,
                                        const Stmt* origin) -> bool {
            ViewPath path;
            const auto* root = view_location(lhs, path);
            const auto resolved =
                root ? std::set<ViewLocation>{} : resolved_view_locations(lhs, state);
            if (root && method && method->getOverloadedOperator() == OO_Equal &&
                (!root->getType()->isReferenceType() || extends_view_temporary(root)) &&
                !is_tracked_conn_type(lhs->getType()) && !is_tracked_owner_type(lhs->getType()) &&
                (is_std_view(lhs->getType()) ||
                 (method->isDefaulted() &&
                  (method->isCopyAssignmentOperator() || method->isMoveAssignmentOperator())))) {
                eval_expr(rhs, state, report_diagnostics, cfg_stmts, unevaluated_stmts);
                bind_resolved(lhs, rhs, origin, state);
                return true;
            }
            if (!root && method && method->getOverloadedOperator() == OO_Equal &&
                !resolved.empty() && !is_tracked_conn_type(lhs->getType()) &&
                !is_tracked_owner_type(lhs->getType()) && method->isDefaulted() &&
                (method->isCopyAssignmentOperator() || method->isMoveAssignmentOperator())) {
                eval_expr(rhs, state, report_diagnostics, cfg_stmts, unevaluated_stmts);
                bind_resolved(lhs, rhs, origin, state);
                return true;
            }
            return false;
        };

        if (const auto* op = dyn_cast<CXXOperatorCallExpr>(stmt);
            op && op->getOperator() == OO_Equal && op->getNumArgs() == 2) {
            const auto* method = dyn_cast_or_null<CXXMethodDecl>(op->getDirectCallee());
            if (bind_view_assignment(op->getArg(0), op->getArg(1), method, op)) return;
        }

        if (const auto* mcall = dyn_cast<CXXMemberCallExpr>(stmt)) {
            if (mcall->getNumArgs() == 1 && bind_view_assignment(mcall->getImplicitObjectArgument(),
                                                                 mcall->getArg(0),
                                                                 mcall->getMethodDecl(),
                                                                 mcall))
                return;
            if (view_metadata(mcall)) return;
            const Expr* obj = mcall->getImplicitObjectArgument();
            eval_expr(obj, state, report_diagnostics, cfg_stmts, unevaluated_stmts);
            for (const Expr* arg : mcall->arguments())
                eval_expr(arg, state, report_diagnostics, cfg_stmts, unevaluated_stmts);
            const auto* method = mcall->getMethodDecl();
            if (method) {
                if (is_stable_lease_type(obj->getType()) && is_consuming_method(method)) {
                    erase_stable_lease_pins(obj, state);
                }
                const llvm::ArrayRef<const Expr*> args(mcall->getArgs(), mcall->getNumArgs());
                InvalidationRegions inv_regions;
                if (const Expr* receiver = invalidated_receiver(mcall, &inv_regions)) {
                    if (is_tracked_conn_type(receiver->getType()))
                        invalidate_conns_from_expr(receiver, state);
                    else
                        invalidate_owners_from_expr(receiver, state, mcall, inv_regions);
                } else {
                    invalidate_conn_destroy_call(method, args, state);
                }
                invalidate_consumed_args(method, args, 0, state, mcall);
                apply_reentrant_call(mcall, state, report_diagnostics);
            }
            return;
        }

        if (const auto* call = dyn_cast<CallExpr>(stmt)) {
            eval_expr(call->getCallee(), state, report_diagnostics, cfg_stmts, unevaluated_stmts);
            for (const Expr* arg : call->arguments())
                eval_expr(arg, state, report_diagnostics, cfg_stmts, unevaluated_stmts);
            const FunctionDecl* callee = call->getDirectCallee();
            const unsigned arg_offset = call_arg_offset(call, callee);
            InvalidationRegions inv_regions;
            if (const Expr* receiver = invalidated_receiver(call, &inv_regions)) {
                if (is_tracked_conn_type(receiver->getType()))
                    invalidate_conns_from_expr(receiver, state);
                else
                    invalidate_owners_from_expr(receiver, state, call, inv_regions);
            } else if (const auto* ocall = dyn_cast<CXXOperatorCallExpr>(call);
                       ocall && ocall->getOperator() == OO_Equal && ocall->getNumArgs() >= 1) {
                if (is_tracked_owner_type(ocall->getArg(0)->getType())) {
                    // Preserve the legacy owner-assignment behavior when the
                    // assignment itself has no invalidation contract.
                    invalidate_owners_from_expr(ocall->getArg(0), state, ocall);
                }
                if (is_stable_lease_type(ocall->getArg(0)->getType())) {
                    erase_stable_lease_pins(ocall->getArg(0), state);
                }
            }
            if (callee) {
                const llvm::ArrayRef<const Expr*> args(call->getArgs(), call->getNumArgs());
                invalidate_consumed_args(callee, args, arg_offset, state, call);
                invalidate_conn_destroy_call(callee, args, state);
            }
            apply_reentrant_call(call, state, report_diagnostics);
            return;
        }

        if (const auto* ctor_expr = dyn_cast<CXXConstructExpr>(stmt)) {
            for (const Expr* arg : ctor_expr->arguments())
                eval_expr(arg, state, report_diagnostics, cfg_stmts, unevaluated_stmts);
            if (const CXXConstructorDecl* ctor = ctor_expr->getConstructor()) {
                const VarDecl* move_dst = nullptr;
                std::set<OwnerKey> moved_owners;
                std::set<ConnKey> moved_conns;
                if (ctor->isMoveConstructor() && ctor_expr->getNumArgs() == 1 &&
                    is_stable_lease_type(ctor_expr->getType())) {
                    DynTypedNode cur = DynTypedNode::create(*ctor_expr);
                    for (unsigned step = 0; step < 4; ++step) {
                        const auto parents = context.getParents(cur);
                        if (parents.size() != 1) break;
                        const DynTypedNode& parent = parents[0];
                        if (const auto* var = parent.get<VarDecl>()) {
                            if (!var->getType()->isReferenceType() &&
                                !var->getType()->isPointerType())
                                move_dst = var;
                            break;
                        }
                        if (parent.get<ExprWithCleanups>() || parent.get<CXXBindTemporaryExpr>() ||
                            parent.get<MaterializeTemporaryExpr>()) {
                            cur = parent;
                            continue;
                        }
                        break;
                    }
                    if (move_dst) {
                        const Expr* src = unwrap_consuming_arg(ctor_expr->getArg(0));
                        for (const ConnKey& ck : derive_record_bases_from_expr(src, state)) {
                            if (!ck.root || ck.owner.valid) continue;
                            if (auto it = state.stable_leases.find(ck.root);
                                it != state.stable_leases.end())
                                moved_owners.insert(it->second.begin(), it->second.end());
                            if (auto it = state.stable_conn_leases.find(ck.root);
                                it != state.stable_conn_leases.end())
                                moved_conns.insert(it->second.begin(), it->second.end());
                        }
                    }
                }
                invalidate_consumed_args(
                    ctor,
                    llvm::ArrayRef<const Expr*>(ctor_expr->getArgs(), ctor_expr->getNumArgs()),
                    0,
                    state,
                    ctor_expr);
                if (move_dst) {
                    if (!moved_owners.empty())
                        state.stable_leases[move_dst].insert(moved_owners.begin(),
                                                             moved_owners.end());
                    if (!moved_conns.empty())
                        state.stable_conn_leases[move_dst].insert(moved_conns.begin(),
                                                                  moved_conns.end());
                }
                apply_reentrant_ctor(ctor_expr, state, report_diagnostics);
            }
            return;
        }

        if (const auto* new_expr = dyn_cast<CXXNewExpr>(stmt)) {
            for (const Stmt* child : new_expr->children()) {
                if (child)
                    eval_expr(child, state, report_diagnostics, cfg_stmts, unevaluated_stmts);
            }
            std::set<std::string> kinds;
            if (const FunctionDecl* op_new = new_expr->getOperatorNew()) {
                const auto& sub = function_reenter_kinds(op_new);
                kinds.insert(sub.begin(), sub.end());
            }
            if (new_cleanup_delete_reachable(new_expr, context)) {
                const auto& sub = function_reenter_kinds(new_expr->getOperatorDelete());
                kinds.insert(sub.begin(), sub.end());
            }
            if (context.getLangOpts().CXXExceptions && new_expr->isArray() &&
                new_expr->getInitializer() &&
                !isa<InitListExpr, CXXParenListInitExpr>(new_expr->getInitializer()) &&
                !(isa<CXXConstructExpr>(new_expr->getInitializer()) &&
                  array_type_may_have_multiple_elements(new_expr->getInitializer()->getType(),
                                                        context)) &&
                init_expr_may_throw(new_expr->getInitializer(), context) &&
                new_array_may_have_multiple_elements(new_expr, context)) {
                add_unwind_dtor_kinds(new_expr->getAllocatedType(), kinds);
            }
            apply_reenter_kinds(new_expr, kinds, state, report_diagnostics);
            return;
        }

        if (const auto* loop = dyn_cast<ArrayInitLoopExpr>(stmt)) {
            for (const Stmt* child : loop->children()) {
                if (child)
                    eval_expr(child, state, report_diagnostics, cfg_stmts, unevaluated_stmts);
            }
            if (context.getLangOpts().CXXExceptions &&
                init_expr_may_throw(loop->getSubExpr(), context) &&
                array_init_loop_may_have_multiple_elements(loop, context)) {
                std::set<std::string> kinds;
                add_unwind_dtor_kinds(loop->getType(), kinds);
                apply_reenter_kinds(loop, kinds, state, report_diagnostics);
            }
            return;
        }

        if (const auto* del_expr = dyn_cast<CXXDeleteExpr>(stmt)) {
            if (const Expr* arg = del_expr->getArgument())
                eval_expr(arg, state, report_diagnostics, cfg_stmts, unevaluated_stmts);
            if (const FunctionDecl* op_del = del_expr->getOperatorDelete()) {
                apply_reenter_kinds(
                    del_expr, function_reenter_kinds(op_del), state, report_diagnostics);
            }
            return;
        }

        if (const auto* def_init = dyn_cast<CXXDefaultInitExpr>(stmt)) {
            std::set<std::string> kinds;
            collect_default_reenter_kinds(def_init->getExpr(), kinds);
            apply_reenter_kinds(def_init, kinds, state, report_diagnostics);
            return;
        }

        auto apply_agg_unwind_dtors = [&](const Expr* origin,
                                          llvm::ArrayRef<const Expr*> inits,
                                          const Expr* filler = nullptr) {
            if (!context.getLangOpts().CXXExceptions) return;
            if (!origin->getType()->isRecordType() && !origin->getType()->isArrayType()) return;
            std::set<std::string> kinds;
            auto add_dtor_kinds = [&](QualType type) {
                QualType bt = context.getBaseElementType(type);
                if (const auto* rec = bt->getAsCXXRecordDecl(); rec && rec->hasDefinition()) {
                    if (const auto* dtor = rec->getDestructor();
                        DirectCallCollector::collector_dtor_may_matter(dtor)) {
                        const auto& sub = function_reenter_kinds(dtor);
                        kinds.insert(sub.begin(), sub.end());
                    }
                }
            };
            bool later_may_throw = false;
            if (filler && init_expr_may_throw(filler, context)) {
                later_may_throw = true;
                const auto* cat =
                    context.getAsConstantArrayType(origin->getType().getCanonicalType());
                if (!cat || cat->getSize().ugt(1)) add_dtor_kinds(filler->getType());
            }
            for (auto it = inits.rbegin(); it != inits.rend(); ++it) {
                const Expr* elem = *it;
                if (!elem) continue;
                if (later_may_throw) add_dtor_kinds(elem->getType());
                if (init_expr_may_throw(elem, context)) later_may_throw = true;
            }
            apply_reenter_kinds(origin, kinds, state, report_diagnostics);
        };

        if (const auto* list = dyn_cast<InitListExpr>(stmt)) {
            const InitListExpr* sem = list->isSemanticForm() ? list : list->getSemanticForm();
            const InitListExpr* target = sem ? sem : list;
            for (const Expr* elem : target->inits()) {
                if (elem) eval_expr(elem, state, report_diagnostics, cfg_stmts, unevaluated_stmts);
            }
            const Expr* filler = target->getType()->isArrayType() && target->hasArrayFiller()
                                     ? target->getArrayFiller()
                                     : nullptr;
            if (filler) eval_expr(filler, state, report_diagnostics, cfg_stmts, unevaluated_stmts);
            apply_agg_unwind_dtors(target, {target->getInits(), target->getNumInits()}, filler);
            return;
        }

        if (const auto* paren = dyn_cast<CXXParenListInitExpr>(stmt)) {
            for (const Expr* elem : paren->getInitExprs()) {
                if (elem) eval_expr(elem, state, report_diagnostics, cfg_stmts, unevaluated_stmts);
            }
            const Expr* filler =
                paren->getType()->isArrayType() ? paren->getArrayFiller() : nullptr;
            if (filler) eval_expr(filler, state, report_diagnostics, cfg_stmts, unevaluated_stmts);
            apply_agg_unwind_dtors(paren, paren->getInitExprs(), filler);
            return;
        }

        if (const auto* ref = dyn_cast<DeclRefExpr>(stmt)) {
            if (report_diagnostics) check_view_use(ref, state);
            check_var_use(ref, state, report_diagnostics);
            return;
        }

        // Do not descend into nested lambdas; they are analyzed as separate functions.
        if (isa<LambdaExpr>(stmt)) return;

        for (const Stmt* child : stmt->children()) {
            if (child) eval_expr(child, state, report_diagnostics, cfg_stmts, unevaluated_stmts);
        }
    }

    static bool has_view_contract(const FunctionDecl* fn) {
        if (has_view_attr(fn)) return true;
        for (const auto* param : fn->parameters())
            if (has_view_attr(param)) return true;
        return false;
    }

    // Use the same joined alias sets as the lifetime check. An empty set can
    // denote a null result or an unknown origin, so diagnose only known roots.
    static bool by_value_member_chain(const Expr* expr, unsigned depth = 0) {
        if (!expr || depth > 8) return false;
        expr = strip_wrappers(expr);
        if (const auto* unary = dyn_cast_or_null<UnaryOperator>(expr);
            unary && (unary->getOpcode() == UO_Deref || unary->getOpcode() == UO_AddrOf))
            return by_value_member_chain(unary->getSubExpr(), depth + 1);
        const auto* member = dyn_cast_or_null<MemberExpr>(expr);
        if (!member) return true;
        const auto* field = dyn_cast<FieldDecl>(member->getMemberDecl());
        if (!field || field->getType()->isPointerType() || field->getType()->isReferenceType())
            return false;
        return by_value_member_chain(member->getBase(), depth + 1);
    }

    static std::set<OwnerKey> direct_resource_owner_keys(const Expr* expr,
                                                         const CfgState& state,
                                                         unsigned depth = 0) {
        if (!expr || depth > 8) return {};
        expr = strip_syntax_wrappers(expr);
        if (!expr) return {};
        if (const auto* cast = dyn_cast<CastExpr>(expr))
            return direct_resource_owner_keys(cast->getSubExpr(), state, depth + 1);
        if (const auto* cond = dyn_cast<ConditionalOperator>(expr)) {
            std::set<OwnerKey> keys =
                direct_resource_owner_keys(cond->getTrueExpr(), state, depth + 1);
            const std::set<OwnerKey> false_keys =
                direct_resource_owner_keys(cond->getFalseExpr(), state, depth + 1);
            keys.insert(false_keys.begin(), false_keys.end());
            return keys;
        }
        if (const auto* uop = dyn_cast<UnaryOperator>(expr);
            uop && (uop->getOpcode() == UO_AddrOf || uop->getOpcode() == UO_Deref)) {
            if (uop->getOpcode() == UO_AddrOf && uop->getSubExpr()->getType()->isPointerType())
                return {};
            return direct_resource_owner_keys(uop->getSubExpr(), state, depth + 1);
        }
        if (const auto* binary = dyn_cast<BinaryOperator>(expr)) {
            if (binary->getOpcode() == BO_Comma)
                return direct_resource_owner_keys(binary->getRHS(), state, depth + 1);
            if (binary->getOpcode() == BO_Assign)
                return direct_resource_owner_keys(binary->getLHS()->getType()->isPointerType()
                                                      ? binary->getRHS()
                                                      : binary->getLHS(),
                                                  state,
                                                  depth + 1);
            if ((binary->getOpcode() == BO_Add || binary->getOpcode() == BO_Sub) &&
                binary->getType()->isPointerType()) {
                if (binary->getLHS()->getType()->isPointerType())
                    return direct_resource_owner_keys(binary->getLHS(), state, depth + 1);
                if (binary->getOpcode() == BO_Add && binary->getRHS()->getType()->isPointerType())
                    return direct_resource_owner_keys(binary->getRHS(), state, depth + 1);
            }
        }
        if (const auto* subscript = dyn_cast<ArraySubscriptExpr>(expr))
            return direct_resource_owner_keys(subscript->getBase(), state, depth + 1);
        if (const auto* member = dyn_cast<MemberExpr>(expr)) {
            const auto* field = dyn_cast<FieldDecl>(member->getMemberDecl());
            if (!field || field->getType()->isPointerType() ||
                field->getType()->isReferenceType() || !is_tracked_owner_type(field->getType()))
                return {};
            if (!by_value_member_chain(member->getBase())) return {};
            return extract_owner_keys(expr, state);
        }
        if (!isa<DeclRefExpr>(expr) && !isa<CXXThisExpr>(expr)) return {};
        if (!is_tracked_owner_type(expr->getType())) return {};
        return extract_owner_keys(expr, state);
    }

    void check_returned_view(const FunctionDecl* fn, const ReturnStmt* ret, const CfgState& state) {
        const auto* value = ret->getRetValue();
        if (!value) return;
        std::set<OwnerKey> owners =
            derive_owners_from_expr(value, state, fn->getReturnType()->isPointerType());
        const std::set<OwnerKey> direct = direct_resource_owner_keys(value, state);
        owners.insert(direct.begin(), direct.end());
        for (const auto& key : owners) {
            if (!key.valid) continue;
            const auto* param = dyn_cast_or_null<ParmVarDecl>(key.base);
            if (param && (param->getDeclContext() != fn || has_view_attr(param))) continue;
            if (!key.base && has_view_attr(fn)) continue;
            if (key.base && !param &&
                (!key.base->hasLocalStorage() || key.base->getType()->isPointerType() ||
                 key.base->getType()->isReferenceType()))
                continue;
            auto& diagnostics = context.getDiagnostics();
            if (param) {
                const auto id = diagnostics.getCustomDiagID(
                    DiagnosticsEngine::Error,
                    "returned view borrows from parameter %0 missing SAFECPP_VIEW");
                diagnostics.Report(ret->getReturnLoc(), id) << param;
            } else if (!key.base) {
                const auto id = diagnostics.getCustomDiagID(
                    DiagnosticsEngine::Error,
                    "returned view borrows from the receiver missing SAFECPP_VIEW");
                diagnostics.Report(ret->getReturnLoc(), id);
            } else {
                const auto id = diagnostics.getCustomDiagID(
                    DiagnosticsEngine::Error, "returned view borrows from local resource %0");
                diagnostics.Report(ret->getReturnLoc(), id) << key.base;
            }
            break;
        }
    }

    bool analyze_function(const FunctionDecl* fn) {
        if (!fn || !fn->doesThisDeclarationHaveABody() || fn->isDependentContext() ||
            decl_in_cfg_tcb(fn))
            return true;
        if (!analyzed_functions.insert(fn).second) return true;
        const auto& source = context.getSourceManager();
        const SourceLocation loc = source.getExpansionLoc(fn->getLocation());
        if (!is_runtime_location(loc)) return true;
        // Once a definition is in scope, the visitor may only report completion
        // after its dataflow analysis has reached a fixed point.
        auto incomplete = [&](llvm::StringRef reason) {
            auto& diagnostics = context.getDiagnostics();
            const auto id = diagnostics.getCustomDiagID(DiagnosticsEngine::Error,
                                                        "incomplete UAF CFG analysis for %0: %1");
            diagnostics.Report(loc, id) << fn << reason;
            return false;
        };
        Stmt* body = fn->getBody();
        if (!body) return incomplete("missing function body");
        llvm::SaveAndRestore<const FunctionDecl*> active_fn(current_function, fn);

        llvm::DenseSet<const Stmt*> unevaluated_stmts;
        if (!UnevaluatedStmtCollector(context, unevaluated_stmts).TraverseStmt(body))
            return incomplete("statement traversal failed");

        CFG::BuildOptions opts;
        opts.AddImplicitDtors = true;
        opts.AddTemporaryDtors = true;
        const std::unique_ptr<CFG> cfg = CFG::buildCFG(fn, body, &context, opts);
        if (!cfg) return incomplete("CFG construction failed");

        const unsigned num_blocks = cfg->getNumBlockIDs();
        if (num_blocks == 0) return incomplete("empty CFG");
        if (num_blocks > 4096) return incomplete("CFG exceeds 4096 blocks");

        // Compute reachable blocks from entry.
        llvm::BitVector reachable(num_blocks, false);
        llvm::SmallVector<const CFGBlock*, 64> stack;
        stack.push_back(&cfg->getEntry());
        reachable.set(cfg->getEntry().getBlockID());
        while (!stack.empty()) {
            const CFGBlock* b = stack.pop_back_val();
            for (const CFGBlock::AdjacentBlock& succ : b->succs()) {
                const CFGBlock* s = succ.getReachableBlock();
                if (s && !reachable.test(s->getBlockID())) {
                    reachable.set(s->getBlockID());
                    stack.push_back(s);
                }
            }
        }

        llvm::DenseSet<const Stmt*> cfg_stmts;
        for (const CFGBlock* b : *cfg) {
            if (!b || !reachable.test(b->getBlockID())) continue;
            for (const CFGElement& elem : *b) {
                if (const auto cfg_stmt = elem.getAs<CFGStmt>()) {
                    cfg_stmts.insert(cfg_stmt->getStmt());
                }
            }
        }

        std::vector<CfgState> in_states(num_blocks);
        std::vector<CfgState> out_states(num_blocks);
        const unsigned entry_bid = cfg->getEntry().getBlockID();
        in_states[entry_bid].initialized = true;
        for (const ParmVarDecl* param : fn->parameters()) {
            if (!param) continue;
            if (is_tracked_conn_type(param->getType())) {
                in_states[entry_bid].conn_aliases[param].insert(
                    ConnKey{param, OwnerKey{}, nullptr});
            } else if (is_record_ptr_or_ref_type(param->getType())) {
                in_states[entry_bid].record_aliases[param].insert(
                    ConnKey{param, OwnerKey{}, nullptr});
            }
        }
        llvm::BitVector in_worklist(num_blocks, false);
        std::deque<const CFGBlock*> worklist;
        worklist.push_back(&cfg->getEntry());
        in_worklist.set(entry_bid);

        const unsigned max_steps = num_blocks * 16 + 64;
        unsigned steps = 0;
        while (!worklist.empty() && steps < max_steps) {
            ++steps;
            const CFGBlock* b = worklist.front();
            worklist.pop_front();
            const unsigned bid = b->getBlockID();
            in_worklist.reset(bid);
            if (!in_states[bid].initialized) return incomplete("missing block entry state");

            CfgState cur = in_states[bid];
            for (const CFGElement& elem : *b) {
                if (const auto cfg_stmt = elem.getAs<CFGStmt>()) {
                    const Stmt* cfg_s = cfg_stmt->getStmt();
                    if (!unevaluated_stmts.count(cfg_s)) {
                        eval_expr(cfg_s, cur, false, cfg_stmts, unevaluated_stmts, true);
                    }
                } else {
                    apply_reentrant_implicit_dtor(elem, unevaluated_stmts, cur, false);
                }
            }
            out_states[bid] = std::move(cur);

            for (const CFGBlock::AdjacentBlock& succ : b->succs()) {
                const CFGBlock* s = succ.getReachableBlock();
                if (!s || !reachable.test(s->getBlockID())) continue;
                const unsigned sid = s->getBlockID();
                if (in_states[sid].join_from(out_states[bid])) {
                    if (!in_worklist.test(sid)) {
                        in_worklist.set(sid);
                        worklist.push_back(s);
                    }
                }
            }
        }

        if (!worklist.empty()) return incomplete("dataflow step limit reached");

        // Final diagnostic pass over converged block entry states.
        const bool check_views = has_view_contract(fn);
        for (const CFGBlock* b : *cfg) {
            if (!b || !reachable.test(b->getBlockID())) continue;
            if (!in_states[b->getBlockID()].initialized)
                return incomplete("reachable block has no entry state");
            CfgState cur = in_states[b->getBlockID()];
            for (const CFGElement& elem : *b) {
                if (const auto cfg_stmt = elem.getAs<CFGStmt>()) {
                    const Stmt* cfg_s = cfg_stmt->getStmt();
                    if (!unevaluated_stmts.count(cfg_s)) {
                        if (check_views) {
                            if (const auto* ret = dyn_cast<ReturnStmt>(cfg_s))
                                check_returned_view(fn, ret, cur);
                        }
                        eval_expr(cfg_s, cur, true, cfg_stmts, unevaluated_stmts, true);
                    }
                } else {
                    apply_reentrant_implicit_dtor(elem, unevaluated_stmts, cur, true);
                }
            }
            if (const Stmt* term = b->getTerminatorCondition()) {
                if (!cfg_stmts.count(term) && !unevaluated_stmts.count(term)) {
                    eval_expr(term, cur, true, cfg_stmts, unevaluated_stmts, true);
                }
            }
        }
        return true;
    }

    // Borrow guards only count live guards. Enforce the storage boundary in
    // every translation unit, including JIT, loaders and test code, independently
    // of the runtime-only lease CFG analysis.
    static bool is_borrow_guard(const CXXRecordDecl* record) {
        if (!record) return false;
        if (annotated_record(record, "safecpp.borrow_guard")) return true;
        // Keep checking Rut headers predating the annotation.
        return record->getIdentifier() && record->getName() == "Borrow" &&
               record->getQualifiedNameAsString() == "rut::Borrow";
    }

    void reject_borrow_escape(SourceLocation loc) {
        const auto expansion = context.getSourceManager().getExpansionLoc(loc);
        if (!reported.insert({expansion.getRawEncoding(), 0}).second) return;
        auto& diagnostics = context.getDiagnostics();
        const auto id = diagnostics.getCustomDiagID(
            DiagnosticsEngine::Error,
            "borrowed view escapes through storage or capture; copy the value instead");
        diagnostics.Report(expansion, id);
    }

    // A pointer type alone cannot prove that the target honors noescape.
    // Accept only immutable bindings initialized from a named function.
    static const FunctionDecl* borrow_target(const CallExpr* call) {
        if (const auto* direct = call->getDirectCallee()) return direct;
        const Expr* target = call->getCallee();
        llvm::SmallPtrSet<const VarDecl*, 4> seen;
        while (target) {
            target = target->IgnoreParenImpCasts();
            if (const auto* op = dyn_cast<UnaryOperator>(target);
                op && (op->getOpcode() == UO_AddrOf || op->getOpcode() == UO_Deref)) {
                target = op->getSubExpr();
                continue;
            }
            const auto* ref = dyn_cast<DeclRefExpr>(target);
            if (!ref) return nullptr;
            if (const auto* fn = dyn_cast<FunctionDecl>(ref->getDecl())) return fn;
            const auto* var = dyn_cast<VarDecl>(ref->getDecl());
            if (!var || isa<ParmVarDecl>(var) || !var->getType().isConstQualified() ||
                !var->getType()->isFunctionPointerType() || !seen.insert(var).second)
                return nullptr;
            target = var->getInit();
        }
        return nullptr;
    }

    static bool retained_async(const ParmVarDecl* parameter) {
        for (const auto* attr : parameter->specific_attrs<AnnotateAttr>())
            if (attr->getAnnotation() == "safecpp.async_retained" ||
                attr->getAnnotation() == "rut.async_retained")
                return true;
        return false;
    }

    static bool all_prefixed_annots_present(const Decl* subject,
                                            const Decl* original,
                                            llvm::StringRef prefix) {
        if (!subject) return true;
        for (const auto* attr : subject->specific_attrs<AnnotateAttr>()) {
            const llvm::StringRef name = attr->getAnnotation();
            if (!name.starts_with(prefix)) continue;
            if (!original || !annotated(original, name)) return false;
        }
        return true;
    }

    void check_resource_contract(const FunctionDecl* fn,
                                 const Decl* subject,
                                 const Decl* original) {
        const bool view = has_view_attr(subject);
        const bool invalidates = has_invalidation_attr(subject);
        if (!view && !invalidates) return;
        auto& diagnostics = context.getDiagnostics();
        const auto* first = fn->getFirstDecl();
        if (first != fn &&
            ((view && (!has_view_attr(original) ||
                       !all_prefixed_annots_present(subject, original, "safecpp.view_region."))) ||
             (invalidates &&
              (!has_invalidation_attr(original) ||
               !invalidation_regions_attr(original).covers(invalidation_regions_attr(subject)))))) {
            const auto id = diagnostics.getCustomDiagID(
                DiagnosticsEngine::Error,
                "resource contract must be declared on the first declaration of %0");
            diagnostics.Report(subject->getLocation(), id) << fn;
            const auto note =
                diagnostics.getCustomDiagID(DiagnosticsEngine::Note, "first declaration is here");
            diagnostics.Report(first->getLocation(), note);
            return;
        }
        if (const auto* param = dyn_cast<ParmVarDecl>(subject)) {
            const auto type = param->getType();
            if (view && !type->isDependentType() &&
                ((!type->isPointerType() && !type->isReferenceType()) ||
                 !is_tracked_owner_type(type))) {
                const auto id = diagnostics.getCustomDiagID(
                    DiagnosticsEngine::Error,
                    "view source must be a pointer or reference to a lease or slot");
                diagnostics.Report(subject->getLocation(), id);
                return;
            }
        } else {
            const auto* method = dyn_cast<CXXMethodDecl>(fn);
            if (!method || !method->isImplicitObjectMemberFunction()) {
                const auto id = diagnostics.getCustomDiagID(
                    DiagnosticsEngine::Error,
                    "resource contract requires an implicit receiver or an annotated parameter");
                diagnostics.Report(subject->getLocation(), id);
                return;
            }
        }
        const auto result = fn->getReturnType();
        if (view && !result->isDependentType() && !result->isUndeducedType() &&
            !result->isPointerType() && !result->isReferenceType() && !is_std_view(result)) {
            const auto id = diagnostics.getCustomDiagID(
                DiagnosticsEngine::Error, "view requires a pointer or reference return type");
            diagnostics.Report(subject->getLocation(), id);
        }
    }

    // Call sites can bind to an earlier prototype. A contract introduced by
    // a later declaration cannot protect those calls.
    void check_parameter_contracts(const FunctionDecl* fn) {
        const auto* first = fn->getFirstDecl();
        if (fn->hasAttrs()) check_resource_contract(fn, fn, first);
        for (unsigned i = 0; i < fn->getNumParams(); ++i) {
            const auto* param = fn->getParamDecl(i);
            if (param->hasAttrs())
                check_resource_contract(
                    fn, param, i < first->getNumParams() ? first->getParamDecl(i) : nullptr);
            if (!retained_async(param)) continue;
            auto& diagnostics = context.getDiagnostics();
            if (param->hasAttr<NoEscapeAttr>()) {
                const auto id = diagnostics.getCustomDiagID(
                    DiagnosticsEngine::Error,
                    "a parameter cannot be both noescape and asynchronously retained");
                diagnostics.Report(param->getLocation(), id);
            } else if (first != fn &&
                       (i >= first->getNumParams() || !retained_async(first->getParamDecl(i)))) {
                const auto id = diagnostics.getCustomDiagID(
                    DiagnosticsEngine::Error,
                    "asynchronous retention must be declared on the first declaration of %0");
                diagnostics.Report(param->getLocation(), id) << fn;
                const auto note = diagnostics.getCustomDiagID(DiagnosticsEngine::Note,
                                                              "first declaration is here");
                diagnostics.Report(first->getLocation(), note);
            }
        }
    }

    // Follow storage, not merely the local variable holding a pointer.
    // In particular, &p is stack-backed even when p points into a pool.
    llvm::DenseSet<const VarDecl*> stack_pointers;

    bool stack_address(const Expr* expr, bool address = false, unsigned depth = 0) const {
        if (!expr || depth >= 32) return false;
        expr = expr->IgnoreParens();
        if (const auto* cast = dyn_cast<CastExpr>(expr))
            return stack_address(cast->getSubExpr(),
                                 address || cast->getCastKind() == CK_ArrayToPointerDecay,
                                 depth + 1);
        if (const auto* op = dyn_cast<UnaryOperator>(expr)) {
            if (op->getOpcode() == UO_AddrOf)
                return stack_address(op->getSubExpr(), true, depth + 1);
            if (op->getOpcode() == UO_Deref || op->isIncrementDecrementOp())
                return stack_address(op->getSubExpr(), false, depth + 1);
        }
        if (const auto* op = dyn_cast<BinaryOperator>(expr)) {
            if (op->getOpcode() == BO_Comma || op->getOpcode() == BO_Assign)
                return stack_address(op->getRHS(), address, depth + 1);
            if (op->isAdditiveOp() && op->getType()->isPointerType())
                return stack_address(
                    op->getLHS()->getType()->isPointerType() ? op->getLHS() : op->getRHS(),
                    false,
                    depth + 1);
        }
        if (const auto* choice = dyn_cast<ConditionalOperator>(expr))
            return stack_address(choice->getTrueExpr(), address, depth + 1) ||
                   stack_address(choice->getFalseExpr(), address, depth + 1);
        if (const auto* index = dyn_cast<ArraySubscriptExpr>(expr))
            return address && stack_address(index->getBase(), false, depth + 1);
        if (const auto* member = dyn_cast<MemberExpr>(expr))
            return address && stack_address(member->getBase(), !member->isArrow(), depth + 1);
        if (isa<MaterializeTemporaryExpr>(expr)) return address;
        const auto* ref = dyn_cast<DeclRefExpr>(expr);
        const auto* var = ref ? dyn_cast<VarDecl>(ref->getDecl()) : nullptr;
        if (!var) return false;
        if (var->getType()->isReferenceType())
            return stack_address(var->getInit(), address, depth + 1);
        if (address) return var->hasLocalStorage();
        return stack_pointers.contains(var->getCanonicalDecl()) ||
               (var->getType()->isPointerType() && stack_address(var->getInit(), false, depth + 1));
    }

    void check_async_arguments(const CallExpr* call) {
        const auto* target = borrow_target(call);
        if (!target || call->isTypeDependent()) return;
        const auto* method = dyn_cast<CXXMethodDecl>(target);
        const unsigned offset =
            isa<CXXOperatorCallExpr>(call) && method && method->isImplicitObjectMemberFunction();
        for (unsigned i = offset; i < call->getNumArgs() && i - offset < target->getNumParams();
             ++i) {
            if (!retained_async(target->getParamDecl(i - offset))) continue;
            const auto* arg = call->getArg(i);
            if (!stack_address(arg)) continue;
            const auto loc = context.getSourceManager().getExpansionLoc(arg->getExprLoc());
            if (!reported.insert({loc.getRawEncoding(), 0}).second) continue;
            auto& diagnostics = context.getDiagnostics();
            const auto id = diagnostics.getCustomDiagID(
                DiagnosticsEngine::Error,
                "asynchronous operation retains stack storage; use storage valid until completion");
            diagnostics.Report(loc, id);
        }
    }

    static bool accepts_borrow(const CallExpr* call, const Expr* argument) {
        // The visitor checks dependent overloads once the template is instantiated.
        if (call->isTypeDependent()) return true;
        const auto* callee = borrow_target(call);
        if (!callee) return false;
        // The implicit object of *view and view-> is the guard itself.
        const auto* method = dyn_cast<CXXMethodDecl>(callee);
        const unsigned offset =
            isa<CXXOperatorCallExpr>(call) && method && method->isImplicitObjectMemberFunction();
        if (offset && call->getArg(0) == argument)
            return is_borrow_guard(method->getParent()) ||
                   method->getOverloadedOperator() == OO_Call ||
                   (method->getOverloadedOperator() == OO_Subscript &&
                    (method->getParent()->getQualifiedNameAsString() == "rut::FixedVec" ||
                     method->getParent()->getQualifiedNameAsString() == "safecpp::FixedVec"));
        for (unsigned i = offset; i < call->getNumArgs(); ++i) {
            if (call->getArg(i) != argument) continue;
            const unsigned param = i - offset;
            return param < callee->getNumParams() && !retained_async(callee->getParamDecl(param)) &&
                   callee->getParamDecl(param)->hasAttr<NoEscapeAttr>();
        }
        return false;
    }

    enum class BorrowSource { Guard, Parameter, Element, OverloadedIndex, Receiver };
    llvm::DenseMap<const VarDecl*, BorrowSource> borrowed_elements;

    // A definition can precede its caller. Revisit the body once per newly
    // borrowed parameter, including recursive and mutually recursive calls.
    llvm::SmallVector<Stmt*, 16> pending_bodies;

    llvm::DenseSet<const Stmt*> receiver_bodies;
    bool checking_receiver = false;

    // Check side effects inside a visible accessor once. The result is
    // followed at every call site, including calls to opaque accessors.
    void check_accessor(const CallExpr* call, BorrowSource source) {
        const auto* method = dyn_cast_or_null<CXXMethodDecl>(call->getDirectCallee());
        if (method && method->isImplicitObjectMemberFunction()) {
            if (const auto* definition = method->getDefinition()) {
                auto* body = definition->getBody();
                if (body && receiver_bodies.insert(body).second) pending_bodies.push_back(body);
            }
        }
        if (call->isGLValue() || call->getType()->isPointerType()) check_borrow_use(call, source);
    }

    bool follow_index_argument(const CallExpr* call, const Expr* argument) {
        const auto* callee = call->getDirectCallee();
        const auto* definition = callee ? callee->getDefinition() : nullptr;
        if (!definition || !definition->getBody()) return false;
        const auto* method = dyn_cast<CXXMethodDecl>(callee);
        if (method && method->isTrivial() &&
            (method->isCopyAssignmentOperator() || method->isMoveAssignmentOperator()))
            return true;
        const unsigned offset =
            isa<CXXOperatorCallExpr>(call) && method && method->isImplicitObjectMemberFunction();
        for (unsigned i = offset; i < call->getNumArgs(); ++i) {
            if (call->getArg(i) != argument) continue;
            if (i - offset >= definition->getNumParams()) return false;
            const auto* param = definition->getParamDecl(i - offset);
            if (retained_async(callee->getParamDecl(i - offset)) || retained_async(param))
                return false;
            if (!param->getType()->isPointerType() && !param->getType()->isReferenceType())
                return true;
            if (borrowed_elements
                    .try_emplace(param->getCanonicalDecl(), BorrowSource::OverloadedIndex)
                    .second)
                pending_bodies.push_back(definition->getBody());
            return true;
        }
        return false;
    }

    llvm::DenseMap<const VarDecl*, llvm::SmallPtrSet<const FieldDecl*, 2>> borrowed_fields;

    // MIR lowering stores element pointers in frame-local scratch objects.
    // Recognize only concrete local destinations, never output parameters.
    static const VarDecl* local_destination(const Expr* expr, unsigned depth = 0) {
        if (depth >= 32) return nullptr;
        expr = expr->IgnoreParenImpCasts();
        if (const auto* member = dyn_cast<MemberExpr>(expr))
            return member->isArrow() ? nullptr : local_destination(member->getBase(), depth + 1);
        if (const auto* index = dyn_cast<ArraySubscriptExpr>(expr)) {
            const auto* base = index->getBase()->IgnoreParenImpCasts();
            return base->getType()->isArrayType() ? local_destination(base, depth + 1) : nullptr;
        }
        const auto* ref = dyn_cast<DeclRefExpr>(expr);
        const auto* var = ref ? dyn_cast<VarDecl>(ref->getDecl()) : nullptr;
        if (!var || !var->hasLocalStorage() || isa<ParmVarDecl>(var)) return nullptr;
        if (var->getType()->isReferenceType())
            return var->hasInit() ? local_destination(var->getInit(), depth + 1) : nullptr;
        return var;
    }

    // Keep possible pointees per local pointer. A pointer may be created
    // before the object receives a borrowed field, or reassigned in a loop.
    llvm::DenseMap<const VarDecl*, llvm::SmallPtrSet<const VarDecl*, 2>> record_aliases;
    size_t field_count = 0;
    size_t alias_count = 0;

    void remember_field(const VarDecl* var, const FieldDecl* field) {
        if (borrowed_fields[var->getCanonicalDecl()].insert(field).second) ++field_count;
    }

    static const VarDecl* record_base(const Expr* expr, unsigned depth = 0) {
        if (depth >= 32) return nullptr;
        expr = expr->IgnoreParenImpCasts();
        if (const auto* cast = dyn_cast<ExplicitCastExpr>(expr);
            cast && (cast->getType()->isPointerType() || cast->isGLValue()))
            return record_base(cast->getSubExpr(), depth + 1);
        if (const auto* op = dyn_cast<UnaryOperator>(expr);
            op && (op->getOpcode() == UO_Deref || op->getOpcode() == UO_AddrOf ||
                   op->isIncrementDecrementOp()))
            return record_base(op->getSubExpr(), depth + 1);
        if (const auto* index = dyn_cast<ArraySubscriptExpr>(expr))
            return record_base(index->getBase(), depth + 1);
        // Ignore the offset, including in integer + pointer. Pointer
        // subtraction yielding an integer is a value, never an alias.
        if (const auto* op = dyn_cast<BinaryOperator>(expr);
            op && op->isAdditiveOp() && op->getType()->isPointerType())
            return record_base(
                op->getLHS()->getType()->isPointerType() ? op->getLHS() : op->getRHS(), depth + 1);
        if (const auto* ref = dyn_cast<DeclRefExpr>(expr)) {
            const auto* var = dyn_cast<VarDecl>(ref->getDecl());
            if (var && var->getType()->isReferenceType() && var->hasInit())
                return record_base(var->getInit(), depth + 1);
        }
        return local_destination(expr);
    }

    void remember_alias(const VarDecl* pointer, const Expr* rhs) {
        if (!pointer || !pointer->hasLocalStorage() || !pointer->getType()->isPointerType() ||
            pointer->getType()->isFunctionPointerType())
            return;
        rhs = rhs->IgnoreParenImpCasts();
        if (const auto* cast = dyn_cast<ExplicitCastExpr>(rhs);
            cast && cast->getType()->isPointerType()) {
            remember_alias(pointer, cast->getSubExpr());
            return;
        }
        if (const auto* choice = dyn_cast<ConditionalOperator>(rhs)) {
            remember_alias(pointer, choice->getTrueExpr());
            remember_alias(pointer, choice->getFalseExpr());
            return;
        }
        const auto* base = record_base(rhs);
        if (!base || base == pointer) return;
        if (record_aliases[pointer->getCanonicalDecl()].insert(base->getCanonicalDecl()).second)
            ++alias_count;
    }

    bool has_borrowed_field(const VarDecl* var, const FieldDecl* field = nullptr) const {
        if (!var || borrowed_fields.empty()) return false;
        llvm::SmallVector<const VarDecl*, 4> todo{var->getCanonicalDecl()};
        llvm::SmallPtrSet<const VarDecl*, 4> seen;
        while (!todo.empty()) {
            const auto* current = todo.pop_back_val();
            if (!seen.insert(current).second) continue;
            const auto fields = borrowed_fields.find(current);
            if (fields != borrowed_fields.end() && (!field || fields->second.contains(field)))
                return true;
            const auto aliases = record_aliases.find(current);
            if (aliases != record_aliases.end())
                todo.append(aliases->second.begin(), aliases->second.end());
        }
        return false;
    }

    // Loop transfers only add facts. Stabilize the outermost loop before
    // walking its successors, including when a helper body is revisited.
    Stmt* active_loop = nullptr;
    size_t loop_start = 0;
    bool replaying_loop = false;

    size_t fact_count() const {
        return stack_pointers.size() + field_count + alias_count + borrowed_elements.size() +
               borrowed_closures.size();
    }

    bool checked_borrow(const ValueDecl* decl) const {
        if (const auto* var = dyn_cast<VarDecl>(decl);
            var && borrowed_elements.contains(var->getCanonicalDecl()))
            return true;
        const auto* param = dyn_cast<ParmVarDecl>(decl);
        if (!param || !param->hasAttr<NoEscapeAttr>()) return false;
        const auto& source = context.getSourceManager();
        const auto loc = source.getExpansionLoc(param->getLocation());
        if (source.isInSystemHeader(loc)) return false;
        if (checkout.empty()) return true;
        const auto file = source.getFileEntryRefForID(source.getFileID(loc));
        if (!file) return false;
        auto project = [&](llvm::StringRef path) {
            return path_has_prefix(path, "") && !path_has_prefix(path, "third_party/");
        };
        return project(file->getName()) || project(file->getFileEntry().tryGetRealPathName());
    }

    // A closure capturing a noescape parameter can run synchronously. Keep
    // named local closures confined to invocation within the current frame.
    llvm::DenseSet<const VarDecl*> borrowed_closures;

    void check_closure_use(const Expr* expr) {
        for (const auto& parent : context.getParents(*expr)) {
            if (const auto* var = parent.get<VarDecl>(); var && var->hasLocalStorage()) {
                borrowed_closures.insert(var->getCanonicalDecl());
                continue;
            }
            if (const auto* call = parent.get<CallExpr>(); call && accepts_borrow(call, expr))
                continue;
            const auto* wrapper = parent.get<Expr>();
            if (wrapper && isa<ParenExpr,
                               ImplicitCastExpr,
                               MaterializeTemporaryExpr,
                               ExprWithCleanups,
                               CXXBindTemporaryExpr>(wrapper)) {
                check_closure_use(wrapper);
                continue;
            }
            reject_borrow_escape(expr->getExprLoc());
        }
    }

    bool remember_local_initializer(const InitListExpr* init, const Expr* expr) {
        const auto* form = init->isSemanticForm() ? init : init->getSemanticForm();
        if (!form || form->getType().isNull()) return false;
        const auto* record = form->getType()->getAsCXXRecordDecl();
        if (!record || record->getNumBases() || record->isUnion()) return false;
        for (const auto& parent : context.getParents(*form)) {
            const auto* var = parent.get<VarDecl>();
            if (!var || !var->hasLocalStorage()) continue;
            unsigned index = 0;
            for (const auto* field : record->fields()) {
                if (field->isUnnamedBitField()) continue;
                if (index >= form->getNumInits()) break;
                const auto* value = form->getInit(index++);
                if (field->getType()->isPointerType() && value &&
                    value->IgnoreParenImpCasts() == expr->IgnoreParenImpCasts()) {
                    remember_field(var, field);
                    return true;
                }
            }
        }
        return false;
    }

    static bool erases_address(const CastExpr* cast) {
        return cast->getCastKind() == CK_PointerToIntegral ||
               (isa<BuiltinBitCastExpr>(cast) && cast->getSubExpr()->getType()->isPointerType() &&
                !cast->getType()->isPointerType());
    }

    // Reject whole-object copies, including implicit copies in a return.
    // Individual field reads are checked by VisitMemberExpr.
    void check_record_use(const Expr* expr) {
        for (const auto& parent : context.getParents(*expr)) {
            if (const auto* cast = parent.get<CastExpr>()) {
                if (erases_address(cast))
                    reject_borrow_escape(cast->getExprLoc());
                else if (cast->isGLValue() || cast->getType()->isPointerType())
                    check_record_use(cast);
                continue;
            }
            if (const auto* wrapper = parent.get<Expr>();
                wrapper && isa<ParenExpr, ArraySubscriptExpr>(wrapper)) {
                check_record_use(wrapper);
                continue;
            }
            if (const auto* call = parent.get<CallExpr>(); call && accepts_borrow(call, expr))
                continue;
            if (const auto* assign = parent.get<BinaryOperator>();
                assign && assign->isAssignmentOp() && assign->getRHS() == expr &&
                !local_destination(assign->getLHS()))
                reject_borrow_escape(expr->getExprLoc());
            if (parent.get<ReturnStmt>() || parent.get<CXXConstructExpr>() ||
                parent.get<InitListExpr>() || parent.get<CallExpr>())
                reject_borrow_escape(expr->getExprLoc());
        }
    }

    // Follow only expressions preserving an address or designating a subobject.
    // Value loads stop the walk. Propagate through pointer/reference results
    // of calls too, since they may forward the borrowed address.
    void check_borrow_use(const Expr* expr, BorrowSource source = BorrowSource::Guard) {
        const bool indexed = source == BorrowSource::OverloadedIndex;
        const bool receiver = source == BorrowSource::Receiver;
        const bool element = source == BorrowSource::Element || indexed || receiver;
        const bool parameter = source != BorrowSource::Guard;
        const auto parents = context.getParents(*expr);
        for (const auto& parent : parents) {
            if (const auto* var = parent.get<VarDecl>()) {
                if (element && var->hasLocalStorage() &&
                    (var->getType()->isReferenceType() ||
                     ((indexed || receiver) && var->getType()->isPointerType()))) {
                    borrowed_elements[var->getCanonicalDecl()] = source;
                    continue;
                }
                if (var->getType()->isReferenceType() || var->getType()->isPointerType())
                    reject_borrow_escape(expr->getExprLoc());
                continue;
            }
            if (receiver && checking_receiver && parent.get<ReturnStmt>()) continue;
            // Direct captures of a parameter are checked at the closure's use.
            if (parameter && parent.get<LambdaExpr>() && isa<DeclRefExpr>(expr)) continue;
            if (const auto* init = parent.get<InitListExpr>();
                indexed && init && expr->getType()->isPointerType() &&
                remember_local_initializer(init, expr))
                continue;
            // Clang exposes the original initializer as well as the converted
            // value. Only a pointer or reference slot can retain this address.
            if (const auto* init = parent.get<InitListExpr>();
                element && init && !expr->getType()->isPointerType()) {
                const auto* form = init->isSemanticForm() ? init : init->getSemanticForm();
                if (form && !form->getType().isNull()) {
                    if (form->getType()->isArrayType()) continue;
                    const auto* record = form->getType()->getAsCXXRecordDecl();
                    if (record && !record->getNumBases() &&
                        llvm::none_of(record->fields(), [](const FieldDecl* field) {
                            return field->getType()->isReferenceType();
                        }))
                        continue;
                }
            }
            if (parent.get<ReturnStmt>() || parent.get<InitListExpr>() ||
                parent.get<LambdaExpr>() || parent.get<CXXCtorInitializer>()) {
                reject_borrow_escape(expr->getExprLoc());
                continue;
            }
            const auto* next = parent.get<Expr>();
            if (!next) continue;
            // An integer can outlive the guard and be converted back later.
            if (const auto* cast = dyn_cast<CastExpr>(next); cast && erases_address(cast)) {
                reject_borrow_escape(cast->getExprLoc());
                continue;
            }
            if (const auto* op = dyn_cast<BinaryOperator>(next)) {
                if (op->isAssignmentOp()) {
                    if (op->getRHS() != expr) continue;
                    if (indexed) {
                        const auto* lhs =
                            dyn_cast<DeclRefExpr>(op->getLHS()->IgnoreParenImpCasts());
                        const auto* param = lhs ? dyn_cast<ParmVarDecl>(lhs->getDecl()) : nullptr;
                        if (param && param->getType()->isPointerType() &&
                            borrowed_elements.contains(param))
                            continue;
                        if (const auto* local = local_destination(op->getLHS())) {
                            if (const auto* member =
                                    dyn_cast<MemberExpr>(op->getLHS()->IgnoreParenImpCasts())) {
                                if (const auto* field =
                                        dyn_cast<FieldDecl>(member->getMemberDecl()))
                                    remember_field(local, field);
                            } else if (local->getType()->isPointerType())
                                borrowed_elements[local->getCanonicalDecl()] = source;
                            continue;
                        }
                    }
                    reject_borrow_escape(expr->getExprLoc());
                    continue;
                }
                if (op->getOpcode() == BO_Comma && op->getLHS() == expr) continue;
            }
            // Bound member functions are prvalues. Visit the method even
            // when only its side effects could retain the receiver.
            if (const auto* member = dyn_cast<MemberExpr>(next);
                member && isa<CXXMethodDecl>(member->getMemberDecl())) {
                for (const auto& use : context.getParents(*member)) {
                    const auto* call = use.get<CXXMemberCallExpr>();
                    if (call)
                        check_accessor(
                            call,
                            source == BorrowSource::Parameter ? BorrowSource::Element : source);
                }
                continue;
            }
            if (const auto* call = dyn_cast<CallExpr>(next)) {
                if (const auto* op = dyn_cast<CXXOperatorCallExpr>(call);
                    parameter && op && op->getOperator() == OO_Subscript && op->getArg(0) == expr) {
                    check_accessor(
                        call,
                        source == BorrowSource::Parameter ? BorrowSource::OverloadedIndex : source);
                    continue;
                }
                if (!accepts_borrow(call, expr) &&
                    !(indexed && follow_index_argument(call, expr))) {
                    reject_borrow_escape(expr->getExprLoc());
                    continue;
                }
            }
            if (const auto* ctor = dyn_cast<CXXConstructExpr>(next)) {
                if (!ctor->getConstructor()->isCopyOrMoveConstructor())
                    reject_borrow_escape(expr->getExprLoc());
                continue;
            }
            if (next->isGLValue() || next->getType()->isPointerType()) {
                check_borrow_use(next,
                                 source == BorrowSource::Parameter && isa<ArraySubscriptExpr>(next)
                                     ? BorrowSource::Element
                                     : source);
            }
        }
    }

public:
    static constexpr llvm::StringLiteral gate_name = "cfg";
    UafWarnings warnings;

    UafCfgGateVisitor(ASTContext& context, std::string checkout)
        : context(context), checkout(std::move(checkout)) {}

    bool shouldVisitTemplateInstantiations() const { return true; }

    bool dataTraverseStmtPre(Stmt* stmt) {
        if (!active_loop && isa<ForStmt, WhileStmt, DoStmt, CXXForRangeStmt>(stmt)) {
            active_loop = stmt;
            loop_start = fact_count();
        }
        return true;
    }

    bool dataTraverseStmtPost(Stmt* stmt) {
        if (stmt != active_loop || replaying_loop) return true;
        while (loop_start != fact_count()) {
            loop_start = fact_count();
            // The recursive traversal cannot schedule the same loop again.
            replaying_loop = true;
            if (!TraverseStmt(stmt)) return false;
            replaying_loop = false;
        }
        active_loop = nullptr;
        return true;
    }

    bool VisitFieldDecl(const FieldDecl* field) {
        if (annotated(field, "safecpp.track_init")) {
            if (const auto* record = dyn_cast<CXXRecordDecl>(field->getParent()))
                tracked_records.insert(record->getCanonicalDecl());
        }
        return true;
    }

    bool VisitVarDecl(const VarDecl* var) {
        const auto* record =
            tracked_records.empty() ? nullptr : var->getType()->getAsCXXRecordDecl();
        if (isa<ParmVarDecl>(var) && annotated(var, "safecpp.initialized")) {
            const auto* fn = dyn_cast<FunctionDecl>(var->getDeclContext());
            if (fn && fn->doesThisDeclarationHaveABody() && !fn->isDependentContext() &&
                checked_init_functions.insert(fn).second)
                InitializedMemoryCheck(context, warnings, fn).run();
        }
        if (annotated(var, "safecpp.track_init") ||
            (record && tracked_records.contains(record->getCanonicalDecl()) &&
             var->hasLocalStorage() && !isa<ParmVarDecl>(var))) {
            const auto* fn = dyn_cast<FunctionDecl>(var->getDeclContext());
            if (!fn || !fn->hasBody() || !var->hasLocalStorage() || isa<ParmVarDecl>(var))
                warnings.report(
                    context,
                    var->getLocation(),
                    "SAFECPP_TRACK_INIT requires a local byte array",
                    context.getSourceManager().getExpansionRange(var->getSourceRange()));
            else if (!fn->isDependentContext() && checked_init_functions.insert(fn).second)
                InitializedMemoryCheck(context, warnings, fn).run();
        }
        if (var->hasInit()) remember_alias(var, var->getInit());
        return true;
    }

    bool VisitBinaryOperator(const BinaryOperator* op) {
        if (op->isAdditiveOp() && op->getType()->isPointerType() && !borrowed_fields.empty() &&
            has_borrowed_field(record_base(op)))
            check_record_use(op);
        if (op->getOpcode() == BO_Assign && op->getLHS()->getType()->isPointerType()) {
            const auto* lhs = dyn_cast<DeclRefExpr>(op->getLHS()->IgnoreParenImpCasts());
            if (const auto* var = lhs ? dyn_cast<VarDecl>(lhs->getDecl()) : nullptr) {
                remember_alias(var, op->getRHS());
                if (var->hasLocalStorage() && stack_address(op->getRHS()))
                    stack_pointers.insert(var->getCanonicalDecl());
            }
        }
        return true;
    }

    // Production code may copy the count, but may not acquire a mutable
    // alias to it. Check the resolved field, including instantiated templates,
    // so unrelated model and debug counters remain ordinary integers.
    void check_flight_counter(const Expr* use, const ValueDecl* decl) {
        const auto* field = dyn_cast_or_null<FieldDecl>(decl);
        if (!field || field->getName() != "pending_ops" ||
            field->getParent()->getQualifiedNameAsString() != "rut::ConnectionBase")
            return;
        const auto& sm = context.getSourceManager();
        const auto loc = sm.getExpansionLoc(use->getExprLoc());
        if (loc.isInvalid()) return;
        if (!checkout.empty()) {
            const auto file = sm.getFileEntryRefForID(sm.getFileID(loc));
            if (!file) return;
            const auto production = [&](llvm::StringRef path) {
                return path_has_prefix(path, "include/") || path_has_prefix(path, "src/");
            };
            if (!production(file->getName()) &&
                !production(file->getFileEntry().tryGetRealPathName()))
                return;
        }

        // Accept value reads and unevaluated presence checks. A reference,
        // address, pointer-to-member or assignment retains lvalue access.
        auto node = DynTypedNode::create(*use);
        bool direct = true;
        bool reset_zero = false;
        while (true) {
            const auto parents = context.getParents(node);
            if (parents.size() != 1) break;
            node = parents[0];
            if (direct) {
                if (node.get<ParenExpr>()) continue;
                if (const auto* cast = node.get<ImplicitCastExpr>();
                    cast && cast->getCastKind() == CK_LValueToRValue)
                    return;
                if (node.get<RequiresExpr>() || node.get<UnaryExprOrTypeTraitExpr>()) return;
                if (const auto* op = node.get<BinaryOperator>();
                    op && op->getOpcode() == BO_Assign) {
                    const auto* literal =
                        dyn_cast<IntegerLiteral>(op->getRHS()->IgnoreParenImpCasts());
                    const auto* member = dyn_cast<MemberExpr>(use);
                    reset_zero = member && member->isImplicitAccess() && literal &&
                                 literal->getValue().isZero();
                }
                direct = false;
            }
            if (const auto* method = node.get<CXXMethodDecl>()) {
                const auto name = method->getQualifiedNameAsString();
                if (name == "rut::FlightLedger::record_submission" ||
                    name == "rut::FlightLedger::consume_completion" ||
                    (reset_zero && name == "rut::ConnectionBase::reset"))
                    return;
                break;
            }
            if (node.get<FunctionDecl>()) break;
        }
        if (!reported.insert({loc.getRawEncoding(), 1001}).second) return;
        auto& diagnostics = context.getDiagnostics();
        const auto id = diagnostics.getCustomDiagID(
            DiagnosticsEngine::Error,
            "connection pending_ops must be changed through FlightLedger");
        diagnostics.Report(loc, id);
    }

    bool VisitMemberExpr(const MemberExpr* member) {
        if (member->isNonOdrUse() != NOUR_Unevaluated)
            check_flight_counter(member, member->getMemberDecl());
        if (borrowed_fields.empty()) return true;
        const auto* field = dyn_cast<FieldDecl>(member->getMemberDecl());
        if (field && field->getType()->isPointerType() &&
            has_borrowed_field(record_base(member->getBase()), field))
            check_borrow_use(member, BorrowSource::OverloadedIndex);
        return true;
    }

    bool VisitUnaryOperator(const UnaryOperator* op) {
        if (!borrowed_fields.empty() && op->getOpcode() == UO_Deref &&
            op->getType()->isRecordType() && has_borrowed_field(record_base(op)))
            check_record_use(op);
        return true;
    }

    bool VisitCastExpr(const CastExpr* cast) {
        if (!borrowed_fields.empty() && erases_address(cast) &&
            has_borrowed_field(record_base(cast->getSubExpr())))
            reject_borrow_escape(cast->getExprLoc());
        return true;
    }

    bool finish_borrows() {
        while (!pending_bodies.empty()) {
            auto* body = pending_bodies.pop_back_val();
            checking_receiver = receiver_bodies.contains(body);
            if (!TraverseStmt(body)) return false;
        }
        checking_receiver = false;
        return true;
    }

    bool VisitCXXThisExpr(const CXXThisExpr* self) {
        if (checking_receiver) check_borrow_use(self, BorrowSource::Receiver);
        return true;
    }

    bool VisitCXXMemberCallExpr(const CXXMemberCallExpr* call) {
        if (borrowed_fields.empty()) return true;
        const auto* object = call->getImplicitObjectArgument();
        if (object && has_borrowed_field(record_base(object)))
            check_accessor(call, BorrowSource::OverloadedIndex);
        return true;
    }

    bool VisitDeclRefExpr(const DeclRefExpr* ref) {
        if (ref->isNonOdrUse() != NOUR_Unevaluated) check_flight_counter(ref, ref->getDecl());
        if (const auto* var = dyn_cast<VarDecl>(ref->getDecl());
            var && borrowed_closures.contains(var->getCanonicalDecl()))
            check_closure_use(ref);
        else if (checked_borrow(ref->getDecl()))
            check_borrow_use(ref,
                             borrowed_elements.contains(var->getCanonicalDecl())
                                 ? borrowed_elements.lookup(var->getCanonicalDecl())
                                 : BorrowSource::Parameter);
        else if (is_borrow_guard(ref->getType()->getAsCXXRecordDecl()))
            check_borrow_use(ref);
        else if (var && !borrowed_fields.empty() &&
                 (var->getType()->isRecordType() || var->getType()->isArrayType() ||
                  var->getType()->isReferenceType() || var->getType()->isPointerType()) &&
                 has_borrowed_field(record_base(ref)))
            check_record_use(ref);
        return true;
    }

    bool VisitCallExpr(const CallExpr* call) {
        check_async_arguments(call);
        // A temporary address such as callback(&scratch) has no local
        // pointer declaration. Check it at the indirect call boundary too.
        if (!borrowed_fields.empty() && !call->getDirectCallee() && !call->isTypeDependent()) {
            for (const auto* arg : call->arguments()) {
                if (arg->getType()->isPointerType() && has_borrowed_field(record_base(arg)) &&
                    !accepts_borrow(call, arg))
                    reject_borrow_escape(arg->getExprLoc());
            }
        }
        const auto* method = dyn_cast_or_null<CXXMethodDecl>(call->getDirectCallee());
        if (!method || !method->isOverloadedOperator()) return true;
        const auto op = method->getOverloadedOperator();
        if ((op == OO_Star || op == OO_Arrow) && is_borrow_guard(method->getParent()))
            check_borrow_use(call);
        return true;
    }

    bool VisitFunctionDecl(const FunctionDecl* fn) {
        check_parameter_contracts(fn);
        return analyze_function(fn);
    }

    bool VisitLambdaExpr(const LambdaExpr* lambda) {
        if (!lambda) return true;
        for (const auto& capture : lambda->captures()) {
            if (checking_receiver && capture.capturesThis()) check_closure_use(lambda);
            if (!capture.capturesVariable()) continue;
            if (const auto* var = dyn_cast<VarDecl>(capture.getCapturedVar());
                var && has_borrowed_field(var))
                check_closure_use(lambda);
            if (checked_borrow(capture.getCapturedVar()) &&
                (capture.getCaptureKind() == LCK_ByRef ||
                 capture.getCapturedVar()->getType()->isPointerType()))
                check_closure_use(lambda);
            if (capture.getCaptureKind() != LCK_ByRef) continue;
            const auto type = capture.getCapturedVar()->getType().getNonReferenceType();
            if (is_borrow_guard(type->getAsCXXRecordDecl()))
                reject_borrow_escape(capture.getLocation());
        }
        if (const CXXMethodDecl* call_op = lambda->getCallOperator()) {
            if (!analyze_function(call_op)) return false;
            if (const FunctionTemplateDecl* ftd = call_op->getDescribedFunctionTemplate()) {
                for (const FunctionDecl* spec : ftd->specializations()) {
                    if (!analyze_function(spec)) return false;
                }
            }
        }
        return true;
    }
};

struct ByteWriteOp {
    const Expr* dst = nullptr;
    const Expr* src = nullptr;    // nullptr for byte-zero operations
    const Expr* count = nullptr;  // byte count (or element count if is_wide); nullptr if unknown
    bool is_wide = false;
    bool is_raw_copy = false;  // true only for exact raw byte/wide copy operations
};

static const Expr* safecpp_addr_of_operand(const Expr* expr) {
    if (!expr) return nullptr;
    if (const auto* op = dyn_cast<UnaryOperator>(expr); op && op->getOpcode() == UO_AddrOf)
        return op->getSubExpr();
    if (const auto* call = dyn_cast<CallExpr>(expr);
        call && call->getBuiltinCallee() == Builtin::BI__builtin_addressof &&
        call->getNumArgs() == 1)
        return call->getArg(0);
    return nullptr;
}

static bool match_byte_write_op(const CallExpr* call, ByteWriteOp& out) {
    out = {};
    if (!call) return false;
    const FunctionDecl* callee = call->getDirectCallee();
    if (!callee || isa<CXXMethodDecl>(callee)) return false;
    if (callee->getBuiltinID() == 0 && !callee->isInStdNamespace() &&
        !callee->getEnclosingNamespaceContext()->isTranslationUnit())
        return false;
    const IdentifierInfo* id = callee->getIdentifier();
    if (!id) return false;
    const llvm::StringRef name = id->getName();
    const unsigned n = call->getNumArgs();
    if (name == "memcpy" || name == "__builtin_memcpy" || name == "__builtin___memcpy_chk" ||
        name == "memmove" || name == "__builtin_memmove" || name == "__builtin___memmove_chk" ||
        name == "mempcpy" || name == "__builtin_mempcpy" || name == "__builtin___mempcpy_chk") {
        if (n < 2) return false;
        out.dst = call->getArg(0);
        out.src = call->getArg(1);
        out.count = n >= 3 ? call->getArg(2) : nullptr;
        out.is_raw_copy = true;
        return true;
    }
    if (name == "wmemcpy" || name == "wmemmove") {
        if (n < 2) return false;
        out.dst = call->getArg(0);
        out.src = call->getArg(1);
        out.count = n >= 3 ? call->getArg(2) : nullptr;
        out.is_wide = true;
        out.is_raw_copy = true;
        return true;
    }
    if (name == "strncpy" || name == "__builtin_strncpy" || name == "__builtin___strncpy_chk" ||
        name == "stpncpy" || name == "__builtin_stpncpy" || name == "__builtin___stpncpy_chk" ||
        name == "memset" || name == "__builtin_memset" || name == "__builtin___memset_chk") {
        if (n < 2) return false;
        out.dst = call->getArg(0);
        out.src = call->getArg(1);
        out.count = n >= 3 ? call->getArg(2) : nullptr;
        return true;
    }
    if (name == "wcsncpy" || name == "wmemset") {
        if (n < 2) return false;
        out.dst = call->getArg(0);
        out.src = call->getArg(1);
        out.count = n >= 3 ? call->getArg(2) : nullptr;
        out.is_wide = true;
        return true;
    }
    if (name == "strcpy" || name == "__builtin_strcpy" || name == "__builtin___strcpy_chk" ||
        name == "stpcpy" || name == "__builtin_stpcpy" || name == "__builtin___stpcpy_chk" ||
        name == "strcat" || name == "__builtin_strcat" || name == "__builtin___strcat_chk" ||
        name == "strncat" || name == "__builtin_strncat" || name == "__builtin___strncat_chk" ||
        name == "wcscpy" || name == "wcscat" || name == "wcsncat") {
        if (n < 2) return false;
        out.dst = call->getArg(0);
        out.src = call->getArg(1);
        // Unbounded string ops have no copy length (and *_chk arg 2 is destination buffer size);
        // strncat/wcsncat always write a trailing NUL even when the limit argument is 0.
        out.count = nullptr;
        return true;
    }
    if (name == "bcopy" || name == "__builtin_bcopy") {
        if (n < 2) return false;
        out.src = call->getArg(0);
        out.dst = call->getArg(1);
        out.count = n >= 3 ? call->getArg(2) : nullptr;
        out.is_raw_copy = true;
        return true;
    }
    if (name == "bzero" || name == "__builtin_bzero" || name == "explicit_bzero") {
        if (n < 1) return false;
        out.dst = call->getArg(0);
        out.src = nullptr;
        out.count = n >= 2 ? call->getArg(1) : nullptr;
        return true;
    }
    return false;
}

#include "complete_reset.inc"
#include "cstring_safety.inc"
#include "definite_init.inc"
#include "object_lifetime.inc"
#include "sensitive_data.inc"
#include "shard_affinity.inc"

// In coverage mode the driver needs positive evidence from each visitor,
// even when the translation unit produces no diagnostics.
template <typename Visitor, bool (Visitor::*Finish)() = nullptr>
class UafGateAction : public PluginASTAction {
    std::string checkout;
    bool report_completion = false;

    class Consumer : public ASTConsumer {
        std::string checkout;
        bool report_completion;

    public:
        Consumer(std::string checkout, bool report_completion)
            : checkout(std::move(checkout)), report_completion(report_completion) {}

        void HandleTranslationUnit(ASTContext& context) override {
            Visitor visitor(context, checkout);
            if (!visitor.TraverseDecl(context.getTranslationUnitDecl())) return;
            if constexpr (Finish != nullptr) {
                if (!(visitor.*Finish)()) return;
            }
            if (!report_completion) return;
            const auto& source = context.getSourceManager();
            const auto file = source.getFileEntryRefForID(source.getMainFileID());
            if (file) {
                llvm::errs() << "safecpp-uaf-complete: " << Visitor::gate_name << " "
                             << visitor.warnings.size() << " " << file->getName() << "\n";
            }
        }
    };

    std::unique_ptr<ASTConsumer> CreateASTConsumer(CompilerInstance&, llvm::StringRef) override {
        return std::make_unique<Consumer>(checkout, report_completion);
    }

    bool ParseArgs(const CompilerInstance&, const std::vector<std::string>& args) override {
        if (args.size() > 2 || (args.size() == 2 && args[1] != "report-completion")) return false;
        if (!args.empty()) checkout = args.front();
        report_completion = args.size() == 2;
        return true;
    }
};

using UafPointerGateAction = UafGateAction<UafPointerGateVisitor>;
using UafAllocatorGateAction = UafGateAction<UafAllocatorGateVisitor>;
using UafHeapGateAction = UafGateAction<UafHeapGateVisitor>;
using UafCfgGateAction = UafGateAction<UafCfgGateVisitor, &UafCfgGateVisitor::finish_borrows>;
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

static FrontendPluginRegistry::Add<UafPointerGateAction> uaf_pointer_gate_registration(
    "rut-uaf-pointer-gate",
    "Disallow new raw UAF-prone pointer fields in persistent runtime structs outside TCB");

static FrontendPluginRegistry::Add<UafAllocatorGateAction> uaf_allocator_gate_registration(
    "rut-uaf-allocator-gate",
    "Disallow raw SlicePool/SlabPool allocator calls and ungated linear-lease escape hatches in "
    "runtime code outside TCB");

static FrontendPluginRegistry::Add<UafHeapGateAction> uaf_heap_gate_registration(
    "rut-uaf-heap-gate", "Disallow raw heap malloc/free/new/delete calls in runtime code");

static FrontendPluginRegistry::Add<UafCfgGateAction> uaf_cfg_gate_registration(
    "rut-uaf-cfg-gate",
    "Detect intraprocedural use-after-release of lease/slot aliases and use-after-close/free of "
    "connections via Clang CFG");

// Canonical safecpp-* plugin registrations (aliases of the rut-* plugins above).
static FrontendPluginRegistry::Add<SignedConversionAction> safecpp_u64_to_i64_registration(
    "safecpp-u64-to-i64",
    "Require range proofs for conversions from unsigned to signed 64-bit integers");
static FrontendPluginRegistry::Add<OverflowResultAction> safecpp_overflow_registration(
    "safecpp-overflow-result", "Require explicit error returns for checked arithmetic");
static FrontendPluginRegistry::Add<IntegerArithmeticAction> safecpp_arithmetic_registration(
    "safecpp-integer-arithmetic", "Find native integer operations without a type-range proof");
static FrontendPluginRegistry::Add<NodiscardAction> safecpp_nodiscard_registration(
    "safecpp-nodiscard", "Require [[nodiscard]] on non-void functions");
static FrontendPluginRegistry::Add<AddressAdditionAction> safecpp_address_addition_registration(
    "safecpp-address-addition", "Require bounded offsets or explicit raw-span address validation");
static FrontendPluginRegistry::Add<ExplicitCastStyleAction> safecpp_cast_style_registration(
    "safecpp-explicit-cast-style", "Prohibit explicit and narrowing numeric casts");
static FrontendPluginRegistry::Add<StrBoundAction> safecpp_str_bound_registration(
    "safecpp-str-bound", "Require signed or checked Str length bounds");
static FrontendPluginRegistry::Add<NumericAccumulatorAction>
    safecpp_numeric_accumulator_registration("safecpp-numeric-accumulator",
                                             "Detect narrow checked radix state");
static FrontendPluginRegistry::Add<SignedBufferArithmeticAction> safecpp_signed_buffer_registration(
    "safecpp-signed-buffer-arithmetic", "Use signed bounded buffer lengths and offsets");
static FrontendPluginRegistry::Add<UnsignedParameterWidthAction>
    safecpp_parameter_width_registration(
        "safecpp-u32-parameters", "Audit unsigned 32-bit parameters and 32-bit aggregate fields");
static FrontendPluginRegistry::Add<MixedSignCompareAction> safecpp_mixed_sign_compare_registration(
    "safecpp-mixed-sign-compare",
    "Disallow mixed signed and unsigned integer comparisons without explicit widening");
static FrontendPluginRegistry::Add<UafPointerGateAction> safecpp_uaf_pointer_gate_registration(
    "safecpp-uaf-pointer-gate",
    "Disallow new raw UAF-prone pointer fields in persistent runtime structs outside TCB");
static FrontendPluginRegistry::Add<UafAllocatorGateAction> safecpp_uaf_allocator_gate_registration(
    "safecpp-uaf-allocator-gate",
    "Disallow raw pool allocator calls and ungated linear-lease escape hatches outside TCB");
static FrontendPluginRegistry::Add<UafHeapGateAction> safecpp_uaf_heap_gate_registration(
    "safecpp-uaf-heap-gate", "Disallow raw heap malloc/free/new/delete calls in runtime code");
static FrontendPluginRegistry::Add<UafCfgGateAction> safecpp_uaf_cfg_gate_registration(
    "safecpp-uaf-cfg-gate",
    "Detect intraprocedural use-after-release of lease/slot aliases and use-after-close/free via "
    "Clang CFG");
static FrontendPluginRegistry::Add<UafGateAction<DefiniteInitVisitor>> init_registration(
    "safecpp-uaf-init-gate", "Check definite initialization of scalar locals and fields");
static FrontendPluginRegistry::Add<UafGateAction<CompleteResetVisitor>> reset_registration(
    "safecpp-uaf-reset-gate", "Check complete reset of reusable objects before publication");
static FrontendPluginRegistry::Add<UafGateAction<ObjectLifetimeVisitor>> lifetime_registration(
    "safecpp-uaf-lifetime-gate",
    "Check object lifetime, alignment, and bytewise operations on nontrivial owners");
static FrontendPluginRegistry::Add<UafGateAction<ShardAffinityVisitor>> shard_registration(
    "safecpp-uaf-shard-gate",
    "Check cross-shard message transferability and shard-local storage affinity");
static FrontendPluginRegistry::Add<UafGateAction<SensitiveDataVisitor>> sensitive_registration(
    "safecpp-uaf-sensitive-gate", "Check explicit redaction of sensitive values before log sinks");
static FrontendPluginRegistry::Add<UafGateAction<CStringSafetyVisitor>> cstring_registration(
    "safecpp-uaf-cstring-gate",
    "Check non-NUL-terminated byte slices passed to C-string functions and off-by-one bounds");
