#pragma once

#include "rut/common/mapped_unique.h"
#include "rut/compiler/ast.h"
#include "rut/compiler/lexer.h"

namespace rut {

// The token stream must contain 1..LexedTokens::kMaxTokens entries and end in
// EOF. Counts are checked before indexing; a missing sentinel is rejected
// before parsing. Cursor/lookahead arithmetic retains these bounds.
[[nodiscard]] FrontendResult<MappedUnique<AstFile>> parse_file(
    const LexedTokens& tokens, AstLimits limits = global_ast_limits());
}  // namespace rut
