#pragma once

#include "rut/common/mapped_unique.h"
#include "rut/compiler/ast.h"
#include "rut/compiler/lexer.h"

namespace rut {

[[nodiscard]] FrontendResult<MappedUnique<AstFile>> parse_file(
    const LexedTokens& tokens, AstLimits limits = global_ast_limits());
}
