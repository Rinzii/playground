#include <clang/Basic/LangOptions.h>
#include <clang/Lex/Lexer.h>
#include <llvm/TargetParser/Triple.h>
#include <string>
#include <vector>

extern "C" void scan(const char *source, unsigned size, void (*site)(unsigned, unsigned, unsigned))
{
    clang::LangOptions options;
    std::vector<std::string> includes;
    clang::LangOptions::setLangDefaults(options, clang::Language::CXX, llvm::Triple{}, includes, clang::LangStandard::lang_cxx26);

    const auto start = clang::SourceLocation::getFromRawEncoding(1);
    clang::Lexer lexer(start, options, source, source, source + size);
    std::vector<unsigned> parens;
    clang::Token token;
    auto previous  = clang::tok::unknown;
    unsigned dots  = 0;
    bool ellipsis  = false;
    bool candidate = false;
    for (;;)
    {
        lexer.LexFromRawLexer(token);
        if (token.is(clang::tok::comment))
            continue;

        if (ellipsis && !(candidate && token.is(clang::tok::r_paren)))
            site(dots, dots, dots);

        if (token.is(clang::tok::eof))
            break;

        const auto offset = token.getLocation().getRawEncoding() - start.getRawEncoding();
        if (token.is(clang::tok::l_paren))
        {
            parens.push_back(offset);
        }
        else if (token.is(clang::tok::r_paren))
        {
            if (candidate)
                site(parens.empty() ? dots : parens.back(), dots, offset);

            if (!parens.empty())
                parens.pop_back();
        }

        ellipsis  = token.is(clang::tok::ellipsis);
        candidate = ellipsis && previous != clang::tok::comma && previous != clang::tok::l_paren;
        dots      = offset;
        previous  = token.getKind();
    }
}
