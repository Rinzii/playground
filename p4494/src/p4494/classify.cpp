#include <clang/AST/ASTConsumer.h>
#include <clang/AST/DynamicRecursiveASTVisitor.h>
#include <clang/AST/ExprCXX.h>
#include <clang/AST/TypeLoc.h>
#include <clang/Basic/DiagnosticLex.h>
#include <clang/Frontend/CompilerInstance.h>
#include <clang/Frontend/FrontendPluginRegistry.h>
#include <clang/Lex/Preprocessor.h>
#include <cstdlib>
#include <llvm/Support/JSON.h>
#include <map>

using namespace clang;

class Classifier final : public ASTConsumer, public DynamicRecursiveASTVisitor
{
    CompilerInstance &compiler;
    SourceManager &sources;
    const LangOptions &lang;
    const char *output;
    std::map<unsigned, const char *> sites;

    bool mainFile(SourceLocation loc) const { return loc.isValid() && loc.isFileID() && sources.isWrittenInMainFile(loc); }

    bool record(SourceLocation loc, const char *kind)
    {
        Token token;

        if (mainFile(loc) && !Lexer::getRawToken(loc, token, sources, lang) && token.is(tok::ellipsis))
            sites.emplace(sources.getFileOffset(loc), kind);

        return true;
    }

    struct Macros final : PPCallbacks
    {
        Classifier &owner;

        explicit Macros(Classifier &owner) : owner(owner) {}

        void MacroDefined(const Token &name, const MacroDirective *directive) override
        {
            auto *macro = directive->getMacroInfo();
            auto loc    = name.getLocation();

            if (!macro->isGNUVarargs() || !owner.mainFile(loc))
                return;

            for (unsigned i = 0; i < 2 * macro->getNumParams(); ++i)
            {
                auto token = Lexer::findNextToken(loc, owner.sources, owner.lang);

                if (!token || !token->is(i % 2 ? tok::raw_identifier : i ? tok::comma : tok::l_paren))
                    return;

                loc = token->getLocation();
            }

            if (auto dots = Lexer::findNextToken(loc, owner.sources, owner.lang))
                owner.record(dots->getLocation(), "gnu_macro_parameter");
        }
    };

public:
    Classifier(CompilerInstance &compiler, const char *output) :
        compiler(compiler), sources(compiler.getSourceManager()), lang(compiler.getLangOpts()), output(output)
    {
        compiler.getDiagnostics().setSeverity(diag::err_pp_file_not_found, diag::Severity::Error, {});
        compiler.getPreprocessor().addPPCallbacks(std::make_unique<Macros>(*this));
    }

    bool TraverseDecl(Decl *decl) override
    {
        if (!decl || decl->isInvalidDecl())
            return true;

        if (auto *value = dyn_cast<ValueDecl>(decl))
            if (value->getType().isNull() || value->getType()->containsErrors())
                return true;

        return DynamicRecursiveASTVisitor::TraverseDecl(decl);
    }

    bool TraverseTypeLoc(TypeLoc loc, bool qualifier = true) override
    {
        return !loc || loc.getType()->containsErrors() || DynamicRecursiveASTVisitor::TraverseTypeLoc(loc, qualifier);
    }

    bool dataTraverseStmtPre(Stmt *stmt) override
    {
        auto *expr = dyn_cast<Expr>(stmt);
        return !expr || (!isa<RecoveryExpr>(expr) && !expr->containsErrors() && !expr->getType().isNull() && !expr->getType()->containsErrors());
    }

    bool VisitPackExpansionExpr(PackExpansionExpr *expr) override
    {
        return !expr->getPattern()->containsUnexpandedParameterPack() || record(expr->getEllipsisLoc(), "expression_pack_expansion");
    }

    bool VisitPackExpansionTypeLoc(PackExpansionTypeLoc loc) override
    {
        return !loc.getTypePtr()->getPattern()->containsUnexpandedParameterPack() || record(loc.getEllipsisLoc(), "type_pack_expansion");
    }

    bool VisitCXXFoldExpr(CXXFoldExpr *expr) override { return record(expr->getEllipsisLoc(), "fold_expression"); }

    bool VisitPackIndexingExpr(PackIndexingExpr *expr) override { return record(expr->getEllipsisLoc(), "pack_index"); }

    bool VisitPackIndexingTypeLoc(PackIndexingTypeLoc loc) override { return record(loc.getEllipsisLoc(), "pack_index"); }

    bool TraverseTemplateArgumentLoc(const TemplateArgumentLoc &arg) override
    {
        if (arg.getArgument().isNull() || (arg.getArgument().getDependence() & TemplateArgumentDependence::Error))
            return true;

        record(arg.getTemplateEllipsisLoc(), "template_pack_expansion");
        return DynamicRecursiveASTVisitor::TraverseTemplateArgumentLoc(arg);
    }

    bool VisitNamedDecl(NamedDecl *decl) override
    {
        auto loc = decl->getLocation();

        if (!decl->isParameterPack() || !decl->getIdentifier() || decl->isImplicit() || !mainFile(loc))
            return true;

        auto dots = Lexer::findPreviousToken(loc, sources, lang, false);

        if (dots && dots->is(tok::ellipsis) && sources.getSpellingLineNumber(dots->getLocation()) == sources.getSpellingLineNumber(loc))
            record(dots->getLocation(), "parameter_pack");

        return true;
    }

    void HandleTranslationUnit(ASTContext &context) override
    {
        TraverseAST(context);
        llvm::json::Array evidence;

        for (auto [offset, kind]: sites)
            evidence.emplace_back(llvm::json::Array{offset, kind});

        auto file = compiler.getOutputManager().createFile(output);

        if (!file)
            return report(llvm::toString(file.takeError()));

        *file << llvm::json::Value(std::move(evidence)) << "\n";

        if (auto error = file->keep())
            report(llvm::toString(std::move(error)));
    }

    void report(llvm::StringRef message)
    {
        auto &diagnostics = compiler.getDiagnostics();
        diagnostics.Report(diagnostics.getCustomDiagID(DiagnosticsEngine::Error, "P4494 classification failed: %0")) << message;
    }
};

class ClassifyAction final : public PluginASTAction
{
    bool ParseArgs(const CompilerInstance &, const std::vector<std::string> &) override { return true; }

    ActionType getActionType() override { return AddBeforeMainAction; }

    std::unique_ptr<ASTConsumer> CreateASTConsumer(CompilerInstance &compiler, llvm::StringRef) override
    {
        const char *output = std::getenv("P4494_CLASSIFY");
        const auto &lang   = compiler.getLangOpts();

        if (!output || !lang.CPlusPlus26)
            return std::make_unique<ASTConsumer>();

        return std::make_unique<Classifier>(compiler, output);
    }
};

static FrontendPluginRegistry::Add<ClassifyAction> registration("p4494-classify", "Identify non-variadic ellipses");
