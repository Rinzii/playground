#include <clang/AST/ASTConsumer.h>
#include <clang/AST/ASTContext.h>
#include <clang/AST/DynamicRecursiveASTVisitor.h>
#include <clang/AST/TypeLoc.h>
#include <clang/Frontend/CompilerInstance.h>
#include <clang/Frontend/FrontendPluginRegistry.h>
#include <clang/Lex/Preprocessor.h>
#include <cstdlib>
#include <llvm/Support/FileSystem.h>
#include <llvm/Support/JSON.h>
#include <llvm/Support/Path.h>
#include <map>

using namespace clang;

class P4494Observer final : public ASTConsumer, public DynamicRecursiveASTVisitor
{
    struct Ending
    {
        SourceLocation dots;
        const char *form;
    };

    CompilerInstance &compiler;
    SourceManager &sources;
    llvm::SmallString<256> root;
    llvm::SmallString<256> output;
    std::map<unsigned, Ending> endings;
    tok::TokenKind previous = tok::unknown;
    Ending pending          = {};
    llvm::json::Array declarations;

    void fail(llvm::StringRef reason)
    {
        auto &diagnostics = compiler.getDiagnostics();
        diagnostics.Report(diagnostics.getCustomDiagID(DiagnosticsEngine::Error, "P4494 observation failed: %0")) << reason;
    }

    std::string path(SourceLocation loc) const
    {
        auto file = sources.getFileEntryRefForID(sources.getFileID(loc));
        if (!file)
            return {};

        llvm::SmallString<256> name;
        if (compiler.getVirtualFileSystem().getRealPath(file->getName(), name))
            return {};

        llvm::StringRef relative(name);
        if (!relative.consume_front(root))
            return {};

        return relative.str();
    }

    void position(llvm::json::Object &record, std::string prefix, SourceLocation loc) const
    {
        record[prefix + "file"]   = loc.isValid() ? path(loc) : "";
        record[prefix + "line"]   = loc.isValid() ? sources.getSpellingLineNumber(loc) : 0;
        record[prefix + "column"] = loc.isValid() ? sources.getSpellingColumnNumber(loc) : 0;
    }

public:
    P4494Observer(CompilerInstance &compiler, const char *base, const char *directory) :
        compiler(compiler), sources(compiler.getSourceManager()), output(directory)
    {
        if (compiler.getVirtualFileSystem().getRealPath(base, root))
        {
            fail("Invalid P4494_ROOT");
            return;
        }

        root.push_back(llvm::sys::path::get_separator()[0]);
        llvm::sys::path::append(output, "tu-%%%%%%%%%%%%%%%%.json");
        compiler.getPreprocessor().setTokenWatcher(
            [this](const Token &token)
            {
                if (token.isAnnotation() || token.is(tok::comment))
                    return;

                if (token.is(tok::r_paren) && previous == tok::ellipsis)
                    endings.emplace(token.getLocation().getRawEncoding(), pending);

                if (token.is(tok::ellipsis))
                    pending = {token.getLocation(), previous == tok::comma ? "comma" : previous == tok::l_paren ? "only" : "omitted"};

                previous = token.getKind();
            });
    }

    bool VisitFunctionDecl(FunctionDecl *decl) override
    {
        if (!decl->isVariadic() || decl->isImplicit() || decl->getLocation().isInvalid())
            return true;

        auto loc = sources.getExpansionLoc(decl->getLocation());
        if (path(loc).empty())
            return true;

        Ending ending = {{}, "unknown"};
        if (auto type = decl->getFunctionTypeLoc())
        {
            auto found = endings.find(type.getRParenLoc().getRawEncoding());
            if (found != endings.end())
                ending = found->second;
        }

        llvm::json::Object record;
        record["name"]  = decl->getQualifiedNameAsString();
        record["type"]  = decl->getType().getCanonicalType().getAsString();
        record["macro"] = decl->getLocation().isMacroID() || ending.dots.isMacroID();
        record["form"]  = ending.form;
        position(record, "", loc);
        position(record, "ellipsis_", sources.getExpansionLoc(ending.dots));
        position(record, "spelling_", sources.getSpellingLoc(ending.dots));
        declarations.emplace_back(std::move(record));
        return true;
    }

    void HandleTranslationUnit(ASTContext &context) override
    {
        if (root.empty())
            return;

        TraverseAST(context);
        llvm::json::Object observation;
        const auto &lang      = context.getLangOpts();
        observation["mode"]   = lang.CPlusPlus29 ? "c++2d" : lang.CPlusPlus26 ? "c++26" : "other";
        observation["tu"]     = path(sources.getLocForStartOfFile(sources.getMainFileID()));
        observation["errors"] = context.getDiagnostics().hasErrorOccurred();
        observation["decls"]  = std::move(declarations);

        llvm::SmallString<256> filename;
        llvm::sys::fs::createUniquePath(output, filename, false);
        auto file = compiler.getOutputManager().createFile(filename);
        if (!file)
            return fail(llvm::toString(file.takeError()));

        *file << llvm::json::Value(std::move(observation)) << "\n";
        if (auto error = file->keep())
            fail(llvm::toString(std::move(error)));
    }
    };

    class P4494ObserveAction final : public PluginASTAction
    {
        bool ParseArgs(const CompilerInstance &, const std::vector<std::string> &) override { return true; }
        ActionType getActionType() override { return AddBeforeMainAction; }

        std::unique_ptr<ASTConsumer> CreateASTConsumer(CompilerInstance &compiler, llvm::StringRef) override
        {
            const char *root      = std::getenv("P4494_ROOT");
            const char *directory = std::getenv("P4494_OBSERVE");
            if (!root || !directory || !compiler.getLangOpts().CPlusPlus)
                return std::make_unique<ASTConsumer>();

            return std::make_unique<P4494Observer>(compiler, root, directory);
        }
    };

    static FrontendPluginRegistry::Add<P4494ObserveAction> registration("p4494-observe", "Observe variadic declarations");
