using Obsidian.Core.Diagnostics;

namespace Obsidian.Core.Abstractions
{
    public interface IDiagnosticSink
    {
        void Report(DiagnosticMessage message);
    }
}
