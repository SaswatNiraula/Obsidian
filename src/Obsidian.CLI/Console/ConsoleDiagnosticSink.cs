using Obsidian.Core.Abstractions;
using Obsidian.Core.Diagnostics;

namespace Obsidian.CLI.Console
{
    internal sealed class ConsoleDiagnosticSink : IDiagnosticSink
    {
        private readonly bool _verbose;

        public ConsoleDiagnosticSink(bool verbose)
        {
            _verbose = verbose;
        }

        public void Report(DiagnosticMessage message)
        {
            if (message == null)
            {
                return;
            }

            if (message.Severity == DiagnosticSeverity.Info && !_verbose)
            {
                return;
            }

            string tag;
            switch (message.Severity)
            {
                case DiagnosticSeverity.Warning:
                    tag = "WARN";
                    break;
                case DiagnosticSeverity.Error:
                    tag = "ERROR";
                    break;
                default:
                    tag = "INFO";
                    break;
            }

            if (message.Severity == DiagnosticSeverity.Error)
            {
                System.Console.Error.WriteLine("[{0}] [{1}] {2}", tag, message.Source, message.Message);
            }
            else
            {
                System.Console.WriteLine("[{0}] [{1}] {2}", tag, message.Source, message.Message);
            }
        }
    }
}
