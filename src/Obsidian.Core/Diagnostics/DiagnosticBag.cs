using System.Collections.Generic;
using Obsidian.Core.Abstractions;

namespace Obsidian.Core.Diagnostics
{
    public sealed class DiagnosticBag
    {
        private readonly List<DiagnosticMessage> _messages = new List<DiagnosticMessage>();
        private readonly IDiagnosticSink _sink;

        public DiagnosticBag(IDiagnosticSink sink = null)
        {
            _sink = sink;
        }

        public IReadOnlyList<DiagnosticMessage> Messages => _messages;

        public bool HasErrors
        {
            get
            {
                for (int i = 0; i < _messages.Count; i++)
                {
                    if (_messages[i].Severity == DiagnosticSeverity.Error)
                    {
                        return true;
                    }
                }
                return false;
            }
        }

        public void Info(string source, string message)
        {
            Add(DiagnosticSeverity.Info, source, message);
        }

        public void Warning(string source, string message)
        {
            Add(DiagnosticSeverity.Warning, source, message);
        }

        public void Error(string source, string message)
        {
            Add(DiagnosticSeverity.Error, source, message);
        }

        private void Add(DiagnosticSeverity severity, string source, string message)
        {
            DiagnosticMessage entry = new DiagnosticMessage(severity, source, message);
            _messages.Add(entry);
            _sink?.Report(entry);
        }
    }
}
