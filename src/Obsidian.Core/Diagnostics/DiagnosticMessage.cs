using System;

namespace Obsidian.Core.Diagnostics
{
    public sealed class DiagnosticMessage
    {
        public DiagnosticMessage(
            DiagnosticSeverity severity,
            string source,
            string message)
        {
            Severity = severity;
            Source = source ?? "Engine";
            Message = message ?? string.Empty;
            TimestampUtc = DateTime.UtcNow;
        }

        public DiagnosticSeverity Severity { get; }
        public string Source { get; }
        public string Message { get; }
        public DateTime TimestampUtc { get; }
    }
}
