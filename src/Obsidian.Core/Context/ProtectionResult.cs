using System;
using System.Collections.Generic;
using Obsidian.Core.Diagnostics;
using Obsidian.Infrastructure.Assembly;

namespace Obsidian.Core.Context
{
    public sealed class ProtectionExecutionRecord
    {
        public ProtectionExecutionRecord(string id, string name, TimeSpan elapsed, bool succeeded)
        {
            Id = id;
            Name = name;
            Elapsed = elapsed;
            Succeeded = succeeded;
        }

        public string Id { get; }
        public string Name { get; }
        public TimeSpan Elapsed { get; }
        public bool Succeeded { get; }
    }

    public sealed class ProtectionResult
    {
        private readonly List<ProtectionExecutionRecord> _records = new List<ProtectionExecutionRecord>();
        private readonly Dictionary<string, string> _metrics = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        public bool Succeeded { get; internal set; }
        public string InputPath { get; internal set; }
        public string OutputPath { get; internal set; }
        public TimeSpan TotalElapsed { get; internal set; }
        public AssemblyInspectionReport InputInfo { get; internal set; }
        public IReadOnlyList<DiagnosticMessage> Diagnostics { get; internal set; }
        public IReadOnlyList<ProtectionExecutionRecord> ProtectionRecords => _records;
        public IReadOnlyDictionary<string, string> Metrics => _metrics;

        public void AddRecord(ProtectionExecutionRecord record)
        {
            if (record != null)
            {
                _records.Add(record);
            }
        }

        public void SetMetric(string key, string value)
        {
            if (!string.IsNullOrWhiteSpace(key))
            {
                _metrics[key] = value ?? string.Empty;
            }
        }
    }
}
