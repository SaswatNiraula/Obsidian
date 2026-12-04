using System;
using System.Collections.Generic;

namespace Obsidian.Core.Configuration
{
    public enum RenameMode
    {
        Conservative = 0,
        Aggressive = 1
    }

    [Flags]
    public enum RenameTargets
    {
        None = 0,
        Namespaces = 1 << 0,
        Types = 1 << 1,
        Methods = 1 << 2,
        Fields = 1 << 3,
        Properties = 1 << 4,
        Events = 1 << 5,
        Parameters = 1 << 6,
        GenericParameters = 1 << 7,
        All = Namespaces | Types | Methods | Fields | Properties | Events | Parameters | GenericParameters
    }

    public sealed class RenamingOptions
    {
        public bool Enabled { get; set; }
        public RenameMode Mode { get; set; } = RenameMode.Conservative;
        public RenameTargets Targets { get; set; } = RenameTargets.All;
        public bool FlattenNamespaces { get; set; }
        public string Seed { get; set; }
        public string MappingOutputPath { get; set; }

        public ISet<string> ExcludedNamespaces { get; } = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        public ISet<string> ExcludedTypes { get; } = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        public ISet<string> ExcludedMethods { get; } = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        public ISet<string> ExcludedFields { get; } = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        public ISet<string> ExcludedProperties { get; } = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        public ISet<string> ExcludedEvents { get; } = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        public IList<string> ExcludedPatterns { get; } = new List<string>();
    }
}
