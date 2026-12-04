using System;
using System.Collections.Generic;
using dnlib.DotNet;

namespace Obsidian.Protection.Renaming
{
    internal sealed class RenameMapEntry
    {
        public RenameMapEntry(string kind, string originalName, string newName)
        {
            Kind = kind;
            OriginalName = originalName;
            NewName = newName;
        }

        public string Kind { get; }
        public string OriginalName { get; }
        public string NewName { get; }
    }

    internal sealed class ReflectionAnalysisResult
    {
        public HashSet<TypeDef> PinnedTypes { get; } = new HashSet<TypeDef>();
        public HashSet<TypeDef> PinnedFieldsOwnerTypes { get; } = new HashSet<TypeDef>();
        public HashSet<MethodDef> PinnedMethods { get; } = new HashSet<MethodDef>();
        public HashSet<FieldDef> PinnedFields { get; } = new HashSet<FieldDef>();
        public HashSet<PropertyDef> PinnedProperties { get; } = new HashSet<PropertyDef>();
        public HashSet<EventDef> PinnedEvents { get; } = new HashSet<EventDef>();
        public HashSet<string> ReferencedMemberNames { get; } = new HashSet<string>(StringComparer.Ordinal);
        public HashSet<string> ReferencedTypeNames { get; } = new HashSet<string>(StringComparer.Ordinal);
        public HashSet<string> StringReferencedResourceBaseNames { get; } = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        public HashSet<string> PinnedNamespaces { get; } = new HashSet<string>(StringComparer.Ordinal);
        public List<string> Warnings { get; } = new List<string>();
        public bool HasInternalsVisibleTo { get; set; }
    }

    internal sealed class RenameEligibilityPlan
    {
        public HashSet<string> EligibleNamespaces { get; } = new HashSet<string>(StringComparer.Ordinal);
        public HashSet<TypeDef> EligibleTypes { get; } = new HashSet<TypeDef>();
        public HashSet<MethodDef> EligibleMethods { get; } = new HashSet<MethodDef>();
        public HashSet<FieldDef> EligibleFields { get; } = new HashSet<FieldDef>();
        public HashSet<PropertyDef> EligibleProperties { get; } = new HashSet<PropertyDef>();
        public HashSet<EventDef> EligibleEvents { get; } = new HashSet<EventDef>();
        public Dictionary<string, int> PinReasons { get; } = new Dictionary<string, int>(StringComparer.Ordinal);
    }
}
