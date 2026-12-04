using System.Collections.Generic;
using dnlib.DotNet;
using dnlib.DotNet.Emit;

namespace Obsidian.Protection.Constants
{
    internal enum ConstantKind
    {
        Int32 = 0,
        Int64 = 1,
        Single = 2,
        Double = 3
    }

    internal sealed class ConstantCallSite
    {
        public ConstantCallSite(
            MethodDef method,
            Instruction instruction,
            ConstantKind kind,
            int entryId)
        {
            Method = method;
            Instruction = instruction;
            Kind = kind;
            EntryId = entryId;
        }

        public MethodDef Method { get; }
        public Instruction Instruction { get; }
        public ConstantKind Kind { get; }
        public int EntryId { get; }
    }

    internal sealed class ConstantAnalysisResult
    {
        public ConstantAnalysisResult(
            IReadOnlyList<int> i4Entries,
            IReadOnlyList<long> i8Entries,
            IReadOnlyList<int> r4BitEntries,
            IReadOnlyList<long> r8BitEntries,
            IReadOnlyList<ConstantCallSite> callSites,
            Dictionary<string, int> skipReasons)
        {
            I4Entries = i4Entries;
            I8Entries = i8Entries;
            R4BitEntries = r4BitEntries;
            R8BitEntries = r8BitEntries;
            CallSites = callSites;
            SkipReasons = skipReasons;
        }

        public IReadOnlyList<int> I4Entries { get; }
        public IReadOnlyList<long> I8Entries { get; }
        public IReadOnlyList<int> R4BitEntries { get; }
        public IReadOnlyList<long> R8BitEntries { get; }
        public IReadOnlyList<ConstantCallSite> CallSites { get; }
        public Dictionary<string, int> SkipReasons { get; }
    }
}
