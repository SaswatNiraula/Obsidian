using System;
using System.Collections.Generic;
using dnlib.DotNet;
using dnlib.DotNet.Emit;
using Obsidian.Core.Configuration;

namespace Obsidian.Protection.Strings
{
    internal sealed class StringCallSite
    {
        public StringCallSite(MethodDef method, Instruction instruction, int entryId, string value)
        {
            Method = method;
            Instruction = instruction;
            EntryId = entryId;
            Value = value;
        }

        public MethodDef Method { get; }
        public Instruction Instruction { get; }
        public int EntryId { get; }
        public string Value { get; }
    }

    internal sealed class StringAnalysisResult
    {
        public StringAnalysisResult(
            IReadOnlyList<string> entries,
            IReadOnlyList<StringCallSite> callSites)
        {
            Entries = entries;
            CallSites = callSites;
        }

        public IReadOnlyList<string> Entries { get; }
        public IReadOnlyList<StringCallSite> CallSites { get; }
    }

    internal sealed class StringAnalyzer
    {
        public StringAnalysisResult Analyze(ModuleDefMD module, StringEncryptionOptions options)
        {
            if (module == null)
            {
                throw new ArgumentNullException(nameof(module));
            }

            if (options == null)
            {
                throw new ArgumentNullException(nameof(options));
            }

            List<string> entries = new List<string>();
            Dictionary<string, int> lookup = options.DeduplicateStrings
                ? new Dictionary<string, int>(StringComparer.Ordinal)
                : null;
            List<StringCallSite> callSites = new List<StringCallSite>();

            foreach (TypeDef type in module.GetTypes())
            {
                foreach (MethodDef method in type.Methods)
                {
                    if (!method.HasBody || method.Body == null || method.Body.Instructions.Count == 0)
                    {
                        continue;
                    }

                    IList<Instruction> instructions = method.Body.Instructions;
                    for (int i = 0; i < instructions.Count; i++)
                    {
                        Instruction instr = instructions[i];
                        if (instr.OpCode != OpCodes.Ldstr)
                        {
                            continue;
                        }

                        if (!(instr.Operand is string literal))
                        {
                            continue;
                        }

                        if (!IsEligible(literal, options))
                        {
                            continue;
                        }

                        int entryId;
                        if (lookup != null)
                        {
                            if (!lookup.TryGetValue(literal, out entryId))
                            {
                                entryId = entries.Count;
                                entries.Add(literal);
                                lookup.Add(literal, entryId);
                            }
                        }
                        else
                        {
                            entryId = entries.Count;
                            entries.Add(literal);
                        }

                        callSites.Add(new StringCallSite(method, instr, entryId, literal));
                    }
                }
            }

            return new StringAnalysisResult(entries, callSites);
        }

        private static bool IsEligible(string literal, StringEncryptionOptions options)
        {
            if (literal.Length == 0)
            {
                return options.EncryptEmptyStrings && options.MinimumLength == 0;
            }

            return literal.Length >= options.MinimumLength;
        }
    }
}
