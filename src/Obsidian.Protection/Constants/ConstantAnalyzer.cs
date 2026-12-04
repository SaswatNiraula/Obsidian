using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using dnlib.DotNet;
using dnlib.DotNet.Emit;
using Obsidian.Core.Configuration;

namespace Obsidian.Protection.Constants
{
    internal sealed class ConstantAnalyzer
    {
        [StructLayout(LayoutKind.Explicit)]
        private struct FloatBitsUnion
        {
            [FieldOffset(0)]
            public float FloatValue;

            [FieldOffset(0)]
            public int IntValue;
        }

        public ConstantAnalysisResult Analyze(
            ModuleDefMD module,
            ConstantEncryptionOptions options,
            ISet<TypeDef> excludedRuntimeTypes)
        {
            if (module == null) throw new ArgumentNullException(nameof(module));
            if (options == null) throw new ArgumentNullException(nameof(options));

            List<int> i4Entries = new List<int>();
            List<long> i8Entries = new List<long>();
            List<int> r4Entries = new List<int>();
            List<long> r8Entries = new List<long>();

            Dictionary<int, int> i4Map = new Dictionary<int, int>();
            Dictionary<long, int> i8Map = new Dictionary<long, int>();
            Dictionary<int, int> r4Map = new Dictionary<int, int>();
            Dictionary<long, int> r8Map = new Dictionary<long, int>();

            List<ConstantCallSite> callSites = new List<ConstantCallSite>();
            Dictionary<string, int> skipReasons = new Dictionary<string, int>(StringComparer.Ordinal);

            foreach (TypeDef type in module.GetTypes())
            {
                if (excludedRuntimeTypes != null && excludedRuntimeTypes.Contains(type))
                {
                    continue;
                }

                if (IsExcluded(type.FullName, options.ExcludedTypes))
                {
                    continue;
                }

                foreach (MethodDef method in type.Methods)
                {
                    if (!method.HasBody || method.Body == null || method.Body.Instructions.Count == 0)
                    {
                        continue;
                    }

                    if (IsExcluded(method.FullName, options.ExcludedMethods) ||
                        IsExcluded(method.Name.String, options.ExcludedMethods))
                    {
                        continue;
                    }

                    IList<Instruction> instructions = method.Body.Instructions;
                    for (int i = 0; i < instructions.Count; i++)
                    {
                        Instruction instr = instructions[i];

                        if (instr.IsLdcI4())
                        {
                            if (!options.EncryptInt32)
                            {
                                continue;
                            }

                            int val = instr.GetLdcI4Value();
                            if (!IsIntegerMagnitudeEligible(val, options))
                            {
                                RecordSkip(skipReasons, "Below minimum integer magnitude");
                                continue;
                            }

                            if (IsStructuralPattern(instructions, i, out string patternReason))
                            {
                                RecordSkip(skipReasons, patternReason);
                                continue;
                            }

                            if (!i4Map.TryGetValue(val, out int id))
                            {
                                id = i4Entries.Count;
                                i4Entries.Add(val);
                                i4Map.Add(val, id);
                            }

                            callSites.Add(new ConstantCallSite(method, instr, ConstantKind.Int32, id));
                        }
                        else if (instr.OpCode == OpCodes.Ldc_I8 && instr.Operand is long val64)
                        {
                            if (!options.EncryptInt64)
                            {
                                continue;
                            }

                            if (!IsInt64MagnitudeEligible(val64, options))
                            {
                                RecordSkip(skipReasons, "Below minimum integer magnitude");
                                continue;
                            }

                            if (IsStructuralPattern(instructions, i, out string patternReason))
                            {
                                RecordSkip(skipReasons, patternReason);
                                continue;
                            }

                            if (!i8Map.TryGetValue(val64, out int id))
                            {
                                id = i8Entries.Count;
                                i8Entries.Add(val64);
                                i8Map.Add(val64, id);
                            }

                            callSites.Add(new ConstantCallSite(method, instr, ConstantKind.Int64, id));
                        }
                        else if (instr.OpCode == OpCodes.Ldc_R4 && instr.Operand is float valR4)
                        {
                            if (!options.EncryptSingle)
                            {
                                continue;
                            }

                            FloatBitsUnion u = default(FloatBitsUnion);
                            u.FloatValue = valR4;
                            int bits = u.IntValue;

                            if (!r4Map.TryGetValue(bits, out int id))
                            {
                                id = r4Entries.Count;
                                r4Entries.Add(bits);
                                r4Map.Add(bits, id);
                            }

                            callSites.Add(new ConstantCallSite(method, instr, ConstantKind.Single, id));
                        }
                        else if (instr.OpCode == OpCodes.Ldc_R8 && instr.Operand is double valR8)
                        {
                            if (!options.EncryptDouble)
                            {
                                continue;
                            }

                            long bits = BitConverter.DoubleToInt64Bits(valR8);
                            if (!r8Map.TryGetValue(bits, out int id))
                            {
                                id = r8Entries.Count;
                                r8Entries.Add(bits);
                                r8Map.Add(bits, id);
                            }

                            callSites.Add(new ConstantCallSite(method, instr, ConstantKind.Double, id));
                        }
                    }
                }
            }

            return new ConstantAnalysisResult(i4Entries, i8Entries, r4Entries, r8Entries, callSites, skipReasons);
        }

        private static bool IsIntegerMagnitudeEligible(int value, ConstantEncryptionOptions options)
        {
            if (options.IncludeSmallIntegers || options.MinimumIntegerMagnitude <= 0)
            {
                return true;
            }

            long magnitude = value == int.MinValue
                ? (long)int.MaxValue + 1L
                : (value < 0 ? -(long)value : value);

            return magnitude >= options.MinimumIntegerMagnitude;
        }

        private static bool IsInt64MagnitudeEligible(long value, ConstantEncryptionOptions options)
        {
            if (options.IncludeSmallIntegers || options.MinimumIntegerMagnitude <= 0)
            {
                return true;
            }

            ulong magnitude = value == long.MinValue
                ? (ulong)long.MaxValue + 1UL
                : (ulong)(value < 0 ? -value : value);

            return magnitude >= (ulong)options.MinimumIntegerMagnitude;
        }

        private static bool IsStructuralPattern(
            IList<Instruction> instructions,
            int index,
            out string reason)
        {
            if (index + 4 < instructions.Count &&
                instructions[index + 1].OpCode == OpCodes.Newarr &&
                instructions[index + 2].OpCode == OpCodes.Dup &&
                instructions[index + 3].OpCode == OpCodes.Ldtoken &&
                instructions[index + 4].OpCode == OpCodes.Call &&
                instructions[index + 4].Operand is IMethod initMethod &&
                initMethod.Name.String == "InitializeArray" &&
                initMethod.DeclaringType != null &&
                initMethod.DeclaringType.FullName == "System.Runtime.CompilerServices.RuntimeHelpers")
            {
                reason = "RuntimeHelpers.InitializeArray array length";
                return true;
            }

            if (index + 1 < instructions.Count)
            {
                OpCode next = instructions[index + 1].OpCode;
                if (next == OpCodes.Localloc || next == OpCodes.Initblk || next == OpCodes.Cpblk)
                {
                    reason = "Low-level memory/stack instruction operand";
                    return true;
                }

                if ((next == OpCodes.Conv_U || next == OpCodes.Conv_I) &&
                    index + 2 < instructions.Count &&
                    instructions[index + 2].OpCode == OpCodes.Localloc)
                {
                    reason = "Localloc size expression";
                    return true;
                }
            }

            reason = null;
            return false;
        }

        private static bool IsExcluded(string name, ISet<string> exclusions)
        {
            return exclusions != null &&
                   exclusions.Count > 0 &&
                   !string.IsNullOrEmpty(name) &&
                   exclusions.Contains(name);
        }

        private static void RecordSkip(Dictionary<string, int> reasons, string reason)
        {
            reasons.TryGetValue(reason, out int count);
            reasons[reason] = count + 1;
        }
    }
}
