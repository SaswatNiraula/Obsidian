using System;
using System.Collections.Generic;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using dnlib.DotNet;
using dnlib.DotNet.Emit;
using Obsidian.Infrastructure.Metadata;
using Obsidian.Protection.Common;
using Obsidian.Runtime.Strings;

namespace Obsidian.Protection.Strings
{
    internal sealed class InjectedStringRuntime
    {
        public InjectedStringRuntime(TypeDef type, MethodDef getMethod)
        {
            Type = type;
            GetMethod = getMethod;
        }

        public TypeDef Type { get; }
        public MethodDef GetMethod { get; }
    }

    internal sealed class StringCallSiteRewriter
    {
        private readonly RuntimeInjector _injector = new RuntimeInjector();

        public InjectedStringRuntime InjectRuntime(
            ModuleDefMD targetModule,
            string runtimeTypeName,
            EncryptedStringPayload payload,
            DynamicKeyProgram keyProgram,
            bool cacheDecryptedStrings)
        {
            if (targetModule == null) throw new ArgumentNullException(nameof(targetModule));
            if (payload == null) throw new ArgumentNullException(nameof(payload));
            if (keyProgram == null) throw new ArgumentNullException(nameof(keyProgram));

            using (ModuleDefMD runtimeMod = ModuleDefMD.Load(typeof(StringDecoder).Module))
            {
                TypeDef sourceType = runtimeMod.Find(typeof(StringDecoder).FullName, true);
                if (sourceType == null)
                {
                    throw new InvalidOperationException("Failed to locate Obsidian.Runtime.Strings.StringDecoder.");
                }

                TypeDef injected = _injector.InjectType(sourceType, targetModule, string.Empty, runtimeTypeName);
                injected.Attributes = (injected.Attributes & ~TypeAttributes.VisibilityMask) | TypeAttributes.NotPublic;
                Importer importer = new Importer(targetModule);

                ITypeDefOrRef valueTypeRef = importer.Import(typeof(ValueType));
                ITypeDefOrRef byteTypeRef = importer.Import(typeof(byte));
                IMethod initializeArrayRef = importer.Import(
                    typeof(RuntimeHelpers).GetMethod(
                        "InitializeArray",
                        new[] { typeof(Array), typeof(RuntimeFieldHandle) }));

                RuntimePatchHelper.InjectByteArrayLoader(injected, "LoadBlob", payload.Blob, valueTypeRef, byteTypeRef, initializeArrayRef);
                RuntimePatchHelper.SetInt32ReturnMethod(injected, "IsCacheEnabled", cacheDecryptedStrings ? 1 : 0);

                MethodDef transformMethod = injected.FindMethod("TransformState");
                if (transformMethod == null)
                {
                    throw new InvalidOperationException("Injected runtime method not found: TransformState");
                }
                keyProgram.EmitInto(transformMethod, targetModule);

                MethodDef getMethod = injected.FindMethod("Get");
                if (getMethod == null)
                {
                    throw new InvalidOperationException("Failed to resolve injected StringDecoder.Get method.");
                }

                RuntimePatchHelper.RenameRuntimeMembersToHex(injected);
                return new InjectedStringRuntime(injected, getMethod);
            }
        }

        public void RewriteCallSites(
            IReadOnlyList<StringCallSite> callSites,
            int[] entryKeys,
            MethodDef getStringMethod)
        {
            if (callSites == null) throw new ArgumentNullException(nameof(callSites));
            if (entryKeys == null) throw new ArgumentNullException(nameof(entryKeys));
            if (getStringMethod == null) throw new ArgumentNullException(nameof(getStringMethod));

            Dictionary<MethodDef, Dictionary<Instruction, int>> byMethod =
                new Dictionary<MethodDef, Dictionary<Instruction, int>>();

            for (int i = 0; i < callSites.Count; i++)
            {
                StringCallSite site = callSites[i];
                if (!byMethod.TryGetValue(site.Method, out Dictionary<Instruction, int> map))
                {
                    map = new Dictionary<Instruction, int>();
                    byMethod.Add(site.Method, map);
                }

                map[site.Instruction] = site.EntryId;
            }

            using (RandomNumberGenerator rng = RandomNumberGenerator.Create())
            {
                foreach (KeyValuePair<MethodDef, Dictionary<Instruction, int>> kv in byMethod)
                {
                    MethodDef method = kv.Key;
                    Dictionary<Instruction, int> targets = kv.Value;

                    CilHelper.PrepareForRewrite(method);

                    CilBody body = method.Body;
                    body.KeepOldMaxStack = false;
                    IList<Instruction> instructions = body.Instructions;

                    for (int i = instructions.Count - 1; i >= 0; i--)
                    {
                        Instruction instr = instructions[i];
                        if (!targets.TryGetValue(instr, out int entryId))
                        {
                            continue;
                        }

                        instr.OpCode = OpCodes.Ldc_I4;
                        instr.Operand = entryId;

                        List<Instruction> tail = BuildCallSequence(rng, entryKeys[entryId], getStringMethod);
                        for (int t = 0; t < tail.Count; t++)
                        {
                            instructions.Insert(i + 1 + t, tail[t]);
                        }
                    }

                    CilHelper.FinalizeRewrite(method);
                }
            }
        }

        private static List<Instruction> BuildCallSequence(
            RandomNumberGenerator rng,
            int entryKey,
            MethodDef getStringMethod)
        {
            int a = NextInt32(rng);
            int b = NextInt32(rng);
            int mode = (int)(NextUInt32(rng) % 4);
            List<Instruction> seq = new List<Instruction>(7);

            switch (mode)
            {
                case 0:
                {
                    int c = unchecked(entryKey - (a ^ b));
                    seq.Add(Instruction.CreateLdcI4(a));
                    seq.Add(Instruction.CreateLdcI4(b));
                    seq.Add(Instruction.Create(OpCodes.Xor));
                    seq.Add(Instruction.CreateLdcI4(c));
                    seq.Add(Instruction.Create(OpCodes.Add));
                    break;
                }
                case 1:
                {
                    int c = entryKey ^ unchecked(a + b);
                    seq.Add(Instruction.CreateLdcI4(a));
                    seq.Add(Instruction.CreateLdcI4(b));
                    seq.Add(Instruction.Create(OpCodes.Add));
                    seq.Add(Instruction.CreateLdcI4(c));
                    seq.Add(Instruction.Create(OpCodes.Xor));
                    break;
                }
                case 2:
                {
                    int c = entryKey ^ unchecked(a - b);
                    seq.Add(Instruction.CreateLdcI4(a));
                    seq.Add(Instruction.CreateLdcI4(b));
                    seq.Add(Instruction.Create(OpCodes.Sub));
                    seq.Add(Instruction.CreateLdcI4(c));
                    seq.Add(Instruction.Create(OpCodes.Xor));
                    break;
                }
                default:
                {
                    int oddB = b | 1;
                    int c = entryKey ^ unchecked(a * oddB);
                    seq.Add(Instruction.CreateLdcI4(a));
                    seq.Add(Instruction.CreateLdcI4(oddB));
                    seq.Add(Instruction.Create(OpCodes.Mul));
                    seq.Add(Instruction.CreateLdcI4(c));
                    seq.Add(Instruction.Create(OpCodes.Xor));
                    break;
                }
            }

            seq.Add(Instruction.Create(OpCodes.Call, getStringMethod));
            return seq;
        }

        private static int NextInt32(RandomNumberGenerator rng)
        {
            byte[] bytes = new byte[4];
            rng.GetBytes(bytes);
            return BitConverter.ToInt32(bytes, 0);
        }

        private static uint NextUInt32(RandomNumberGenerator rng)
        {
            byte[] bytes = new byte[4];
            rng.GetBytes(bytes);
            return BitConverter.ToUInt32(bytes, 0);
        }
    }
}
