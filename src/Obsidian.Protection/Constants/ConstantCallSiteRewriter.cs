using System;
using System.Collections.Generic;
using System.Runtime.CompilerServices;
using dnlib.DotNet;
using dnlib.DotNet.Emit;
using Obsidian.Infrastructure.Metadata;
using Obsidian.Protection.Common;
using Obsidian.Protection.Strings;
using Obsidian.Runtime.Constants;

namespace Obsidian.Protection.Constants
{
    internal sealed class InjectedConstantRuntime
    {
        public InjectedConstantRuntime(
            TypeDef type,
            MethodDef getI4,
            MethodDef getI8,
            MethodDef getR4,
            MethodDef getR8)
        {
            Type = type;
            GetI4 = getI4;
            GetI8 = getI8;
            GetR4 = getR4;
            GetR8 = getR8;
        }

        public TypeDef Type { get; }
        public MethodDef GetI4 { get; }
        public MethodDef GetI8 { get; }
        public MethodDef GetR4 { get; }
        public MethodDef GetR8 { get; }
    }

    internal sealed class ConstantCallSiteRewriter
    {
        private readonly RuntimeInjector _injector = new RuntimeInjector();

        public InjectedConstantRuntime InjectRuntime(
            ModuleDefMD targetModule,
            string runtimeTypeName,
            EncryptedConstantPayload payload,
            ConstantCodec codec,
            DynamicKeyProgram keyProgram)
        {
            if (targetModule == null) throw new ArgumentNullException(nameof(targetModule));
            if (payload == null) throw new ArgumentNullException(nameof(payload));
            if (codec == null) throw new ArgumentNullException(nameof(codec));
            if (keyProgram == null) throw new ArgumentNullException(nameof(keyProgram));

            using (ModuleDefMD runtimeMod = ModuleDefMD.Load(typeof(ConstantDecoder).Module))
            {
                TypeDef sourceType = runtimeMod.Find(typeof(ConstantDecoder).FullName, true);
                if (sourceType == null)
                {
                    throw new InvalidOperationException("Failed to locate Obsidian.Runtime.Constants.ConstantDecoder.");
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
                RuntimePatchHelper.SetInt32ReturnMethod(injected, "GetInvMul32", unchecked((int)codec.InvMul32));
                RuntimePatchHelper.SetInt32ReturnMethod(injected, "GetRot32", codec.Rot32);
                RuntimePatchHelper.SetInt64ReturnMethod(injected, "GetInvMul64", unchecked((long)codec.InvMul64));
                RuntimePatchHelper.SetInt32ReturnMethod(injected, "GetRot64", codec.Rot64);

                MethodDef transformMethod = injected.FindMethod("TransformState");
                if (transformMethod == null)
                {
                    throw new InvalidOperationException("Injected runtime method not found: TransformState");
                }
                keyProgram.EmitInto(transformMethod, targetModule);

                MethodDef getI4 = injected.FindMethod("GetI4");
                MethodDef getI8 = injected.FindMethod("GetI8");
                MethodDef getR4 = injected.FindMethod("GetR4");
                MethodDef getR8 = injected.FindMethod("GetR8");

                if (getI4 == null || getI8 == null || getR4 == null || getR8 == null)
                {
                    throw new InvalidOperationException("Failed to resolve injected ConstantDecoder methods.");
                }

                RuntimePatchHelper.RenameRuntimeMembersToHex(injected);
                return new InjectedConstantRuntime(injected, getI4, getI8, getR4, getR8);
            }
        }

        public void RewriteCallSites(
            IReadOnlyList<ConstantCallSite> callSites,
            EncryptedConstantPayload payload,
            InjectedConstantRuntime runtime)
        {
            if (callSites == null) throw new ArgumentNullException(nameof(callSites));
            if (payload == null) throw new ArgumentNullException(nameof(payload));
            if (runtime == null) throw new ArgumentNullException(nameof(runtime));

            Dictionary<MethodDef, Dictionary<Instruction, ConstantCallSite>> byMethod =
                new Dictionary<MethodDef, Dictionary<Instruction, ConstantCallSite>>();

            for (int i = 0; i < callSites.Count; i++)
            {
                ConstantCallSite site = callSites[i];
                if (!byMethod.TryGetValue(site.Method, out Dictionary<Instruction, ConstantCallSite> map))
                {
                    map = new Dictionary<Instruction, ConstantCallSite>();
                    byMethod.Add(site.Method, map);
                }
                map[site.Instruction] = site;
            }

            foreach (KeyValuePair<MethodDef, Dictionary<Instruction, ConstantCallSite>> kv in byMethod)
            {
                MethodDef method = kv.Key;
                Dictionary<Instruction, ConstantCallSite> targets = kv.Value;

                CilHelper.PrepareForRewrite(method);

                CilBody body = method.Body;
                body.KeepOldMaxStack = false;
                IList<Instruction> instructions = body.Instructions;

                for (int i = instructions.Count - 1; i >= 0; i--)
                {
                    Instruction instr = instructions[i];
                    if (!targets.TryGetValue(instr, out ConstantCallSite site))
                    {
                        continue;
                    }

                    instr.OpCode = OpCodes.Ldc_I4;
                    instr.Operand = site.EntryId;

                    Instruction keyInstr;
                    MethodDef targetMethod;

                    switch (site.Kind)
                    {
                        case ConstantKind.Int32:
                            keyInstr = Instruction.CreateLdcI4(payload.I4Keys[site.EntryId]);
                            targetMethod = runtime.GetI4;
                            break;
                        case ConstantKind.Int64:
                            keyInstr = Instruction.Create(OpCodes.Ldc_I8, payload.I8Keys[site.EntryId]);
                            targetMethod = runtime.GetI8;
                            break;
                        case ConstantKind.Single:
                            keyInstr = Instruction.CreateLdcI4(payload.R4Keys[site.EntryId]);
                            targetMethod = runtime.GetR4;
                            break;
                        case ConstantKind.Double:
                            keyInstr = Instruction.Create(OpCodes.Ldc_I8, payload.R8Keys[site.EntryId]);
                            targetMethod = runtime.GetR8;
                            break;
                        default:
                            throw new InvalidOperationException("Unsupported constant kind.");
                    }

                    instructions.Insert(i + 1, keyInstr);
                    instructions.Insert(i + 2, Instruction.Create(OpCodes.Call, targetMethod));
                }

                CilHelper.FinalizeRewrite(method);
            }
        }
    }
}
