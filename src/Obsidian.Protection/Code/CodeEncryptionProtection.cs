using System;
using System.Collections.Generic;
using dnlib.DotNet;
using dnlib.DotNet.Emit;
using Obsidian.Core.Abstractions;
using Obsidian.Core.Context;
using Obsidian.Infrastructure.Metadata;
using Obsidian.Protection.Common;
using Obsidian.Protection.Strings;
using Obsidian.Runtime.Code;

namespace Obsidian.Protection.Code
{
    public sealed class CodeEncryptionProtection : IProtection
    {
        public const string ProtectionId = "code";

        private readonly CodeMethodSelector _selector = new CodeMethodSelector();
        private readonly RuntimeInjector _injector = new RuntimeInjector();

        public string Id => ProtectionId;
        public string Name => "Code Encryption";
        public string Description => "Encrypts managed method bodies in authenticated PE sections and decrypts them in memory at module load.";
        public ProtectionStage Stage => ProtectionStage.Finalize;
        public int Order => 100;
        public IReadOnlyCollection<string> Dependencies => Array.Empty<string>();

        public void Initialize(ProtectionContext context)
        {
            if (context == null)
            {
                throw new ArgumentNullException(nameof(context));
            }
        }

        public void Execute(ProtectionContext context)
        {
            if (context == null)
            {
                throw new ArgumentNullException(nameof(context));
            }

            HashSet<TypeDef> decoderTypes = BuildIdentity.GetOrCreateDecoderTypes(context);
            HashSet<TypeDef> runtimeTypes = BuildIdentity.GetOrCreateRuntimeTypes(context);

            List<MethodDef> methods = _selector.SelectMethods(
                context.Module,
                context.Configuration.Code,
                decoderTypes,
                runtimeTypes);

            if (methods.Count == 0)
            {
                context.Diagnostics.Info(Name, "No eligible method bodies found; skipping code encryption.");
                context.Result.SetMetric("Methods Encrypted", "0");
                return;
            }

            byte[] mvidBytes = BuildIdentity.GetOrCreateBuildMvidBytes(context);
            DynamicKeyProgram keyProgram = DynamicKeyProgram.Generate();
            CodeSectionProcessor processor = new CodeSectionProcessor(
                context.Module,
                methods,
                context.EncryptedMethodTokens,
                keyProgram,
                mvidBytes);

            string runtimeTypeName = NameGenerator.CreateUniqueHexTypeName(context.Module);
            TypeDef injectedType;
            MethodDef initMethod;

            using (ModuleDefMD runtimeMod = ModuleDefMD.Load(typeof(MethodCodeDecoder).Module))
            {
                TypeDef sourceType = runtimeMod.Find(typeof(MethodCodeDecoder).FullName, true);
                if (sourceType == null)
                {
                    throw new InvalidOperationException("Failed to locate Obsidian.Runtime.Code.MethodCodeDecoder.");
                }

                injectedType = _injector.InjectType(sourceType, context.Module, string.Empty, runtimeTypeName);
                injectedType.Attributes = (injectedType.Attributes & ~TypeAttributes.VisibilityMask) | TypeAttributes.NotPublic;

                RuntimePatchHelper.SetInt32ReturnMethod(injectedType, "GetSec1Name0", unchecked((int)processor.Sec1Name0));
                RuntimePatchHelper.SetInt32ReturnMethod(injectedType, "GetSec1Name1", unchecked((int)processor.Sec1Name1));
                RuntimePatchHelper.SetInt32ReturnMethod(injectedType, "GetSec2Name0", unchecked((int)processor.Sec2Name0));
                RuntimePatchHelper.SetInt32ReturnMethod(injectedType, "GetSec2Name1", unchecked((int)processor.Sec2Name1));
                RuntimePatchHelper.SetInt32ReturnMethod(injectedType, "GetSec3Name0", unchecked((int)processor.Sec3Name0));
                RuntimePatchHelper.SetInt32ReturnMethod(injectedType, "GetSec3Name1", unchecked((int)processor.Sec3Name1));

                MethodDef transformMethod = injectedType.FindMethod("TransformState");
                if (transformMethod == null)
                {
                    throw new InvalidOperationException("Injected runtime method not found: TransformState");
                }
                keyProgram.EmitInto(transformMethod, context.Module);

                initMethod = injectedType.FindMethod("Initialize");
                if (initMethod == null)
                {
                    throw new InvalidOperationException("Injected runtime method not found: Initialize");
                }

                RuntimePatchHelper.RenameRuntimeMembersToHex(injectedType);
            }

            runtimeTypes.Add(injectedType);
            decoderTypes.Add(injectedType);

            MethodDef globalCctor = context.Module.GlobalType.FindOrCreateStaticConstructor();
            CilHelper.PrepareForRewrite(globalCctor);
            globalCctor.Body.KeepOldMaxStack = false;
            globalCctor.Body.Instructions.Insert(0, Instruction.Create(OpCodes.Call, initMethod));
            CilHelper.FinalizeRewrite(globalCctor);

            context.RegisterWriterCallback(options => options.WriterEvent += processor.OnWriterEvent);
            context.RegisterRuntimeExpectation(injectedType.FullName, initMethod.Name.String);
            context.Result.SetMetric("Methods Encrypted", methods.Count.ToString());
            context.Diagnostics.Info(
                Name,
                string.Format("Prepared {0} method body(s) for authenticated PE-section encryption.", methods.Count));
        }

        public void Finalize(ProtectionContext context)
        {
        }
    }
}
