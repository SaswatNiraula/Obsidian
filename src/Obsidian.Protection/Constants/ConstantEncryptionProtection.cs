using System;
using System.Collections.Generic;
using dnlib.DotNet;
using Obsidian.Core.Abstractions;
using Obsidian.Core.Context;
using Obsidian.Protection.Common;
using Obsidian.Protection.Strings;

namespace Obsidian.Protection.Constants
{
    public sealed class ConstantEncryptionProtection : IProtection
    {
        public const string ProtectionId = "constants";

        private readonly ConstantAnalyzer _analyzer = new ConstantAnalyzer();
        private readonly ConstantBlobBuilder _blobBuilder = new ConstantBlobBuilder();
        private readonly ConstantCallSiteRewriter _rewriter = new ConstantCallSiteRewriter();

        public string Id => ProtectionId;
        public string Name => "Constant Encryption";
        public string Description => "Encrypts numeric and IEEE-754 floating-point constants using authenticated payloads and type-specific reversible transforms.";
        public ProtectionStage Stage => ProtectionStage.Encode;
        public int Order => 50;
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

            HashSet<TypeDef> excludedRuntimeTypes = BuildIdentity.GetOrCreateRuntimeTypes(context);
            ConstantAnalysisResult analysis = _analyzer.Analyze(
                context.Module,
                context.Configuration.Constants,
                excludedRuntimeTypes);

            if (context.Configuration.Verbose && analysis.SkipReasons.Count > 0)
            {
                foreach (KeyValuePair<string, int> kv in analysis.SkipReasons)
                {
                    context.Diagnostics.Info(
                        Name,
                        string.Format("Skipped {0} constant(s): {1}", kv.Value, kv.Key));
                }
            }

            if (analysis.CallSites.Count == 0)
            {
                context.Diagnostics.Info(Name, "No eligible constants found; skipping runtime injection.");
                context.Result.SetMetric("Constants Encrypted", "0 (0 call sites)");
                return;
            }

            byte[] mvidBytes = BuildIdentity.GetOrCreateBuildMvidBytes(context);
            ConstantCodec codec = ConstantCodec.Generate();
            DynamicKeyProgram keyProgram = DynamicKeyProgram.Generate();

            EncryptedConstantPayload payload = _blobBuilder.Build(analysis, codec, keyProgram, mvidBytes);
            string runtimeTypeName = NameGenerator.CreateUniqueHexTypeName(context.Module);

            InjectedConstantRuntime runtime = _rewriter.InjectRuntime(
                context.Module,
                runtimeTypeName,
                payload,
                codec,
                keyProgram);

            excludedRuntimeTypes.Add(runtime.Type);
            BuildIdentity.GetOrCreateDecoderTypes(context).Add(runtime.Type);
            _rewriter.RewriteCallSites(analysis.CallSites, payload, runtime);

            context.RegisterRuntimeExpectation(runtime.Type.FullName, runtime.GetI4.Name.String);
            context.RegisterRuntimeExpectation(runtime.Type.FullName, runtime.GetI8.Name.String);
            context.RegisterRuntimeExpectation(runtime.Type.FullName, runtime.GetR4.Name.String);
            context.RegisterRuntimeExpectation(runtime.Type.FullName, runtime.GetR8.Name.String);

            int uniqueTotal =
                analysis.I4Entries.Count +
                analysis.I8Entries.Count +
                analysis.R4BitEntries.Count +
                analysis.R8BitEntries.Count;

            context.Result.SetMetric(
                "Constants Encrypted",
                string.Format(
                    "{0} unique ({1} call sites: {2} i4, {3} i8, {4} r4, {5} r8)",
                    uniqueTotal,
                    analysis.CallSites.Count,
                    analysis.I4Entries.Count,
                    analysis.I8Entries.Count,
                    analysis.R4BitEntries.Count,
                    analysis.R8BitEntries.Count));

            context.Diagnostics.Info(
                Name,
                string.Format(
                    "Encrypted {0} unique constants across {1} call sites (payload {2} bytes).",
                    uniqueTotal,
                    analysis.CallSites.Count,
                    payload.Blob.Length));
        }

        public void Finalize(ProtectionContext context)
        {
        }
    }
}
