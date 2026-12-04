using System;
using System.Collections.Generic;
using dnlib.DotNet;
using Obsidian.Core.Abstractions;
using Obsidian.Core.Context;
using Obsidian.Protection.Common;

namespace Obsidian.Protection.Strings
{
    public sealed class StringEncryptionProtection : IProtection
    {
        public const string ProtectionId = "strings";

        private readonly StringAnalyzer _analyzer = new StringAnalyzer();
        private readonly StringBlobBuilder _blobBuilder = new StringBlobBuilder();
        private readonly StringCallSiteRewriter _rewriter = new StringCallSiteRewriter();

        public string Id => ProtectionId;
        public string Name => "String Encryption";
        public string Description => "Encrypts IL user strings with dynamic per-entry authenticated encryption (AES-256-CBC + HMAC-SHA256).";
        public ProtectionStage Stage => ProtectionStage.Encode;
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

            StringAnalysisResult analysis = _analyzer.Analyze(context.Module, context.Configuration.StringEncryption);
            if (analysis.CallSites.Count == 0)
            {
                context.Diagnostics.Info(Name, "No eligible string literals found; skipping runtime injection.");
                context.Result.SetMetric("Strings Encrypted", "0 (0 call sites)");
                return;
            }

            byte[] mvidBytes = BuildIdentity.GetOrCreateBuildMvidBytes(context);

            DynamicKeyProgram keyProgram = DynamicKeyProgram.Generate();
            EncryptedStringPayload payload = _blobBuilder.Build(analysis.Entries, keyProgram, mvidBytes);
            string runtimeTypeName = NameGenerator.CreateUniqueHexTypeName(context.Module);

            InjectedStringRuntime injected = _rewriter.InjectRuntime(
                context.Module,
                runtimeTypeName,
                payload,
                keyProgram,
                context.Configuration.StringEncryption.CacheDecryptedStrings);

            BuildIdentity.GetOrCreateRuntimeTypes(context).Add(injected.Type);
            BuildIdentity.GetOrCreateDecoderTypes(context).Add(injected.Type);
            _rewriter.RewriteCallSites(analysis.CallSites, payload.EntryKeys, injected.GetMethod);

            for (int i = 0; i < analysis.Entries.Count; i++)
            {
                context.ForbiddenPlaintextStrings.Add(analysis.Entries[i]);
            }

            context.RegisterRuntimeExpectation(injected.Type.FullName, injected.GetMethod.Name.String);
            context.Result.SetMetric(
                "Strings Encrypted",
                string.Format("{0} unique ({1} call sites)", analysis.Entries.Count, analysis.CallSites.Count));
            context.Diagnostics.Info(
                Name,
                string.Format(
                    "Encrypted {0} unique strings across {1} call sites with dynamic key derivation (payload {2} bytes).",
                    analysis.Entries.Count,
                    analysis.CallSites.Count,
                    payload.Blob.Length));
        }

        public void Finalize(ProtectionContext context)
        {
        }
    }
}
