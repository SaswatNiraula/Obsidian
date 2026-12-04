using System;
using System.Collections.Generic;
using dnlib.DotNet;
using Obsidian.Core.Abstractions;
using Obsidian.Core.Context;
using Obsidian.Protection.Common;

namespace Obsidian.Protection.Proxy
{
    public sealed class ProxyProtection : IProtection
    {
        public const string ProtectionId = "proxy";

        private readonly CallSiteAnalyzer _analyzer = new CallSiteAnalyzer();
        private readonly CallSiteRewriter _rewriter = new CallSiteRewriter();

        public string Id => ProtectionId;
        public string Name => "Proxy Protection";
        public string Description => "Introduces metadata-aware method proxies and lazy-cached delegate indirection.";
        public ProtectionStage Stage => ProtectionStage.Transform;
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

            HashSet<TypeDef> excludedTypes = BuildIdentity.GetOrCreateRuntimeTypes(context);
            ProxyAnalysisResult analysis = _analyzer.Analyze(context.Module, context.Configuration.Proxy, excludedTypes);

            if (context.Configuration.Verbose && analysis.SkipReasons.Count > 0)
            {
                foreach (KeyValuePair<string, int> kv in analysis.SkipReasons)
                {
                    context.Diagnostics.Info(
                        Name,
                        string.Format("Skipped {0} call site(s): {1}", kv.Value, kv.Key));
                }
            }

            if (analysis.Plans.Count == 0)
            {
                context.Diagnostics.Info(Name, "No eligible call sites found; skipping proxy generation.");
                context.Result.SetMetric("Proxied Call Sites", "0");
                return;
            }

            ProxyEmitter emitter = new ProxyEmitter(context.Module);
            ProxyEmissionResult emission = emitter.EmitProxies(analysis.Plans);

            foreach (TypeDef generated in emitter.GeneratedTypes)
            {
                excludedTypes.Add(generated);
            }

            _rewriter.Rewrite(analysis.Plans, emission.PlanToProxyMethod);

            foreach (MethodDef proxyMethod in new HashSet<MethodDef>(emission.PlanToProxyMethod.Values))
            {
                context.RegisterRuntimeExpectation(proxyMethod.DeclaringType.FullName, proxyMethod.Name.String);
                break;
            }

            context.Result.SetMetric(
                "Proxied Call Sites",
                string.Format(
                    "{0}/{1} call sites ({2} delegate proxies, {3} direct proxies, {4} delegate types)",
                    analysis.Plans.Count,
                    analysis.TotalCallSites,
                    emission.DelegateProxyCount,
                    emission.DirectProxyCount,
                    emission.DelegateTypeCount));

            context.Diagnostics.Info(
                Name,
                string.Format(
                    "Proxied {0} of {1} call sites via {2} delegate proxies and {3} direct proxies across {4} holder type(s).",
                    analysis.Plans.Count,
                    analysis.TotalCallSites,
                    emission.DelegateProxyCount,
                    emission.DirectProxyCount,
                    emission.HolderTypeCount));
        }

        public void Finalize(ProtectionContext context)
        {
        }
    }
}
