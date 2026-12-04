using System;
using System.Collections.Generic;
using dnlib.DotNet;
using Obsidian.Core.Abstractions;
using Obsidian.Core.Configuration;
using Obsidian.Core.Context;
using Obsidian.Protection.Common;

namespace Obsidian.Protection.Renaming
{
    public sealed class RenamingProtection : IProtection
    {
        public const string ProtectionId = "rename";
        private const string ReflectionAnalysisStateKey = "Obsidian.Renaming.ReflectionAnalysis";

        private readonly ReflectionAnalyzer _reflectionAnalyzer = new ReflectionAnalyzer();
        private readonly RenameEligibilityEvaluator _evaluator = new RenameEligibilityEvaluator();
        private readonly MetadataRenamer _renamer = new MetadataRenamer();

        public string Id => ProtectionId;
        public string Name => "Symbol Renaming";
        public string Description => "Renames eligible namespaces, types, members, parameters, and generic parameters while preserving CLR relationships.";
        public ProtectionStage Stage => ProtectionStage.Finalize;
        public int Order => 50;
        public IReadOnlyCollection<string> Dependencies => Array.Empty<string>();

        public void Initialize(ProtectionContext context)
        {
            if (context == null)
            {
                throw new ArgumentNullException(nameof(context));
            }

            // Analyze reflection/serialization ldstr patterns during Initialize() before StringEncryption rewrites ldstr.
            HashSet<TypeDef> runtimeTypes = BuildIdentity.GetOrCreateRuntimeTypes(context);
            ReflectionAnalysisResult reflection = _reflectionAnalyzer.Analyze(context.Module, runtimeTypes);
            context.SetState(ReflectionAnalysisStateKey, reflection);
        }

        public void Execute(ProtectionContext context)
        {
            if (context == null)
            {
                throw new ArgumentNullException(nameof(context));
            }

            RenamingOptions options = context.Configuration.Renaming;
            HashSet<TypeDef> runtimeTypes = BuildIdentity.GetOrCreateRuntimeTypes(context);

            if (!context.TryGetState(ReflectionAnalysisStateKey, out ReflectionAnalysisResult reflection))
            {
                reflection = _reflectionAnalyzer.Analyze(context.Module, runtimeTypes);
            }

            if (options.Mode == RenameMode.Aggressive)
            {
                context.Diagnostics.Warning(
                    Name,
                    "Aggressive renaming mode enabled: public APIs, enum literal names, and unattributed reflection contracts may be renamed.");
            }

            for (int i = 0; i < reflection.Warnings.Count; i++)
            {
                context.Diagnostics.Warning(Name, reflection.Warnings[i]);
            }

            RelationshipGraph graph = RelationshipGraph.Build(context.Module);
            RenameEligibilityPlan plan = _evaluator.Evaluate(
                context.Module,
                options,
                graph,
                reflection,
                runtimeTypes);

            if (context.Configuration.Verbose && plan.PinReasons.Count > 0)
            {
                foreach (KeyValuePair<string, int> kv in plan.PinReasons)
                {
                    context.Diagnostics.Info(
                        Name,
                        string.Format("Preserved {0} symbol(s): {1}", kv.Value, kv.Key));
                }
            }

            RenameSummary summary = _renamer.Apply(context.Module, options, graph, plan, reflection);

            if (!string.IsNullOrWhiteSpace(options.MappingOutputPath))
            {
                RenameMapWriter.Write(
                    options.MappingOutputPath,
                    context.InputInfo.AssemblyName,
                    options,
                    summary.MapEntries);
                context.Diagnostics.Info(Name, "Wrote rename mapping to: " + options.MappingOutputPath);
            }

            string metrics = string.Format(
                "{0} types, {1} methods, {2} fields, {3} properties, {4} events, {5} namespaces",
                summary.TypesRenamed,
                summary.MethodsRenamed,
                summary.FieldsRenamed,
                summary.PropertiesRenamed,
                summary.EventsRenamed,
                summary.NamespacesRenamed);

            context.Result.SetMetric("Symbols Renamed", metrics);
            context.Diagnostics.Info(
                Name,
                string.Format(
                    "Renamed {0} ({1} in-module MemberRef entries synchronized).",
                    metrics,
                    summary.MemberRefsUpdated));
        }

        public void Finalize(ProtectionContext context)
        {
        }
    }
}
