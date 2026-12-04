using System;
using System.Collections.Generic;
using System.Diagnostics;
using Obsidian.Core.Abstractions;
using Obsidian.Core.Configuration;
using Obsidian.Core.Context;
using Obsidian.Core.Diagnostics;
using Obsidian.Core.Pipeline;
using Obsidian.Infrastructure.Assembly;
using Obsidian.Infrastructure.IO;

namespace Obsidian.Core.Engine
{
    public sealed class ObsidianEngine
    {
        private readonly ProtectionRegistry _registry;
        private readonly ProtectionPipeline _pipeline = new ProtectionPipeline();
        private readonly AssemblyLoader _loader = new AssemblyLoader();
        private readonly AssemblyWriter _writer = new AssemblyWriter();
        private readonly AssemblyValidator _validator = new AssemblyValidator();

        public ObsidianEngine(ProtectionRegistry registry)
        {
            _registry = registry ?? throw new ArgumentNullException(nameof(registry));
        }

        public AssemblyInspectionReport Inspect(string inputPath)
        {
            if (!PathValidator.TryValidateInputFile(inputPath, out string fullPath, out string error))
            {
                throw new ArgumentException(error);
            }

            using (LoadedAssembly loaded = _loader.Load(fullPath))
            {
                return loaded.Report;
            }
        }

        public ProtectionResult Protect(ObsidianConfiguration configuration, IDiagnosticSink sink = null)
        {
            Stopwatch totalTimer = Stopwatch.StartNew();
            DiagnosticBag diagnostics = new DiagnosticBag(sink);
            ProtectionResult result = new ProtectionResult();

            ConfigurationValidationResult validation = ConfigurationValidator.Validate(configuration);
            if (!validation.IsValid)
            {
                for (int i = 0; i < validation.Errors.Count; i++)
                {
                    diagnostics.Error("Configuration", validation.Errors[i]);
                }

                totalTimer.Stop();
                result.Succeeded = false;
                result.TotalElapsed = totalTimer.Elapsed;
                result.Diagnostics = diagnostics.Messages;
                return result;
            }

            result.InputPath = configuration.InputPath;
            result.OutputPath = configuration.OutputPath;

            IReadOnlyList<IProtection> orderedProtections;
            try
            {
                orderedProtections = _pipeline.ResolveExecutionOrder(_registry, configuration.EnabledProtections);
            }
            catch (Exception ex)
            {
                diagnostics.Error("Pipeline", ex.Message);
                totalTimer.Stop();
                result.Succeeded = false;
                result.TotalElapsed = totalTimer.Elapsed;
                result.Diagnostics = diagnostics.Messages;
                return result;
            }

            string tempOutputPath = null;

            try
            {
                diagnostics.Info("Engine", "Loading assembly: " + configuration.InputPath);
                using (LoadedAssembly loaded = _loader.Load(configuration.InputPath))
                {
                    result.InputInfo = loaded.Report;
                    ProtectionContext context = new ProtectionContext(
                        loaded.Module,
                        loaded.Report,
                        configuration,
                        diagnostics,
                        result);

                    if (orderedProtections.Count == 0)
                    {
                        diagnostics.Warning("Pipeline", "No protections enabled; assembly will be rewritten without protection passes.");
                    }

                    if (!_pipeline.Execute(context, orderedProtections))
                    {
                        totalTimer.Stop();
                        result.Succeeded = false;
                        result.TotalElapsed = totalTimer.Elapsed;
                        result.Diagnostics = diagnostics.Messages;
                        return result;
                    }

                    diagnostics.Info("Engine", "Writing protected assembly...");
                    tempOutputPath = _writer.WriteToTemporary(
                        loaded.Module,
                        configuration.OutputPath,
                        context.WriterOptionCallbacks,
                        warning => diagnostics.Warning("Writer", warning));

                    diagnostics.Info("Engine", "Validating generated assembly...");
                    if (!ValidateWrittenAssembly(tempOutputPath, context, diagnostics))
                    {
                        AssemblyWriter.TryDeleteFile(tempOutputPath);
                        totalTimer.Stop();
                        result.Succeeded = false;
                        result.TotalElapsed = totalTimer.Elapsed;
                        result.Diagnostics = diagnostics.Messages;
                        return result;
                    }
                }

                AssemblyWriter.CommitTemporary(tempOutputPath, configuration.OutputPath);
                tempOutputPath = null;
                diagnostics.Info("Engine", "Protected assembly verified and written to: " + configuration.OutputPath);
                result.Succeeded = !diagnostics.HasErrors;
            }
            catch (Exception ex)
            {
                AssemblyWriter.TryDeleteFile(tempOutputPath);
                diagnostics.Error("Engine", ex.Message);
                result.Succeeded = false;
            }
            finally
            {
                totalTimer.Stop();
                result.TotalElapsed = totalTimer.Elapsed;
                result.Diagnostics = diagnostics.Messages;
            }

            return result;
        }

        private bool ValidateWrittenAssembly(
            string outputPath,
            ProtectionContext context,
            DiagnosticBag diagnostics)
        {
            AssemblyValidationResult validation = _validator.ValidateOutput(
                outputPath,
                context.InputInfo.HasEntryPoint,
                context.RuntimeExpectations,
                context.ForbiddenPlaintextStrings,
                context.EncryptedMethodTokens);

            if (!validation.IsValid)
            {
                for (int i = 0; i < validation.Errors.Count; i++)
                {
                    diagnostics.Error("Validator", validation.Errors[i]);
                }
                return false;
            }

            return true;
        }
    }
}
