using System;
using System.Collections.Generic;
using Obsidian.CLI.Console;
using Obsidian.Core.Configuration;
using Obsidian.Core.Context;
using Obsidian.Core.Engine;

namespace Obsidian.CLI.Commands
{
    internal sealed class ProtectCommand
    {
        private readonly ObsidianEngine _engine;

        public ProtectCommand(ObsidianEngine engine)
        {
            _engine = engine ?? throw new ArgumentNullException(nameof(engine));
        }

        public int Execute(ParsedCommand command)
        {
            HelpPrinter.PrintBanner();

            ObsidianConfiguration config = new ObsidianConfiguration
            {
                InputPath = command.InputPath,
                OutputPath = command.OutputPath,
                AllowOverwriteInput = command.AllowOverwrite,
                Verbose = command.Verbose
            };

            if (command.EnableStrings)
            {
                config.StringEncryption.Enabled = true;
                config.EnableProtection("strings");
            }

            if (command.EnableConstants)
            {
                config.Constants.Enabled = true;
                if (command.ConstantsIncludeSmall)
                {
                    config.Constants.IncludeSmallIntegers = true;
                    config.Constants.MinimumIntegerMagnitude = 0;
                }
                for (int i = 0; i < command.ConstantExclusions.Count; i++)
                {
                    string exclusion = command.ConstantExclusions[i];
                    config.Constants.ExcludedTypes.Add(exclusion);
                    config.Constants.ExcludedMethods.Add(exclusion);
                }
                config.EnableProtection("constants");
            }

            if (command.EnableCode)
            {
                config.Code.Enabled = true;
                for (int i = 0; i < command.CodeExclusions.Count; i++)
                {
                    string exclusion = command.CodeExclusions[i];
                    config.Code.ExcludedTypes.Add(exclusion);
                    config.Code.ExcludedMethods.Add(exclusion);
                }
                config.EnableProtection("code");
            }

            if (command.EnableRenaming)
            {
                config.Renaming.Enabled = true;
                config.Renaming.Mode = command.RenameAggressive ? RenameMode.Aggressive : RenameMode.Conservative;
                config.Renaming.FlattenNamespaces = command.RenameFlatten;
                config.Renaming.Seed = command.RenameSeed;
                config.Renaming.MappingOutputPath = command.RenameMapPath;

                for (int i = 0; i < command.RenameExclusions.Count; i++)
                {
                    string exclusion = command.RenameExclusions[i];
                    if (exclusion.IndexOf('*') >= 0 || exclusion.IndexOf('?') >= 0)
                    {
                        config.Renaming.ExcludedPatterns.Add(exclusion);
                    }
                    else
                    {
                        config.Renaming.ExcludedNamespaces.Add(exclusion);
                        config.Renaming.ExcludedTypes.Add(exclusion);
                        config.Renaming.ExcludedMethods.Add(exclusion);
                        config.Renaming.ExcludedFields.Add(exclusion);
                        config.Renaming.ExcludedProperties.Add(exclusion);
                        config.Renaming.ExcludedEvents.Add(exclusion);
                    }
                }
                config.EnableProtection("rename");
            }

            if (command.EnableProxy)
            {
                config.Proxy.Enabled = true;
                config.Proxy.CoveragePercent = command.ProxyCoverage;
                config.Proxy.UseDelegateDispatch = command.ProxyUseDelegates;
                for (int i = 0; i < command.ProxyExclusions.Count; i++)
                {
                    string exclusion = command.ProxyExclusions[i];
                    config.Proxy.ExcludedTypes.Add(exclusion);
                    config.Proxy.ExcludedMethods.Add(exclusion);
                }
                config.EnableProtection("proxy");
            }

            if (command.EnableVm)
            {
                config.VirtualMachine.Enabled = true;
                for (int i = 0; i < command.VmExclusions.Count; i++)
                {
                    string exclusion = command.VmExclusions[i];
                    config.VirtualMachine.ExcludedTypes.Add(exclusion);
                    config.VirtualMachine.ExcludedMethods.Add(exclusion);
                }
                config.EnableProtection("vm");
            }

            ConsoleDiagnosticSink sink = new ConsoleDiagnosticSink(command.Verbose);
            ProtectionResult result = _engine.Protect(config, sink);

            System.Console.WriteLine();
            if (result.Succeeded)
            {
                System.Console.WriteLine("Status   : Succeeded");
                System.Console.WriteLine("Input    : {0}", result.InputPath);
                System.Console.WriteLine("Output   : {0}", result.OutputPath);
                System.Console.WriteLine("Elapsed  : {0:F2} ms", result.TotalElapsed.TotalMilliseconds);

                for (int i = 0; i < result.ProtectionRecords.Count; i++)
                {
                    ProtectionExecutionRecord record = result.ProtectionRecords[i];
                    System.Console.WriteLine(
                        "  - {0} ({1}): {2:F2} ms",
                        record.Name,
                        record.Succeeded ? "OK" : "FAILED",
                        record.Elapsed.TotalMilliseconds);
                }

                if (result.Metrics.Count > 0)
                {
                    foreach (KeyValuePair<string, string> kv in result.Metrics)
                    {
                        System.Console.WriteLine("  * {0}: {1}", kv.Key, kv.Value);
                    }
                }

                return 0;
            }

            System.Console.Error.WriteLine("Status   : Failed ({0:F2} ms)", result.TotalElapsed.TotalMilliseconds);
            return result.InputInfo == null ? 2 : 3;
        }
    }
}
