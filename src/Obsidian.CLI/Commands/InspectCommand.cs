using System;
using Obsidian.CLI.Console;
using Obsidian.Core.Engine;
using Obsidian.Infrastructure.Assembly;

namespace Obsidian.CLI.Commands
{
    internal sealed class InspectCommand
    {
        private readonly ObsidianEngine _engine;

        public InspectCommand(ObsidianEngine engine)
        {
            _engine = engine ?? throw new ArgumentNullException(nameof(engine));
        }

        public int Execute(ParsedCommand command)
        {
            HelpPrinter.PrintBanner();

            try
            {
                AssemblyInspectionReport report = _engine.Inspect(command.InputPath);

                System.Console.WriteLine("File             : {0}", report.FilePath);
                System.Console.WriteLine("Assembly         : {0} ({1})", report.AssemblyName, report.AssemblyVersion);
                System.Console.WriteLine("Module           : {0}", report.ModuleName);
                System.Console.WriteLine("CLR Target       : {0}", report.RuntimeVersion);
                System.Console.WriteLine("Machine          : {0}", report.Machine);
                System.Console.WriteLine("IL Only          : {0}", report.IsILOnly);
                System.Console.WriteLine("Strong Name      : {0}", report.IsStrongNameSigned);
                System.Console.WriteLine("Entry Point      : {0}", report.HasEntryPoint ? report.EntryPointName : "<none>");
                System.Console.WriteLine("Types            : {0}", report.TypeCount);
                System.Console.WriteLine("Methods          : {0} ({1} with IL body)", report.MethodCount, report.MethodWithBodyCount);
                System.Console.WriteLine("User Strings     : {0} ldstr instructions", report.UserStringInstructionCount);

                if (command.Verbose)
                {
                    System.Console.WriteLine("32-Bit Required  : {0}", report.Is32BitRequired);
                    System.Console.WriteLine("32-Bit Preferred : {0}", report.Is32BitPreferred);
                    System.Console.WriteLine("Resources        : {0}", report.ResourceCount);
                    System.Console.WriteLine("Assembly Refs    : {0}", report.AssemblyReferenceCount);
                }

                return 0;
            }
            catch (ArgumentException ex)
            {
                System.Console.Error.WriteLine("[ERROR] {0}", ex.Message);
                return 1;
            }
            catch (Exception ex)
            {
                System.Console.Error.WriteLine("[ERROR] Failed to inspect assembly: {0}", ex.Message);
                return 2;
            }
        }
    }
}
