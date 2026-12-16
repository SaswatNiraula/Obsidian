using Obsidian.CLI.Commands;
using Obsidian.CLI.Console;
using Obsidian.Core.Engine;
using Obsidian.Core.Pipeline;
using Obsidian.Protection.Code;
using Obsidian.Protection.Constants;
using Obsidian.Protection.Proxy;
using Obsidian.Protection.Renaming;
using Obsidian.Protection.Strings;
using Obsidian.Protection.VM;

namespace Obsidian.CLI
{
    internal static class Program
    {
        private static int Main(string[] args)
        {
            ParsedCommand command = CommandLineParser.Parse(args);
            if (!command.IsSuccess)
            {
                System.Console.Error.WriteLine("[ERROR] {0}", command.Error);
                System.Console.Error.WriteLine("Run 'Obsidian.exe help' for usage.");
                return 1;
            }

            if (command.Kind == CommandKind.Help)
            {
                HelpPrinter.PrintUsage();
                return 0;
            }

            ProtectionRegistry registry = CreateProtectionRegistry();
            ObsidianEngine engine = new ObsidianEngine(registry);

            switch (command.Kind)
            {
                case CommandKind.Inspect:
                    return new InspectCommand(engine).Execute(command);
                case CommandKind.Protect:
                    return new ProtectCommand(engine).Execute(command);
                default:
                    HelpPrinter.PrintUsage();
                    return 1;
            }
        }

        private static ProtectionRegistry CreateProtectionRegistry()
        {
            ProtectionRegistry registry = new ProtectionRegistry();
            registry.Register(new ProxyProtection());
            registry.Register(new ConstantEncryptionProtection());
            registry.Register(new StringEncryptionProtection());
            registry.Register(new VmProtection());
            registry.Register(new RenamingProtection());
            registry.Register(new CodeEncryptionProtection());
            return registry;
        }
    }
}
