using System;

namespace Obsidian.CLI.Console
{
    internal static class HelpPrinter
    {
        public static void PrintBanner()
        {
            System.Console.WriteLine("Obsidian Obfuscator");
            System.Console.WriteLine(".NET Assembly Protection Engine");
            System.Console.WriteLine("Version 1.0.0");
            System.Console.WriteLine();
        }

        public static void PrintUsage()
        {
            PrintBanner();
            System.Console.WriteLine("Usage:");
            System.Console.WriteLine("  Obsidian.exe protect <input> -o <output> [--strings] [--constants] [--proxy] [--vm] [--rename] [--code] [--overwrite] [--verbose]");
            System.Console.WriteLine("  Obsidian.exe inspect <input> [--verbose]");
            System.Console.WriteLine("  Obsidian.exe help");
            System.Console.WriteLine();
            System.Console.WriteLine("Commands:");
            System.Console.WriteLine("  protect                       Protect a .NET assembly.");
            System.Console.WriteLine("  inspect                       Inspect assembly metadata and protection statistics.");
            System.Console.WriteLine("  help                          Show this help message.");
            System.Console.WriteLine();
            System.Console.WriteLine("Options:");
            System.Console.WriteLine("  -i, --input <path>            Input assembly path (.exe or .dll).");
            System.Console.WriteLine("  -o, --output <path>           Output assembly path.");
            System.Console.WriteLine("  --strings                     Enable authenticated string encryption.");
            System.Console.WriteLine("  --constants                   Enable numeric and floating-point constant encryption.");
            System.Console.WriteLine("  --constants-all               Include small integers (-1, 0, 1) and booleans.");
            System.Console.WriteLine("  --constants-exclude <name>    Exclude type or method name from constant encryption.");
            System.Console.WriteLine("  --proxy                       Enable call proxy and delegate indirection.");
            System.Console.WriteLine("  --proxy-coverage <1-100>      Percentage of eligible call sites to proxy.");
            System.Console.WriteLine("  --proxy-no-delegates          Use direct proxies instead of cached delegates.");
            System.Console.WriteLine("  --proxy-exclude <name>        Exclude type or method name from proxy protection.");
            System.Console.WriteLine("  --rename                      Enable metadata-aware symbol renaming (conservative).");
            System.Console.WriteLine("  --rename-aggressive           Rename public APIs and enum literals (compatibility risk).");
            System.Console.WriteLine("  --rename-flatten              Flatten eligible namespaces.");
            System.Console.WriteLine("  --rename-seed <seed>          Use deterministic seeded identifier generation.");
            System.Console.WriteLine("  --rename-map <path>           Write rename mapping JSON to external file.");
            System.Console.WriteLine("  --rename-exclude <pattern>    Exclude symbol or wildcard pattern from renaming.");
            System.Console.WriteLine("  --code                        Enable PE-section method body encryption.");
            System.Console.WriteLine("  --code-exclude <name>         Exclude type or method name from code encryption.");
            System.Console.WriteLine("  --vm                          Enable IL virtualization VM (based on FreeDot by TheHellTower).");
            System.Console.WriteLine("  --vm-exclude <name>           Exclude type or method name from VM virtualization.");
            System.Console.WriteLine("  --overwrite                   Allow overwriting the input file.");
            System.Console.WriteLine("  -v, --verbose                 Show detailed diagnostic messages.");
            System.Console.WriteLine("  -h, --help                    Show help.");
            System.Console.WriteLine();
            System.Console.WriteLine("Example:");
            System.Console.WriteLine("  Obsidian.exe protect SampleApplication.exe -o SampleApplication.Protected.exe --strings --constants --proxy --vm --rename --code");
        }
    }
}
