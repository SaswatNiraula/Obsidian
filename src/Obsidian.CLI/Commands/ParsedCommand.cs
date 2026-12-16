using System;
using System.Collections.Generic;

namespace Obsidian.CLI.Commands
{
    internal enum CommandKind
    {
        Help = 0,
        Protect = 1,
        Inspect = 2
    }

    internal sealed class ParsedCommand
    {
        public CommandKind Kind { get; set; }
        public string InputPath { get; set; }
        public string OutputPath { get; set; }
        public bool EnableStrings { get; set; }
        public bool EnableConstants { get; set; }
        public bool ConstantsIncludeSmall { get; set; }
        public List<string> ConstantExclusions { get; } = new List<string>();
        public bool EnableCode { get; set; }
        public List<string> CodeExclusions { get; } = new List<string>();
        public bool EnableRenaming { get; set; }
        public bool RenameAggressive { get; set; }
        public bool RenameFlatten { get; set; }
        public string RenameSeed { get; set; }
        public string RenameMapPath { get; set; }
        public List<string> RenameExclusions { get; } = new List<string>();
        public bool EnableProxy { get; set; }
        public int ProxyCoverage { get; set; } = 100;
        public bool ProxyUseDelegates { get; set; } = true;
        public List<string> ProxyExclusions { get; } = new List<string>();
        public bool EnableVm { get; set; }
        public List<string> VmExclusions { get; } = new List<string>();
        public bool AllowOverwrite { get; set; }
        public bool Verbose { get; set; }
        public string Error { get; set; }
        public bool IsSuccess => string.IsNullOrEmpty(Error);
    }

    internal static class CommandLineParser
    {
        public static ParsedCommand Parse(string[] args)
        {
            ParsedCommand result = new ParsedCommand();

            if (args == null || args.Length == 0)
            {
                result.Kind = CommandKind.Help;
                return result;
            }

            string first = args[0];
            if (IsHelpFlag(first) || string.Equals(first, "help", StringComparison.OrdinalIgnoreCase))
            {
                result.Kind = CommandKind.Help;
                return result;
            }

            if (string.Equals(first, "protect", StringComparison.OrdinalIgnoreCase))
            {
                result.Kind = CommandKind.Protect;
            }
            else if (string.Equals(first, "inspect", StringComparison.OrdinalIgnoreCase))
            {
                result.Kind = CommandKind.Inspect;
            }
            else
            {
                result.Error = "Unknown command: " + first;
                return result;
            }

            for (int i = 1; i < args.Length; i++)
            {
                string arg = args[i];
                if (IsHelpFlag(arg))
                {
                    result.Kind = CommandKind.Help;
                    return result;
                }

                if (string.Equals(arg, "-i", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(arg, "--input", StringComparison.OrdinalIgnoreCase))
                {
                    if (!TryReadValue(args, ref i, arg, out string value, out string error))
                    {
                        result.Error = error;
                        return result;
                    }
                    result.InputPath = value;
                }
                else if (string.Equals(arg, "-o", StringComparison.OrdinalIgnoreCase) ||
                         string.Equals(arg, "--output", StringComparison.OrdinalIgnoreCase))
                {
                    if (result.Kind != CommandKind.Protect)
                    {
                        result.Error = "Option '" + arg + "' is only valid with the 'protect' command.";
                        return result;
                    }
                    if (!TryReadValue(args, ref i, arg, out string value, out string error))
                    {
                        result.Error = error;
                        return result;
                    }
                    result.OutputPath = value;
                }
                else if (string.Equals(arg, "--strings", StringComparison.OrdinalIgnoreCase))
                {
                    if (!RequireProtect(result, arg)) return result;
                    result.EnableStrings = true;
                }
                else if (string.Equals(arg, "--constants", StringComparison.OrdinalIgnoreCase))
                {
                    if (!RequireProtect(result, arg)) return result;
                    result.EnableConstants = true;
                }
                else if (string.Equals(arg, "--constants-all", StringComparison.OrdinalIgnoreCase))
                {
                    if (!RequireProtect(result, arg)) return result;
                    result.EnableConstants = true;
                    result.ConstantsIncludeSmall = true;
                }
                else if (string.Equals(arg, "--constants-exclude", StringComparison.OrdinalIgnoreCase))
                {
                    if (!RequireProtect(result, arg)) return result;
                    if (!TryReadValue(args, ref i, arg, out string value, out string error))
                    {
                        result.Error = error;
                        return result;
                    }
                    result.ConstantExclusions.Add(value);
                }
                else if (string.Equals(arg, "--code", StringComparison.OrdinalIgnoreCase))
                {
                    if (!RequireProtect(result, arg)) return result;
                    result.EnableCode = true;
                }
                else if (string.Equals(arg, "--code-exclude", StringComparison.OrdinalIgnoreCase))
                {
                    if (!RequireProtect(result, arg)) return result;
                    if (!TryReadValue(args, ref i, arg, out string value, out string error))
                    {
                        result.Error = error;
                        return result;
                    }
                    result.CodeExclusions.Add(value);
                }
                else if (string.Equals(arg, "--rename", StringComparison.OrdinalIgnoreCase))
                {
                    if (!RequireProtect(result, arg)) return result;
                    result.EnableRenaming = true;
                }
                else if (string.Equals(arg, "--rename-aggressive", StringComparison.OrdinalIgnoreCase))
                {
                    if (!RequireProtect(result, arg)) return result;
                    result.EnableRenaming = true;
                    result.RenameAggressive = true;
                }
                else if (string.Equals(arg, "--rename-flatten", StringComparison.OrdinalIgnoreCase))
                {
                    if (!RequireProtect(result, arg)) return result;
                    result.EnableRenaming = true;
                    result.RenameFlatten = true;
                }
                else if (string.Equals(arg, "--rename-seed", StringComparison.OrdinalIgnoreCase))
                {
                    if (!RequireProtect(result, arg)) return result;
                    if (!TryReadValue(args, ref i, arg, out string value, out string error))
                    {
                        result.Error = error;
                        return result;
                    }
                    result.EnableRenaming = true;
                    result.RenameSeed = value;
                }
                else if (string.Equals(arg, "--rename-map", StringComparison.OrdinalIgnoreCase))
                {
                    if (!RequireProtect(result, arg)) return result;
                    if (!TryReadValue(args, ref i, arg, out string value, out string error))
                    {
                        result.Error = error;
                        return result;
                    }
                    result.EnableRenaming = true;
                    result.RenameMapPath = value;
                }
                else if (string.Equals(arg, "--rename-exclude", StringComparison.OrdinalIgnoreCase))
                {
                    if (!RequireProtect(result, arg)) return result;
                    if (!TryReadValue(args, ref i, arg, out string value, out string error))
                    {
                        result.Error = error;
                        return result;
                    }
                    result.RenameExclusions.Add(value);
                }
                else if (string.Equals(arg, "--proxy", StringComparison.OrdinalIgnoreCase))
                {
                    if (!RequireProtect(result, arg)) return result;
                    result.EnableProxy = true;
                }
                else if (string.Equals(arg, "--proxy-coverage", StringComparison.OrdinalIgnoreCase))
                {
                    if (!RequireProtect(result, arg)) return result;
                    if (!TryReadValue(args, ref i, arg, out string value, out string error))
                    {
                        result.Error = error;
                        return result;
                    }
                    if (!int.TryParse(value, out int coverage))
                    {
                        result.Error = "Invalid integer value for '--proxy-coverage': " + value;
                        return result;
                    }
                    result.ProxyCoverage = coverage;
                }
                else if (string.Equals(arg, "--proxy-no-delegates", StringComparison.OrdinalIgnoreCase))
                {
                    if (!RequireProtect(result, arg)) return result;
                    result.ProxyUseDelegates = false;
                }
                else if (string.Equals(arg, "--proxy-exclude", StringComparison.OrdinalIgnoreCase))
                {
                    if (!RequireProtect(result, arg)) return result;
                    if (!TryReadValue(args, ref i, arg, out string value, out string error))
                    {
                        result.Error = error;
                        return result;
                    }
                    result.ProxyExclusions.Add(value);
                }
                else if (string.Equals(arg, "--vm", StringComparison.OrdinalIgnoreCase))
                {
                    if (!RequireProtect(result, arg)) return result;
                    result.EnableVm = true;
                }
                else if (string.Equals(arg, "--vm-exclude", StringComparison.OrdinalIgnoreCase))
                {
                    if (!RequireProtect(result, arg)) return result;
                    if (!TryReadValue(args, ref i, arg, out string value, out string error))
                    {
                        result.Error = error;
                        return result;
                    }
                    result.VmExclusions.Add(value);
                }
                else if (string.Equals(arg, "--overwrite", StringComparison.OrdinalIgnoreCase))
                {
                    if (!RequireProtect(result, arg)) return result;
                    result.AllowOverwrite = true;
                }
                else if (string.Equals(arg, "-v", StringComparison.OrdinalIgnoreCase) ||
                         string.Equals(arg, "--verbose", StringComparison.OrdinalIgnoreCase))
                {
                    result.Verbose = true;
                }
                else if (arg.StartsWith("-", StringComparison.Ordinal))
                {
                    result.Error = "Unknown option: " + arg;
                    return result;
                }
                else if (string.IsNullOrEmpty(result.InputPath))
                {
                    result.InputPath = arg;
                }
                else
                {
                    result.Error = "Unexpected positional argument: " + arg;
                    return result;
                }
            }

            if (string.IsNullOrWhiteSpace(result.InputPath))
            {
                result.Error = "Missing input assembly path.";
            }

            return result;
        }

        private static bool RequireProtect(ParsedCommand result, string arg)
        {
            if (result.Kind != CommandKind.Protect)
            {
                result.Error = "Option '" + arg + "' is only valid with the 'protect' command.";
                return false;
            }
            return true;
        }

        private static bool IsHelpFlag(string arg)
        {
            return string.Equals(arg, "-h", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(arg, "--help", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(arg, "/?", StringComparison.OrdinalIgnoreCase);
        }

        private static bool TryReadValue(string[] args, ref int index, string flag, out string value, out string error)
        {
            if (index + 1 >= args.Length)
            {
                value = null;
                error = "Missing value for option '" + flag + "'.";
                return false;
            }

            index++;
            value = args[index];
            error = null;
            return true;
        }
    }
}
