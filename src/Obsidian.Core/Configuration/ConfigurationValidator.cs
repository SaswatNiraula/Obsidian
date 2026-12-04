using System.Collections.Generic;
using Obsidian.Infrastructure.IO;

namespace Obsidian.Core.Configuration
{
    public sealed class ConfigurationValidationResult
    {
        public ConfigurationValidationResult(bool isValid, IReadOnlyList<string> errors)
        {
            IsValid = isValid;
            Errors = errors;
        }

        public bool IsValid { get; }
        public IReadOnlyList<string> Errors { get; }
    }

    public static class ConfigurationValidator
    {
        public static ConfigurationValidationResult Validate(ObsidianConfiguration config)
        {
            List<string> errors = new List<string>();
            if (config == null)
            {
                errors.Add("Configuration cannot be null.");
                return new ConfigurationValidationResult(false, errors);
            }

            if (!PathValidator.TryValidateInputFile(config.InputPath, out string fullInput, out string inputError))
            {
                errors.Add(inputError);
            }
            else
            {
                config.InputPath = fullInput;
                if (string.IsNullOrWhiteSpace(config.OutputPath))
                {
                    config.OutputPath = PathValidator.BuildDefaultOutputPath(fullInput);
                }

                if (!PathValidator.TryValidateOutputFile(
                    fullInput,
                    config.OutputPath,
                    config.AllowOverwriteInput,
                    out string fullOutput,
                    out string outputError))
                {
                    errors.Add(outputError);
                }
                else
                {
                    config.OutputPath = fullOutput;
                }
            }

            if (config.StringEncryption.MinimumLength < 0)
            {
                errors.Add("String encryption minimum length cannot be negative.");
            }

            if (config.StringEncryption.Enabled && !config.IsProtectionEnabled("strings"))
            {
                config.EnableProtection("strings");
            }

            if (config.Proxy.CoveragePercent < 1 || config.Proxy.CoveragePercent > 100)
            {
                errors.Add("Proxy coverage percentage must be between 1 and 100.");
            }

            if (config.Proxy.Enabled && !config.IsProtectionEnabled("proxy"))
            {
                config.EnableProtection("proxy");
            }

            if (config.Constants.MinimumIntegerMagnitude < 0)
            {
                errors.Add("Constant encryption minimum integer magnitude cannot be negative.");
            }

            if (config.Constants.Enabled && !config.IsProtectionEnabled("constants"))
            {
                config.EnableProtection("constants");
            }

            if (config.Code.Enabled && !config.IsProtectionEnabled("code"))
            {
                config.EnableProtection("code");
            }

            return new ConfigurationValidationResult(errors.Count == 0, errors);
        }
    }
}
