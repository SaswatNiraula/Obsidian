using System;
using System.IO;

namespace Obsidian.Infrastructure.IO
{
    public static class PathValidator
    {
        public static bool TryValidateInputFile(string inputPath, out string fullPath, out string error)
        {
            fullPath = null;
            error = null;

            if (string.IsNullOrWhiteSpace(inputPath))
            {
                error = "Input file path cannot be empty.";
                return false;
            }

            try
            {
                fullPath = Path.GetFullPath(inputPath.Trim().Trim('"'));
            }
            catch (Exception ex)
            {
                error = "Invalid input file path: " + ex.Message;
                return false;
            }

            if (!File.Exists(fullPath))
            {
                error = "Input file does not exist: " + fullPath;
                return false;
            }

            return true;
        }

        public static bool TryValidateOutputFile(
            string inputFullPath,
            string outputPath,
            bool allowOverwriteInput,
            out string fullOutputPath,
            out string error)
        {
            fullOutputPath = null;
            error = null;

            if (string.IsNullOrWhiteSpace(outputPath))
            {
                error = "Output file path cannot be empty.";
                return false;
            }

            try
            {
                fullOutputPath = Path.GetFullPath(outputPath.Trim().Trim('"'));
            }
            catch (Exception ex)
            {
                error = "Invalid output file path: " + ex.Message;
                return false;
            }

            if (Directory.Exists(fullOutputPath))
            {
                error = "Output path points to an existing directory: " + fullOutputPath;
                return false;
            }

            if (!allowOverwriteInput &&
                !string.IsNullOrEmpty(inputFullPath) &&
                string.Equals(inputFullPath, fullOutputPath, StringComparison.OrdinalIgnoreCase))
            {
                error = "Output path cannot match the input path.";
                return false;
            }

            string directory = Path.GetDirectoryName(fullOutputPath);
            if (string.IsNullOrEmpty(directory))
            {
                error = "Output path must include a valid directory.";
                return false;
            }

            return true;
        }

        public static string BuildDefaultOutputPath(string inputFullPath)
        {
            if (string.IsNullOrEmpty(inputFullPath))
            {
                throw new ArgumentException("Input path cannot be empty.", nameof(inputFullPath));
            }

            string directory = Path.GetDirectoryName(inputFullPath) ?? ".";
            string fileName = Path.GetFileNameWithoutExtension(inputFullPath);
            string extension = Path.GetExtension(inputFullPath);
            return Path.Combine(directory, fileName + ".Protected" + extension);
        }
    }
}
