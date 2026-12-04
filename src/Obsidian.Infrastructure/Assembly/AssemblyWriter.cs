using System;
using System.Collections.Generic;
using System.IO;
using dnlib.DotNet;
using dnlib.DotNet.MD;
using dnlib.DotNet.Writer;

namespace Obsidian.Infrastructure.Assembly
{
    public sealed class AssemblyWriter
    {
        public string WriteToTemporary(
            ModuleDefMD module,
            string targetOutputPath,
            IEnumerable<Action<ModuleWriterOptions>> writerOptionCallbacks,
            Action<string> onWarning)
        {
            if (module == null)
            {
                throw new ArgumentNullException(nameof(module));
            }

            if (string.IsNullOrWhiteSpace(targetOutputPath))
            {
                throw new ArgumentException("Output path cannot be empty.", nameof(targetOutputPath));
            }

            string directory = Path.GetDirectoryName(targetOutputPath);
            if (!string.IsNullOrEmpty(directory) && !Directory.Exists(directory))
            {
                Directory.CreateDirectory(directory);
            }

            ModuleWriterOptions options = new ModuleWriterOptions(module)
            {
                WritePdb = false
            };

            if (module.IsStrongNameSigned ||
                (module.Assembly != null && module.Assembly.HasPublicKey))
            {
                onWarning?.Invoke(
                    "Input assembly is strong-name signed; clearing strong-name signature because no signing key is configured.");

                module.IsStrongNameSigned = false;
                options.Cor20HeaderOptions.Flags &= ~ComImageFlags.StrongNameSigned;

                if (module.Assembly != null)
                {
                    module.Assembly.Attributes &= ~AssemblyAttributes.PublicKey;
                    module.Assembly.PublicKey = null;
                }
            }

            if (writerOptionCallbacks != null)
            {
                foreach (Action<ModuleWriterOptions> callback in writerOptionCallbacks)
                {
                    callback?.Invoke(options);
                }
            }

            string tempPath = Path.Combine(
                directory ?? ".",
                Path.GetFileName(targetOutputPath) + ".obsidian.tmp." + Guid.NewGuid().ToString("N"));

            try
            {
                module.Write(tempPath, options);
                return tempPath;
            }
            catch
            {
                TryDeleteFile(tempPath);
                throw;
            }
        }

        public static void CommitTemporary(string tempPath, string finalOutputPath)
        {
            if (string.IsNullOrEmpty(tempPath) || !File.Exists(tempPath))
            {
                throw new FileNotFoundException("Temporary output file was not found.", tempPath);
            }

            if (File.Exists(finalOutputPath))
            {
                File.Delete(finalOutputPath);
            }

            File.Move(tempPath, finalOutputPath);
        }

        public static void TryDeleteFile(string path)
        {
            if (string.IsNullOrEmpty(path))
            {
                return;
            }

            try
            {
                if (File.Exists(path))
                {
                    File.Delete(path);
                }
            }
            catch
            {
            }
        }
    }
}
