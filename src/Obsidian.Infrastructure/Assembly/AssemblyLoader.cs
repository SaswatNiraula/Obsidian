using System;
using System.IO;
using System.Linq;
using dnlib.DotNet;
using dnlib.DotNet.Emit;

namespace Obsidian.Infrastructure.Assembly
{
    public sealed class LoadedAssembly : IDisposable
    {
        private bool _disposed;

        public LoadedAssembly(ModuleDefMD module, AssemblyInspectionReport report)
        {
            Module = module ?? throw new ArgumentNullException(nameof(module));
            Report = report ?? throw new ArgumentNullException(nameof(report));
        }

        public ModuleDefMD Module { get; }
        public AssemblyInspectionReport Report { get; }

        public void Dispose()
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            Module.Dispose();
        }
    }

    public sealed class AssemblyLoader
    {
        public LoadedAssembly Load(string filePath)
        {
            if (string.IsNullOrWhiteSpace(filePath))
            {
                throw new ArgumentException("File path cannot be empty.", nameof(filePath));
            }

            if (!File.Exists(filePath))
            {
                throw new FileNotFoundException("Assembly file not found.", filePath);
            }

            AssemblyResolver resolver = new AssemblyResolver();
            ModuleContext moduleContext = new ModuleContext(resolver);
            resolver.DefaultModuleContext = moduleContext;

            string directory = Path.GetDirectoryName(filePath);
            if (!string.IsNullOrEmpty(directory))
            {
                resolver.PreSearchPaths.Add(directory);
            }

            ModuleCreationOptions creationOptions = new ModuleCreationOptions(moduleContext)
            {
                TryToLoadPdbFromDisk = false
            };

            ModuleDefMD module = null;
            try
            {
                module = ModuleDefMD.Load(filePath, creationOptions);
                ValidateSupportedModule(module);
                AssemblyInspectionReport report = Inspect(module, filePath);
                return new LoadedAssembly(module, report);
            }
            catch
            {
                if (module != null)
                {
                    module.Dispose();
                }
                throw;
            }
        }

        public static AssemblyInspectionReport Inspect(ModuleDefMD module, string filePath)
        {
            if (module == null)
            {
                throw new ArgumentNullException(nameof(module));
            }

            int typeCount = 0;
            int methodCount = 0;
            int bodyCount = 0;
            int ldstrCount = 0;

            foreach (TypeDef type in module.GetTypes())
            {
                typeCount++;
                foreach (MethodDef method in type.Methods)
                {
                    methodCount++;
                    if (!method.HasBody || method.Body == null)
                    {
                        continue;
                    }

                    bodyCount++;
                    foreach (Instruction instruction in method.Body.Instructions)
                    {
                        if (instruction.OpCode == OpCodes.Ldstr)
                        {
                            ldstrCount++;
                        }
                    }
                }
            }

            string assemblyName = module.Assembly != null ? module.Assembly.Name.String : "<none>";
            Version assemblyVersion = module.Assembly != null ? module.Assembly.Version : new Version(0, 0, 0, 0);
            string entryPointName = module.EntryPoint != null ? module.EntryPoint.FullName : null;

            return new AssemblyInspectionReport(
                filePath,
                assemblyName,
                assemblyVersion,
                module.Name.String,
                module.RuntimeVersion,
                module.Machine,
                module.IsILOnly,
                module.Is32BitRequired,
                module.Is32BitPreferred,
                module.IsStrongNameSigned,
                module.EntryPoint != null,
                entryPointName,
                typeCount,
                methodCount,
                bodyCount,
                ldstrCount,
                module.Resources.Count,
                module.GetAssemblyRefs().Count());
        }

        private static void ValidateSupportedModule(ModuleDefMD module)
        {
            if (module.Metadata == null || module.Metadata.PEImage == null)
            {
                throw new BadImageFormatException("The file does not contain valid .NET metadata.");
            }

            if (!module.IsILOnly)
            {
                throw new NotSupportedException(
                    "Mixed-mode or native-code assemblies (non-ILOnly) are not supported in Phase 1.");
            }
        }
    }
}
