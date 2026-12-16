using System;
using System.Collections.Generic;
using dnlib.DotNet;
using Obsidian.Core.Configuration;

namespace Obsidian.Protection.VM
{
    internal sealed class VmSelectionResult
    {
        public List<MethodDef> SelectedMethods { get; } = new List<MethodDef>();
        public Dictionary<string, int> SkipReasons { get; } = new Dictionary<string, int>(StringComparer.Ordinal);
    }

    internal sealed class VmMethodSelector
    {
        public VmSelectionResult SelectMethods(
            ModuleDefMD module,
            VirtualMachineOptions options,
            ISet<TypeDef> decoderTypes,
            ISet<TypeDef> runtimeTypes)
        {
            if (module == null) throw new ArgumentNullException(nameof(module));
            if (options == null) throw new ArgumentNullException(nameof(options));

            VmSelectionResult result = new VmSelectionResult();

            foreach (TypeDef type in module.GetTypes())
            {
                if (type == module.GlobalType)
                {
                    continue;
                }

                if ((decoderTypes != null && decoderTypes.Contains(type)) ||
                    (runtimeTypes != null && runtimeTypes.Contains(type)))
                {
                    continue;
                }

                if (IsExcluded(type.FullName, type.Name.String, options.ExcludedTypes))
                {
                    IncrementSkip(result.SkipReasons, "Excluded type", type.Methods.Count);
                    continue;
                }

                foreach (MethodDef method in type.Methods)
                {
                    if (!method.HasBody || method.Body == null || method.Body.Instructions.Count == 0)
                    {
                        continue;
                    }

                    if (method.IsPinvokeImpl || method.HasImplMap)
                    {
                        IncrementSkip(result.SkipReasons, "P/Invoke method", 1);
                        continue;
                    }

                    if (!options.VirtualizeConstructors && (method.IsConstructor || method.IsStaticConstructor))
                    {
                        IncrementSkip(result.SkipReasons, "Constructor or static constructor", 1);
                        continue;
                    }

                    if (IsExcluded(method.FullName, method.Name.String, options.ExcludedMethods))
                    {
                        IncrementSkip(result.SkipReasons, "Excluded method", 1);
                        continue;
                    }

                    result.SelectedMethods.Add(method);
                }
            }

            return result;
        }

        private static bool IsExcluded(string fullName, string shortName, ISet<string> exclusions)
        {
            if (exclusions == null || exclusions.Count == 0)
            {
                return false;
            }

            return (!string.IsNullOrEmpty(fullName) && exclusions.Contains(fullName)) ||
                   (!string.IsNullOrEmpty(shortName) && exclusions.Contains(shortName));
        }

        private static void IncrementSkip(Dictionary<string, int> skipReasons, string reason, int count)
        {
            if (count <= 0)
            {
                return;
            }

            skipReasons.TryGetValue(reason, out int current);
            skipReasons[reason] = current + count;
        }
    }
}
