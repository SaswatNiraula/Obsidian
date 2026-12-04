using System;
using System.Collections.Generic;
using dnlib.DotNet;
using Obsidian.Core.Configuration;

namespace Obsidian.Protection.Code
{
    internal sealed class CodeMethodSelector
    {
        public List<MethodDef> SelectMethods(
            ModuleDefMD module,
            CodeEncryptionOptions options,
            ISet<TypeDef> decoderTypes,
            ISet<TypeDef> runtimeTypes)
        {
            if (module == null) throw new ArgumentNullException(nameof(module));
            if (options == null) throw new ArgumentNullException(nameof(options));

            List<MethodDef> selected = new List<MethodDef>();

            foreach (TypeDef type in module.GetTypes())
            {
                if (type == module.GlobalType)
                {
                    continue;
                }

                if (decoderTypes != null && decoderTypes.Contains(type))
                {
                    continue;
                }

                if (!options.EncryptProxyMethods && runtimeTypes != null && runtimeTypes.Contains(type))
                {
                    continue;
                }

                if (IsExcluded(type.FullName, options.ExcludedTypes))
                {
                    continue;
                }

                foreach (MethodDef method in type.Methods)
                {
                    if (!method.HasBody || method.Body == null || method.Body.Instructions.Count == 0)
                    {
                        continue;
                    }

                    if (IsExcluded(method.FullName, options.ExcludedMethods) ||
                        IsExcluded(method.Name.String, options.ExcludedMethods))
                    {
                        continue;
                    }

                    selected.Add(method);
                }
            }

            return selected;
        }

        private static bool IsExcluded(string name, ISet<string> exclusions)
        {
            return exclusions != null &&
                   exclusions.Count > 0 &&
                   !string.IsNullOrEmpty(name) &&
                   exclusions.Contains(name);
        }
    }
}
