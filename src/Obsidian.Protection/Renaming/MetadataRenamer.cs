using System;
using System.Collections.Generic;
using dnlib.DotNet;
using dnlib.DotNet.Emit;
using Obsidian.Core.Configuration;

namespace Obsidian.Protection.Renaming
{
    internal sealed class RenameSummary
    {
        public int NamespacesRenamed { get; set; }
        public int TypesRenamed { get; set; }
        public int MethodsRenamed { get; set; }
        public int FieldsRenamed { get; set; }
        public int PropertiesRenamed { get; set; }
        public int EventsRenamed { get; set; }
        public int MemberRefsUpdated { get; set; }
        public List<RenameMapEntry> MapEntries { get; } = new List<RenameMapEntry>();
    }

    internal sealed class MetadataRenamer
    {
        private sealed class ResourceRenameBinding
        {
            public ResourceRenameBinding(Resource resource, TypeDef ownerType, string originalName, string suffixAndExtension)
            {
                Resource = resource;
                OwnerType = ownerType;
                OriginalName = originalName;
                SuffixAndExtension = suffixAndExtension;
            }

            public Resource Resource { get; }
            public TypeDef OwnerType { get; }
            public string OriginalName { get; }
            public string SuffixAndExtension { get; }
        }

        public RenameSummary Apply(
            ModuleDefMD module,
            RenamingOptions options,
            RelationshipGraph graph,
            RenameEligibilityPlan plan,
            ReflectionAnalysisResult reflection)
        {
            if (module == null) throw new ArgumentNullException(nameof(module));
            if (options == null) throw new ArgumentNullException(nameof(options));
            if (graph == null) throw new ArgumentNullException(nameof(graph));
            if (plan == null) throw new ArgumentNullException(nameof(plan));

            RenameSummary summary = new RenameSummary();

            // Resolve MemberRefs, CustomAttribute named args, resources, and original FullNames BEFORE mutating names.
            List<KeyValuePair<MemberRef, IMemberDef>> memberRefTargets = CollectInModuleMemberRefs(module);
            List<KeyValuePair<CANamedArgument, IMemberDef>> customAttrTargets = CollectInModuleAttributeArgs(module);
            List<ResourceRenameBinding> resourceBindings = CollectTypeBoundResources(module, plan, reflection);
            Dictionary<IFullName, string> originalFullNames = CaptureOriginalFullNames(plan);

            using (IdentifierGenerator generator = new IdentifierGenerator(options.Seed))
            {
                Dictionary<string, string> namespaceMap = RenameNamespaces(options, plan, generator, summary);
                RenameTypes(module, options, plan, namespaceMap, originalFullNames, generator, summary);
                SynchronizeRenamedResources(resourceBindings, summary);
                RenameMethods(module, options, graph, plan, originalFullNames, generator, summary);
                RenameFields(module, plan, originalFullNames, generator, summary);
                RenameProperties(module, plan, originalFullNames, generator, summary);
                RenameEvents(module, plan, originalFullNames, generator, summary);
            }

            for (int i = 0; i < memberRefTargets.Count; i++)
            {
                MemberRef mr = memberRefTargets[i].Key;
                IMemberDef target = memberRefTargets[i].Value;
                if (!UTF8String.Equals(mr.Name, target.Name))
                {
                    mr.Name = target.Name;
                    summary.MemberRefsUpdated++;
                }
            }

            for (int i = 0; i < customAttrTargets.Count; i++)
            {
                CANamedArgument arg = customAttrTargets[i].Key;
                IMemberDef target = customAttrTargets[i].Value;
                if (!UTF8String.Equals(arg.Name, target.Name))
                {
                    arg.Name = target.Name;
                }
            }

            return summary;
        }

        private static Dictionary<IFullName, string> CaptureOriginalFullNames(RenameEligibilityPlan plan)
        {
            int capacity =
                plan.EligibleTypes.Count +
                plan.EligibleMethods.Count +
                plan.EligibleFields.Count +
                plan.EligibleProperties.Count +
                plan.EligibleEvents.Count;
            Dictionary<IFullName, string> map = new Dictionary<IFullName, string>(capacity);

            foreach (TypeDef t in plan.EligibleTypes)
            {
                map[t] = t.FullName;
            }
            foreach (MethodDef m in plan.EligibleMethods)
            {
                map[m] = m.FullName;
            }
            foreach (FieldDef f in plan.EligibleFields)
            {
                map[f] = f.FullName;
            }
            foreach (PropertyDef p in plan.EligibleProperties)
            {
                map[p] = p.FullName;
            }
            foreach (EventDef e in plan.EligibleEvents)
            {
                map[e] = e.FullName;
            }

            return map;
        }

        private static string GetOriginalFullName(
            Dictionary<IFullName, string> originalFullNames,
            IFullName member)
        {
            return originalFullNames.TryGetValue(member, out string orig) ? orig : member.FullName;
        }

        private static Dictionary<string, string> RenameNamespaces(
            RenamingOptions options,
            RenameEligibilityPlan plan,
            IdentifierGenerator generator,
            RenameSummary summary)
        {
            Dictionary<string, string> map = new Dictionary<string, string>(StringComparer.Ordinal);
            if ((options.Targets & RenameTargets.Namespaces) == 0)
            {
                return map;
            }

            if (options.FlattenNamespaces)
            {
                foreach (string ns in plan.EligibleNamespaces)
                {
                    map[ns] = string.Empty;
                    summary.NamespacesRenamed++;
                    summary.MapEntries.Add(new RenameMapEntry("Namespace", ns, string.Empty));
                }
                return map;
            }

            HashSet<string> usedNamespaces = new HashSet<string>(StringComparer.Ordinal);
            foreach (string ns in plan.EligibleNamespaces)
            {
                string renamed = generator.NextUnique(cand => usedNamespaces.Add(cand));
                map[ns] = renamed;
                summary.NamespacesRenamed++;
                summary.MapEntries.Add(new RenameMapEntry("Namespace", ns, renamed));
            }

            return map;
        }

        private static void RenameTypes(
            ModuleDefMD module,
            RenamingOptions options,
            RenameEligibilityPlan plan,
            Dictionary<string, string> namespaceMap,
            Dictionary<IFullName, string> originalFullNames,
            IdentifierGenerator generator,
            RenameSummary summary)
        {
            HashSet<string> usedTopLevel = new HashSet<string>(StringComparer.Ordinal);
            foreach (TypeDef type in module.Types)
            {
                if (!plan.EligibleTypes.Contains(type))
                {
                    usedTopLevel.Add(BuildTypeKey(type.Namespace.String, type.Name.String));
                }
            }

            foreach (TypeDef type in module.Types)
            {
                if (plan.EligibleTypes.Contains(type))
                {
                    string originalFullName = GetOriginalFullName(originalFullNames, type);
                    string oldNs = type.Namespace.String;
                    string targetNs = !string.IsNullOrEmpty(oldNs) &&
                                      plan.EligibleNamespaces.Contains(oldNs) &&
                                      namespaceMap.TryGetValue(oldNs, out string mappedNs)
                        ? mappedNs
                        : oldNs;

                    string newName = generator.NextUnique(cand => usedTopLevel.Add(BuildTypeKey(targetNs, cand)));
                    type.Namespace = targetNs;
                    type.Name = newName;
                    summary.TypesRenamed++;
                    summary.MapEntries.Add(new RenameMapEntry("Type", originalFullName, type.FullName));

                    RenameTypeGenericParams(type, options, generator);
                }

                RenameNestedTypesRecursive(type, options, plan, originalFullNames, generator, summary);
            }
        }

        private static void RenameNestedTypesRecursive(
            TypeDef parent,
            RenamingOptions options,
            RenameEligibilityPlan plan,
            Dictionary<IFullName, string> originalFullNames,
            IdentifierGenerator generator,
            RenameSummary summary)
        {
            if (parent.NestedTypes.Count == 0)
            {
                return;
            }

            HashSet<string> usedNames = new HashSet<string>(StringComparer.Ordinal);
            for (int i = 0; i < parent.NestedTypes.Count; i++)
            {
                TypeDef nested = parent.NestedTypes[i];
                if (!plan.EligibleTypes.Contains(nested))
                {
                    usedNames.Add(nested.Name.String);
                }
            }

            for (int i = 0; i < parent.NestedTypes.Count; i++)
            {
                TypeDef nested = parent.NestedTypes[i];
                if (plan.EligibleTypes.Contains(nested))
                {
                    string originalFullName = GetOriginalFullName(originalFullNames, nested);
                    string newName = generator.NextUnique(cand => usedNames.Add(cand));
                    nested.Namespace = UTF8String.Empty;
                    nested.Name = newName;
                    summary.TypesRenamed++;
                    summary.MapEntries.Add(new RenameMapEntry("Type", originalFullName, nested.FullName));

                    RenameTypeGenericParams(nested, options, generator);
                }

                RenameNestedTypesRecursive(nested, options, plan, originalFullNames, generator, summary);
            }
        }

        private static void RenameMethods(
            ModuleDefMD module,
            RenamingOptions options,
            RelationshipGraph graph,
            RenameEligibilityPlan plan,
            Dictionary<IFullName, string> originalFullNames,
            IdentifierGenerator generator,
            RenameSummary summary)
        {
            Dictionary<TypeDef, HashSet<string>> usedByType = new Dictionary<TypeDef, HashSet<string>>();
            foreach (TypeDef type in module.GetTypes())
            {
                HashSet<string> used = new HashSet<string>(StringComparer.Ordinal);
                foreach (MethodDef method in type.Methods)
                {
                    if (!plan.EligibleMethods.Contains(method))
                    {
                        used.Add(method.Name.String);
                    }
                }
                usedByType[type] = used;
            }

            HashSet<MethodDef> visitedRoots = new HashSet<MethodDef>();

            foreach (TypeDef type in module.GetTypes())
            {
                foreach (MethodDef method in type.Methods)
                {
                    if (!plan.EligibleMethods.Contains(method))
                    {
                        continue;
                    }

                    MethodDef root = graph.GetClusterRoot(method);
                    if (root == null || !visitedRoots.Add(root))
                    {
                        continue;
                    }

                    IReadOnlyList<MethodDef> cluster = graph.GetClusterMembers(root);
                    bool allEligible = true;
                    for (int i = 0; i < cluster.Count; i++)
                    {
                        if (!plan.EligibleMethods.Contains(cluster[i]))
                        {
                            allEligible = false;
                            break;
                        }
                    }

                    if (!allEligible)
                    {
                        continue;
                    }

                    List<TypeDef> ownerTypes = new List<TypeDef>(cluster.Count);
                    HashSet<TypeDef> ownerSet = new HashSet<TypeDef>();
                    for (int i = 0; i < cluster.Count; i++)
                    {
                        if (ownerSet.Add(cluster[i].DeclaringType))
                        {
                            ownerTypes.Add(cluster[i].DeclaringType);
                        }
                    }

                    string newName = generator.NextUnique(cand =>
                    {
                        for (int t = 0; t < ownerTypes.Count; t++)
                        {
                            if (usedByType[ownerTypes[t]].Contains(cand))
                            {
                                return false;
                            }
                        }
                        return true;
                    });

                    for (int t = 0; t < ownerTypes.Count; t++)
                    {
                        usedByType[ownerTypes[t]].Add(newName);
                    }

                    for (int i = 0; i < cluster.Count; i++)
                    {
                        MethodDef m = cluster[i];
                        string originalFullName = GetOriginalFullName(originalFullNames, m);
                        m.Name = newName;
                        summary.MethodsRenamed++;
                        summary.MapEntries.Add(new RenameMapEntry("Method", originalFullName, m.FullName));

                        RenameMethodParametersAndLocals(m, options, generator);
                    }
                }
            }
        }

        private static void RenameFields(
            ModuleDefMD module,
            RenameEligibilityPlan plan,
            Dictionary<IFullName, string> originalFullNames,
            IdentifierGenerator generator,
            RenameSummary summary)
        {
            foreach (TypeDef type in module.GetTypes())
            {
                HashSet<string> used = new HashSet<string>(StringComparer.Ordinal);
                foreach (FieldDef field in type.Fields)
                {
                    if (!plan.EligibleFields.Contains(field))
                    {
                        used.Add(field.Name.String);
                    }
                }

                foreach (FieldDef field in type.Fields)
                {
                    if (!plan.EligibleFields.Contains(field))
                    {
                        continue;
                    }

                    string originalFullName = GetOriginalFullName(originalFullNames, field);
                    string newName = generator.NextUnique(cand => used.Add(cand));
                    field.Name = newName;
                    summary.FieldsRenamed++;
                    summary.MapEntries.Add(new RenameMapEntry("Field", originalFullName, field.FullName));
                }
            }
        }

        private static void RenameProperties(
            ModuleDefMD module,
            RenameEligibilityPlan plan,
            Dictionary<IFullName, string> originalFullNames,
            IdentifierGenerator generator,
            RenameSummary summary)
        {
            foreach (TypeDef type in module.GetTypes())
            {
                HashSet<string> used = new HashSet<string>(StringComparer.Ordinal);
                foreach (PropertyDef prop in type.Properties)
                {
                    if (!plan.EligibleProperties.Contains(prop))
                    {
                        used.Add(prop.Name.String);
                    }
                }

                foreach (PropertyDef prop in type.Properties)
                {
                    if (!plan.EligibleProperties.Contains(prop))
                    {
                        continue;
                    }

                    string originalFullName = GetOriginalFullName(originalFullNames, prop);
                    string newName = generator.NextUnique(cand => used.Add(cand));
                    prop.Name = newName;
                    summary.PropertiesRenamed++;
                    summary.MapEntries.Add(new RenameMapEntry("Property", originalFullName, prop.FullName));
                }
            }
        }

        private static void RenameEvents(
            ModuleDefMD module,
            RenameEligibilityPlan plan,
            Dictionary<IFullName, string> originalFullNames,
            IdentifierGenerator generator,
            RenameSummary summary)
        {
            foreach (TypeDef type in module.GetTypes())
            {
                HashSet<string> used = new HashSet<string>(StringComparer.Ordinal);
                foreach (EventDef evt in type.Events)
                {
                    if (!plan.EligibleEvents.Contains(evt))
                    {
                        used.Add(evt.Name.String);
                    }
                }

                foreach (EventDef evt in type.Events)
                {
                    if (!plan.EligibleEvents.Contains(evt))
                    {
                        continue;
                    }

                    string originalFullName = GetOriginalFullName(originalFullNames, evt);
                    string newName = generator.NextUnique(cand => used.Add(cand));
                    evt.Name = newName;
                    summary.EventsRenamed++;
                    summary.MapEntries.Add(new RenameMapEntry("Event", originalFullName, evt.FullName));
                }
            }
        }

        private static void RenameTypeGenericParams(
            TypeDef type,
            RenamingOptions options,
            IdentifierGenerator generator)
        {
            if ((options.Targets & RenameTargets.GenericParameters) == 0 || type.GenericParameters.Count == 0)
            {
                return;
            }

            HashSet<string> used = new HashSet<string>(StringComparer.Ordinal);
            for (int i = 0; i < type.GenericParameters.Count; i++)
            {
                type.GenericParameters[i].Name = generator.NextUnique(cand => used.Add(cand));
            }
        }

        private static void RenameMethodParametersAndLocals(
            MethodDef method,
            RenamingOptions options,
            IdentifierGenerator generator)
        {
            if ((options.Targets & RenameTargets.Parameters) != 0)
            {
                HashSet<string> usedParamNames = new HashSet<string>(StringComparer.Ordinal);
                for (int i = 0; i < method.ParamDefs.Count; i++)
                {
                    ParamDef pd = method.ParamDefs[i];
                    if (pd.Sequence > 0)
                    {
                        pd.Name = generator.NextUnique(cand => usedParamNames.Add(cand));
                    }
                }

                if (method.HasBody && method.Body != null)
                {
                    for (int i = 0; i < method.Body.Variables.Count; i++)
                    {
                        method.Body.Variables[i].Name = null;
                    }
                }
            }

            if ((options.Targets & RenameTargets.GenericParameters) != 0 && method.GenericParameters.Count > 0)
            {
                HashSet<string> usedGp = new HashSet<string>(StringComparer.Ordinal);
                for (int i = 0; i < method.GenericParameters.Count; i++)
                {
                    method.GenericParameters[i].Name = generator.NextUnique(cand => usedGp.Add(cand));
                }
            }
        }

        private static List<KeyValuePair<MemberRef, IMemberDef>> CollectInModuleMemberRefs(ModuleDefMD module)
        {
            List<KeyValuePair<MemberRef, IMemberDef>> list = new List<KeyValuePair<MemberRef, IMemberDef>>();
            HashSet<MemberRef> seen = new HashSet<MemberRef>();

            void TryAdd(MemberRef mr)
            {
                if (mr == null || !seen.Add(mr))
                {
                    return;
                }

                if (mr.IsMethodRef)
                {
                    MethodDef md = mr.ResolveMethod();
                    if (md != null && md.Module == module)
                    {
                        list.Add(new KeyValuePair<MemberRef, IMemberDef>(mr, md));
                    }
                }
                else if (mr.IsFieldRef)
                {
                    FieldDef fd = mr.ResolveField();
                    if (fd != null && fd.Module == module)
                    {
                        list.Add(new KeyValuePair<MemberRef, IMemberDef>(mr, fd));
                    }
                }
            }

            foreach (MemberRef mr in module.GetMemberRefs())
            {
                TryAdd(mr);
            }

            foreach (TypeDef type in module.GetTypes())
            {
                foreach (MethodDef method in type.Methods)
                {
                    if (method.HasOverrides)
                    {
                        for (int i = 0; i < method.Overrides.Count; i++)
                        {
                            IMethodDefOrRef decl = method.Overrides[i].MethodDeclaration;
                            TryAdd(decl as MemberRef);
                            if (decl is MethodSpec msOverride)
                            {
                                TryAdd(msOverride.Method as MemberRef);
                            }
                        }
                    }

                    if (!method.HasBody || method.Body == null)
                    {
                        continue;
                    }

                    IList<Instruction> instructions = method.Body.Instructions;
                    for (int i = 0; i < instructions.Count; i++)
                    {
                        object op = instructions[i].Operand;
                        if (op is MemberRef mr)
                        {
                            TryAdd(mr);
                        }
                        else if (op is MethodSpec ms)
                        {
                            TryAdd(ms.Method as MemberRef);
                        }
                    }
                }
            }

            return list;
        }

        private static List<KeyValuePair<CANamedArgument, IMemberDef>> CollectInModuleAttributeArgs(ModuleDefMD module)
        {
            List<KeyValuePair<CANamedArgument, IMemberDef>> list = new List<KeyValuePair<CANamedArgument, IMemberDef>>();

            if (module.Assembly != null)
            {
                CollectFromAttributes(module, module.Assembly.CustomAttributes, list);
            }
            CollectFromAttributes(module, module.CustomAttributes, list);

            foreach (TypeDef type in module.GetTypes())
            {
                CollectFromAttributes(module, type.CustomAttributes, list);
                foreach (MethodDef m in type.Methods)
                {
                    CollectFromAttributes(module, m.CustomAttributes, list);
                    foreach (ParamDef p in m.ParamDefs) CollectFromAttributes(module, p.CustomAttributes, list);
                    foreach (GenericParam gp in m.GenericParameters) CollectFromAttributes(module, gp.CustomAttributes, list);
                }
                foreach (FieldDef f in type.Fields) CollectFromAttributes(module, f.CustomAttributes, list);
                foreach (PropertyDef p in type.Properties) CollectFromAttributes(module, p.CustomAttributes, list);
                foreach (EventDef e in type.Events) CollectFromAttributes(module, e.CustomAttributes, list);
                foreach (GenericParam gp in type.GenericParameters) CollectFromAttributes(module, gp.CustomAttributes, list);
            }

            return list;
        }

        private static void CollectFromAttributes(
            ModuleDefMD module,
            CustomAttributeCollection attributes,
            List<KeyValuePair<CANamedArgument, IMemberDef>> list)
        {
            for (int i = 0; i < attributes.Count; i++)
            {
                CustomAttribute ca = attributes[i];
                if (!ca.HasNamedArguments || ca.AttributeType == null)
                {
                    continue;
                }

                TypeDef attrType = ca.AttributeType.ResolveTypeDef();
                if (attrType == null || attrType.Module != module)
                {
                    continue;
                }

                for (int a = 0; a < ca.NamedArguments.Count; a++)
                {
                    CANamedArgument arg = ca.NamedArguments[a];
                    IMemberDef target = arg.IsProperty
                        ? (IMemberDef)FindPropertyInHierarchy(attrType, arg.Name.String)
                        : FindFieldInHierarchy(attrType, arg.Name.String);

                    if (target != null && target.DeclaringType != null && target.DeclaringType.Module == module)
                    {
                        list.Add(new KeyValuePair<CANamedArgument, IMemberDef>(arg, target));
                    }
                }
            }
        }

        private static PropertyDef FindPropertyInHierarchy(TypeDef type, string name)
        {
            TypeDef current = type;
            int guard = 0;
            while (current != null && guard++ < 32)
            {
                PropertyDef found = current.FindProperty(name);
                if (found != null) return found;
                current = current.BaseType != null ? current.BaseType.ResolveTypeDef() : null;
            }
            return null;
        }

        private static FieldDef FindFieldInHierarchy(TypeDef type, string name)
        {
            TypeDef current = type;
            int guard = 0;
            while (current != null && guard++ < 32)
            {
                FieldDef found = current.FindField(name);
                if (found != null) return found;
                current = current.BaseType != null ? current.BaseType.ResolveTypeDef() : null;
            }
            return null;
        }

        private static List<ResourceRenameBinding> CollectTypeBoundResources(
            ModuleDefMD module,
            RenameEligibilityPlan plan,
            ReflectionAnalysisResult reflection)
        {
            List<ResourceRenameBinding> bindings = new List<ResourceRenameBinding>();
            const string suffix = ".resources";

            for (int i = 0; i < module.Resources.Count; i++)
            {
                Resource res = module.Resources[i];
                string resName = res.Name.String;
                if (string.IsNullOrEmpty(resName) ||
                    !resName.EndsWith(suffix, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                string ext = resName.Substring(resName.Length - suffix.Length);
                string baseName = resName.Substring(0, resName.Length - suffix.Length);

                if (reflection != null && reflection.StringReferencedResourceBaseNames.Contains(baseName))
                {
                    continue;
                }

                TypeDef owner = FindResourceOwnerType(module, baseName, out string cultureSuffix);
                if (owner != null && plan.EligibleTypes.Contains(owner))
                {
                    bindings.Add(new ResourceRenameBinding(res, owner, resName, cultureSuffix + ext));
                }
            }

            return bindings;
        }

        private static TypeDef FindResourceOwnerType(
            ModuleDefMD module,
            string baseName,
            out string cultureSuffix)
        {
            cultureSuffix = string.Empty;
            if (string.IsNullOrEmpty(baseName))
            {
                return null;
            }

            TypeDef exact = module.Find(baseName.Replace('+', '/'), true);
            if (exact != null)
            {
                return exact;
            }

            int lastDot = baseName.LastIndexOf('.');
            if (lastDot > 0 && lastDot + 1 < baseName.Length)
            {
                string tail = baseName.Substring(lastDot + 1);
                if (IsLikelyCultureSegment(tail))
                {
                    string parentName = baseName.Substring(0, lastDot);
                    TypeDef localized = module.Find(parentName.Replace('+', '/'), true);
                    if (localized != null)
                    {
                        cultureSuffix = baseName.Substring(lastDot);
                        return localized;
                    }
                }
            }

            return null;
        }

        private static bool IsLikelyCultureSegment(string segment)
        {
            if (segment.Length < 2 || segment.Length > 15)
            {
                return false;
            }

            int dash = segment.IndexOf('-');
            string primary = dash > 0 ? segment.Substring(0, dash) : segment;
            if (primary.Length < 2 || primary.Length > 3)
            {
                return false;
            }

            for (int i = 0; i < segment.Length; i++)
            {
                char ch = segment[i];
                if (ch != '-' && !((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9')))
                {
                    return false;
                }
            }

            return true;
        }

        private static void SynchronizeRenamedResources(
            List<ResourceRenameBinding> bindings,
            RenameSummary summary)
        {
            for (int i = 0; i < bindings.Count; i++)
            {
                ResourceRenameBinding binding = bindings[i];
                string clrFullName = binding.OwnerType.FullName.Replace('/', '+');
                string newResName = clrFullName + binding.SuffixAndExtension;
                if (!string.Equals(binding.OriginalName, newResName, StringComparison.Ordinal))
                {
                    binding.Resource.Name = newResName;
                    summary.MapEntries.Add(new RenameMapEntry("Resource", binding.OriginalName, newResName));
                }
            }
        }

        private static string BuildTypeKey(string ns, string name)
        {
            return (ns ?? string.Empty) + "\0" + (name ?? string.Empty);
        }
    }
}
