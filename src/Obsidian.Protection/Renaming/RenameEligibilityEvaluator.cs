using System;
using System.Collections.Generic;
using dnlib.DotNet;
using Obsidian.Core.Configuration;

namespace Obsidian.Protection.Renaming
{
    internal sealed class RenameEligibilityEvaluator
    {
        public RenameEligibilityPlan Evaluate(
            ModuleDefMD module,
            RenamingOptions options,
            RelationshipGraph graph,
            ReflectionAnalysisResult reflection,
            ISet<TypeDef> excludedRuntimeTypes)
        {
            if (module == null) throw new ArgumentNullException(nameof(module));
            if (options == null) throw new ArgumentNullException(nameof(options));
            if (graph == null) throw new ArgumentNullException(nameof(graph));
            if (reflection == null) throw new ArgumentNullException(nameof(reflection));

            RenameEligibilityPlan plan = new RenameEligibilityPlan();
            bool conservative = options.Mode == RenameMode.Conservative;
            bool isExecutable = module.Kind == ModuleKind.Console || module.Kind == ModuleKind.Windows;
            bool preservePublicApi = conservative && (!isExecutable || reflection.HasInternalsVisibleTo);

            HashSet<TypeDef> exportedTypes = CollectExportedTypes(module);
            HashSet<TypeDef> pinnedTypes = new HashSet<TypeDef>(reflection.PinnedTypes);
            HashSet<MethodDef> pinnedMethods = new HashSet<MethodDef>(reflection.PinnedMethods);
            HashSet<FieldDef> pinnedFields = new HashSet<FieldDef>(reflection.PinnedFields);
            HashSet<PropertyDef> pinnedProperties = new HashSet<PropertyDef>(reflection.PinnedProperties);
            HashSet<EventDef> pinnedEvents = new HashSet<EventDef>(reflection.PinnedEvents);

            foreach (TypeDef type in module.GetTypes())
            {
                if (type == module.GlobalType || (excludedRuntimeTypes != null && excludedRuntimeTypes.Contains(type)))
                {
                    pinnedTypes.Add(type);
                    PinAllTypeMembers(type, pinnedMethods, pinnedFields, pinnedProperties, pinnedEvents);
                    RecordPin(plan.PinReasons, "Global or Obsidian runtime type");
                    continue;
                }

                if (exportedTypes.Contains(type))
                {
                    pinnedTypes.Add(type);
                    RecordPin(plan.PinReasons, "Exported type");
                }

                if (reflection.ReferencedTypeNames.Contains(type.FullName) ||
                    reflection.ReferencedTypeNames.Contains(type.Name.String))
                {
                    pinnedTypes.Add(type);
                    RecordPin(plan.PinReasons, "Referenced via reflection type lookup");
                }

                if (IsTypeExcluded(type, options))
                {
                    pinnedTypes.Add(type);
                    RecordPin(plan.PinReasons, "Excluded by keep rule");
                }
                else if (preservePublicApi && IsTypeExternallyVisible(type, reflection.HasInternalsVisibleTo))
                {
                    pinnedTypes.Add(type);
                    RecordPin(plan.PinReasons, "Public or friend-visible API");
                }

                bool isDelegate = IsDelegateType(type);
                bool isAttribute = IsAttributeType(type);
                bool isExternalType = pinnedTypes.Contains(type);

                foreach (MethodDef method in type.Methods)
                {
                    if (method.IsConstructor || method.IsStaticConstructor)
                    {
                        pinnedMethods.Add(method);
                        continue;
                    }

                    if (isDelegate && IsDelegateRuntimeMethod(method.Name.String))
                    {
                        pinnedMethods.Add(method);
                        RecordPin(plan.PinReasons, "Delegate runtime method");
                        continue;
                    }

                    if (method.IsPinvokeImpl || method.HasImplMap)
                    {
                        pinnedMethods.Add(method);
                        RecordPin(plan.PinReasons, "P/Invoke method");
                        continue;
                    }

                    if (graph.IsClusterExternallyPinned(method))
                    {
                        pinnedMethods.Add(method);
                        RecordPin(plan.PinReasons, "Overrides or implements external contract");
                        continue;
                    }

                    if (reflection.ReferencedMemberNames.Contains(method.Name.String))
                    {
                        pinnedMethods.Add(method);
                        RecordPin(plan.PinReasons, "Referenced by reflection string literal");
                        continue;
                    }

                    if (IsMemberExcluded(method.FullName, method.Name.String, options.ExcludedMethods, options.ExcludedPatterns))
                    {
                        pinnedMethods.Add(method);
                        RecordPin(plan.PinReasons, "Excluded by keep rule");
                        continue;
                    }

                    if (preservePublicApi && isExternalType && IsMemberExternallyVisible(method, reflection.HasInternalsVisibleTo))
                    {
                        pinnedMethods.Add(method);
                        RecordPin(plan.PinReasons, "Public or friend-visible API");
                    }
                }

                foreach (FieldDef field in type.Fields)
                {
                    if (field.IsRuntimeSpecialName && field.IsSpecialName && field.Name.String == "value__")
                    {
                        pinnedFields.Add(field);
                        continue;
                    }

                    if (conservative && type.IsEnum && field.IsLiteral)
                    {
                        pinnedFields.Add(field);
                        RecordPin(plan.PinReasons, "Enum literal field");
                        continue;
                    }

                    if (conservative && reflection.PinnedFieldsOwnerTypes.Contains(type) && !field.IsNotSerialized)
                    {
                        pinnedFields.Add(field);
                        RecordPin(plan.PinReasons, "Serialization or layout-sensitive field");
                        continue;
                    }

                    if (preservePublicApi && isAttribute && !field.IsPrivate)
                    {
                        pinnedFields.Add(field);
                        continue;
                    }

                    if (reflection.ReferencedMemberNames.Contains(field.Name.String))
                    {
                        pinnedFields.Add(field);
                        RecordPin(plan.PinReasons, "Referenced by reflection string literal");
                        continue;
                    }

                    if (IsMemberExcluded(field.FullName, field.Name.String, options.ExcludedFields, options.ExcludedPatterns))
                    {
                        pinnedFields.Add(field);
                        RecordPin(plan.PinReasons, "Excluded by keep rule");
                        continue;
                    }

                    if (preservePublicApi && isExternalType && IsFieldExternallyVisible(field, reflection.HasInternalsVisibleTo))
                    {
                        pinnedFields.Add(field);
                        RecordPin(plan.PinReasons, "Public or friend-visible API");
                    }
                }

                foreach (PropertyDef prop in type.Properties)
                {
                    if (preservePublicApi && isAttribute)
                    {
                        pinnedProperties.Add(prop);
                        continue;
                    }

                    if (reflection.ReferencedMemberNames.Contains(prop.Name.String))
                    {
                        pinnedProperties.Add(prop);
                        RecordPin(plan.PinReasons, "Referenced by reflection string literal");
                        continue;
                    }

                    if (IsMemberExcluded(prop.FullName, prop.Name.String, options.ExcludedProperties, options.ExcludedPatterns))
                    {
                        pinnedProperties.Add(prop);
                        RecordPin(plan.PinReasons, "Excluded by keep rule");
                        continue;
                    }

                    if (preservePublicApi && isExternalType && IsPropertyExternallyVisible(prop, reflection.HasInternalsVisibleTo))
                    {
                        pinnedProperties.Add(prop);
                        RecordPin(plan.PinReasons, "Public or friend-visible API");
                    }
                }

                foreach (EventDef evt in type.Events)
                {
                    if (reflection.ReferencedMemberNames.Contains(evt.Name.String))
                    {
                        pinnedEvents.Add(evt);
                        RecordPin(plan.PinReasons, "Referenced by reflection string literal");
                        continue;
                    }

                    if (IsMemberExcluded(evt.FullName, evt.Name.String, options.ExcludedEvents, options.ExcludedPatterns))
                    {
                        pinnedEvents.Add(evt);
                        RecordPin(plan.PinReasons, "Excluded by keep rule");
                        continue;
                    }

                    if (preservePublicApi && isExternalType && IsEventExternallyVisible(evt, reflection.HasInternalsVisibleTo))
                    {
                        pinnedEvents.Add(evt);
                        RecordPin(plan.PinReasons, "Public or friend-visible API");
                    }
                }
            }

            PropagateClustersAndAccessors(module, graph, pinnedMethods, pinnedProperties, pinnedEvents);

            foreach (TypeDef type in module.GetTypes())
            {
                if (!type.IsNested && !string.IsNullOrEmpty(type.Namespace.String))
                {
                    string ns = type.Namespace.String;
                    if ((options.Targets & RenameTargets.Namespaces) != 0 &&
                        !pinnedTypes.Contains(type) &&
                        !reflection.PinnedNamespaces.Contains(ns) &&
                        !IsNamespaceExcluded(ns, options))
                    {
                        plan.EligibleNamespaces.Add(ns);
                    }
                }

                if ((options.Targets & RenameTargets.Types) != 0 && !pinnedTypes.Contains(type))
                {
                    plan.EligibleTypes.Add(type);
                }

                if ((options.Targets & RenameTargets.Methods) != 0)
                {
                    foreach (MethodDef method in type.Methods)
                    {
                        if (!pinnedMethods.Contains(method))
                        {
                            plan.EligibleMethods.Add(method);
                        }
                    }
                }

                if ((options.Targets & RenameTargets.Fields) != 0)
                {
                    foreach (FieldDef field in type.Fields)
                    {
                        if (!pinnedFields.Contains(field))
                        {
                            plan.EligibleFields.Add(field);
                        }
                    }
                }

                if ((options.Targets & RenameTargets.Properties) != 0)
                {
                    foreach (PropertyDef prop in type.Properties)
                    {
                        if (!pinnedProperties.Contains(prop))
                        {
                            plan.EligibleProperties.Add(prop);
                        }
                    }
                }

                if ((options.Targets & RenameTargets.Events) != 0)
                {
                    foreach (EventDef evt in type.Events)
                    {
                        if (!pinnedEvents.Contains(evt))
                        {
                            plan.EligibleEvents.Add(evt);
                        }
                    }
                }
            }

            return plan;
        }

        private static void PropagateClustersAndAccessors(
            ModuleDefMD module,
            RelationshipGraph graph,
            HashSet<MethodDef> pinnedMethods,
            HashSet<PropertyDef> pinnedProperties,
            HashSet<EventDef> pinnedEvents)
        {
            bool changed;
            do
            {
                changed = false;

                List<MethodDef> snapshot = new List<MethodDef>(pinnedMethods);
                for (int i = 0; i < snapshot.Count; i++)
                {
                    IReadOnlyList<MethodDef> cluster = graph.GetClusterMembers(snapshot[i]);
                    for (int j = 0; j < cluster.Count; j++)
                    {
                        if (pinnedMethods.Add(cluster[j]))
                        {
                            changed = true;
                        }
                    }
                }

                foreach (TypeDef type in module.GetTypes())
                {
                    foreach (PropertyDef prop in type.Properties)
                    {
                        bool anyAccessorPinned = IsAnyPinned(prop.GetMethods, pinnedMethods) ||
                                                 IsAnyPinned(prop.SetMethods, pinnedMethods) ||
                                                 IsAnyPinned(prop.OtherMethods, pinnedMethods);

                        if (pinnedProperties.Contains(prop) || anyAccessorPinned)
                        {
                            if (pinnedProperties.Add(prop)) changed = true;
                            if (PinAll(prop.GetMethods, pinnedMethods)) changed = true;
                            if (PinAll(prop.SetMethods, pinnedMethods)) changed = true;
                            if (PinAll(prop.OtherMethods, pinnedMethods)) changed = true;
                        }
                    }

                    foreach (EventDef evt in type.Events)
                    {
                        bool anyAccessorPinned =
                            (evt.AddMethod != null && pinnedMethods.Contains(evt.AddMethod)) ||
                            (evt.RemoveMethod != null && pinnedMethods.Contains(evt.RemoveMethod)) ||
                            (evt.InvokeMethod != null && pinnedMethods.Contains(evt.InvokeMethod)) ||
                            IsAnyPinned(evt.OtherMethods, pinnedMethods);

                        if (pinnedEvents.Contains(evt) || anyAccessorPinned)
                        {
                            if (pinnedEvents.Add(evt)) changed = true;
                            if (evt.AddMethod != null && pinnedMethods.Add(evt.AddMethod)) changed = true;
                            if (evt.RemoveMethod != null && pinnedMethods.Add(evt.RemoveMethod)) changed = true;
                            if (evt.InvokeMethod != null && pinnedMethods.Add(evt.InvokeMethod)) changed = true;
                            if (PinAll(evt.OtherMethods, pinnedMethods)) changed = true;
                        }
                    }
                }
            }
            while (changed);
        }

        private static bool IsAnyPinned(IList<MethodDef> methods, HashSet<MethodDef> pinned)
        {
            for (int i = 0; i < methods.Count; i++)
            {
                if (pinned.Contains(methods[i]))
                {
                    return true;
                }
            }
            return false;
        }

        private static bool PinAll(IList<MethodDef> methods, HashSet<MethodDef> pinned)
        {
            bool added = false;
            for (int i = 0; i < methods.Count; i++)
            {
                if (pinned.Add(methods[i]))
                {
                    added = true;
                }
            }
            return added;
        }

        private static HashSet<TypeDef> CollectExportedTypes(ModuleDefMD module)
        {
            HashSet<TypeDef> set = new HashSet<TypeDef>();
            for (int i = 0; i < module.ExportedTypes.Count; i++)
            {
                TypeDef resolved = module.ExportedTypes[i].Resolve();
                if (resolved != null && resolved.Module == module)
                {
                    set.Add(resolved);
                }
            }
            return set;
        }

        private static void PinAllTypeMembers(
            TypeDef type,
            HashSet<MethodDef> pinnedMethods,
            HashSet<FieldDef> pinnedFields,
            HashSet<PropertyDef> pinnedProperties,
            HashSet<EventDef> pinnedEvents)
        {
            for (int i = 0; i < type.Methods.Count; i++) pinnedMethods.Add(type.Methods[i]);
            for (int i = 0; i < type.Fields.Count; i++) pinnedFields.Add(type.Fields[i]);
            for (int i = 0; i < type.Properties.Count; i++) pinnedProperties.Add(type.Properties[i]);
            for (int i = 0; i < type.Events.Count; i++) pinnedEvents.Add(type.Events[i]);
        }

        private static bool IsTypeExternallyVisible(TypeDef type, bool internalsVisible)
        {
            TypeDef current = type;
            while (current != null)
            {
                if (current.DeclaringType != null)
                {
                    bool visible = current.IsNestedPublic ||
                                   current.IsNestedFamily ||
                                   current.IsNestedFamilyOrAssembly ||
                                   (internalsVisible && (current.IsNestedAssembly || current.IsNestedFamilyAndAssembly));
                    if (!visible)
                    {
                        return false;
                    }
                }
                else
                {
                    bool visible = current.IsPublic || (internalsVisible && current.IsNotPublic);
                    if (!visible)
                    {
                        return false;
                    }
                }

                current = current.DeclaringType;
            }

            return true;
        }

        private static bool IsMemberExternallyVisible(MethodDef method, bool internalsVisible)
        {
            return method.IsPublic ||
                   method.IsFamily ||
                   method.IsFamilyOrAssembly ||
                   (internalsVisible && (method.IsAssembly || method.IsFamilyAndAssembly));
        }

        private static bool IsFieldExternallyVisible(FieldDef field, bool internalsVisible)
        {
            return field.IsPublic ||
                   field.IsFamily ||
                   field.IsFamilyOrAssembly ||
                   (internalsVisible && (field.IsAssembly || field.IsFamilyAndAssembly));
        }

        private static bool IsPropertyExternallyVisible(PropertyDef prop, bool internalsVisible)
        {
            return HasExternallyVisibleAccessor(prop.GetMethods, internalsVisible) ||
                   HasExternallyVisibleAccessor(prop.SetMethods, internalsVisible) ||
                   HasExternallyVisibleAccessor(prop.OtherMethods, internalsVisible);
        }

        private static bool IsEventExternallyVisible(EventDef evt, bool internalsVisible)
        {
            return (evt.AddMethod != null && IsMemberExternallyVisible(evt.AddMethod, internalsVisible)) ||
                   (evt.RemoveMethod != null && IsMemberExternallyVisible(evt.RemoveMethod, internalsVisible)) ||
                   (evt.InvokeMethod != null && IsMemberExternallyVisible(evt.InvokeMethod, internalsVisible));
        }

        private static bool HasExternallyVisibleAccessor(IList<MethodDef> accessors, bool internalsVisible)
        {
            for (int i = 0; i < accessors.Count; i++)
            {
                if (IsMemberExternallyVisible(accessors[i], internalsVisible))
                {
                    return true;
                }
            }
            return false;
        }

        private static bool IsDelegateType(TypeDef type)
        {
            TypeDef current = type.BaseType != null ? type.BaseType.ResolveTypeDef() : null;
            int guard = 0;
            while (current != null && guard++ < 16)
            {
                if (current.FullName == "System.MulticastDelegate" || current.FullName == "System.Delegate")
                {
                    return true;
                }
                current = current.BaseType != null ? current.BaseType.ResolveTypeDef() : null;
            }
            return false;
        }

        private static bool IsAttributeType(TypeDef type)
        {
            TypeDef current = type.BaseType != null ? type.BaseType.ResolveTypeDef() : null;
            int guard = 0;
            while (current != null && guard++ < 16)
            {
                if (current.FullName == "System.Attribute")
                {
                    return true;
                }
                current = current.BaseType != null ? current.BaseType.ResolveTypeDef() : null;
            }
            return false;
        }

        private static bool IsDelegateRuntimeMethod(string name)
        {
            return name == "Invoke" || name == "BeginInvoke" || name == "EndInvoke";
        }

        private static bool IsNamespaceExcluded(string ns, RenamingOptions options)
        {
            if (options.ExcludedNamespaces.Contains(ns))
            {
                return true;
            }
            return MatchesAnyWildcard(ns, options.ExcludedPatterns);
        }

        private static bool IsTypeExcluded(TypeDef type, RenamingOptions options)
        {
            if (options.ExcludedTypes.Contains(type.FullName) || options.ExcludedTypes.Contains(type.Name.String))
            {
                return true;
            }
            if (!type.IsNested && !string.IsNullOrEmpty(type.Namespace.String) &&
                options.ExcludedNamespaces.Contains(type.Namespace.String))
            {
                return true;
            }
            return MatchesAnyWildcard(type.FullName, options.ExcludedPatterns) ||
                   MatchesAnyWildcard(type.Name.String, options.ExcludedPatterns);
        }

        private static bool IsMemberExcluded(
            string fullName,
            string shortName,
            ISet<string> exactSet,
            IList<string> patterns)
        {
            if (exactSet.Contains(fullName) || exactSet.Contains(shortName))
            {
                return true;
            }
            return MatchesAnyWildcard(fullName, patterns) || MatchesAnyWildcard(shortName, patterns);
        }

        private static bool MatchesAnyWildcard(string text, IList<string> patterns)
        {
            if (string.IsNullOrEmpty(text) || patterns == null || patterns.Count == 0)
            {
                return false;
            }

            for (int i = 0; i < patterns.Count; i++)
            {
                if (WildcardMatch(text, patterns[i]))
                {
                    return true;
                }
            }
            return false;
        }

        private static bool WildcardMatch(string text, string pattern)
        {
            if (string.IsNullOrEmpty(pattern))
            {
                return false;
            }

            int t = 0;
            int p = 0;
            int starIdx = -1;
            int matchIdx = 0;

            while (t < text.Length)
            {
                if (p < pattern.Length && (pattern[p] == '?' || char.ToUpperInvariant(pattern[p]) == char.ToUpperInvariant(text[t])))
                {
                    t++;
                    p++;
                }
                else if (p < pattern.Length && pattern[p] == '*')
                {
                    starIdx = p;
                    matchIdx = t;
                    p++;
                }
                else if (starIdx != -1)
                {
                    p = starIdx + 1;
                    matchIdx++;
                    t = matchIdx;
                }
                else
                {
                    return false;
                }
            }

            while (p < pattern.Length && pattern[p] == '*')
            {
                p++;
            }

            return p == pattern.Length;
        }

        private static void RecordPin(Dictionary<string, int> reasons, string reason)
        {
            reasons.TryGetValue(reason, out int count);
            reasons[reason] = count + 1;
        }
    }
}
