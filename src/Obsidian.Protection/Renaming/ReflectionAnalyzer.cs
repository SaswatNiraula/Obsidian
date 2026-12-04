using System;
using System.Collections.Generic;
using dnlib.DotNet;
using dnlib.DotNet.Emit;

namespace Obsidian.Protection.Renaming
{
    internal sealed class ReflectionAnalyzer
    {
        private static readonly HashSet<string> SerializationTypeAttributes = new HashSet<string>(StringComparer.Ordinal)
        {
            "System.Runtime.Serialization.DataContractAttribute",
            "System.Xml.Serialization.XmlRootAttribute",
            "System.Xml.Serialization.XmlTypeAttribute",
            "Newtonsoft.Json.JsonObjectAttribute",
            "System.ComponentModel.DataAnnotations.Schema.TableAttribute"
        };

        private static readonly HashSet<string> SerializationMemberAttributes = new HashSet<string>(StringComparer.Ordinal)
        {
            "System.Runtime.Serialization.DataMemberAttribute",
            "System.Runtime.Serialization.EnumMemberAttribute",
            "System.Xml.Serialization.XmlElementAttribute",
            "System.Xml.Serialization.XmlAttributeAttribute",
            "System.Xml.Serialization.XmlArrayAttribute",
            "System.Xml.Serialization.XmlArrayItemAttribute",
            "System.Xml.Serialization.XmlTextAttribute",
            "Newtonsoft.Json.JsonPropertyAttribute",
            "System.Text.Json.Serialization.JsonPropertyNameAttribute",
            "System.Configuration.UserScopedSettingAttribute",
            "System.Configuration.ApplicationScopedSettingAttribute"
        };

        private static readonly HashSet<string> SerializerTypeNames = new HashSet<string>(StringComparer.Ordinal)
        {
            "System.Xml.Serialization.XmlSerializer",
            "System.Runtime.Serialization.DataContractSerializer",
            "System.Runtime.Serialization.Json.DataContractJsonSerializer",
            "System.Web.Script.Serialization.JavaScriptSerializer",
            "System.Runtime.Serialization.Formatters.Binary.BinaryFormatter",
            "Newtonsoft.Json.JsonConvert",
            "Newtonsoft.Json.JsonSerializer",
            "System.Text.Json.JsonSerializer"
        };

        public ReflectionAnalysisResult Analyze(ModuleDefMD module, ISet<TypeDef> excludedRuntimeTypes)
        {
            if (module == null) throw new ArgumentNullException(nameof(module));

            ReflectionAnalysisResult result = new ReflectionAnalysisResult();

            AnalyzeAssemblyAttributes(module, result);
            AnalyzeTypeAndMemberAttributes(module, excludedRuntimeTypes, result);
            AnalyzeMethodBodies(module, excludedRuntimeTypes, result);

            return result;
        }

        private static void AnalyzeAssemblyAttributes(ModuleDefMD module, ReflectionAnalysisResult result)
        {
            if (module.Assembly == null)
            {
                return;
            }

            for (int i = 0; i < module.Assembly.CustomAttributes.Count; i++)
            {
                CustomAttribute attr = module.Assembly.CustomAttributes[i];
                string fullName = attr.AttributeType.FullName;

                if (fullName == "System.Runtime.CompilerServices.InternalsVisibleToAttribute")
                {
                    result.HasInternalsVisibleTo = true;
                    result.Warnings.Add(
                        "Assembly declares [InternalsVisibleTo]; conservative renaming will preserve internal APIs.");
                }
            }
        }

        private static void AnalyzeTypeAndMemberAttributes(
            ModuleDefMD module,
            ISet<TypeDef> excludedRuntimeTypes,
            ReflectionAnalysisResult result)
        {
            foreach (TypeDef type in module.GetTypes())
            {
                if (excludedRuntimeTypes != null && excludedRuntimeTypes.Contains(type))
                {
                    continue;
                }

                if (HasObfuscationExclusion(type.CustomAttributes, out bool applyToMembers))
                {
                    result.PinnedTypes.Add(type);
                    if (applyToMembers)
                    {
                        result.PinnedFieldsOwnerTypes.Add(type);
                        PinAllMembers(type, result);
                        continue;
                    }
                }

                if (type.IsImport || HasComInteropAttribute(type.CustomAttributes))
                {
                    result.PinnedTypes.Add(type);
                    result.PinnedFieldsOwnerTypes.Add(type);
                    PinAllMembers(type, result);
                    continue;
                }

                if (type.IsSerializable)
                {
                    result.PinnedFieldsOwnerTypes.Add(type);
                }

                if (HasAnyAttribute(type.CustomAttributes, SerializationTypeAttributes))
                {
                    PinTypeAndContractMembers(type, result);
                }

                foreach (FieldDef field in type.Fields)
                {
                    if (HasAnyAttribute(field.CustomAttributes, SerializationMemberAttributes) ||
                        HasObfuscationExclusion(field.CustomAttributes, out _))
                    {
                        result.PinnedFields.Add(field);
                    }
                }

                foreach (PropertyDef prop in type.Properties)
                {
                    if (HasAnyAttribute(prop.CustomAttributes, SerializationMemberAttributes) ||
                        HasObfuscationExclusion(prop.CustomAttributes, out _))
                    {
                        result.PinnedProperties.Add(prop);
                    }
                }

                foreach (EventDef evt in type.Events)
                {
                    if (HasAnyAttribute(evt.CustomAttributes, SerializationMemberAttributes) ||
                        HasObfuscationExclusion(evt.CustomAttributes, out _))
                    {
                        result.PinnedEvents.Add(evt);
                    }
                }

                foreach (MethodDef method in type.Methods)
                {
                    if (HasAnyAttribute(method.CustomAttributes, SerializationMemberAttributes) ||
                        HasObfuscationExclusion(method.CustomAttributes, out _))
                    {
                        result.PinnedMethods.Add(method);
                    }
                }
            }
        }

        private static void AnalyzeMethodBodies(
            ModuleDefMD module,
            ISet<TypeDef> excludedRuntimeTypes,
            ReflectionAnalysisResult result)
        {
            HashSet<MethodDef> warnedDynamicCallers = new HashSet<MethodDef>();

            foreach (TypeDef type in module.GetTypes())
            {
                if (excludedRuntimeTypes != null && excludedRuntimeTypes.Contains(type))
                {
                    continue;
                }

                foreach (MethodDef method in type.Methods)
                {
                    if (!method.HasBody || method.Body == null)
                    {
                        continue;
                    }

                    IList<Instruction> instructions = method.Body.Instructions;
                    for (int i = 0; i < instructions.Count; i++)
                    {
                        Instruction instr = instructions[i];
                        if ((instr.OpCode != OpCodes.Call &&
                             instr.OpCode != OpCodes.Callvirt &&
                             instr.OpCode != OpCodes.Newobj) ||
                            !(instr.Operand is IMethod target))
                        {
                            continue;
                        }

                        string declName = target.DeclaringType != null ? target.DeclaringType.FullName : string.Empty;
                        string methodName = target.Name.String;

                        if (IsStringResourceLookupCall(declName, methodName, target, out bool isManifestStreamName))
                        {
                            if (TryFindRecentLdstr(instructions, i, out string resLiteral))
                            {
                                string baseName = isManifestStreamName
                                    ? StripResourcesSuffix(resLiteral)
                                    : resLiteral.Trim();
                                if (!string.IsNullOrEmpty(baseName))
                                {
                                    result.StringReferencedResourceBaseNames.Add(baseName);
                                }
                            }
                            else
                            {
                                PinNearbyLdtokenNamespace(module, instructions, i, result);
                            }
                        }
                        else if (IsTypeScopedResourceStreamCall(declName, methodName, target))
                        {
                            PinNearbyLdtokenNamespace(module, instructions, i, result);
                        }
                        else if (IsTypeLookupCall(declName, methodName, target))
                        {
                            if (TryFindRecentLdstr(instructions, i, out string typeNameLiteral))
                            {
                                string normalized = StripAssemblyQualification(typeNameLiteral);
                                result.ReferencedTypeNames.Add(normalized);
                            }
                            else if (warnedDynamicCallers.Add(method))
                            {
                                result.Warnings.Add(
                                    "Dynamic type lookup detected in " + method.FullName + "; verify runtime reflection exclusions.");
                            }
                        }
                        else if (IsMemberReflectionCall(declName, methodName))
                        {
                            TypeDef targetType = FindNearbyLdtokenType(module, instructions, i);
                            if (TryFindRecentLdstr(instructions, i, out string memberLiteral))
                            {
                                if (targetType != null)
                                {
                                    PinMembersByNameOnHierarchy(module, targetType, memberLiteral, result);
                                }
                                else
                                {
                                    result.ReferencedMemberNames.Add(memberLiteral);
                                }
                            }
                            else
                            {
                                if (warnedDynamicCallers.Add(method))
                                {
                                    result.Warnings.Add(
                                        "Dynamic member reflection detected in " + method.FullName + "; verify reflection exclusions.");
                                }

                                if (targetType != null)
                                {
                                    PinTypeAndContractMembers(targetType, result);
                                }
                            }
                        }
                        else if (SerializerTypeNames.Contains(declName))
                        {
                            PinSerializationTargets(module, target, instructions, i, result);
                        }
                        else if (declName == "System.Linq.Expressions.Expression" ||
                                 declName == "Microsoft.CSharp.RuntimeBinder.Binder")
                        {
                            if (TryFindRecentLdstr(instructions, i, out string exprMember))
                            {
                                result.ReferencedMemberNames.Add(exprMember);
                            }
                        }
                    }
                }
            }
        }

        private static void PinSerializationTargets(
            ModuleDefMD module,
            IMethod target,
            IList<Instruction> instructions,
            int callIndex,
            ReflectionAnalysisResult result)
        {
            if (target is MethodSpec ms && ms.GenericInstMethodSig != null)
            {
                for (int g = 0; g < ms.GenericInstMethodSig.GenericArguments.Count; g++)
                {
                    PinTypeSigRecursive(module, ms.GenericInstMethodSig.GenericArguments[g], result, new HashSet<TypeDef>());
                }
            }

            int start = Math.Max(0, callIndex - 6);
            for (int i = callIndex - 1; i >= start; i--)
            {
                if (instructions[i].OpCode == OpCodes.Ldtoken && instructions[i].Operand is ITypeDefOrRef tdor)
                {
                    PinTypeSigRecursive(module, tdor.ToTypeSig(), result, new HashSet<TypeDef>());
                }
            }
        }

        private static TypeDef FindNearbyLdtokenType(
            ModuleDefMD module,
            IList<Instruction> instructions,
            int callIndex)
        {
            int start = Math.Max(0, callIndex - 6);
            for (int i = callIndex - 1; i >= start; i--)
            {
                if (instructions[i].OpCode == OpCodes.Ldtoken && instructions[i].Operand is ITypeDefOrRef tdor)
                {
                    TypeDef def = tdor.ResolveTypeDef();
                    if (def != null && def.Module == module)
                    {
                        return def;
                    }
                }
            }
            return null;
        }

        private static void PinNearbyLdtokenNamespace(
            ModuleDefMD module,
            IList<Instruction> instructions,
            int callIndex,
            ReflectionAnalysisResult result)
        {
            TypeDef def = FindNearbyLdtokenType(module, instructions, callIndex);
            if (def != null && !def.IsNested && !string.IsNullOrEmpty(def.Namespace.String))
            {
                result.PinnedNamespaces.Add(def.Namespace.String);
            }
        }

        private static void PinMembersByNameOnHierarchy(
            ModuleDefMD module,
            TypeDef type,
            string memberName,
            ReflectionAnalysisResult result)
        {
            TypeDef current = type;
            int guard = 0;
            while (current != null && guard++ < 16)
            {
                if (current.Module == module)
                {
                    for (int i = 0; i < current.Methods.Count; i++)
                    {
                        if (string.Equals(current.Methods[i].Name.String, memberName, StringComparison.Ordinal))
                        {
                            result.PinnedMethods.Add(current.Methods[i]);
                        }
                    }

                    for (int i = 0; i < current.Fields.Count; i++)
                    {
                        if (string.Equals(current.Fields[i].Name.String, memberName, StringComparison.Ordinal))
                        {
                            result.PinnedFields.Add(current.Fields[i]);
                        }
                    }

                    for (int i = 0; i < current.Properties.Count; i++)
                    {
                        if (string.Equals(current.Properties[i].Name.String, memberName, StringComparison.Ordinal))
                        {
                            result.PinnedProperties.Add(current.Properties[i]);
                        }
                    }

                    for (int i = 0; i < current.Events.Count; i++)
                    {
                        if (string.Equals(current.Events[i].Name.String, memberName, StringComparison.Ordinal))
                        {
                            result.PinnedEvents.Add(current.Events[i]);
                        }
                    }
                }

                current = current.BaseType != null ? current.BaseType.ResolveTypeDef() : null;
            }
        }

        private static void PinTypeSigRecursive(
            ModuleDefMD module,
            TypeSig sig,
            ReflectionAnalysisResult result,
            HashSet<TypeDef> visited)
        {
            while (sig != null)
            {
                if (sig is GenericInstSig gis)
                {
                    PinTypeSigRecursive(module, gis.GenericType, result, visited);
                    for (int i = 0; i < gis.GenericArguments.Count; i++)
                    {
                        PinTypeSigRecursive(module, gis.GenericArguments[i], result, visited);
                    }
                    return;
                }

                if (sig is TypeDefOrRefSig tdor)
                {
                    TypeDef def = tdor.TypeDefOrRef.ResolveTypeDef();
                    if (def != null && def.Module == module && visited.Add(def))
                    {
                        PinTypeAndContractMembers(def, result);

                        for (int p = 0; p < def.Properties.Count; p++)
                        {
                            PropertyDef prop = def.Properties[p];
                            if (prop.PropertySig != null && prop.PropertySig.RetType != null)
                            {
                                PinTypeSigRecursive(module, prop.PropertySig.RetType, result, visited);
                            }
                        }

                        for (int f = 0; f < def.Fields.Count; f++)
                        {
                            FieldDef field = def.Fields[f];
                            if (field.FieldSig != null)
                            {
                                PinTypeSigRecursive(module, field.FieldSig.Type, result, visited);
                            }
                        }
                    }
                    return;
                }

                if (sig is NonLeafSig nonLeaf)
                {
                    sig = nonLeaf.Next;
                    continue;
                }

                return;
            }
        }

        private static void PinTypeAndContractMembers(TypeDef type, ReflectionAnalysisResult result)
        {
            result.PinnedTypes.Add(type);
            result.PinnedFieldsOwnerTypes.Add(type);
            for (int i = 0; i < type.Properties.Count; i++)
            {
                result.PinnedProperties.Add(type.Properties[i]);
            }
            for (int i = 0; i < type.Fields.Count; i++)
            {
                if (!type.Fields[i].IsPrivate)
                {
                    result.PinnedFields.Add(type.Fields[i]);
                }
            }
        }

        private static void PinAllMembers(TypeDef type, ReflectionAnalysisResult result)
        {
            for (int i = 0; i < type.Methods.Count; i++) result.PinnedMethods.Add(type.Methods[i]);
            for (int i = 0; i < type.Fields.Count; i++) result.PinnedFields.Add(type.Fields[i]);
            for (int i = 0; i < type.Properties.Count; i++) result.PinnedProperties.Add(type.Properties[i]);
            for (int i = 0; i < type.Events.Count; i++) result.PinnedEvents.Add(type.Events[i]);
        }

        private static bool IsStringResourceLookupCall(
            string declName,
            string methodName,
            IMethod target,
            out bool isManifestStreamName)
        {
            isManifestStreamName = false;
            if (target.MethodSig == null || target.MethodSig.Params.Count == 0 ||
                target.MethodSig.Params[0].FullName != "System.String")
            {
                return false;
            }

            if (declName == "System.Resources.ResourceManager" && methodName == ".ctor")
            {
                return true;
            }

            if (declName == "System.Reflection.Assembly" &&
                (methodName == "GetManifestResourceStream" || methodName == "GetManifestResourceInfo"))
            {
                isManifestStreamName = true;
                return true;
            }

            return false;
        }

        private static bool IsTypeScopedResourceStreamCall(string declName, string methodName, IMethod target)
        {
            return declName == "System.Reflection.Assembly" &&
                   methodName == "GetManifestResourceStream" &&
                   target.MethodSig != null &&
                   target.MethodSig.Params.Count >= 1 &&
                   target.MethodSig.Params[0].FullName == "System.Type";
        }

        private static string StripResourcesSuffix(string name)
        {
            string trimmed = name != null ? name.Trim() : string.Empty;
            if (trimmed.EndsWith(".resources", StringComparison.OrdinalIgnoreCase))
            {
                return trimmed.Substring(0, trimmed.Length - ".resources".Length);
            }
            return trimmed;
        }

        private static bool IsTypeLookupCall(string declName, string methodName, IMethod target)
        {
            if (declName == "System.Activator" && methodName == "CreateInstance")
            {
                return target.MethodSig != null &&
                       target.MethodSig.Params.Count >= 2 &&
                       target.MethodSig.Params[0].FullName == "System.String";
            }

            return (declName == "System.Type" && methodName == "GetType") ||
                   ((declName == "System.Reflection.Assembly" || declName == "System.Reflection.Module") &&
                    (methodName == "GetType" || methodName == "GetTypes"));
        }

        private static bool IsMemberReflectionCall(string declName, string methodName)
        {
            if (declName == "System.Delegate" && methodName == "CreateDelegate")
            {
                return true;
            }

            if (declName != "System.Type")
            {
                return false;
            }

            return methodName == "GetMethod" ||
                   methodName == "GetMethods" ||
                   methodName == "GetField" ||
                   methodName == "GetFields" ||
                   methodName == "GetProperty" ||
                   methodName == "GetProperties" ||
                   methodName == "GetEvent" ||
                   methodName == "GetEvents" ||
                   methodName == "GetMember" ||
                   methodName == "GetMembers" ||
                   methodName == "InvokeMember";
        }

        private static bool TryFindRecentLdstr(IList<Instruction> instructions, int callIndex, out string literal)
        {
            int start = Math.Max(0, callIndex - 5);
            for (int i = callIndex - 1; i >= start; i--)
            {
                if (instructions[i].OpCode == OpCodes.Ldstr && instructions[i].Operand is string str)
                {
                    literal = str;
                    return true;
                }
            }

            literal = null;
            return false;
        }

        private static string StripAssemblyQualification(string typeName)
        {
            int comma = typeName.IndexOf(',');
            return comma > 0 ? typeName.Substring(0, comma).Trim() : typeName.Trim();
        }

        private static bool HasComInteropAttribute(CustomAttributeCollection attributes)
        {
            for (int i = 0; i < attributes.Count; i++)
            {
                CustomAttribute attr = attributes[i];
                string fullName = attr.AttributeType.FullName;
                if (fullName == "System.Runtime.InteropServices.GuidAttribute" ||
                    fullName == "System.Runtime.InteropServices.InterfaceTypeAttribute" ||
                    fullName == "System.Runtime.InteropServices.UnmanagedFunctionPointerAttribute")
                {
                    return true;
                }

                if (fullName == "System.Runtime.InteropServices.ComVisibleAttribute" &&
                    attr.ConstructorArguments.Count == 1 &&
                    attr.ConstructorArguments[0].Value is bool visible &&
                    visible)
                {
                    return true;
                }
            }

            return false;
        }

        private static bool HasObfuscationExclusion(CustomAttributeCollection attributes, out bool applyToMembers)
        {
            applyToMembers = true;
            for (int i = 0; i < attributes.Count; i++)
            {
                CustomAttribute attr = attributes[i];
                if (attr.AttributeType == null ||
                    attr.AttributeType.FullName != "System.Reflection.ObfuscationAttribute")
                {
                    continue;
                }

                bool exclude = true;
                bool members = true;
                string feature = "all";

                for (int n = 0; n < attr.NamedArguments.Count; n++)
                {
                    CANamedArgument arg = attr.NamedArguments[n];
                    if (arg.Name == "Exclude" && arg.Argument.Value is bool bExclude)
                    {
                        exclude = bExclude;
                    }
                    else if (arg.Name == "ApplyToMembers" && arg.Argument.Value is bool bMembers)
                    {
                        members = bMembers;
                    }
                    else if (arg.Name == "Feature" && arg.Argument.Value != null)
                    {
                        feature = arg.Argument.Value.ToString();
                    }
                }

                if (!exclude)
                {
                    continue;
                }

                if (string.Equals(feature, "all", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(feature, "renaming", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(feature, "rename", StringComparison.OrdinalIgnoreCase))
                {
                    applyToMembers = members;
                    return true;
                }
            }

            return false;
        }

        private static bool HasAnyAttribute(CustomAttributeCollection attributes, HashSet<string> names)
        {
            for (int i = 0; i < attributes.Count; i++)
            {
                if (names.Contains(attributes[i].AttributeType.FullName))
                {
                    return true;
                }
            }
            return false;
        }
    }
}
