using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using dnlib.DotNet;
using dnlib.DotNet.Emit;
using Obsidian.Core.Configuration;

namespace Obsidian.Protection.Proxy
{
    internal sealed class CallSiteAnalyzer
    {
        private static readonly HashSet<string> StackSensitiveTypes = new HashSet<string>(StringComparer.Ordinal)
        {
            "System.Diagnostics.StackTrace",
            "System.Diagnostics.StackFrame"
        };

        public ProxyAnalysisResult Analyze(
            ModuleDefMD module,
            ProxyProtectionOptions options,
            ISet<TypeDef> excludedRuntimeTypes)
        {
            if (module == null) throw new ArgumentNullException(nameof(module));
            if (options == null) throw new ArgumentNullException(nameof(options));

            List<ProxyCallPlan> plans = new List<ProxyCallPlan>();
            Dictionary<string, int> skipReasons = new Dictionary<string, int>(StringComparer.Ordinal);
            int totalCallSites = 0;

            using (RandomNumberGenerator rng = RandomNumberGenerator.Create())
            {
                byte[] rollBuffer = new byte[4];

                foreach (TypeDef callerType in module.GetTypes())
                {
                    if (excludedRuntimeTypes != null && excludedRuntimeTypes.Contains(callerType))
                    {
                        continue;
                    }

                    if (IsExcludedName(callerType.FullName, options.ExcludedTypes))
                    {
                        continue;
                    }

                    foreach (MethodDef callerMethod in callerType.Methods)
                    {
                        if (!callerMethod.HasBody || callerMethod.Body == null || callerMethod.Body.Instructions.Count == 0)
                        {
                            continue;
                        }

                        if (IsExcludedName(callerMethod.FullName, options.ExcludedMethods) ||
                            IsExcludedName(callerMethod.Name.String, options.ExcludedMethods))
                        {
                            continue;
                        }

                        IList<Instruction> instructions = callerMethod.Body.Instructions;
                        for (int i = 0; i < instructions.Count; i++)
                        {
                            Instruction instr = instructions[i];
                            if (!IsSupportedCallOpCode(instr.OpCode))
                            {
                                continue;
                            }

                            totalCallSites++;

                            if (i > 0 && instructions[i - 1].OpCode.OpCodeType == OpCodeType.Prefix)
                            {
                                RecordSkip(skipReasons, "Prefixed call instruction");
                                continue;
                            }

                            if (!(instr.Operand is IMethod target))
                            {
                                RecordSkip(skipReasons, "Non-method operand");
                                continue;
                            }

                            if (options.CoveragePercent < 100)
                            {
                                rng.GetBytes(rollBuffer);
                                int roll = (int)(BitConverter.ToUInt32(rollBuffer, 0) % 100u);
                                if (roll >= options.CoveragePercent)
                                {
                                    RecordSkip(skipReasons, "Skipped by coverage setting");
                                    continue;
                                }
                            }

                            if (!TryCreatePlan(module, callerMethod, instr, target, options, excludedRuntimeTypes, out ProxyCallPlan plan, out string reason))
                            {
                                RecordSkip(skipReasons, reason);
                                continue;
                            }

                            plans.Add(plan);
                        }
                    }
                }
            }

            return new ProxyAnalysisResult(plans, totalCallSites, skipReasons);
        }

        private static bool TryCreatePlan(
            ModuleDefMD module,
            MethodDef callerMethod,
            Instruction instr,
            IMethod target,
            ProxyProtectionOptions options,
            ISet<TypeDef> excludedRuntimeTypes,
            out ProxyCallPlan plan,
            out string skipReason)
        {
            plan = null;
            skipReason = null;

            if (target is MemberRef mr && mr.Class is TypeSpec classTs && classTs.TypeSig is ArraySigBase)
            {
                skipReason = "Array pseudo-method";
                return false;
            }

            MethodDef resolved = ResolveMethodDef(target);
            if (resolved == null)
            {
                skipReason = "Unresolved external method";
                return false;
            }

            if (excludedRuntimeTypes != null && excludedRuntimeTypes.Contains(resolved.DeclaringType))
            {
                skipReason = "Internal runtime target";
                return false;
            }

            if (IsExcludedName(resolved.DeclaringType.FullName, options.ExcludedTypes) ||
                IsExcludedName(resolved.FullName, options.ExcludedMethods) ||
                IsExcludedName(resolved.Name.String, options.ExcludedMethods))
            {
                skipReason = "Excluded by configuration";
                return false;
            }

            if (IsStackSensitiveMethod(resolved))
            {
                skipReason = "Stack-frame sensitive target";
                return false;
            }

            if (resolved.IsPinvokeImpl || resolved.IsInternalCall)
            {
                skipReason = "P/Invoke or InternalCall target";
                return false;
            }

            if (resolved.MethodSig == null ||
                (resolved.MethodSig.CallingConvention & CallingConvention.Mask) == CallingConvention.VarArg)
            {
                skipReason = "VarArg calling convention";
                return false;
            }

            if (instr.OpCode == OpCodes.Call && (resolved.IsConstructor || resolved.IsStaticConstructor))
            {
                skipReason = "Direct constructor chaining call";
                return false;
            }

            if (instr.OpCode == OpCodes.Newobj)
            {
                if (!options.IncludeConstructors)
                {
                    skipReason = "Constructors disabled";
                    return false;
                }

                if (IsDelegateType(resolved.DeclaringType))
                {
                    skipReason = "Delegate constructor";
                    return false;
                }
            }

            if (instr.OpCode == OpCodes.Callvirt)
            {
                if (!options.IncludeVirtualCalls)
                {
                    skipReason = "Virtual calls disabled";
                    return false;
                }

                if (resolved.DeclaringType.IsValueType)
                {
                    skipReason = "Unconstrained callvirt on value type";
                    return false;
                }
            }

            if (!IsTargetAccessible(module, resolved))
            {
                skipReason = "Non-public or protected accessibility";
                return false;
            }

            if (!TryBuildInstantiatedSignature(target, resolved, instr.OpCode == OpCodes.Newobj, out MethodSig instantiatedSig))
            {
                skipReason = "Unsupported target generic form";
                return false;
            }

            if (!IsSignatureSafe(module, instantiatedSig) || !IsTargetTypeArgsAccessible(module, target))
            {
                skipReason = "Unsupported or inaccessible parameter, return, or generic argument type";
                return false;
            }

            bool hasOpenGenerics = SignatureContainsGenericParameter(instantiatedSig) || TargetContainsGenericParameter(target);
            if (hasOpenGenerics && !options.IncludeGenericCalls)
            {
                skipReason = "Generic calls disabled";
                return false;
            }

            IMethod proxyTarget = target;
            MethodSig proxySig = instantiatedSig;
            IReadOnlyList<GenericParameterBlueprint> genericParams = Array.Empty<GenericParameterBlueprint>();
            IList<TypeSig> callerGenericArgs = Array.Empty<TypeSig>();

            if (hasOpenGenerics)
            {
                if (!GenericSignatureMapper.TryBuildOpenGenericMapping(
                    callerMethod,
                    target,
                    instantiatedSig,
                    out proxyTarget,
                    out proxySig,
                    out genericParams,
                    out callerGenericArgs))
                {
                    skipReason = "Unmappable open generic context";
                    return false;
                }

                for (int g = 0; g < genericParams.Count; g++)
                {
                    IReadOnlyList<TypeSig> constraints = genericParams[g].Constraints;
                    for (int c = 0; c < constraints.Count; c++)
                    {
                        if (!IsTypeSigSupported(module, constraints[c], false))
                        {
                            skipReason = "Inaccessible generic constraint type";
                            return false;
                        }
                    }
                }
            }

            ProxyDispatchKind dispatchKind;
            if (instr.OpCode == OpCodes.Newobj)
            {
                dispatchKind = ProxyDispatchKind.DirectNewObj;
            }
            else if (instr.OpCode == OpCodes.Callvirt)
            {
                dispatchKind = ProxyDispatchKind.DirectCallVirt;
            }
            else if (resolved.IsStatic && !hasOpenGenerics && options.UseDelegateDispatch)
            {
                dispatchKind = ProxyDispatchKind.Delegate;
            }
            else
            {
                dispatchKind = ProxyDispatchKind.DirectCall;
            }

            plan = new ProxyCallPlan(
                callerMethod,
                instr,
                proxyTarget,
                proxySig,
                dispatchKind,
                genericParams,
                callerGenericArgs);
            return true;
        }

        private static bool TryBuildInstantiatedSignature(
            IMethod target,
            MethodDef resolved,
            bool isNewObj,
            out MethodSig instantiatedSig)
        {
            instantiatedSig = null;

            MethodSig rawSig = (target is MethodSpec specTarget && specTarget.Method is MemberRef specMr)
                ? specMr.MethodSig
                : (target is MemberRef directMr ? directMr.MethodSig : resolved.MethodSig);
            if (rawSig == null)
            {
                return false;
            }

            TypeSig declaringTypeSig = null;
            IList<TypeSig> typeArgs = null;
            IList<TypeSig> methodArgs = null;

            IMethod inner = target;
            if (target is MethodSpec ms)
            {
                methodArgs = ms.GenericInstMethodSig != null ? ms.GenericInstMethodSig.GenericArguments : null;
                inner = ms.Method;
            }

            if (inner is MemberRef mr)
            {
                if (mr.Class is TypeSpec ts)
                {
                    declaringTypeSig = ts.TypeSig;
                    if (ts.TypeSig is GenericInstSig gis)
                    {
                        typeArgs = gis.GenericArguments;
                    }
                }
                else if (mr.Class is ITypeDefOrRef tdor)
                {
                    declaringTypeSig = tdor.ToTypeSig();
                }
            }
            else if (inner is MethodDef md)
            {
                if (md.DeclaringType.HasGenericParameters || (md.HasGenericParameters && methodArgs == null))
                {
                    return false;
                }
                declaringTypeSig = md.DeclaringType.ToTypeSig();
            }

            if (declaringTypeSig == null)
            {
                return false;
            }

            TypeSig retType = isNewObj
                ? declaringTypeSig
                : GenericSignatureMapper.InstantiateTypeSig(rawSig.RetType, typeArgs, methodArgs);

            List<TypeSig> paramTypes = new List<TypeSig>(rawSig.Params.Count + (rawSig.HasThis && !isNewObj ? 1 : 0));
            if (rawSig.HasThis && !isNewObj)
            {
                paramTypes.Add(resolved.DeclaringType.IsValueType
                    ? (TypeSig)new ByRefSig(declaringTypeSig)
                    : declaringTypeSig);
            }

            for (int i = 0; i < rawSig.Params.Count; i++)
            {
                paramTypes.Add(GenericSignatureMapper.InstantiateTypeSig(rawSig.Params[i], typeArgs, methodArgs));
            }

            instantiatedSig = MethodSig.CreateStatic(retType, paramTypes.ToArray());
            return true;
        }

        private static bool IsSignatureSafe(ModuleDefMD module, MethodSig sig)
        {
            if (sig.RetType is ByRefSig || !IsTypeSigSupported(module, sig.RetType, true))
            {
                return false;
            }

            for (int i = 0; i < sig.Params.Count; i++)
            {
                if (!IsTypeSigSupported(module, sig.Params[i], false))
                {
                    return false;
                }
            }

            return true;
        }

        private static bool IsTargetTypeArgsAccessible(ModuleDefMD module, IMethod target)
        {
            if (target is MethodSpec ms)
            {
                if (ms.GenericInstMethodSig != null)
                {
                    for (int i = 0; i < ms.GenericInstMethodSig.GenericArguments.Count; i++)
                    {
                        if (!IsTypeSigSupported(module, ms.GenericInstMethodSig.GenericArguments[i], false))
                        {
                            return false;
                        }
                    }
                }
                return IsTargetTypeArgsAccessible(module, ms.Method);
            }

            if (target is MemberRef mr && mr.Class is TypeSpec ts)
            {
                return IsTypeSigSupported(module, ts.TypeSig, false);
            }

            return true;
        }

        private static bool IsTypeSigSupported(ModuleDefMD module, TypeSig sig, bool isReturn)
        {
            if (sig == null) return false;
            if (isReturn && sig.ElementType == ElementType.Void) return true;

            TypeSig current = sig;
            while (current != null)
            {
                ElementType et = current.ElementType;
                if (et == ElementType.Ptr ||
                    et == ElementType.FnPtr ||
                    et == ElementType.TypedByRef ||
                    et == ElementType.Sentinel)
                {
                    return false;
                }

                if (current is GenericVar || current is GenericMVar)
                {
                    return true;
                }

                if (current is TypeDefOrRefSig tdor)
                {
                    TypeDef resolved = tdor.TypeDefOrRef.ResolveTypeDef();
                    if (resolved == null)
                    {
                        return false;
                    }

                    string fullName = resolved.FullName;
                    if (fullName == "System.ArgIterator" ||
                        fullName == "System.RuntimeArgumentHandle" ||
                        HasByRefLikeAttribute(resolved) ||
                        !IsTypeAccessible(module, resolved))
                    {
                        return false;
                    }

                    return true;
                }

                if (current is GenericInstSig gis)
                {
                    if (!IsTypeSigSupported(module, gis.GenericType, false))
                    {
                        return false;
                    }

                    for (int i = 0; i < gis.GenericArguments.Count; i++)
                    {
                        if (!IsTypeSigSupported(module, gis.GenericArguments[i], false))
                        {
                            return false;
                        }
                    }
                    return true;
                }

                if (current is NonLeafSig nonLeaf)
                {
                    current = nonLeaf.Next;
                    continue;
                }

                return true;
            }

            return true;
        }

        private static bool HasByRefLikeAttribute(TypeDef type)
        {
            for (int i = 0; i < type.CustomAttributes.Count; i++)
            {
                if (type.CustomAttributes[i].AttributeType.FullName == "System.Runtime.CompilerServices.IsByRefLikeAttribute")
                {
                    return true;
                }
            }
            return false;
        }

        private static bool SignatureContainsGenericParameter(MethodSig sig)
        {
            if (sig.RetType != null && sig.RetType.ContainsGenericParameter)
            {
                return true;
            }

            for (int i = 0; i < sig.Params.Count; i++)
            {
                if (sig.Params[i].ContainsGenericParameter)
                {
                    return true;
                }
            }

            return false;
        }

        private static bool TargetContainsGenericParameter(IMethod target)
        {
            if (target is MethodSpec ms)
            {
                if (ms.GenericInstMethodSig != null)
                {
                    for (int i = 0; i < ms.GenericInstMethodSig.GenericArguments.Count; i++)
                    {
                        if (ms.GenericInstMethodSig.GenericArguments[i].ContainsGenericParameter)
                        {
                            return true;
                        }
                    }
                }
                return TargetContainsGenericParameter(ms.Method);
            }

            if (target is MemberRef mr && mr.Class is TypeSpec ts)
            {
                return ts.TypeSig.ContainsGenericParameter;
            }

            return false;
        }

        private static MethodDef ResolveMethodDef(IMethod target)
        {
            if (target is MethodDef md)
            {
                return md;
            }
            if (target is MethodSpec ms)
            {
                return ResolveMethodDef(ms.Method);
            }
            if (target is MemberRef mr)
            {
                return mr.ResolveMethod();
            }
            return null;
        }

        private static bool IsTargetAccessible(ModuleDefMD currentModule, MethodDef target)
        {
            if (target.DeclaringType == null)
            {
                return false;
            }

            bool sameModule = target.Module == currentModule;
            if (sameModule)
            {
                if (!target.IsPublic && !target.IsAssembly && !target.IsFamilyOrAssembly)
                {
                    return false;
                }
            }
            else
            {
                if (!target.IsPublic)
                {
                    return false;
                }
            }

            return IsTypeAccessible(currentModule, target.DeclaringType);
        }

        private static bool IsTypeAccessible(ModuleDefMD currentModule, TypeDef type)
        {
            if (type == null)
            {
                return false;
            }

            bool sameModule = type.Module == currentModule;
            TypeDef current = type;
            while (current != null)
            {
                if (current.DeclaringType != null)
                {
                    bool nestedOk = sameModule
                        ? (current.IsNestedPublic || current.IsNestedAssembly || current.IsNestedFamilyOrAssembly)
                        : current.IsNestedPublic;
                    if (!nestedOk)
                    {
                        return false;
                    }
                }
                else
                {
                    bool topOk = sameModule
                        ? (current.IsPublic || current.IsNotPublic)
                        : current.IsPublic;
                    if (!topOk)
                    {
                        return false;
                    }
                }

                current = current.DeclaringType;
            }

            return true;
        }

        private static bool IsDelegateType(TypeDef type)
        {
            TypeDef current = type;
            int depth = 0;
            while (current != null && depth++ < 16)
            {
                string fullName = current.FullName;
                if (fullName == "System.Delegate" || fullName == "System.MulticastDelegate")
                {
                    return true;
                }

                current = current.BaseType != null ? current.BaseType.ResolveTypeDef() : null;
            }
            return false;
        }

        private static bool IsStackSensitiveMethod(MethodDef method)
        {
            string typeName = method.DeclaringType.FullName;
            if (StackSensitiveTypes.Contains(typeName))
            {
                return true;
            }

            if (typeName == "System.Reflection.Assembly")
            {
                string name = method.Name.String;
                return name == "GetCallingAssembly" ||
                       name == "GetExecutingAssembly" ||
                       name == "GetEntryAssembly";
            }

            if (typeName == "System.Reflection.MethodBase" &&
                method.Name.String == "GetCurrentMethod")
            {
                return true;
            }

            return false;
        }

        private static bool IsSupportedCallOpCode(OpCode opCode)
        {
            return opCode == OpCodes.Call ||
                   opCode == OpCodes.Callvirt ||
                   opCode == OpCodes.Newobj;
        }

        private static bool IsExcludedName(string candidate, ISet<string> exclusions)
        {
            if (exclusions == null || exclusions.Count == 0 || string.IsNullOrEmpty(candidate))
            {
                return false;
            }

            return exclusions.Contains(candidate);
        }

        private static void RecordSkip(Dictionary<string, int> reasons, string reason)
        {
            string key = reason ?? "Other";
            reasons.TryGetValue(key, out int count);
            reasons[key] = count + 1;
        }
    }
}
