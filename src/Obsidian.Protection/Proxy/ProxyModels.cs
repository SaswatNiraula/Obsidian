using System;
using System.Collections.Generic;
using dnlib.DotNet;
using dnlib.DotNet.Emit;

namespace Obsidian.Protection.Proxy
{
    internal enum ProxyDispatchKind
    {
        Delegate = 0,
        DirectCall = 1,
        DirectCallVirt = 2,
        DirectNewObj = 3
    }

    internal sealed class GenericParameterBlueprint
    {
        public GenericParameterBlueprint(
            GenericParamAttributes attributes,
            IReadOnlyList<TypeSig> constraints)
        {
            Attributes = attributes;
            Constraints = constraints;
        }

        public GenericParamAttributes Attributes { get; }
        public IReadOnlyList<TypeSig> Constraints { get; }
    }

    internal sealed class ProxyCallPlan
    {
        public ProxyCallPlan(
            MethodDef callerMethod,
            Instruction callInstruction,
            IMethod targetInProxy,
            MethodSig proxyMethodSig,
            ProxyDispatchKind dispatchKind,
            IReadOnlyList<GenericParameterBlueprint> genericParameters,
            IList<TypeSig> callerGenericArguments)
        {
            CallerMethod = callerMethod;
            CallInstruction = callInstruction;
            TargetInProxy = targetInProxy;
            ProxyMethodSig = proxyMethodSig;
            DispatchKind = dispatchKind;
            GenericParameters = genericParameters ?? Array.Empty<GenericParameterBlueprint>();
            CallerGenericArguments = callerGenericArguments ?? Array.Empty<TypeSig>();
        }

        public MethodDef CallerMethod { get; }
        public Instruction CallInstruction { get; }
        public IMethod TargetInProxy { get; }
        public MethodSig ProxyMethodSig { get; }
        public ProxyDispatchKind DispatchKind { get; }
        public IReadOnlyList<GenericParameterBlueprint> GenericParameters { get; }
        public IList<TypeSig> CallerGenericArguments { get; }
        public bool IsGeneric => GenericParameters.Count > 0;
    }

    internal sealed class ProxyAnalysisResult
    {
        public ProxyAnalysisResult(
            IReadOnlyList<ProxyCallPlan> plans,
            int totalCallSites,
            Dictionary<string, int> skipReasons)
        {
            Plans = plans;
            TotalCallSites = totalCallSites;
            SkipReasons = skipReasons;
        }

        public IReadOnlyList<ProxyCallPlan> Plans { get; }
        public int TotalCallSites { get; }
        public Dictionary<string, int> SkipReasons { get; }
    }
}
