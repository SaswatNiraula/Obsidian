using System;
using System.Collections.Generic;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using dnlib.DotNet;
using dnlib.DotNet.Emit;
using Obsidian.Protection.Common;

namespace Obsidian.Protection.Proxy
{
    internal sealed class ProxyEmissionResult
    {
        public ProxyEmissionResult(
            Dictionary<ProxyCallPlan, MethodDef> planToProxyMethod,
            int delegateProxyCount,
            int directProxyCount,
            int delegateTypeCount,
            int holderTypeCount)
        {
            PlanToProxyMethod = planToProxyMethod;
            DelegateProxyCount = delegateProxyCount;
            DirectProxyCount = directProxyCount;
            DelegateTypeCount = delegateTypeCount;
            HolderTypeCount = holderTypeCount;
        }

        public Dictionary<ProxyCallPlan, MethodDef> PlanToProxyMethod { get; }
        public int DelegateProxyCount { get; }
        public int DirectProxyCount { get; }
        public int DelegateTypeCount { get; }
        public int HolderTypeCount { get; }
    }

    internal sealed class ProxyEmitter
    {
        private const int MaxProxiesPerHolder = 64;

        private sealed class ProxyCacheKey : IEquatable<ProxyCacheKey>
        {
            public ProxyCacheKey(ProxyCallPlan plan)
            {
                DispatchKind = plan.DispatchKind;
                Target = plan.TargetInProxy;
                Signature = plan.ProxyMethodSig;
                GenericParameters = plan.GenericParameters;
            }

            public ProxyDispatchKind DispatchKind { get; }
            public IMethod Target { get; }
            public MethodSig Signature { get; }
            public IReadOnlyList<GenericParameterBlueprint> GenericParameters { get; }

            public bool Equals(ProxyCacheKey other)
            {
                if (other == null) return false;
                if (DispatchKind != other.DispatchKind) return false;
                if (!MethodEqualityComparer.CompareDeclaringTypes.Equals(Target, other.Target)) return false;
                if (!SignatureEqualityComparer.Instance.Equals(Signature, other.Signature)) return false;
                if (GenericParameters.Count != other.GenericParameters.Count) return false;

                for (int i = 0; i < GenericParameters.Count; i++)
                {
                    GenericParameterBlueprint a = GenericParameters[i];
                    GenericParameterBlueprint b = other.GenericParameters[i];
                    if (a.Attributes != b.Attributes || a.Constraints.Count != b.Constraints.Count)
                    {
                        return false;
                    }

                    for (int c = 0; c < a.Constraints.Count; c++)
                    {
                        if (!TypeEqualityComparer.Instance.Equals(a.Constraints[c], b.Constraints[c]))
                        {
                            return false;
                        }
                    }
                }

                return true;
            }

            public override bool Equals(object obj)
            {
                return Equals(obj as ProxyCacheKey);
            }

            public override int GetHashCode()
            {
                unchecked
                {
                    int hash = (int)DispatchKind * 397;
                    hash = (hash * 397) ^ MethodEqualityComparer.CompareDeclaringTypes.GetHashCode(Target);
                    hash = (hash * 397) ^ SignatureEqualityComparer.Instance.GetHashCode(Signature);
                    hash = (hash * 397) ^ GenericParameters.Count;
                    return hash;
                }
            }
        }

        private readonly ModuleDefMD _module;
        private readonly ProxyDelegateFactory _delegateFactory;
        private readonly ITypeDefOrRef _isVolatileRef;
        private readonly List<TypeDef> _holderTypes = new List<TypeDef>();
        private readonly Dictionary<ProxyCacheKey, MethodDef> _proxyCache =
            new Dictionary<ProxyCacheKey, MethodDef>();
        private readonly RandomNumberGenerator _rng = RandomNumberGenerator.Create();

        private TypeDefUser _currentHolder;
        private int _currentHolderMethodCount;
        private HashSet<string> _currentUsedNames;

        public ProxyEmitter(ModuleDefMD module)
        {
            _module = module ?? throw new ArgumentNullException(nameof(module));
            _delegateFactory = new ProxyDelegateFactory(module);
            Importer importer = new Importer(module);
            _isVolatileRef = importer.Import(typeof(IsVolatile));
        }

        public IEnumerable<TypeDef> GeneratedTypes
        {
            get
            {
                for (int i = 0; i < _holderTypes.Count; i++)
                {
                    yield return _holderTypes[i];
                }
                for (int i = 0; i < _delegateFactory.CreatedTypes.Count; i++)
                {
                    yield return _delegateFactory.CreatedTypes[i];
                }
            }
        }

        public ProxyEmissionResult EmitProxies(IReadOnlyList<ProxyCallPlan> plans)
        {
            if (plans == null) throw new ArgumentNullException(nameof(plans));

            Dictionary<ProxyCallPlan, MethodDef> planToProxy = new Dictionary<ProxyCallPlan, MethodDef>(plans.Count);
            int delegateProxies = 0;
            int directProxies = 0;

            try
            {
                for (int i = 0; i < plans.Count; i++)
                {
                    ProxyCallPlan plan = plans[i];
                    ProxyCacheKey key = new ProxyCacheKey(plan);

                    if (!_proxyCache.TryGetValue(key, out MethodDef proxyMethod))
                    {
                        EnsureHolder();

                        if (plan.DispatchKind == ProxyDispatchKind.Delegate)
                        {
                            proxyMethod = EmitDelegateProxy(plan);
                            delegateProxies++;
                        }
                        else
                        {
                            proxyMethod = EmitDirectProxy(plan);
                            directProxies++;
                        }

                        _proxyCache.Add(key, proxyMethod);
                        _currentHolderMethodCount++;
                    }

                    planToProxy.Add(plan, proxyMethod);
                }
            }
            finally
            {
                _rng.Dispose();
            }

            return new ProxyEmissionResult(
                planToProxy,
                delegateProxies,
                directProxies,
                _delegateFactory.CreatedTypes.Count,
                _holderTypes.Count);
        }

        private void EnsureHolder()
        {
            if (_currentHolder != null && _currentHolderMethodCount < MaxProxiesPerHolder)
            {
                return;
            }

            string holderName = NameGenerator.CreateUniqueHexTypeName(_module);
            _currentHolder = new TypeDefUser(
                string.Empty,
                holderName,
                _module.CorLibTypes.Object.TypeDefOrRef)
            {
                Attributes = TypeAttributes.NotPublic | TypeAttributes.Abstract | TypeAttributes.Sealed | TypeAttributes.BeforeFieldInit
            };

            _module.Types.Add(_currentHolder);
            _holderTypes.Add(_currentHolder);
            _currentHolderMethodCount = 0;
            _currentUsedNames = new HashSet<string>(StringComparer.Ordinal);
        }

        private MethodDef EmitDelegateProxy(ProxyCallPlan plan)
        {
            ProxyDelegateDescriptor descriptor = _delegateFactory.GetOrCreateDelegate(plan.ProxyMethodSig);

            string fieldName = NameGenerator.CreateUniqueHexName(_rng, _currentUsedNames);
            TypeSig fieldType = new CModReqdSig(_isVolatileRef, descriptor.DelegateType.ToTypeSig());
            FieldDefUser delegateField = new FieldDefUser(
                fieldName,
                new FieldSig(fieldType),
                FieldAttributes.Private | FieldAttributes.Static);
            _currentHolder.Fields.Add(delegateField);

            MethodDefUser proxyMethod = CreateProxyMethodShell(plan);
            _currentHolder.Methods.Add(proxyMethod);

            int paramCount = plan.ProxyMethodSig.Params.Count;
            CilBody body = new CilBody(false, new List<Instruction>(14 + paramCount), new List<ExceptionHandler>(), new List<Local>())
            {
                KeepOldMaxStack = false
            };

            Instruction readyTarget = paramCount > 0
                ? Instruction.Create(OpCodes.Ldarg, proxyMethod.Parameters[0])
                : Instruction.Create(OpCodes.Callvirt, descriptor.InvokeMethod);

            body.Instructions.Add(Instruction.Create(OpCodes.Volatile));
            body.Instructions.Add(Instruction.Create(OpCodes.Ldsfld, delegateField));
            body.Instructions.Add(Instruction.Create(OpCodes.Dup));
            body.Instructions.Add(Instruction.Create(OpCodes.Brtrue, readyTarget));
            body.Instructions.Add(Instruction.Create(OpCodes.Pop));
            body.Instructions.Add(Instruction.Create(OpCodes.Ldnull));
            body.Instructions.Add(Instruction.Create(OpCodes.Ldftn, plan.TargetInProxy));
            body.Instructions.Add(Instruction.Create(OpCodes.Newobj, descriptor.CtorMethod));
            body.Instructions.Add(Instruction.Create(OpCodes.Dup));
            body.Instructions.Add(Instruction.Create(OpCodes.Volatile));
            body.Instructions.Add(Instruction.Create(OpCodes.Stsfld, delegateField));

            if (paramCount > 0)
            {
                body.Instructions.Add(readyTarget);
                for (int p = 1; p < paramCount; p++)
                {
                    body.Instructions.Add(Instruction.Create(OpCodes.Ldarg, proxyMethod.Parameters[p]));
                }
                body.Instructions.Add(Instruction.Create(OpCodes.Callvirt, descriptor.InvokeMethod));
            }
            else
            {
                body.Instructions.Add(readyTarget);
            }

            body.Instructions.Add(Instruction.Create(OpCodes.Ret));
            body.OptimizeMacros();
            body.UpdateInstructionOffsets();
            proxyMethod.Body = body;

            return proxyMethod;
        }

        private MethodDef EmitDirectProxy(ProxyCallPlan plan)
        {
            MethodDefUser proxyMethod = CreateProxyMethodShell(plan);
            _currentHolder.Methods.Add(proxyMethod);

            int paramCount = plan.ProxyMethodSig.Params.Count;
            CilBody body = new CilBody(false, new List<Instruction>(paramCount + 2), new List<ExceptionHandler>(), new List<Local>())
            {
                KeepOldMaxStack = false
            };

            for (int p = 0; p < paramCount; p++)
            {
                body.Instructions.Add(Instruction.Create(OpCodes.Ldarg, proxyMethod.Parameters[p]));
            }

            OpCode callOp;
            switch (plan.DispatchKind)
            {
                case ProxyDispatchKind.DirectCallVirt:
                    callOp = OpCodes.Callvirt;
                    break;
                case ProxyDispatchKind.DirectNewObj:
                    callOp = OpCodes.Newobj;
                    break;
                default:
                    callOp = OpCodes.Call;
                    break;
            }

            body.Instructions.Add(new Instruction(callOp, plan.TargetInProxy));
            body.Instructions.Add(Instruction.Create(OpCodes.Ret));
            body.OptimizeMacros();
            body.UpdateInstructionOffsets();
            proxyMethod.Body = body;

            return proxyMethod;
        }

        private MethodDefUser CreateProxyMethodShell(ProxyCallPlan plan)
        {
            string methodName = NameGenerator.CreateUniqueHexName(_rng, _currentUsedNames);
            MethodDefUser proxyMethod = new MethodDefUser(
                methodName,
                plan.ProxyMethodSig.Clone(),
                MethodImplAttributes.IL | MethodImplAttributes.Managed,
                MethodAttributes.Assembly | MethodAttributes.Static | MethodAttributes.HideBySig);

            if (plan.IsGeneric)
            {
                for (int g = 0; g < plan.GenericParameters.Count; g++)
                {
                    GenericParameterBlueprint bp = plan.GenericParameters[g];
                    GenericParamUser gp = new GenericParamUser((ushort)g, bp.Attributes, UTF8String.Empty);
                    for (int c = 0; c < bp.Constraints.Count; c++)
                    {
                        gp.GenericParamConstraints.Add(new GenericParamConstraintUser(bp.Constraints[c].ToTypeDefOrRef()));
                    }
                    proxyMethod.GenericParameters.Add(gp);
                }
            }

            for (int p = 0; p < plan.ProxyMethodSig.Params.Count; p++)
            {
                proxyMethod.ParamDefs.Add(new ParamDefUser(UTF8String.Empty, (ushort)(p + 1), 0));
            }
            proxyMethod.Parameters.UpdateParameterTypes();
            return proxyMethod;
        }
    }
}
