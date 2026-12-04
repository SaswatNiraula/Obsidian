using System;
using System.Collections.Generic;
using dnlib.DotNet;
using Obsidian.Protection.Common;

namespace Obsidian.Protection.Proxy
{
    internal sealed class ProxyDelegateDescriptor
    {
        public ProxyDelegateDescriptor(TypeDef delegateType, MethodDef ctorMethod, MethodDef invokeMethod)
        {
            DelegateType = delegateType;
            CtorMethod = ctorMethod;
            InvokeMethod = invokeMethod;
        }

        public TypeDef DelegateType { get; }
        public MethodDef CtorMethod { get; }
        public MethodDef InvokeMethod { get; }
    }

    internal sealed class ProxyDelegateFactory
    {
        private readonly ModuleDefMD _module;
        private readonly Importer _importer;
        private readonly ITypeDefOrRef _multicastDelegateRef;
        private readonly Dictionary<MethodSig, ProxyDelegateDescriptor> _cache =
            new Dictionary<MethodSig, ProxyDelegateDescriptor>(SignatureEqualityComparer.Instance);
        private readonly List<TypeDef> _createdTypes = new List<TypeDef>();

        public ProxyDelegateFactory(ModuleDefMD module)
        {
            _module = module ?? throw new ArgumentNullException(nameof(module));
            _importer = new Importer(module);
            _multicastDelegateRef = _importer.Import(typeof(MulticastDelegate));
        }

        public IReadOnlyList<TypeDef> CreatedTypes => _createdTypes;

        public ProxyDelegateDescriptor GetOrCreateDelegate(MethodSig signature)
        {
            if (signature == null)
            {
                throw new ArgumentNullException(nameof(signature));
            }

            if (_cache.TryGetValue(signature, out ProxyDelegateDescriptor existing))
            {
                return existing;
            }

            string delegateName = NameGenerator.CreateUniqueHexTypeName(_module);
            TypeDefUser delegateType = new TypeDefUser(
                string.Empty,
                delegateName,
                _multicastDelegateRef)
            {
                Attributes = TypeAttributes.NotPublic | TypeAttributes.Sealed | TypeAttributes.AnsiClass | TypeAttributes.AutoLayout
            };

            MethodSig ctorSig = MethodSig.CreateInstance(
                _module.CorLibTypes.Void,
                _module.CorLibTypes.Object,
                _module.CorLibTypes.IntPtr);

            MethodDefUser ctorMethod = new MethodDefUser(
                ".ctor",
                ctorSig,
                MethodImplAttributes.Runtime | MethodImplAttributes.Managed,
                MethodAttributes.Public | MethodAttributes.HideBySig | MethodAttributes.SpecialName | MethodAttributes.RTSpecialName);
            ctorMethod.ParamDefs.Add(new ParamDefUser(UTF8String.Empty, 1, 0));
            ctorMethod.ParamDefs.Add(new ParamDefUser(UTF8String.Empty, 2, 0));
            ctorMethod.Parameters.UpdateParameterTypes();
            delegateType.Methods.Add(ctorMethod);

            TypeSig[] invokeParams = new TypeSig[signature.Params.Count];
            for (int i = 0; i < signature.Params.Count; i++)
            {
                invokeParams[i] = signature.Params[i];
            }

            MethodSig invokeSig = MethodSig.CreateInstance(signature.RetType, invokeParams);
            MethodDefUser invokeMethod = new MethodDefUser(
                "Invoke",
                invokeSig,
                MethodImplAttributes.Runtime | MethodImplAttributes.Managed,
                MethodAttributes.Public | MethodAttributes.HideBySig | MethodAttributes.NewSlot | MethodAttributes.Virtual);

            for (int i = 0; i < invokeParams.Length; i++)
            {
                invokeMethod.ParamDefs.Add(new ParamDefUser(UTF8String.Empty, (ushort)(i + 1), 0));
            }
            invokeMethod.Parameters.UpdateParameterTypes();
            delegateType.Methods.Add(invokeMethod);

            _module.Types.Add(delegateType);
            _createdTypes.Add(delegateType);

            ProxyDelegateDescriptor descriptor = new ProxyDelegateDescriptor(delegateType, ctorMethod, invokeMethod);
            _cache.Add(signature, descriptor);
            return descriptor;
        }
    }
}
