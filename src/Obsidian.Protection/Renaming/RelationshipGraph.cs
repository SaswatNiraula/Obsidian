using System;
using System.Collections.Generic;
using dnlib.DotNet;
using Obsidian.Protection.Proxy;

namespace Obsidian.Protection.Renaming
{
    internal sealed class RelationshipGraph
    {
        private readonly ModuleDefMD _module;
        private readonly Dictionary<MethodDef, MethodDef> _parent = new Dictionary<MethodDef, MethodDef>();
        private readonly HashSet<MethodDef> _externallyPinnedRoots = new HashSet<MethodDef>();
        private readonly Dictionary<MethodDef, List<MethodDef>> _clusters = new Dictionary<MethodDef, List<MethodDef>>();

        private RelationshipGraph(ModuleDefMD module)
        {
            _module = module;
        }

        public static RelationshipGraph Build(ModuleDefMD module)
        {
            if (module == null) throw new ArgumentNullException(nameof(module));

            RelationshipGraph graph = new RelationshipGraph(module);
            graph.InitializeNodes();
            graph.LinkTypeHierarchies();
            graph.MaterializeClusters();
            return graph;
        }

        public MethodDef GetClusterRoot(MethodDef method)
        {
            return Find(method);
        }

        public bool IsClusterExternallyPinned(MethodDef method)
        {
            MethodDef root = Find(method);
            return root != null && _externallyPinnedRoots.Contains(root);
        }

        public IReadOnlyList<MethodDef> GetClusterMembers(MethodDef method)
        {
            MethodDef root = Find(method);
            if (root != null && _clusters.TryGetValue(root, out List<MethodDef> members))
            {
                return members;
            }
            return new[] { method };
        }

        public void PinCluster(MethodDef method)
        {
            MethodDef root = Find(method);
            if (root != null)
            {
                _externallyPinnedRoots.Add(root);
            }
        }

        private void InitializeNodes()
        {
            foreach (TypeDef type in _module.GetTypes())
            {
                foreach (MethodDef method in type.Methods)
                {
                    _parent[method] = method;
                }
            }
        }

        private void LinkTypeHierarchies()
        {
            foreach (TypeDef type in _module.GetTypes())
            {
                LinkBaseOverrides(type);
                LinkExplicitOverrides(type);
                LinkInterfaceImplementations(type);
            }
        }

        private void LinkBaseOverrides(TypeDef type)
        {
            foreach (MethodDef method in type.Methods)
            {
                if (!method.IsVirtual || method.IsNewSlot || method.HasOverrides)
                {
                    continue;
                }

                TypeSig currentBase = type.BaseType != null ? type.BaseType.ToTypeSig() : null;
                int guard = 0;

                while (currentBase != null && guard++ < 64)
                {
                    IList<TypeSig> typeArgs = currentBase is GenericInstSig gis ? gis.GenericArguments : null;
                    TypeDef baseDef = currentBase.ToTypeDefOrRef() != null
                        ? currentBase.ToTypeDefOrRef().ResolveTypeDef()
                        : null;

                    if (baseDef == null)
                    {
                        PinCluster(method);
                        break;
                    }

                    MethodDef matched = FindMatchingVirtualSlot(baseDef, method.Name.String, method.MethodSig, typeArgs);
                    if (matched != null)
                    {
                        if (matched.Module != _module)
                        {
                            PinCluster(method);
                            break;
                        }

                        Union(method, matched);
                    }

                    if (baseDef.BaseType == null)
                    {
                        break;
                    }

                    TypeSig nextBase = baseDef.BaseType.ToTypeSig();
                    currentBase = typeArgs != null
                        ? GenericSignatureMapper.InstantiateTypeSig(nextBase, typeArgs, null)
                        : nextBase;
                }
            }
        }

        private void LinkExplicitOverrides(TypeDef type)
        {
            foreach (MethodDef method in type.Methods)
            {
                if (!method.HasOverrides)
                {
                    continue;
                }

                for (int i = 0; i < method.Overrides.Count; i++)
                {
                    MethodOverride ovr = method.Overrides[i];
                    MethodDef decl = ResolveMethodDef(ovr.MethodDeclaration);
                    if (decl == null || decl.Module != _module)
                    {
                        PinCluster(method);
                    }
                    // Note: internal explicit overrides (.override / MethodImpl) bind by token, not name,
                    // so we intentionally avoid unioning method with decl to prevent colliding two explicit
                    // interface implementations that share a signature on the same class.
                }
            }
        }

        private void LinkInterfaceImplementations(TypeDef type)
        {
            if (type.IsInterface || type.Interfaces.Count == 0)
            {
                return;
            }

            HashSet<MethodDef> explicitTargets = CollectExplicitOverrideTargets(type);
            List<KeyValuePair<TypeSig, TypeDef>> interfaces = CollectAllInterfaces(type);

            for (int i = 0; i < interfaces.Count; i++)
            {
                TypeSig ifaceSig = interfaces[i].Key;
                TypeDef ifaceDef = interfaces[i].Value;

                if (ifaceDef == null)
                {
                    // Unresolved external interface: conservatively pin all public/virtual non-newslot candidates
                    for (int m = 0; m < type.Methods.Count; m++)
                    {
                        MethodDef candidate = type.Methods[m];
                        if (candidate.IsVirtual && candidate.IsPublic)
                        {
                            PinCluster(candidate);
                        }
                    }
                    continue;
                }

                IList<TypeSig> ifaceArgs = ifaceSig is GenericInstSig gis ? gis.GenericArguments : null;

                foreach (MethodDef ifaceMethod in ifaceDef.Methods)
                {
                    if (explicitTargets.Contains(ifaceMethod))
                    {
                        continue;
                    }

                    MethodSig instantiatedIfaceSig = InstantiateMethodSig(ifaceMethod.MethodSig, ifaceArgs);
                    MethodDef impl = FindImplicitInterfaceImpl(type, ifaceMethod.Name.String, instantiatedIfaceSig);
                    if (impl == null)
                    {
                        continue;
                    }

                    if (ifaceDef.Module != _module || impl.Module != _module)
                    {
                        if (impl.Module == _module) PinCluster(impl);
                        if (ifaceDef.Module == _module) PinCluster(ifaceMethod);
                    }
                    else
                    {
                        Union(impl, ifaceMethod);
                    }
                }
            }
        }

        private HashSet<MethodDef> CollectExplicitOverrideTargets(TypeDef type)
        {
            HashSet<MethodDef> result = new HashSet<MethodDef>();
            TypeDef current = type;
            int guard = 0;

            while (current != null && guard++ < 64)
            {
                if (current.Module == _module)
                {
                    foreach (MethodDef method in current.Methods)
                    {
                        for (int i = 0; i < method.Overrides.Count; i++)
                        {
                            MethodDef decl = ResolveMethodDef(method.Overrides[i].MethodDeclaration);
                            if (decl != null)
                            {
                                result.Add(decl);
                            }
                        }
                    }
                }

                current = current.BaseType != null ? current.BaseType.ResolveTypeDef() : null;
            }

            return result;
        }

        private MethodDef FindImplicitInterfaceImpl(TypeDef startType, string name, MethodSig targetSig)
        {
            TypeSig currentSig = startType.ToTypeSig();
            int guard = 0;

            while (currentSig != null && guard++ < 64)
            {
                IList<TypeSig> typeArgs = currentSig is GenericInstSig gis ? gis.GenericArguments : null;
                TypeDef currentDef = currentSig.ToTypeDefOrRef() != null
                    ? currentSig.ToTypeDefOrRef().ResolveTypeDef()
                    : null;

                if (currentDef == null)
                {
                    return null;
                }

                foreach (MethodDef m in currentDef.Methods)
                {
                    if (!m.IsVirtual || m.HasOverrides)
                    {
                        continue;
                    }

                    if (!string.Equals(m.Name.String, name, StringComparison.Ordinal))
                    {
                        continue;
                    }

                    MethodSig candidateSig = InstantiateMethodSig(m.MethodSig, typeArgs);
                    if (SignatureEqualityComparer.Instance.Equals(candidateSig, targetSig))
                    {
                        return m;
                    }
                }

                if (currentDef.BaseType == null)
                {
                    break;
                }

                TypeSig nextBase = currentDef.BaseType.ToTypeSig();
                currentSig = typeArgs != null
                    ? GenericSignatureMapper.InstantiateTypeSig(nextBase, typeArgs, null)
                    : nextBase;
            }

            return null;
        }

        private static List<KeyValuePair<TypeSig, TypeDef>> CollectAllInterfaces(TypeDef type)
        {
            List<KeyValuePair<TypeSig, TypeDef>> collected = new List<KeyValuePair<TypeSig, TypeDef>>();
            Queue<TypeSig> queue = new Queue<TypeSig>();

            for (int i = 0; i < type.Interfaces.Count; i++)
            {
                if (type.Interfaces[i].Interface != null)
                {
                    queue.Enqueue(type.Interfaces[i].Interface.ToTypeSig());
                }
            }

            HashSet<TypeSig> visited = new HashSet<TypeSig>(TypeEqualityComparer.Instance);
            while (queue.Count > 0)
            {
                TypeSig ifaceSig = queue.Dequeue();
                if (ifaceSig == null || !visited.Add(ifaceSig))
                {
                    continue;
                }

                TypeDef ifaceDef = ifaceSig.ToTypeDefOrRef() != null
                    ? ifaceSig.ToTypeDefOrRef().ResolveTypeDef()
                    : null;

                collected.Add(new KeyValuePair<TypeSig, TypeDef>(ifaceSig, ifaceDef));

                if (ifaceDef != null)
                {
                    IList<TypeSig> ifaceArgs = ifaceSig is GenericInstSig gis ? gis.GenericArguments : null;
                    for (int i = 0; i < ifaceDef.Interfaces.Count; i++)
                    {
                        ITypeDefOrRef parentIface = ifaceDef.Interfaces[i].Interface;
                        if (parentIface == null)
                        {
                            continue;
                        }

                        TypeSig parentSig = parentIface.ToTypeSig();
                        if (ifaceArgs != null)
                        {
                            parentSig = GenericSignatureMapper.InstantiateTypeSig(parentSig, ifaceArgs, null);
                        }
                        queue.Enqueue(parentSig);
                    }
                }
            }

            return collected;
        }

        private static MethodDef FindMatchingVirtualSlot(
            TypeDef type,
            string name,
            MethodSig targetSig,
            IList<TypeSig> typeArgs)
        {
            foreach (MethodDef candidate in type.Methods)
            {
                if (!candidate.IsVirtual)
                {
                    continue;
                }

                if (!string.Equals(candidate.Name.String, name, StringComparison.Ordinal))
                {
                    continue;
                }

                MethodSig instantiated = InstantiateMethodSig(candidate.MethodSig, typeArgs);
                if (SignatureEqualityComparer.Instance.Equals(instantiated, targetSig))
                {
                    return candidate;
                }
            }

            return null;
        }

        private static MethodSig InstantiateMethodSig(MethodSig sig, IList<TypeSig> typeArgs)
        {
            if (sig == null || typeArgs == null || typeArgs.Count == 0)
            {
                return sig;
            }

            TypeSig ret = GenericSignatureMapper.InstantiateTypeSig(sig.RetType, typeArgs, null);
            TypeSig[] parms = new TypeSig[sig.Params.Count];
            for (int i = 0; i < parms.Length; i++)
            {
                parms[i] = GenericSignatureMapper.InstantiateTypeSig(sig.Params[i], typeArgs, null);
            }

            return new MethodSig(sig.CallingConvention, sig.GenParamCount, ret, parms);
        }

        private static MethodDef ResolveMethodDef(IMethod method)
        {
            if (method is MethodDef md) return md;
            if (method is MemberRef mr) return mr.ResolveMethod();
            if (method is MethodSpec ms) return ResolveMethodDef(ms.Method);
            return null;
        }

        private MethodDef Find(MethodDef method)
        {
            if (method == null || !_parent.TryGetValue(method, out MethodDef p))
            {
                return null;
            }

            if (p != method)
            {
                p = Find(p);
                _parent[method] = p;
            }

            return p;
        }

        private void Union(MethodDef a, MethodDef b)
        {
            MethodDef ra = Find(a);
            MethodDef rb = Find(b);
            if (ra == null || rb == null || ra == rb)
            {
                return;
            }

            _parent[rb] = ra;
            if (_externallyPinnedRoots.Contains(rb))
            {
                _externallyPinnedRoots.Add(ra);
            }
        }

        private void MaterializeClusters()
        {
            List<MethodDef> allMethods = new List<MethodDef>(_parent.Keys);
            for (int i = 0; i < allMethods.Count; i++)
            {
                MethodDef method = allMethods[i];
                MethodDef root = Find(method);
                if (!_clusters.TryGetValue(root, out List<MethodDef> list))
                {
                    list = new List<MethodDef>();
                    _clusters.Add(root, list);
                }
                list.Add(method);
            }
        }
    }
}
