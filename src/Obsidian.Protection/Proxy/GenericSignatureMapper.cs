using System;
using System.Collections.Generic;
using dnlib.DotNet;

namespace Obsidian.Protection.Proxy
{
    internal static class GenericSignatureMapper
    {
        private struct VarKey : IEquatable<VarKey>
        {
            public readonly bool IsMethodVar;
            public readonly uint Number;

            public VarKey(bool isMethodVar, uint number)
            {
                IsMethodVar = isMethodVar;
                Number = number;
            }

            public bool Equals(VarKey other)
            {
                return IsMethodVar == other.IsMethodVar && Number == other.Number;
            }

            public override bool Equals(object obj)
            {
                return obj is VarKey other && Equals(other);
            }

            public override int GetHashCode()
            {
                unchecked
                {
                    return ((IsMethodVar ? 1 : 0) * 397) ^ (int)Number;
                }
            }
        }

        public static TypeSig InstantiateTypeSig(
            TypeSig sig,
            IList<TypeSig> typeArgs,
            IList<TypeSig> methodArgs)
        {
            return TransformTypeSig(
                sig,
                gv => typeArgs != null && gv.Number < typeArgs.Count ? typeArgs[(int)gv.Number] : gv,
                gmv => methodArgs != null && gmv.Number < methodArgs.Count ? methodArgs[(int)gmv.Number] : gmv);
        }

        public static bool TryBuildOpenGenericMapping(
            MethodDef callerMethod,
            IMethod originalTarget,
            MethodSig instantiatedSig,
            out IMethod remappedTarget,
            out MethodSig remappedSig,
            out IReadOnlyList<GenericParameterBlueprint> blueprints,
            out IList<TypeSig> callerArgs)
        {
            remappedTarget = null;
            remappedSig = null;
            blueprints = null;
            callerArgs = null;

            List<VarKey> orderedVars = new List<VarKey>();
            Dictionary<VarKey, int> varToSlot = new Dictionary<VarKey, int>();
            List<TypeSig> argList = new List<TypeSig>();

            CollectFromTypeSig(instantiatedSig.RetType, orderedVars, varToSlot);
            for (int i = 0; i < instantiatedSig.Params.Count; i++)
            {
                CollectFromTypeSig(instantiatedSig.Params[i], orderedVars, varToSlot);
            }
            CollectFromTarget(originalTarget, orderedVars, varToSlot);

            TypeDef callerType = callerMethod.DeclaringType;
            int cursor = 0;
            while (cursor < orderedVars.Count)
            {
                VarKey key = orderedVars[cursor++];
                if (!TryGetGenericParam(callerType, callerMethod, key, out GenericParam gp))
                {
                    return false;
                }

                for (int c = 0; c < gp.GenericParamConstraints.Count; c++)
                {
                    ITypeDefOrRef constraint = gp.GenericParamConstraints[c].Constraint;
                    if (constraint != null)
                    {
                        CollectFromTypeSig(constraint.ToTypeSig(), orderedVars, varToSlot);
                    }
                }
            }

            if (orderedVars.Count == 0)
            {
                remappedTarget = originalTarget;
                remappedSig = instantiatedSig;
                blueprints = Array.Empty<GenericParameterBlueprint>();
                callerArgs = Array.Empty<TypeSig>();
                return true;
            }

            List<GenericParameterBlueprint> bpList = new List<GenericParameterBlueprint>(orderedVars.Count);
            for (int i = 0; i < orderedVars.Count; i++)
            {
                VarKey key = orderedVars[i];
                if (!TryGetGenericParam(callerType, callerMethod, key, out GenericParam gp))
                {
                    return false;
                }

                argList.Add(key.IsMethodVar
                    ? (TypeSig)new GenericMVar(key.Number, callerMethod)
                    : new GenericVar(key.Number, callerType));

                List<TypeSig> constraints = new List<TypeSig>(gp.GenericParamConstraints.Count);
                for (int c = 0; c < gp.GenericParamConstraints.Count; c++)
                {
                    ITypeDefOrRef constraint = gp.GenericParamConstraints[c].Constraint;
                    if (constraint != null)
                    {
                        TypeSig remappedConstraint = RemapTypeSig(constraint.ToTypeSig(), varToSlot);
                        constraints.Add(remappedConstraint);
                    }
                }

                GenericParamAttributes attrs = gp.Flags & GenericParamAttributes.SpecialConstraintMask;
                bpList.Add(new GenericParameterBlueprint(attrs, constraints));
            }

            TypeSig remappedRet = RemapTypeSig(instantiatedSig.RetType, varToSlot);
            TypeSig[] remappedParams = new TypeSig[instantiatedSig.Params.Count];
            for (int i = 0; i < instantiatedSig.Params.Count; i++)
            {
                remappedParams[i] = RemapTypeSig(instantiatedSig.Params[i], varToSlot);
            }

            remappedSig = MethodSig.CreateStaticGeneric((uint)bpList.Count, remappedRet, remappedParams);
            remappedTarget = RemapTargetMethod(originalTarget, varToSlot);
            blueprints = bpList;
            callerArgs = argList;
            return true;
        }

        private static bool TryGetGenericParam(TypeDef callerType, MethodDef callerMethod, VarKey key, out GenericParam gp)
        {
            IList<GenericParam> list = key.IsMethodVar
                ? callerMethod.GenericParameters
                : callerType.GenericParameters;

            for (int i = 0; i < list.Count; i++)
            {
                if (list[i].Number == key.Number)
                {
                    gp = list[i];
                    return true;
                }
            }

            gp = null;
            return false;
        }

        private static void CollectFromTarget(IMethod target, List<VarKey> ordered, Dictionary<VarKey, int> map)
        {
            if (target is MethodSpec ms)
            {
                if (ms.GenericInstMethodSig != null)
                {
                    for (int i = 0; i < ms.GenericInstMethodSig.GenericArguments.Count; i++)
                    {
                        CollectFromTypeSig(ms.GenericInstMethodSig.GenericArguments[i], ordered, map);
                    }
                }
                CollectFromTarget(ms.Method, ordered, map);
            }
            else if (target is MemberRef mr && mr.Class is TypeSpec ts)
            {
                CollectFromTypeSig(ts.TypeSig, ordered, map);
            }
        }

        private static void CollectFromTypeSig(TypeSig sig, List<VarKey> ordered, Dictionary<VarKey, int> map)
        {
            while (sig != null)
            {
                if (sig is GenericVar gv)
                {
                    AddVar(new VarKey(false, gv.Number), ordered, map);
                    return;
                }
                if (sig is GenericMVar gmv)
                {
                    AddVar(new VarKey(true, gmv.Number), ordered, map);
                    return;
                }
                if (sig is GenericInstSig gis)
                {
                    CollectFromTypeSig(gis.GenericType, ordered, map);
                    for (int i = 0; i < gis.GenericArguments.Count; i++)
                    {
                        CollectFromTypeSig(gis.GenericArguments[i], ordered, map);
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

        private static void AddVar(VarKey key, List<VarKey> ordered, Dictionary<VarKey, int> map)
        {
            if (!map.ContainsKey(key))
            {
                map[key] = ordered.Count;
                ordered.Add(key);
            }
        }

        private static IMethod RemapTargetMethod(IMethod target, Dictionary<VarKey, int> map)
        {
            if (target is MethodSpec ms)
            {
                IMethodDefOrRef inner = (IMethodDefOrRef)RemapTargetMethod(ms.Method, map);
                TypeSig[] newArgs = new TypeSig[ms.GenericInstMethodSig.GenericArguments.Count];
                for (int i = 0; i < newArgs.Length; i++)
                {
                    newArgs[i] = RemapTypeSig(ms.GenericInstMethodSig.GenericArguments[i], map);
                }
                return new MethodSpecUser(inner, new GenericInstMethodSig(newArgs));
            }

            if (target is MemberRef mr && mr.Class is TypeSpec ts)
            {
                TypeSig remappedClassSig = RemapTypeSig(ts.TypeSig, map);
                TypeSpecUser newTypeSpec = new TypeSpecUser(remappedClassSig);
                return new MemberRefUser(mr.Module, mr.Name, mr.MethodSig, newTypeSpec);
            }

            return target;
        }

        private static TypeSig RemapTypeSig(TypeSig sig, Dictionary<VarKey, int> map)
        {
            return TransformTypeSig(
                sig,
                gv => new GenericMVar((uint)map[new VarKey(false, gv.Number)]),
                gmv => new GenericMVar((uint)map[new VarKey(true, gmv.Number)]));
        }

        private static TypeSig TransformTypeSig(
            TypeSig sig,
            Func<GenericVar, TypeSig> mapVar,
            Func<GenericMVar, TypeSig> mapMVar)
        {
            if (sig == null) return null;

            if (sig is GenericVar gv) return mapVar(gv);
            if (sig is GenericMVar gmv) return mapMVar(gmv);
            if (sig is GenericInstSig gis)
            {
                ClassOrValueTypeSig genericType = (ClassOrValueTypeSig)TransformTypeSig(gis.GenericType, mapVar, mapMVar);
                List<TypeSig> args = new List<TypeSig>(gis.GenericArguments.Count);
                for (int i = 0; i < gis.GenericArguments.Count; i++)
                {
                    args.Add(TransformTypeSig(gis.GenericArguments[i], mapVar, mapMVar));
                }
                return new GenericInstSig(genericType, args);
            }
            if (sig is ByRefSig br) return new ByRefSig(TransformTypeSig(br.Next, mapVar, mapMVar));
            if (sig is SZArraySig sz) return new SZArraySig(TransformTypeSig(sz.Next, mapVar, mapMVar));
            if (sig is ArraySig arr)
            {
                return new ArraySig(TransformTypeSig(arr.Next, mapVar, mapMVar), arr.Rank, arr.Sizes, arr.LowerBounds);
            }
            if (sig is PinnedSig pin) return new PinnedSig(TransformTypeSig(pin.Next, mapVar, mapMVar));
            if (sig is CModReqdSig modReq) return new CModReqdSig(modReq.Modifier, TransformTypeSig(modReq.Next, mapVar, mapMVar));
            if (sig is CModOptSig modOpt) return new CModOptSig(modOpt.Modifier, TransformTypeSig(modOpt.Next, mapVar, mapMVar));

            return sig;
        }
    }
}
