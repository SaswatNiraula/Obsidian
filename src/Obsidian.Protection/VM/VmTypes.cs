// Ported and adapted from FreeDot (https://github.com/TheHellTower/FreeDot) by TheHellTower.
using System;
using System.Collections.Generic;
using System.Linq;
using dnlib.DotNet;

namespace Obsidian.Protection.VM
{
    internal static class VmTypeHelper
    {
        private static bool IsNumeric(ElementType e)
        {
            return e >= ElementType.Boolean && e <= ElementType.R8;
        }

        private static bool IsModifier(ElementType e)
        {
            return e == ElementType.CModReqd ||
                   e == ElementType.CModOpt ||
                   e == ElementType.Sentinel ||
                   e == ElementType.Pinned;
        }

        public static TypeSig GetInnermostElementType(this TypeSig type)
        {
            while (true)
            {
                if (type is GenericInstSig generic)
                {
                    type = generic.GenericType;
                }
                else if (type is NonLeafSig nonLeaf)
                {
                    type = nonLeaf.Next;
                }
                else
                {
                    return type;
                }
            }
        }

        public static bool ContainsGenericParameter(this TypeSig type)
        {
            if (type is GenericSig)
            {
                return true;
            }

            if (type is GenericInstSig generic)
            {
                return generic.GenericArguments.Any(ContainsGenericParameter);
            }

            if (type is NonLeafSig nonLeaf)
            {
                return nonLeaf.Next.ContainsGenericParameter();
            }

            if (type is FnPtrSig fnPtr && fnPtr.MethodSig != null)
            {
                return fnPtr.MethodSig.RetType.ContainsGenericParameter() ||
                       fnPtr.MethodSig.Params.Any(ContainsGenericParameter);
            }

            return false;
        }

        public static TypeSig Unowned(TypeSig type)
        {
            if (type is GenericVar v)
            {
                return new GenericVar(v.Number);
            }
            if (type is GenericMVar mv)
            {
                return new GenericMVar(mv.Number);
            }
            if (type is GenericInstSig gi)
            {
                return new GenericInstSig(gi.GenericType, gi.GenericArguments.Select(Unowned).ToList());
            }
            if (type is SZArraySig sz)
            {
                return new SZArraySig(Unowned(sz.Next));
            }
            if (type is ArraySig a)
            {
                return new ArraySig(Unowned(a.Next), a.Rank, a.Sizes, a.LowerBounds);
            }
            if (type is ByRefSig r)
            {
                return new ByRefSig(Unowned(r.Next));
            }
            if (type is PtrSig p)
            {
                return new PtrSig(Unowned(p.Next));
            }
            if (type is PinnedSig pin)
            {
                return new PinnedSig(Unowned(pin.Next));
            }
            if (type is CModReqdSig req)
            {
                return new CModReqdSig(req.Modifier, Unowned(req.Next));
            }
            if (type is CModOptSig opt)
            {
                return new CModOptSig(opt.Modifier, Unowned(opt.Next));
            }

            return type;
        }

        public static TypeSig StripModifiers(this TypeSig type)
        {
            while (type is ModifierSig modifier)
            {
                type = modifier.Next;
            }
            return type;
        }

        public static TypeSig StripModifiersAndPinned(this TypeSig type)
        {
            while (type is ModifierSig || type is PinnedSig)
            {
                type = type.Next;
            }
            return type;
        }

        public static bool IsVoid(this TypeSig type)
        {
            return type.StripModifiers().ElementType == ElementType.Void;
        }

        public static TypeDef ResolveTypeDefSafe(this TypeSig type)
        {
            TypeDefOrRefSig tdor = type.GetInnermostElementType() as TypeDefOrRefSig;
            return tdor != null ? tdor.TypeDefOrRef.ResolveTypeDef() : null;
        }

        public static TypeDef ResolveOrThrow(this TypeSig type)
        {
            TypeDef def;
            try
            {
                def = type.ResolveTypeDefSafe();
            }
            catch (Exception ex)
            {
                throw new VmException("Can't resolve type " + type + ": " + ex.Message);
            }

            if (def == null)
            {
                throw new VmException("Can't resolve type " + type);
            }

            return def;
        }

        public static bool IsValueTypeLike(this TypeSig type)
        {
            while (true)
            {
                ElementType e = type.ElementType;
                switch (e)
                {
                    case ElementType.Void:
                    case ElementType.String:
                    case ElementType.ByRef:
                    case ElementType.Array:
                    case ElementType.SZArray:
                        return false;
                    case ElementType.ValueType:
                    case ElementType.Class:
                    case ElementType.Object:
                        return type.ResolveOrThrow().IsValueType;
                    case ElementType.Var:
                    case ElementType.MVar:
                        throw new VmException("Unresolved generic parameter " + type);
                    case ElementType.GenericInst:
                        type = type.GetInnermostElementType();
                        continue;
                    default:
                        if (IsModifier(e))
                        {
                            type = type.GetInnermostElementType();
                            continue;
                        }

                        if (IsNumeric(e) ||
                            e == ElementType.Ptr ||
                            e == ElementType.TypedByRef ||
                            e == ElementType.I ||
                            e == ElementType.U ||
                            e == ElementType.FnPtr)
                        {
                            return true;
                        }

                        throw new VmException("Unknown element type " + e + " of type " + type);
                }
            }
        }

        public static bool IsEnumLike(this TypeSig type)
        {
            while (true)
            {
                ElementType e = type.ElementType;
                if (e == ElementType.ValueType || e == ElementType.Object)
                {
                    return type.ResolveOrThrow().IsEnum;
                }

                if (IsModifier(e))
                {
                    type = type.GetInnermostElementType();
                    continue;
                }

                return false;
            }
        }

        public static bool IsByRefLike(this TypeSig type)
        {
            while (true)
            {
                if (type.FullName == "System.RuntimeArgumentHandle" || type.FullName == "System.ArgIterator")
                {
                    return true;
                }

                ElementType e = type.ElementType;
                if (e == ElementType.ValueType || e == ElementType.Class || e == ElementType.Object)
                {
                    TypeDef def = type.ResolveOrThrow();
                    return def.CustomAttributes.Any(
                        a => a.AttributeType != null &&
                             a.AttributeType.FullName == "System.Runtime.CompilerServices.IsByRefLikeAttribute");
                }

                if (e == ElementType.GenericInst || IsModifier(e))
                {
                    type = type.GetInnermostElementType();
                    continue;
                }

                return false;
            }
        }

        public static bool IsScalarOrEnum(this TypeSig type)
        {
            ElementType e = type.ElementType;
            return IsNumeric(e) ||
                   e == ElementType.Ptr ||
                   e == ElementType.I ||
                   e == ElementType.U ||
                   type.IsEnumLike();
        }

        public static ElementType GetUnderlyingElementType(this TypeSig type)
        {
            while (true)
            {
                ElementType e = type.ElementType;
                if (e == ElementType.ValueType || e == ElementType.Object)
                {
                    TypeDef def = type.ResolveOrThrow();
                    if (def.IsEnum)
                    {
                        TypeSig enumUnderlying = def.GetEnumUnderlyingType();
                        if (enumUnderlying != null)
                        {
                            return enumUnderlying.ElementType;
                        }

                        if (def.Fields.Count > 0)
                        {
                            return def.Fields[0].FieldType.ElementType;
                        }
                    }
                }

                if (IsModifier(e))
                {
                    type = type.GetInnermostElementType();
                    continue;
                }

                return e;
            }
        }

        public static TypeSig SubstituteGenerics(
            this TypeSig type,
            IList<TypeSig> typeArguments,
            IList<TypeSig> methodArguments)
        {
            if (type is GenericVar v)
            {
                return typeArguments != null && v.Number < typeArguments.Count
                    ? typeArguments[(int)v.Number]
                    : type;
            }

            if (type is GenericMVar mv)
            {
                return methodArguments != null && mv.Number < methodArguments.Count
                    ? methodArguments[(int)mv.Number]
                    : type;
            }

            if (type is GenericInstSig gi)
            {
                return new GenericInstSig(
                    gi.GenericType,
                    gi.GenericArguments.Select(a => SubstituteGenerics(a, typeArguments, methodArguments)).ToList());
            }

            if (type is SZArraySig sz)
            {
                return new SZArraySig(SubstituteGenerics(sz.Next, typeArguments, methodArguments));
            }

            if (type is ArraySig arr)
            {
                return new ArraySig(
                    SubstituteGenerics(arr.Next, typeArguments, methodArguments),
                    arr.Rank,
                    arr.Sizes,
                    arr.LowerBounds);
            }

            if (type is ByRefSig r)
            {
                return new ByRefSig(SubstituteGenerics(r.Next, typeArguments, methodArguments));
            }

            if (type is PtrSig p)
            {
                return new PtrSig(SubstituteGenerics(p.Next, typeArguments, methodArguments));
            }

            if (type is PinnedSig pin)
            {
                return new PinnedSig(SubstituteGenerics(pin.Next, typeArguments, methodArguments));
            }

            if (type is CModReqdSig req)
            {
                return new CModReqdSig(req.Modifier, SubstituteGenerics(req.Next, typeArguments, methodArguments));
            }

            if (type is CModOptSig opt)
            {
                return new CModOptSig(opt.Modifier, SubstituteGenerics(opt.Next, typeArguments, methodArguments));
            }

            return type;
        }

        public static TypeSig ResolveInScope(this TypeSig type, IMethod method)
        {
            TypeSig declaringSig = method.DeclaringType != null ? method.DeclaringType.ToTypeSig() : null;
            IList<TypeSig> typeArgs = declaringSig is GenericInstSig gis ? gis.GenericArguments : null;
            IList<TypeSig> methodArgs = method is MethodSpec ms && ms.GenericInstMethodSig != null
                ? ms.GenericInstMethodSig.GenericArguments
                : null;
            return type.StripModifiers().SubstituteGenerics(typeArgs, methodArgs);
        }
    }

    internal sealed class VmTypeComparer : IEqualityComparer<TypeSig>
    {
        public static readonly VmTypeComparer Strict = new VmTypeComparer(true);
        public static readonly VmTypeComparer NameOnly = new VmTypeComparer(false);

        private readonly bool _strict;

        private VmTypeComparer(bool strict)
        {
            _strict = strict;
        }

        private static string Scope(TypeSig type)
        {
            TypeDefOrRefSig tdor = type.GetInnermostElementType() as TypeDefOrRefSig;
            return tdor != null && tdor.TypeDefOrRef.DefinitionAssembly != null
                ? tdor.TypeDefOrRef.DefinitionAssembly.FullName
                : string.Empty;
        }

        public bool Equals(TypeSig x, TypeSig y)
        {
            if (x == null || y == null)
            {
                return x == y;
            }

            return x.FullName == y.FullName && (!_strict || Scope(x) == Scope(y));
        }

        public int GetHashCode(TypeSig type)
        {
            return type != null ? type.FullName.GetHashCode() : 0;
        }
    }
}
