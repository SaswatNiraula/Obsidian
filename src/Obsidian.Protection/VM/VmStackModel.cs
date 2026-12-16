// Ported and adapted from FreeDot (https://github.com/TheHellTower/FreeDot) by TheHellTower.
using System;
using System.Collections.Generic;
using System.Linq;
using dnlib.DotNet;
using dnlib.DotNet.Emit;

namespace Obsidian.Protection.VM
{
    using Code = dnlib.DotNet.Emit.Code;
    internal enum VmSlotKind
    {
        Int32,
        Int64,
        NativeInt,
        Float,
        ValueType,
        Object,
        ByRef
    }

    internal sealed class VmStackSlot
    {
        public VmStackSlot(VmTypeSystemView ts, TypeSig type)
        {
            Kind = ResolveKind(type);

            if (type.ContainsGenericParameter())
            {
                Type = VmTypeHelper.Unowned(type.StripModifiers());
            }
            else
            {
                switch (type.FullName)
                {
                    case "System.Int32":
                    case "System.UInt32":
                    case "System.Int16":
                    case "System.UInt16":
                    case "System.Byte":
                    case "System.SByte":
                    case "System.Boolean":
                    case "System.Char":
                        Type = ts.Int32;
                        break;
                    case "System.Int64":
                    case "System.UInt64":
                        Type = ts.Int64;
                        break;
                    case "System.IntPtr":
                    case "System.UIntPtr":
                        Type = ts.IntPtr;
                        break;
                    case "System.Double":
                    case "System.Single":
                        Type = ts.Double;
                        break;
                    default:
                        Type = !(type is ByRefSig || type is PtrSig) && type.IsEnumLike() ? ts.Int32 : type;
                        break;
                }
            }
        }

        public VmSlotKind Kind { get; }
        public TypeSig Type { get; }

        public override string ToString()
        {
            return string.Format("{0}<{1}>", Kind, Type.TypeName);
        }

        private static VmSlotKind ResolveKind(TypeSig type)
        {
            switch (type.ElementType)
            {
                case ElementType.Boolean:
                case ElementType.Char:
                case ElementType.I1:
                case ElementType.U1:
                case ElementType.I2:
                case ElementType.U2:
                case ElementType.I4:
                case ElementType.U4:
                    return VmSlotKind.Int32;
                case ElementType.I8:
                case ElementType.U8:
                    return VmSlotKind.Int64;
                case ElementType.R4:
                case ElementType.R8:
                    return VmSlotKind.Float;
                case ElementType.Ptr:
                case ElementType.I:
                case ElementType.U:
                case ElementType.FnPtr:
                    return VmSlotKind.NativeInt;
                case ElementType.ByRef:
                    return VmSlotKind.ByRef;
                case ElementType.ValueType:
                    return type.IsEnumLike() ? VmSlotKind.Int32 : VmSlotKind.ValueType;
                case ElementType.Class:
                case ElementType.GenericInst:
                    return type.IsValueTypeLike() ? VmSlotKind.ValueType : VmSlotKind.Object;
                case ElementType.String:
                case ElementType.Object:
                case ElementType.Array:
                case ElementType.SZArray:
                    return VmSlotKind.Object;
                case ElementType.TypedByRef:
                case ElementType.Var:
                case ElementType.MVar:
                    return VmSlotKind.ValueType;
                default:
                    throw new VmException("Unexpected stack entry element type: " + type.ElementType);
            }
        }
    }

    internal sealed class VmAbstractStack
    {
        private static readonly int[] PopCounts = { 0, 1, 2, 1, 2, 2, 2, 3, 2, 2, 1, 2, 2, 3, 3, 3, 3, 3 };
        private static readonly string[] BinaryResults = { "ILNDb.b", "ababb.b", "aaabb.b", "aaaa..b", "aaa.N..", ".......", "bbb...N" };

        public VmAbstractStack(Stack<VmStackSlot> stack = null)
        {
            Stack = stack ?? new Stack<VmStackSlot>();
        }

        public Stack<VmStackSlot> Stack { get; }

        public override bool Equals(object obj)
        {
            return obj is VmAbstractStack other &&
                   other.Stack.Count == Stack.Count &&
                   Stack.Zip(other.Stack, (a, b) => a.Kind == b.Kind && VmTypeComparer.Strict.Equals(a.Type, b.Type)).All(x => x);
        }

        public override int GetHashCode()
        {
            return Stack.Aggregate(17, (hash, slot) => (hash * 23 + (int)slot.Kind) * 23 + slot.Type.FullName.GetHashCode());
        }

        internal static TypeSig FieldTypeInScope(IField field)
        {
            TypeSig type = field.FieldSig.Type.StripModifiers();
            TypeSig current = type.ContainsGenericParameter() && field.DeclaringType != null
                ? field.DeclaringType.ToTypeSig()
                : null;

            while (current != null && !(current is GenericInstSig))
            {
                TypeDef resolved = current.ResolveTypeDefSafe();
                current = resolved != null && resolved.BaseType != null ? resolved.BaseType.ToTypeSig() : null;
            }

            return current is GenericInstSig instance
                ? type.SubstituteGenerics(instance.GenericArguments, null)
                : type;
        }

        public VmAbstractStack Execute(VmTypeSystemView ts, MethodDef method, Instruction instruction)
        {
            Stack<VmStackSlot> s = new Stack<VmStackSlot>(Stack.Reverse());
            Code code = instruction.OpCode.Code;
            object operand = instruction.Operand;

            if (code == Code.Throw || code == Code.Leave || code == Code.Rethrow || code == Code.Ret)
            {
                return new VmAbstractStack();
            }

            if (code == Code.Call || code == Code.Callvirt || code == Code.Calli || code == Code.Newobj)
            {
                MethodSig sig = operand as MethodSig ?? ((IMethod)operand).MethodSig;
                int pops = sig.Params.Count + (code == Code.Calli ? 1 : 0) + (sig.HasThis && code != Code.Newobj ? 1 : 0);
                if (s.Count < pops)
                {
                    throw new VmException(string.Format("Unexpected stack depth: {0}, should be at least: {1}", s.Count, pops));
                }

                for (int p = 0; p < pops; p++)
                {
                    s.Pop();
                }

                TypeSig returned = code == Code.Newobj
                    ? ((IMethod)operand).DeclaringType.ToTypeSig()
                    : sig.RetType.StripModifiers();

                if (!VmTypeComparer.NameOnly.Equals(returned, ts.Void))
                {
                    TypeSig pushedCallType = code == Code.Call || code == Code.Callvirt
                        ? returned.ResolveInScope((IMethod)operand)
                        : returned;
                    s.Push(new VmStackSlot(ts, pushedCallType));
                }

                return new VmAbstractStack(s);
            }

            StackBehaviour behaviour = instruction.OpCode.StackBehaviourPop;
            int pop = behaviour == StackBehaviour.PopAll
                ? 0
                : behaviour == StackBehaviour.Popref_popi_pop1
                    ? (int)StackBehaviour.Popref_popi_popref
                    : behaviour <= StackBehaviour.Popref_popi_popref
                        ? (int)behaviour
                        : (int)behaviour + 1;

            if (pop >= PopCounts.Length)
            {
                throw new VmException("Unexpected StackBehaviourPop " + behaviour + " for instruction " + instruction);
            }

            int popCount = PopCounts[pop];
            if (s.Count < popCount)
            {
                throw new VmException(string.Format("Unexpected stack depth: {0}, needed: {1} for {2}", s.Count, popCount, instruction));
            }

            VmStackSlot[] popped = new VmStackSlot[popCount];
            for (int p = popCount - 1; p >= 0; p--)
            {
                popped[p] = s.Pop();
            }

            if (code == Code.Dup || code == Code.Neg || code == Code.Not || code == Code.Isinst || code == Code.Ckfinite)
            {
                if (code == Code.Dup)
                {
                    s.Push(popped[0]);
                }
                s.Push(popped[0]);
                return new VmAbstractStack(s);
            }

            TypeSig typeOperand = operand is ITypeDefOrRef tdorOperand ? tdorOperand.ToTypeSig() : null;
            TypeSig pushed = ComputePushedType(ts, method, instruction, code, operand, typeOperand, popped);
            if (pushed != null)
            {
                s.Push(new VmStackSlot(ts, pushed));
            }

            return new VmAbstractStack(s);
        }

        private static int OperandClass(TypeSig t)
        {
            switch (t.FullName)
            {
                case "System.Int32": return 0;
                case "System.Int64": return 1;
                case "System.IntPtr": return 2;
                case "System.Double": return 3;
                default:
                    if (t is FnPtrSig || t is PtrSig) return 4;
                    if (t is ByRefSig) return 6;
                    if (t.IsEnumLike()) return 0;
                    return 5;
            }
        }

        private static TypeSig ComputePushedType(
            VmTypeSystemView ts,
            MethodDef method,
            Instruction instruction,
            Code code,
            object operand,
            TypeSig typeOperand,
            VmStackSlot[] popped)
        {
            switch (code)
            {
                case Code.Ldarg:
                    return VmTypeSystemView.ParameterType((Parameter)operand, method).ResolveInScope(method);
                case Code.Ldarga:
                    return new ByRefSig(VmTypeSystemView.ParameterType((Parameter)operand, method).ResolveInScope(method));
                case Code.Ldloc:
                    return ((Local)operand).Type.StripModifiersAndPinned();
                case Code.Ldloca:
                    return new ByRefSig(((Local)operand).Type.StripModifiersAndPinned());
                case Code.Ldfld:
                case Code.Ldsfld:
                    return FieldTypeInScope((IField)operand);
                case Code.Ldflda:
                case Code.Ldsflda:
                    return new ByRefSig(FieldTypeInScope((IField)operand));
                case Code.Unbox_Any:
                case Code.Ldobj:
                case Code.Ldelem:
                case Code.Castclass:
                    return typeOperand;
                case Code.Unbox:
                case Code.Ldelema:
                case Code.Refanyval:
                    return new ByRefSig(typeOperand);
                case Code.Newarr:
                    return new SZArraySig(typeOperand);
                case Code.Ldelem_Ref:
                    if (popped[0].Type is ArraySigBase)
                    {
                        return popped[0].Type.Next;
                    }
                    throw new VmException("Unexpected stack entry type " + popped[0].Type + " is not ArrayType");
                case Code.Ldind_Ref:
                    if (popped[0].Type is PtrSig || popped[0].Type is ByRefSig)
                    {
                        return popped[0].Type.Next;
                    }
                    throw new VmException("Unexpected stack entry type " + popped[0].Type + ", expected Pointer or ByReference");
                case Code.Box:
                case Code.Ldnull:
                    return ts.Object;
                case Code.Ldstr:
                    return ts.String;
                case Code.Mkrefany:
                    return ts.TypedReference;
                case Code.Arglist:
                    return ts.Import(typeof(RuntimeArgumentHandle));
                case Code.Refanytype:
                    return ts.Import(typeof(Type));
                case Code.Ldtoken:
                    if (operand is IMethod mTok && mTok.IsMethod)
                    {
                        return ts.Import(typeof(RuntimeMethodHandle));
                    }
                    if (operand is ITypeDefOrRef)
                    {
                        return ts.Import(typeof(RuntimeTypeHandle));
                    }
                    if (operand is IField fTok && fTok.IsField)
                    {
                        return ts.Import(typeof(RuntimeFieldHandle));
                    }
                    throw new VmException("Unexpected operand " + operand + " of instruction " + instruction);

                case Code.Add:
                case Code.Add_Ovf:
                case Code.Add_Ovf_Un:
                case Code.Sub:
                case Code.Sub_Ovf:
                case Code.Sub_Ovf_Un:
                case Code.Mul:
                case Code.Mul_Ovf:
                case Code.Mul_Ovf_Un:
                case Code.Div:
                case Code.Div_Un:
                case Code.Rem:
                case Code.Rem_Un:
                case Code.And:
                case Code.Or:
                case Code.Xor:
                case Code.Shl:
                case Code.Shr:
                case Code.Shr_Un:
                {
                    char kindChar = BinaryResults[OperandClass(popped[0].Type)][OperandClass(popped[1].Type)];
                    int choiceIdx = "ILNDab".IndexOf(kindChar);
                    TypeSig[] choices = { ts.Int32, ts.Int64, ts.IntPtr, ts.Double, popped[0].Type, popped[1].Type };
                    TypeSig resultType = choiceIdx >= 0 && choiceIdx < choices.Length ? choices[choiceIdx] : null;
                    if (resultType == null)
                    {
                        throw new VmException(string.Format(
                            "Unexpected operands in stack: {0} and {1} while processing instruction {2}",
                            popped[0].Type,
                            popped[1].Type,
                            instruction));
                    }
                    return resultType;
                }

                case Code.Ldc_I4:
                case Code.Sizeof:
                case Code.Ceq:
                case Code.Cgt:
                case Code.Cgt_Un:
                case Code.Clt:
                case Code.Clt_Un:
                case Code.Ldind_I1:
                case Code.Ldind_U1:
                case Code.Ldind_I2:
                case Code.Ldind_U2:
                case Code.Ldind_I4:
                case Code.Ldind_U4:
                case Code.Ldelem_I1:
                case Code.Ldelem_U1:
                case Code.Ldelem_I2:
                case Code.Ldelem_U2:
                case Code.Ldelem_I4:
                case Code.Ldelem_U4:
                case Code.Conv_I1:
                case Code.Conv_I2:
                case Code.Conv_I4:
                case Code.Conv_U1:
                case Code.Conv_U2:
                case Code.Conv_U4:
                case Code.Conv_Ovf_I1:
                case Code.Conv_Ovf_I2:
                case Code.Conv_Ovf_I4:
                case Code.Conv_Ovf_U1:
                case Code.Conv_Ovf_U2:
                case Code.Conv_Ovf_U4:
                case Code.Conv_Ovf_I1_Un:
                case Code.Conv_Ovf_I2_Un:
                case Code.Conv_Ovf_I4_Un:
                case Code.Conv_Ovf_U1_Un:
                case Code.Conv_Ovf_U2_Un:
                case Code.Conv_Ovf_U4_Un:
                    return ts.Int32;

                case Code.Ldind_I:
                case Code.Ldelem_I:
                case Code.Ldlen:
                case Code.Ldftn:
                case Code.Ldvirtftn:
                case Code.Localloc:
                case Code.Conv_I:
                case Code.Conv_U:
                case Code.Conv_Ovf_I:
                case Code.Conv_Ovf_U:
                case Code.Conv_Ovf_I_Un:
                case Code.Conv_Ovf_U_Un:
                    return ts.IntPtr;

                default:
                    switch (instruction.OpCode.StackBehaviourPush)
                    {
                        case StackBehaviour.Push0:
                            return null;
                        case StackBehaviour.Pushi8:
                            return ts.Int64;
                        case StackBehaviour.Pushr4:
                        case StackBehaviour.Pushr8:
                            return ts.Double;
                        default:
                            throw new VmException("Unexpected instruction " + instruction);
                    }
            }
        }
    }
}
