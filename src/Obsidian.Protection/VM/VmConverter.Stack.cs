// Ported and adapted from FreeDot (https://github.com/TheHellTower/FreeDot) by TheHellTower.
using System;
using System.Collections.Generic;
using System.Linq;
using dnlib.DotNet;
using dnlib.DotNet.Emit;
using static dnlib.DotNet.Emit.OpCodes;
using static Obsidian.Protection.VM.VmIl;

namespace Obsidian.Protection.VM
{
    using Code = dnlib.DotNet.Emit.Code;
    internal sealed partial class VmMethodConverter
    {
        private const int OperandSize = 8;
        private const int Int64Size = 16;

        private readonly Dictionary<object, object> _cache = new Dictionary<object, object>();
        private readonly Dictionary<string, int> _nameIds = new Dictionary<string, int>();

        private T Cached<T>(object cacheKey, Func<T> create)
        {
            if (_cache.TryGetValue(cacheKey, out object value))
            {
                return (T)value;
            }
            T created = create();
            _cache[cacheKey] = created;
            return created;
        }

        private VmAbstractStack Execute(VmAbstractStack state, Instruction instruction)
        {
            return state.Execute(TypeSystem, _method, instruction);
        }

        private int NameId(string name)
        {
            if (_nameIds.TryGetValue(name, out int id))
            {
                return id;
            }
            id = _nameIds.Count;
            _nameIds[name] = id;
            return id;
        }

        private int TypeId(TypeSig type)
        {
            return NameId(VmTypeHelper.Unowned(type).FullName);
        }

        private static IEnumerable<byte> Encode(long value, int size)
        {
            List<byte> bytes = Enumerable.Range(0, size).Select(i => (byte)(value >> (8 * (size - 1 - i)))).ToList();
            return bytes.Concat(Enumerable.Reverse(bytes));
        }

        private int ProgramIndex(Instruction target, VmAbstractStack state)
        {
            return _programIndexAt[(target, state)];
        }

        private List<Instruction> Plus(int value, bool split = true)
        {
            int part = !split || _random.Next(3) == 0 ? 0 : _random.Next(-48, 49);
            return Seq(new[] { part, value - part }
                .Where(n => n != 0)
                .SelectMany(n => Seq(Ldc_I4, Math.Abs(n), n > 0 ? Add : Sub)));
        }

        private OpCode LoadInt32()
        {
            return _random.Next(2) == 0 ? Ldind_I4 : Ldind_U4;
        }

        private List<Instruction> At(int offset)
        {
            return Seq(Ldloc, _stackPointer, Plus(-offset, false));
        }

        private List<Instruction> ObjectAt(int offset)
        {
            return Seq(Ldloc, _stackObjects, At(offset), Ldelem_Ref);
        }

        private List<Instruction> EntryField(int offset, int field)
        {
            return Seq(Ldloc, _stackTop, Plus((_stackGrowsDown ? offset : -offset) * _entrySize - _stackBias + field));
        }

        private List<Instruction> FunctionAt(int offset)
        {
            return Seq(EntryField(offset, _functionField), LoadInt32());
        }

        private List<Instruction> ValueAddress(int offset)
        {
            return EntryField(offset, _valueField);
        }

        private List<Instruction> LoadPrimitive(int offset, VmSlotKind kind)
        {
            OpCode[] loads = { LoadInt32(), Ldind_I8, Ldind_I, Ldind_R8 };
            return Seq(ValueAddress(offset), loads[(int)kind]);
        }

        private List<Instruction> LoadValue(int offset, VmSlotKind kind)
        {
            return kind == VmSlotKind.Object ? ObjectAt(offset) : LoadPrimitive(offset, kind);
        }

        private List<Instruction> StoreObject(int offset, IEnumerable<Instruction> value)
        {
            return Seq(Ldloc, _stackObjects, At(offset), value, Stelem_Ref);
        }

        private List<Instruction> StoreFunction(int offset, IEnumerable<Instruction> value)
        {
            return Seq(EntryField(offset, _functionField), value, Stind_I4);
        }

        private List<Instruction> StorePrimitive(int offset, VmValueKind kind, IEnumerable<Instruction> value)
        {
            OpCode[] stores = { Stind_I4, Stind_I8, Stind_I, Stind_R8 };
            return Seq(ValueAddress(offset), value, stores[(int)kind]);
        }

        private List<Instruction> PopStack(int count)
        {
            if (count == 0)
            {
                return Seq();
            }

            List<Instruction>[] updates =
            {
                Seq(Ldloc, _stackPointer, Plus(-count, false), Stloc, _stackPointer),
                Seq(Ldloc, _stackTop, Plus((_stackGrowsDown ? count : -count) * _entrySize), Stloc, _stackTop)
            };
            return _random.Next(2) == 0 ? Seq(updates[0], updates[1]) : Seq(updates[1], updates[0]);
        }

        private List<Instruction> SetStackDepth(int depth)
        {
            return Seq(
                Ldc_I4, depth, Stloc, _stackPointer,
                Ldloc, _stackBase, Plus((_stackGrowsDown ? -depth : depth) * _entrySize), Stloc, _stackTop);
        }

        private List<Instruction> AdvanceIp(int bytes)
        {
            return bytes == 0 ? Seq() : Seq(Ldloc, _ip, Plus(bytes), Stloc, _ip);
        }

        private List<Instruction> ReadOperand(int offset)
        {
            return _random.Next(2) == 0
                ? Seq(Ldloc, _ip, Plus(offset, false), Ldloc, _operandOffset, Add, LoadInt32())
                : Seq(Ldloc, _ip, Ldloc, _operandOffset, Add, Plus(offset, false), LoadInt32());
        }

        private List<Instruction> LoadEntry(int offset, VmStackSlot entry)
        {
            switch (entry.Kind)
            {
                case VmSlotKind.Object:
                    return Seq(
                        ObjectAt(offset),
                        VmTypeComparer.NameOnly.Equals(entry.Type, TypeSystem.Object)
                            ? null
                            : Seq(Castclass, _session.Import(entry.Type)));
                case VmSlotKind.ValueType:
                    return LoadBoxed(Seq(Ldloc, _stackObjects), At(offset), entry.Type);
                case VmSlotKind.ByRef:
                    return LoadReference(offset, entry.Type);
                default:
                    return LoadPrimitive(offset, entry.Kind);
            }
        }

        private List<Instruction> StoreEntry(int offset, TypeSig type, IEnumerable<Instruction> value)
        {
            VmValueKind kind = KindOf(type);
            switch (kind)
            {
                case VmValueKind.Object:
                    return StoreObject(offset, value);
                case VmValueKind.ValueType:
                    return StoreBoxed(Seq(Ldloc, _stackObjects), At(offset), type, value);
                default:
                    return StorePrimitive(offset, kind, value);
            }
        }

        private static VmValueKind KindOf(TypeSig type)
        {
            while (true)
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
                        return VmValueKind.Int32;
                    case ElementType.I8:
                    case ElementType.U8:
                        return VmValueKind.Int64;
                    case ElementType.R4:
                    case ElementType.R8:
                        return VmValueKind.Float;
                    case ElementType.String:
                    case ElementType.Class:
                    case ElementType.Array:
                    case ElementType.SZArray:
                        return VmValueKind.Object;
                    case ElementType.Ptr:
                    case ElementType.I:
                    case ElementType.U:
                    case ElementType.FnPtr:
                        return VmValueKind.NativeInt;
                    case ElementType.GenericInst:
                        return type.GetInnermostElementType().ElementType == ElementType.ValueType
                            ? VmValueKind.ValueType
                            : VmValueKind.Object;
                    case ElementType.ValueType:
                    case ElementType.Object:
                        TypeDef def = type.ResolveOrThrow();
                        if (type.IsEnumLike())
                        {
                            TypeSig underlying = def.GetEnumUnderlyingType() ?? def.Fields[0].FieldType;
                            type = underlying;
                            continue;
                        }
                        return type.IsValueTypeLike() ? VmValueKind.ValueType : VmValueKind.Object;
                    case ElementType.CModReqd:
                    case ElementType.CModOpt:
                    case ElementType.Sentinel:
                    case ElementType.Pinned:
                        type = type.GetInnermostElementType();
                        continue;
                    case ElementType.Var:
                    case ElementType.MVar:
                        return VmValueKind.ValueType;
                    default:
                        throw new VmException("Unexpected element type " + type.ElementType + " of type " + type);
                }
            }
        }

        private static int LaneOf(ElementType type)
        {
            switch (type)
            {
                case ElementType.Boolean:
                case ElementType.I1:
                case ElementType.U1:
                    return SByteLane;
                case ElementType.Char:
                case ElementType.I2:
                case ElementType.U2:
                    return Int16Lane;
                case ElementType.I4:
                case ElementType.U4:
                    return Int32Lane;
                case ElementType.I8:
                case ElementType.U8:
                    return Int64Lane;
                case ElementType.R4:
                    return SingleLane;
                case ElementType.R8:
                    return DoubleLane;
                case ElementType.Ptr:
                case ElementType.I:
                case ElementType.U:
                case ElementType.FnPtr:
                    return NativeIntLane;
                default:
                    return -1;
            }
        }

        private List<Instruction> StorageAddress(IEnumerable<Instruction> offset)
        {
            return Seq(Ldloc, _storage, offset, Add);
        }

        private List<Instruction> LoadFromStorage(TypeSig type, IEnumerable<Instruction> offset)
        {
            ElementType elementType = type.GetUnderlyingElementType();
            OpCode load;
            switch (elementType)
            {
                case ElementType.Boolean:
                case ElementType.U1:
                    load = Ldind_U1;
                    break;
                case ElementType.I1:
                    load = Ldind_I1;
                    break;
                case ElementType.Char:
                case ElementType.U2:
                    load = Ldind_U2;
                    break;
                case ElementType.I2:
                    load = Ldind_I2;
                    break;
                case ElementType.I4:
                case ElementType.U4:
                    load = LoadInt32();
                    break;
                case ElementType.I8:
                case ElementType.U8:
                    load = Ldind_I8;
                    break;
                case ElementType.R4:
                    load = Ldind_R4;
                    break;
                case ElementType.R8:
                    load = Ldind_R8;
                    break;
                case ElementType.Ptr:
                case ElementType.I:
                case ElementType.U:
                case ElementType.FnPtr:
                    load = Ldind_I;
                    break;
                default:
                    throw new VmException("Unexpected element type " + elementType);
            }

            return Seq(StorageAddress(offset), load);
        }

        private static bool IsArrayBoxed(TypeSig type)
        {
            return (type is GenericInstSig generic &&
                    generic.GenericType.TypeName == "Nullable`1" &&
                    generic.GenericArguments.Count == 1) ||
                   type.StripModifiersAndPinned() is GenericSig;
        }

        private List<Instruction> BoxValue(TypeSig type, IEnumerable<Instruction> value)
        {
            if (type.IsByRefLike())
            {
                throw new VmException("Cannot virtualize method " + _method.FullName + " because it uses ref struct " + type);
            }

            if (IsArrayBoxed(type))
            {
                TypeSig imported = _session.Import(type);
                return Seq(Ldc_I4, 1, Newarr, imported, Dup, Ldc_I4, 0, value, Stelem, imported);
            }

            return Seq(value, Box, _session.Import(type));
        }

        private List<Instruction> StoreBoxed(
            IEnumerable<Instruction> array,
            IEnumerable<Instruction> index,
            TypeSig type,
            IEnumerable<Instruction> value)
        {
            return Seq(array, index, BoxValue(type, value), Stelem_Ref);
        }

        private List<Instruction> LoadBoxed(
            IEnumerable<Instruction> array,
            IEnumerable<Instruction> index,
            TypeSig type)
        {
            if (IsArrayBoxed(type))
            {
                return Seq(
                    array, index, Ldelem_Ref,
                    Castclass, _session.Import(new SZArraySig(type)),
                    Ldc_I4, 0, Ldelem, _session.Import(type));
            }

            if (type.IsByRefLike())
            {
                throw new VmException("Cannot virtualize method " + _method.FullName + " because it uses ref struct " + type);
            }

            return Seq(array, index, Ldelem_Ref, Unbox_Any, _session.Import(type));
        }

        private int AddThunk(
            TypeSig returnType,
            IEnumerable<TypeSig> parameterTypes,
            Func<Parameter[], IEnumerable<Instruction>> makeBody)
        {
            MethodDef thunk = _session.CreateMethod(
                _method.DeclaringType,
                MethodAttributes.Private | MethodAttributes.Static,
                _session.Import(returnType.StripModifiers()));

            if (_method.HasGenericParameters)
            {
                thunk.MethodSig.Generic = true;
                thunk.MethodSig.GenParamCount = (uint)_method.GenericParameters.Count;
                foreach (GenericParam parameter in _method.GenericParameters)
                {
                    GenericParamUser copy = new GenericParamUser(parameter.Number, parameter.Flags, parameter.Name);
                    foreach (GenericParamConstraint constraint in parameter.GenericParamConstraints)
                    {
                        copy.GenericParamConstraints.Add(new GenericParamConstraintUser(constraint.Constraint));
                    }
                    thunk.GenericParameters.Add(copy);
                }
            }

            Parameter[] parameters = parameterTypes
                .Select(type => type == null ? null : thunk.AddParameter(_session.Import(type)))
                .ToArray();

            foreach (Instruction instr in Seq(makeBody(parameters), Ret))
            {
                thunk.Body.Instructions.Add(instr);
            }

            _thunks.Add(thunk);
            return _thunks.Count - 1;
        }

        private const int RefOwner = 0;
        private const int RefIndex = 1;
        private const int RefObjects = 2;
        private const int RefStorage = 3;

        private TypeSig[] RefParameterTypes()
        {
            return new[] { TypeSystem.Object, TypeSystem.IntPtr, new SZArraySig(TypeSystem.Object), TypeSystem.IntPtr };
        }

        private int RefThunk(TypeSig type, Func<Parameter[], IEnumerable<Instruction>> makeBody)
        {
            return AddThunk(new ByRefSig(type), RefParameterTypes(), makeBody);
        }

        private List<Instruction> LoadReference(int offset, TypeSig referenceType)
        {
            return Seq(
                ObjectAt(offset), ValueAddress(offset), LoadInt32(), Ldloc, _objectsStorage,
                Ldloc, _storage, CallThunk(() => FunctionAt(offset), _session.CallSite(referenceType, RefParameterTypes())));
        }

        private List<Instruction> CallThunk(Func<IEnumerable<Instruction>> loadIndex, MethodSig callSite)
        {
            if (GenericContext)
            {
                return Seq(Ldloc, _thunkLocal, loadIndex, Ldelem_I, Calli, callSite);
            }

            if (_thunkField == null)
            {
                _thunkField = _session.CreateField(
                    _method.DeclaringType,
                    FieldAttributes.Private | FieldAttributes.Static,
                    new SZArraySig(TypeSystem.IntPtr));
            }

            return Seq(Ldsfld, _thunkField, loadIndex, Ldelem_I, Calli, callSite);
        }

        private bool IsVolatile(Instruction instruction)
        {
            Instruction prev = PreviousOf(instruction);
            return prev != null && prev.OpCode.Code == Code.Volatile;
        }

        private List<Instruction> Access(Instruction original, Instruction access)
        {
            return Seq(IsVolatile(original) ? Instruction.Create(Volatile) : null, access);
        }

        private ITypeDefOrRef ConstrainedType(Instruction instruction)
        {
            if (instruction.OpCode.Code == Code.Call || instruction.OpCode.Code == Code.Callvirt)
            {
                Instruction prev = PreviousOf(instruction);
                if (prev != null && prev.OpCode.Code == Code.Constrained)
                {
                    return (ITypeDefOrRef)prev.Operand;
                }
            }
            return null;
        }
    }
}
