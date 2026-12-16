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
        private VmHandlerTable BuildHandlerTable()
        {
            VmHandlerTable h = new VmHandlerTable();

            VmOpIdentity Plain(Instruction i, VmAbstractStack s) => new VmOpIdentity(i.OpCode.Code);
            VmStackSlot[] Top(VmAbstractStack s, int count) => s.Stack.Take(count).Reverse().ToArray();
            TypeSig OperandType(Instruction i) => ((ITypeDefOrRef)i.Operand).ToTypeSig();

            VmOpIdentity Types(Instruction i, VmAbstractStack s, int count) =>
                new VmOpIdentity(
                    i.OpCode.Code,
                    Top(s, count)
                        .Select(e => TypeId(e.Type))
                        .Concat(i.Operand is ITypeDefOrRef t ? new[] { TypeId(t.ToTypeSig()) } : new int[0]));

            IEnumerable<int> StackSignature(VmAbstractStack s) =>
                s.Stack.SelectMany(e => new[] { (int)e.Kind, TypeId(e.Type) });

            List<Instruction> Result(Instruction i, VmAbstractStack s, int offset, IEnumerable<Instruction> value) =>
                StoreEntry(offset, Execute(s, i).Stack.Peek().Type, value);

            List<Instruction> Push(Instruction i, VmAbstractStack s, IEnumerable<Instruction> value, int operandBytes = 0) =>
                Seq(Result(i, s, 0, value), PopStack(-1), AdvanceIp(operandBytes));

            List<Instruction> Jump(Instruction i, VmAbstractStack s) =>
                Seq(Ldloc, _programBase, ReadOperand(0), Add, Stloc, _ip);

            void Set(VmOpHandler handler, params Code[] codes)
            {
                for (int c = 0; c < codes.Length; c++)
                {
                    h[(int)codes[c]] = handler;
                }
            }

            IEnumerable<byte> none = Enumerable.Empty<byte>();

            Set(new VmOpHandler(Plain, (i, s) => Seq(Nop)), Code.Nop, Code.Volatile, Code.Constrained);
            Set(new VmOpHandler(Plain, (i, s) => Push(i, s, Seq(Ldnull))), Code.Ldnull);
            Set(new VmOpHandler(
                Plain,
                (i, s) => Push(i, s, ReadOperand(0), OperandSize),
                (i, s) => OperandSize,
                (i, s) => Encode((int)i.Operand, 4)), Code.Ldc_I4);
            Set(new VmOpHandler(
                Plain,
                (i, s) => Push(i, s, Seq(Ldloc, _ip, Ldloc, _operandOffset8, Add, Ldind_I8), Int64Size),
                (i, s) => Int64Size,
                (i, s) => Encode((long)i.Operand, 8)), Code.Ldc_I8);
            Set(new VmOpHandler(
                Plain,
                (i, s) => Push(i, s, Seq(Ldloc, _ip, Ldloc, _operandOffset, Add, Ldind_R4, Conv_R8), OperandSize),
                (i, s) => OperandSize,
                (i, s) => Encode(BitConverter.ToInt32(BitConverter.GetBytes((float)i.Operand), 0), 4)), Code.Ldc_R4);
            Set(new VmOpHandler(
                Plain,
                (i, s) => Push(i, s, Seq(Ldloc, _ip, Ldloc, _operandOffset8, Add, Ldind_R8), Int64Size),
                (i, s) => Int64Size,
                (i, s) => Encode(BitConverter.DoubleToInt64Bits((double)i.Operand), 8)), Code.Ldc_R8);
            Set(new VmOpHandler(
                Plain,
                (i, s) => Seq(
                    StoreFunction(0, FunctionAt(1)),
                    ValueAddress(0), ValueAddress(1), Ldind_I8, Stind_I8,
                    StoreObject(0, ObjectAt(1)),
                    PopStack(-1))), Code.Dup);
            Set(new VmOpHandler(Plain, (i, s) => PopStack(1)), Code.Pop);
            Set(new VmOpHandler(Plain, (i, s) => Seq(Nop)), Code.Ret);

            VmStorageSlot ArgumentSlot(Instruction i) => _argumentSlots[((Parameter)i.Operand).Index];
            VmStorageSlot LocalSlot(Instruction i) => _localSlots[((Local)i.Operand).Index];

            Set(new VmOpHandler(
                (i, s) => new VmOpIdentity(
                    i.OpCode.Code,
                    (int)ArgumentSlot(i).Kind,
                    TypeId(VmTypeSystemView.ParameterType((Parameter)i.Operand, _method))),
                (i, s) =>
                {
                    VmStorageSlot slot = ArgumentSlot(i);
                    TypeSig type = VmTypeSystemView.ParameterType((Parameter)i.Operand, _method);
                    if (slot.Kind == VmStorageKind.ArgumentRef)
                    {
                        return Seq(
                            StoreObject(0, Seq(Ldloc, _objectsStorage, ReadOperand(0), Ldelem_Ref)),
                            StorePrimitive(0, VmValueKind.Int32, Seq(Ldc_I4_0)),
                            StoreFunction(0, ReadOperand(OperandSize)),
                            PopStack(-1),
                            AdvanceIp(2 * OperandSize));
                    }

                    List<Instruction> load;
                    if (slot.Kind == VmStorageKind.Object)
                    {
                        load = Seq(Ldloc, _objectsStorage, ReadOperand(0), Ldelem_Ref);
                    }
                    else if (slot.Kind == VmStorageKind.BoxedValueType)
                    {
                        load = LoadBoxed(Seq(Ldloc, _objectsStorage), ReadOperand(0), type);
                    }
                    else if (slot.Kind <= VmStorageKind.DoubleLane)
                    {
                        load = LoadFromStorage(type, ReadOperand(0));
                    }
                    else
                    {
                        throw new VmException("Unexpected argument slot kind: " + slot.Kind);
                    }

                    return Push(i, s, load, OperandSize);
                },
                (i, s) => ArgumentSlot(i).Kind == VmStorageKind.ArgumentRef ? 2 * OperandSize : OperandSize,
                (i, s) =>
                {
                    VmStorageSlot slot = ArgumentSlot(i);
                    IEnumerable<byte> encoded = Encode(slot.Index, 4);
                    if (slot.Kind != VmStorageKind.ArgumentRef)
                    {
                        return encoded.Concat(none);
                    }

                    int refThunkIndex = Cached(("argref", slot.Type.Next.FullName), () =>
                        RefThunk(slot.Type.Next, p => Seq(Ldarg, p[RefOwner], Unbox_Any, TypeSystem.IntPtr)));
                    return encoded.Concat(Encode(refThunkIndex, 4));
                }), Code.Ldarg);

            Set(new VmOpHandler(
                (i, s) => new VmOpIdentity(i.OpCode.Code, (int)LocalSlot(i).Kind, TypeId(LocalSlot(i).Type)),
                (i, s) =>
                {
                    VmStorageSlot slot = LocalSlot(i);
                    List<Instruction> pushInstrs;
                    if (slot.Kind == VmStorageKind.BoxedValueType)
                    {
                        pushInstrs = StoreBoxed(
                            Seq(Ldloc, _stackObjects),
                            At(0),
                            slot.Type,
                            LoadBoxed(Seq(Ldloc, _objectsStorage), ReadOperand(0), slot.Type));
                    }
                    else if (slot.Kind == VmStorageKind.Object)
                    {
                        pushInstrs = StoreObject(0, Seq(Ldloc, _objectsStorage, ReadOperand(0), Ldelem_Ref));
                    }
                    else if (slot.Kind <= VmStorageKind.DoubleLane)
                    {
                        VmValueKind[] laneKinds =
                        {
                            VmValueKind.Int32, VmValueKind.Int32, VmValueKind.Int32,
                            VmValueKind.Int64, VmValueKind.NativeInt, VmValueKind.Float, VmValueKind.Float
                        };
                        pushInstrs = Seq(
                            StorePrimitive(0, laneKinds[(int)slot.Kind], LoadFromStorage(slot.Type, ReadOperand(0))),
                            StoreObject(0, Seq(Ldnull)));
                    }
                    else
                    {
                        throw new VmException("Reference-storage local loads are not supported.");
                    }

                    return Seq(pushInstrs, PopStack(-1), AdvanceIp(OperandSize));
                },
                (i, s) => OperandSize,
                (i, s) => Encode(LocalSlot(i).Index, 4)), Code.Ldloc);

            List<Instruction> Store(VmStackSlot entry, VmStorageSlot slot)
            {
                List<Instruction> writeSlot;
                if (slot.Kind <= VmStorageKind.DoubleLane &&
                    entry.Kind != VmSlotKind.ValueType &&
                    entry.Kind != VmSlotKind.Object)
                {
                    OpCode[] storeInds = { Stind_I1, Stind_I2, Stind_I4, Stind_I8, Stind_I, Stind_R4, Stind_R8 };
                    writeSlot = Seq(
                        StorageAddress(ReadOperand(0)),
                        entry.Kind == VmSlotKind.ByRef ? LoadReference(1, entry.Type) : LoadPrimitive(1, entry.Kind),
                        storeInds[slot.Lane]);
                }
                else if (slot.Kind == VmStorageKind.BoxedValueType && entry.Kind == VmSlotKind.ValueType)
                {
                    writeSlot = StoreBoxed(
                        Seq(Ldloc, _objectsStorage),
                        ReadOperand(0),
                        entry.Type,
                        LoadBoxed(Seq(Ldloc, _stackObjects), At(1), entry.Type));
                }
                else if (slot.Kind == VmStorageKind.Object && entry.Kind == VmSlotKind.Object)
                {
                    writeSlot = Seq(Ldloc, _objectsStorage, ReadOperand(0), ObjectAt(1), Stelem_Ref);
                }
                else
                {
                    throw new VmException(string.Format("Unexpected stack kind {0} for slot kind {1}", entry.Kind, slot.Kind));
                }

                return Seq(writeSlot, AdvanceIp(OperandSize), PopStack(1));
            }

            Set(new VmOpHandler(
                (i, s) => new VmOpIdentity(
                    i.OpCode.Code,
                    (int)LocalSlot(i).Kind,
                    (int)Top(s, 1)[0].Kind,
                    TypeId(Top(s, 1)[0].Type)),
                (i, s) => Store(Top(s, 1)[0], LocalSlot(i)),
                (i, s) => OperandSize,
                (i, s) => Encode(LocalSlot(i).Index, 4)), Code.Stloc);

            Set(new VmOpHandler(
                (i, s) =>
                {
                    if (ArgumentSlot(i).Kind == VmStorageKind.ArgumentRef)
                    {
                        throw new VmException("Cannot virtualize " + _method.FullName + ": reassigns ByRef argument.");
                    }
                    return new VmOpIdentity(i.OpCode.Code, TypeId(ArgumentSlot(i).Type), TypeId(Top(s, 1)[0].Type));
                },
                (i, s) => Store(Top(s, 1)[0], ArgumentSlot(i)),
                (i, s) => OperandSize,
                (i, s) => Encode(ArgumentSlot(i).Index, 4)), Code.Starg);

            VmOpHandler AddressOf(Func<Instruction, VmStorageSlot> slotOf, Func<Instruction, VmOpIdentity> build) => new VmOpHandler(
                (i, s) => build(i),
                (i, s) =>
                {
                    VmStorageSlot slot = slotOf(i);
                    if ((int)slot.Kind > 8)
                    {
                        throw new VmException("Unexpected slot kind for address-of: " + slot.Kind);
                    }
                    return Seq(
                        StorePrimitive(0, VmValueKind.Int32, ReadOperand(0)),
                        StoreFunction(0, ReadOperand(OperandSize)),
                        PopStack(-1),
                        AdvanceIp(2 * OperandSize));
                },
                (i, s) => 2 * OperandSize,
                (i, s) =>
                {
                    VmStorageSlot slot = slotOf(i);
                    int thunkIdx = Cached(("slotref", slot.Type.FullName), () => RefThunk(slot.Type, p =>
                    {
                        if (slot.Kind <= VmStorageKind.DoubleLane)
                        {
                            return Seq(Ldarg, p[RefStorage], Ldarg, p[RefIndex], Add);
                        }

                        if (slot.Kind != VmStorageKind.BoxedValueType && slot.Kind != VmStorageKind.Object)
                        {
                            throw new VmException("Unexpected slot kind for ref thunk: " + slot.Kind);
                        }

                        List<Instruction> suffix = slot.Kind == VmStorageKind.BoxedValueType && IsArrayBoxed(slot.Type)
                            ? Seq(Ldelem_Ref, Castclass, _session.Import(new SZArraySig(slot.Type)), Ldc_I4, 0, Ldelema, _session.Import(slot.Type))
                            : slot.Kind == VmStorageKind.BoxedValueType
                                ? Seq(Ldelem_Ref, Unbox, _session.Import(slot.Type))
                                : Seq(Ldelema, TypeSystem.Object);

                        return Seq(Ldarg, p[RefObjects], Ldarg, p[RefIndex], suffix);
                    }));

                    return Encode(slot.Index, 4).Concat(Encode(thunkIdx, 4));
                });

            Set(AddressOf(LocalSlot, i => new VmOpIdentity(i.OpCode.Code, (int)LocalSlot(i).Kind, TypeId(LocalSlot(i).Type))), Code.Ldloca);
            Set(AddressOf(ArgumentSlot, i =>
            {
                if (ArgumentSlot(i).Kind == VmStorageKind.ArgumentRef)
                {
                    throw new VmException("Cannot virtualize " + _method.FullName + ": takes address of ByRef argument.");
                }
                return new VmOpIdentity(
                    i.OpCode.Code,
                    (int)ArgumentSlot(i).Kind,
                    TypeId(VmTypeSystemView.ParameterType((Parameter)i.Operand, _method)));
            }), Code.Ldarga);

            Set(new VmOpHandler(
                Plain,
                (i, s) =>
                {
                    using (VmTempLocals.Scope scope = _temps.Open())
                    {
                        Local xor = scope.Allocate(TypeSystem.Byte);
                        Local length = scope.Allocate(TypeSystem.Int32);
                        Local end = scope.Allocate(new PtrSig(TypeSystem.Byte));
                        Local destination = scope.Allocate(new PtrSig(TypeSystem.Byte));
                        Instruction allocated = Label();
                        Instruction loop = Label();
                        Instruction done = Label();
                        IMethod fromChars = Cached("string(char*)", () => new MemberRefUser(
                            _session.Module,
                            ".ctor",
                            MethodSig.CreateInstance(TypeSystem.Void, new PtrSig(TypeSystem.Char)),
                            TypeSystem.String.ToTypeDefOrRef()));

                        return Push(i, s, Seq(
                            Ldloc, _stringBuffer, Ldnull, Bne_Un, allocated,
                            Ldc_I4, _largestString, Newarr, TypeSystem.Byte, Stloc, _stringBuffer,
                            allocated,
                            Ldloc, _ip, Dup, Ldind_I1, Stloc, xor,
                            Ldc_I4, 4, Add, Stloc, _ip,
                            ReadOperand(0), Stloc, length,
                            Ldloc, _ip, Ldc_I4, OperandSize, Add, Stloc, _ip,
                            Ldloc, _ip, Ldloc, length, Add, Stloc, end,
                            Ldloc, _stringBuffer, Ldc_I4, 0, Ldelema, TypeSystem.Byte, Stloc, destination,
                            loop, Ldloc, _ip, Ldloc, end, Beq, done,
                            Ldloc, destination, Ldloc, _ip, Ldind_I1, Ldloc, xor, Xor, Stind_I1,
                            Ldloc, _ip, Ldc_I4, 1, Add, Stloc, _ip,
                            Ldloc, destination, Ldc_I4, 1, Add, Stloc, destination,
                            Br, loop,
                            done, Ldloc, _stringBuffer, Ldc_I4, 0, Ldelema, TypeSystem.Byte, Newobj, fromChars));
                    }
                },
                (i, s) => 4 + OperandSize + 2 * (((string)i.Operand).Length + 1),
                (i, s) =>
                {
                    string value = (string)i.Operand;
                    if (value.IndexOf('\0') >= 0)
                    {
                        throw new VmException("String literal contains embedded NUL character.");
                    }

                    byte xor = (byte)_random.Next(1, 256);
                    byte[] bytes = new byte[2 * (value.Length + 1)];
                    Buffer.BlockCopy(value.ToCharArray(), 0, bytes, 0, value.Length * 2);
                    _largestString = Math.Max(_largestString, bytes.Length);
                    return new byte[] { xor, 0, 0, 0 }
                        .Concat(Encode(bytes.Length, 4))
                        .Concat(bytes.Select(b => (byte)(b ^ xor)))
                        .ToList();
                }), Code.Ldstr);

            List<Instruction> CallSequence(
                TypeSig[] parameters,
                TypeSig returnType,
                VmStackSlot[] entries,
                int extra,
                IEnumerable<Instruction> call,
                int operandBytes)
            {
                TypeSig type = returnType.StripModifiers();
                if (type is ByRefSig)
                {
                    throw new VmException("Calls returning by-ref are not supported by VM.");
                }

                int depth = parameters.Length + extra;
                List<Instruction> invoke = Seq(
                    Enumerable.Range(0, parameters.Length).SelectMany(n => LoadEntry(depth - n, entries[n])),
                    call);

                return Seq(
                    type.IsVoid() ? invoke : StoreEntry(depth, type, invoke),
                    PopStack(depth - (type.IsVoid() ? 0 : 1)),
                    AdvanceIp(operandBytes));
            }

            (TypeSig returnType, TypeSig[] parameters) CallShape(Instruction i, VmAbstractStack s)
            {
                IMethod callee = (IMethod)i.Operand;
                TypeSig declaring = callee.DeclaringType.ToTypeSig();
                if (i.OpCode.Code == Code.Newobj)
                {
                    return (
                        declaring.IsValueTypeLike() ? TypeSystem.Object : declaring,
                        callee.MethodSig.Params.Select(t => t.ResolveInScope(callee)).ToArray());
                }

                TypeSig[] parameters = (callee.MethodSig.HasThis
                        ? new[] { declaring.IsValueTypeLike() ? (TypeSig)new ByRefSig(declaring) : declaring }
                        : new TypeSig[0])
                    .Concat(callee.MethodSig.Params)
                    .Select(t => t.ResolveInScope(callee))
                    .ToArray();

                if (ConstrainedType(i) != null)
                {
                    parameters[0] = Top(s, parameters.Length)[0].Type;
                }

                return (callee.MethodSig.RetType.ResolveInScope(callee), parameters);
            }

            Set(new VmOpHandler(
                (i, s) =>
                {
                    ITypeDefOrRef constrained = ConstrainedType(i);
                    return new VmOpIdentity(i.OpCode.Code, NameId(((IMethod)i.Operand).FullName))
                        .With(constrained != null ? new[] { TypeId(constrained.ToTypeSig()) } : new int[0])
                        .With(StackSignature(s));
                },
                (i, s) =>
                {
                    var shape = CallShape(i, s);
                    return CallSequence(
                        shape.parameters,
                        shape.returnType,
                        Top(s, shape.parameters.Length),
                        0,
                        CallThunk(() => ReadOperand(0), _session.CallSite(shape.returnType, shape.parameters)),
                        OperandSize);
                },
                (i, s) => OperandSize,
                (i, s) => Encode(Cached((i.OpCode.Code, s, ((IMethod)i.Operand).FullName, ConstrainedType(i)?.FullName), () =>
                {
                    IMethod callee = (IMethod)i.Operand;
                    ITypeDefOrRef constrained = ConstrainedType(i);
                    var shape = CallShape(i, s);
                    return AddThunk(shape.returnType, shape.parameters, p =>
                    {
                        IEnumerable<Instruction> loads = p.Select(parameter => Instruction.Create(Ldarg, parameter));
                        if (i.OpCode.Code != Code.Newobj)
                        {
                            return Seq(
                                loads,
                                constrained != null ? Seq(Constrained, _session.Import(constrained.ToTypeSig())) : null,
                                i.OpCode,
                                _session.Import(callee));
                        }

                        List<Instruction> construct = Seq(loads, Newobj, _session.Import(callee));
                        return callee.DeclaringType.ToTypeSig().IsValueTypeLike()
                            ? BoxValue(callee.DeclaringType.ToTypeSig(), construct)
                            : construct;
                    });
                }), 4)), Code.Call, Code.Callvirt, Code.Newobj);

            Set(new VmOpHandler(
                (i, s) => new VmOpIdentity(i.OpCode.Code, NameId(((MethodSig)i.Operand).ToString())).With(StackSignature(s)),
                (i, s) =>
                {
                    MethodSig site = (MethodSig)i.Operand;
                    TypeSig[] parameters = (site.HasThis ? new[] { TypeSystem.Object } : new TypeSig[0])
                        .Concat(site.Params)
                        .ToArray();
                    return CallSequence(
                        parameters,
                        site.RetType,
                        Top(s, parameters.Length + 1),
                        1,
                        Seq(
                            LoadPrimitive(1, VmSlotKind.NativeInt),
                            Calli,
                            new MethodSig(
                                site.CallingConvention,
                                0,
                                _session.Import(site.RetType),
                                site.Params.Select(_session.Import).ToList())),
                        0);
                }), Code.Calli);

            Set(new VmOpHandler((i, s) => Types(i, s, 1),
                (i, s) => Result(i, s, 1, Seq(LoadEntry(1, Top(s, 1)[0]), Box, _session.Import(OperandType(i))))), Code.Box);
            Set(new VmOpHandler((i, s) => Types(i, s, 1),
                (i, s) => Result(i, s, 1, Seq(LoadEntry(1, Top(s, 1)[0]), Unbox_Any, (ITypeDefOrRef)i.Operand))), Code.Unbox_Any);
            Set(new VmOpHandler((i, s) => Types(i, s, 0),
                (i, s) => Seq(LoadEntry(1, Execute(s, i).Stack.Peek()), Castclass, _session.Import(OperandType(i)), Pop)), Code.Castclass);
            Set(new VmOpHandler((i, s) => Types(i, s, 0),
                (i, s) => Result(i, s, 1, Seq(ObjectAt(1), Isinst, _session.Import(OperandType(i))))), Code.Isinst);
            Set(new VmOpHandler((i, s) => Types(i, s, 0),
                (i, s) => Push(i, s, Seq(Sizeof, _session.Import(OperandType(i))))), Code.Sizeof);
            Set(new VmOpHandler(
                (i, s) => new VmOpIdentity(i.OpCode.Code, TypeId(OperandType(i)), (int)Top(s, 1)[0].Kind),
                (i, s) => Result(i, s, 1, Seq(LoadValue(1, Top(s, 1)[0].Kind), Newarr, _session.Import(OperandType(i))))), Code.Newarr);
            Set(new VmOpHandler((i, s) => Types(i, s, 1),
                (i, s) => Result(i, s, 1, Seq(ObjectAt(1), Castclass, _session.Import(Top(s, 1)[0].Type), Ldlen))), Code.Ldlen);

            Set(new VmOpHandler(
                (i, s) =>
                {
                    int tokenId;
                    if (i.Operand is IMethod mTok && mTok.IsMethod)
                    {
                        tokenId = NameId(mTok.FullName);
                    }
                    else if (i.Operand is ITypeDefOrRef tTok)
                    {
                        tokenId = NameId(tTok.ToTypeSig().FullName);
                    }
                    else if (i.Operand is IField fTok && fTok.IsField)
                    {
                        tokenId = NameId(fTok.FullName);
                    }
                    else
                    {
                        throw new VmException("Unexpected ldtoken operand: " + i.Operand);
                    }
                    return new VmOpIdentity(i.OpCode.Code, tokenId);
                },
                (i, s) =>
                {
                    object importedToken;
                    if (i.Operand is IMethod mTok && mTok.IsMethod)
                    {
                        importedToken = _session.Import(mTok);
                    }
                    else if (i.Operand is ITypeDefOrRef tTok)
                    {
                        importedToken = _session.Import(tTok.ToTypeSig());
                    }
                    else if (i.Operand is IField fTok && fTok.IsField)
                    {
                        importedToken = _session.Import(fTok);
                    }
                    else
                    {
                        throw new VmException("Unexpected ldtoken operand: " + i.Operand);
                    }
                    return Push(i, s, Seq(Ldtoken, importedToken));
                }), Code.Ldtoken);

            Set(new VmOpHandler(
                (i, s) => new VmOpIdentity(i.OpCode.Code, NameId(((IMethod)i.Operand).FullName)),
                (i, s) => Push(i, s, Seq(Ldftn, _session.Import((IMethod)i.Operand)))), Code.Ldftn);
            Set(new VmOpHandler(
                (i, s) => new VmOpIdentity(i.OpCode.Code, TypeId(Top(s, 1)[0].Type), NameId(((IMethod)i.Operand).FullName)),
                (i, s) => Result(i, s, 1, Seq(LoadEntry(1, Top(s, 1)[0]), Ldvirtftn, _session.Import((IMethod)i.Operand)))), Code.Ldvirtftn);

            int Getter(Instruction i, TypeSig[] owner) => Cached(
                ("getter", owner.Select(t => t.FullName).FirstOrDefault(), ((IField)i.Operand).DeclaringType.FullName, ((IField)i.Operand).FullName, IsVolatile(i)),
                () => AddThunk(VmAbstractStack.FieldTypeInScope((IField)i.Operand), owner, p => Seq(
                    p.Select(parameter => Instruction.Create(Ldarg, parameter)),
                    Access(i, new Instruction(owner.Length > 0 ? Ldfld : Ldsfld, _session.Import((IField)i.Operand))))));

            Set(new VmOpHandler(
                (i, s) => new VmOpIdentity(i.OpCode.Code, TypeId(Top(s, 1)[0].Type), NameId(((IField)i.Operand).FullName)),
                (i, s) => Seq(
                    Result(i, s, 1, Seq(
                        LoadEntry(1, Top(s, 1)[0]),
                        CallThunk(() => ReadOperand(0), _session.CallSite(VmAbstractStack.FieldTypeInScope((IField)i.Operand), new[] { Top(s, 1)[0].Type })))),
                    AdvanceIp(OperandSize)),
                (i, s) => OperandSize,
                (i, s) => Encode(Getter(i, new[] { Top(s, 1)[0].Type }), 4)), Code.Ldfld);

            Set(new VmOpHandler(
                (i, s) => new VmOpIdentity(i.OpCode.Code, NameId(((IField)i.Operand).FullName)),
                (i, s) => Push(
                    i, s,
                    CallThunk(() => ReadOperand(0), _session.CallSite(VmAbstractStack.FieldTypeInScope((IField)i.Operand), new TypeSig[0])),
                    OperandSize),
                (i, s) => OperandSize,
                (i, s) => Encode(Getter(i, new TypeSig[0]), 4)), Code.Ldsfld);

            Set(new VmOpHandler(
                (i, s) => new VmOpIdentity(i.OpCode.Code, TypeId(Top(s, 2)[0].Type), TypeId(Top(s, 2)[1].Type), NameId(((IField)i.Operand).FullName)),
                (i, s) => Seq(
                    LoadEntry(2, Top(s, 2)[0]),
                    LoadEntry(1, Top(s, 2)[1]),
                    Access(i, new Instruction(Stfld, _session.Import((IField)i.Operand))),
                    PopStack(2))), Code.Stfld);

            Set(new VmOpHandler(
                (i, s) => new VmOpIdentity(i.OpCode.Code, TypeId(Top(s, 1)[0].Type), NameId(((IField)i.Operand).FullName)),
                (i, s) => Seq(
                    LoadEntry(1, Top(s, 1)[0]),
                    Access(i, new Instruction(Stsfld, _session.Import((IField)i.Operand))),
                    PopStack(1))), Code.Stsfld);

            Set(new VmOpHandler(
                (i, s) => new VmOpIdentity(i.OpCode.Code, TypeId(Top(s, 2)[0].Type), (int)Top(s, 2)[1].Kind),
                (i, s) => Seq(
                    Result(i, s, 2, Seq(
                        LoadEntry(2, Top(s, 2)[0]),
                        Castclass, _session.Import(Top(s, 2)[0].Type),
                        LoadValue(1, Top(s, 2)[1].Kind),
                        i.OpCode)),
                    PopStack(1))),
                Code.Ldelem_I1, Code.Ldelem_U1, Code.Ldelem_I2, Code.Ldelem_U2, Code.Ldelem_I4, Code.Ldelem_U4,
                Code.Ldelem_I8, Code.Ldelem_I, Code.Ldelem_R4, Code.Ldelem_R8);

            Set(new VmOpHandler(
                (i, s) => Types(i, s, 2),
                (i, s) => Seq(Result(i, s, 2, Seq(LoadEntry(2, Top(s, 2)[0]), LoadEntry(1, Top(s, 2)[1]), Ldelem_Ref)), PopStack(1))),
                Code.Ldelem_Ref);

            Set(new VmOpHandler(
                (i, s) => new VmOpIdentity(i.OpCode.Code, (int)Top(s, 2)[1].Kind, TypeId(Top(s, 2)[0].Type), TypeId(OperandType(i))),
                (i, s) => Seq(
                    Result(i, s, 2, Seq(LoadValue(2, Top(s, 2)[0].Kind), LoadEntry(1, Top(s, 2)[1]), Ldelem, _session.Import(OperandType(i)))),
                    PopStack(1))), Code.Ldelem);

            Set(new VmOpHandler(
                (i, s) => Types(i, s, 3),
                (i, s) => Seq(
                    Top(s, 3).SelectMany((e, n) => LoadEntry(3 - n, e)),
                    new Instruction(i.OpCode, i.Operand),
                    PopStack(3))),
                Code.Stelem_I, Code.Stelem_I1, Code.Stelem_I2, Code.Stelem_I4, Code.Stelem_I8, Code.Stelem_R4, Code.Stelem_R8, Code.Stelem_Ref, Code.Stelem);

            List<Instruction> FieldReference(VmStackSlot owner)
            {
                List<Instruction> prep = null;
                if (owner != null)
                {
                    if (owner.Kind == VmSlotKind.NativeInt)
                    {
                        prep = StoreObject(1, Seq(LoadPrimitive(1, VmSlotKind.NativeInt), Box, TypeSystem.IntPtr));
                    }
                    else if (owner.Kind == VmSlotKind.Object)
                    {
                        prep = StoreObject(1, ObjectAt(1));
                    }
                    else if (owner.Kind == VmSlotKind.ByRef)
                    {
                        prep = StoreObject(1, Seq(
                            ObjectAt(1), LoadPrimitive(1, VmSlotKind.Int32), Ldloc, _objectsStorage, FunctionAt(1),
                            Newobj, Closure().constructor));
                    }
                }

                return Seq(
                    prep,
                    StoreFunction(owner != null ? 1 : 0, ReadOperand(0)),
                    AdvanceIp(OperandSize),
                    owner == null ? PopStack(-1) : null);
            }

            int FieldRefThunk(IField field, VmStackSlot owner) => Cached(
                ("fieldref", field.DeclaringType.FullName, field.FullName, owner != null ? owner.Type.FullName : null),
                () => RefThunk(VmAbstractStack.FieldTypeInScope(field), p =>
                {
                    if (owner == null)
                    {
                        return Seq(Ldsflda, _session.Import(field));
                    }
                    if (owner.Kind == VmSlotKind.ByRef && GenericContext)
                    {
                        throw new VmException("Cannot virtualize " + _method.FullName + ": takes field address through ref in generic context.");
                    }

                    List<Instruction> ownerLoad;
                    if (owner.Kind == VmSlotKind.NativeInt)
                    {
                        ownerLoad = Seq(Unbox_Any, TypeSystem.IntPtr);
                    }
                    else if (owner.Kind == VmSlotKind.Object)
                    {
                        OpCode castOp = !(field.DeclaringType is TypeSpec) && field.DeclaringType.IsValueType ? Unbox : Castclass;
                        ownerLoad = Seq(castOp, _session.Import(field.DeclaringType.ToTypeSig()));
                    }
                    else if (owner.Kind == VmSlotKind.ByRef)
                    {
                        var closureInfo = Closure();
                        Local captured = p[RefOwner].Method.Body.AddLocal(closureInfo.type.ToTypeSig());
                        ownerLoad = Seq(
                            Castclass, closureInfo.type, Stloc, captured,
                            new[] { 0, 1, 2 }.SelectMany(n => Seq(Ldloc, captured, Ldfld, closureInfo.fields[n])),
                            Ldarg, p[RefStorage],
                            CallThunk(() => Seq(Ldloc, captured, Ldfld, closureInfo.fields[3]), _session.CallSite(owner.Type, RefParameterTypes())));
                    }
                    else
                    {
                        throw new VmException("Unexpected owner kind for fieldref: " + owner.Kind);
                    }

                    return Seq(Ldarg, p[RefOwner], ownerLoad, Ldflda, _session.Import(field));
                }));

            Set(new VmOpHandler((i, s) => Types(i, s, 1), (i, s) => FieldReference(Top(s, 1)[0]), (i, s) => OperandSize,
                (i, s) => Encode(FieldRefThunk((IField)i.Operand, Top(s, 1)[0]), 4)), Code.Ldflda);
            Set(new VmOpHandler((i, s) => new VmOpIdentity(i.OpCode.Code, NameId(((IField)i.Operand).FullName)), (i, s) => FieldReference(null), (i, s) => OperandSize,
                (i, s) => Encode(FieldRefThunk((IField)i.Operand, null), 4)), Code.Ldsflda);
            Set(new VmOpHandler(
                (i, s) => new VmOpIdentity(i.OpCode.Code, (int)Top(s, 2)[1].Kind),
                (i, s) => Seq(
                    StoreObject(2, ObjectAt(2)),
                    StorePrimitive(2, VmValueKind.Int32, LoadValue(1, Top(s, 2)[1].Kind)),
                    StoreFunction(2, ReadOperand(0)),
                    AdvanceIp(OperandSize),
                    PopStack(1)),
                (i, s) => OperandSize,
                (i, s) => Encode(Cached(("elementref", Top(s, 2)[0].Type.FullName, OperandType(i).FullName), () =>
                    RefThunk(OperandType(i), p => Seq(
                        Ldarg, p[RefOwner], Castclass, _session.Import(Top(s, 2)[0].Type),
                        Ldarg, p[RefIndex], Ldelema, _session.Import(OperandType(i))))), 4)), Code.Ldelema);

            Set(new VmOpHandler((i, s) => Types(i, s, 1), (i, s) => Result(i, s, 1, Seq(LoadEntry(1, Top(s, 1)[0]), Access(i, Instruction.Create(i.OpCode))))),
                Code.Ldind_I1, Code.Ldind_U1, Code.Ldind_I2, Code.Ldind_U2, Code.Ldind_I4, Code.Ldind_U4, Code.Ldind_I8, Code.Ldind_I, Code.Ldind_R4, Code.Ldind_R8, Code.Ldind_Ref);
            Set(new VmOpHandler((i, s) => Types(i, s, 2), (i, s) => Seq(LoadEntry(2, Top(s, 2)[0]), LoadEntry(1, Top(s, 2)[1]), Access(i, Instruction.Create(i.OpCode)), PopStack(2))),
                Code.Stind_Ref, Code.Stind_I1, Code.Stind_I2, Code.Stind_I4, Code.Stind_I8, Code.Stind_R4, Code.Stind_R8, Code.Stind_I);
            Set(new VmOpHandler((i, s) => Types(i, s, 1),
                (i, s) => Result(i, s, 1, Seq(LoadEntry(1, Top(s, 1)[0]), Access(i, new Instruction(Ldobj, _session.Import(OperandType(i)).ToTypeDefOrRef()))))), Code.Ldobj);
            Set(new VmOpHandler((i, s) => Types(i, s, 2),
                (i, s) => Seq(LoadEntry(2, Top(s, 2)[0]), LoadEntry(1, Top(s, 2)[1]), Access(i, new Instruction(Stobj, _session.Import(OperandType(i)).ToTypeDefOrRef())), PopStack(2))), Code.Stobj);
            Set(new VmOpHandler((i, s) => Types(i, s, 1),
                (i, s) => Seq(LoadEntry(1, Top(s, 1)[0]), Initobj, _session.Import(OperandType(i)), PopStack(1))), Code.Initobj);

            Set(new VmOpHandler(
                (i, s) => new VmOpIdentity(i.OpCode.Code, (int)Top(s, 2)[0].Kind, (int)Top(s, 2)[1].Kind),
                (i, s) => Seq(Result(i, s, 2, Seq(LoadValue(2, Top(s, 2)[0].Kind), LoadValue(1, Top(s, 2)[1].Kind), i.OpCode)), PopStack(1))),
                Code.Add, Code.Sub, Code.Mul, Code.Div, Code.Div_Un, Code.Rem, Code.Rem_Un, Code.And, Code.Or, Code.Xor, Code.Shl, Code.Shr, Code.Shr_Un,
                Code.Add_Ovf, Code.Add_Ovf_Un, Code.Mul_Ovf, Code.Mul_Ovf_Un, Code.Sub_Ovf, Code.Sub_Ovf_Un);
            Set(new VmOpHandler(
                (i, s) => new VmOpIdentity(i.OpCode.Code, (int)Top(s, 1)[0].Kind),
                (i, s) => Result(i, s, 1, Seq(LoadValue(1, Top(s, 1)[0].Kind), i.OpCode))), Code.Neg, Code.Not);
            Set(new VmOpHandler(Plain, (i, s) => Result(i, s, 1, Seq(LoadValue(1, Top(s, 1)[0].Kind), Ckfinite))), Code.Ckfinite);
            Set(new VmOpHandler((i, s) => Types(i, s, 1), (i, s) => Result(i, s, 1, Seq(LoadEntry(1, Top(s, 1)[0]), i.OpCode))),
                Code.Conv_I1, Code.Conv_I2, Code.Conv_I4, Code.Conv_I8, Code.Conv_R4, Code.Conv_R8, Code.Conv_U4, Code.Conv_U8, Code.Conv_R_Un, Code.Conv_Ovf_I1_Un,
                Code.Conv_Ovf_I2_Un, Code.Conv_Ovf_I4_Un, Code.Conv_Ovf_I8_Un, Code.Conv_Ovf_U1_Un, Code.Conv_Ovf_U2_Un, Code.Conv_Ovf_U4_Un, Code.Conv_Ovf_U8_Un,
                Code.Conv_Ovf_I_Un, Code.Conv_Ovf_U_Un, Code.Conv_Ovf_I1, Code.Conv_Ovf_U1, Code.Conv_Ovf_I2, Code.Conv_Ovf_U2, Code.Conv_Ovf_I4, Code.Conv_Ovf_U4,
                Code.Conv_Ovf_I8, Code.Conv_Ovf_U8, Code.Conv_U2, Code.Conv_U1, Code.Conv_I, Code.Conv_Ovf_I, Code.Conv_Ovf_U, Code.Conv_U);
            Set(new VmOpHandler((i, s) => Types(i, s, 2),
                (i, s) => Seq(Result(i, s, 2, Seq(LoadEntry(2, Top(s, 2)[0]), LoadEntry(1, Top(s, 2)[1]), i.OpCode)), PopStack(1))),
                Code.Ceq, Code.Cgt, Code.Cgt_Un, Code.Clt, Code.Clt_Un);

            IEnumerable<byte> Targets(Instruction i, VmAbstractStack s) =>
                Encode(ProgramIndex((Instruction)i.Operand, Execute(s, i)), 4)
                    .Concat(Encode(ProgramIndex(NextOf(i), Execute(s, i)), 4))
                    .ToList();

            VmOpHandler Branch(int arity, Func<VmStackSlot[], IEnumerable<Instruction>> condition) => new VmOpHandler(
                (i, s) => new VmOpIdentity(i.OpCode.Code, Top(s, arity).Select(e => (int)e.Kind))
                    .With(Top(s, arity).Where(e => e.Kind == VmSlotKind.ByRef).Select(e => TypeId(e.Type))),
                (i, s) => Seq(
                    Top(s, arity).SelectMany((e, n) => e.Kind == VmSlotKind.ByRef ? LoadEntry(arity - n, e) : LoadValue(arity - n, e.Kind)),
                    condition(Top(s, arity)),
                    ReadOperand(0), ReadOperand(OperandSize), Sub, Mul, ReadOperand(OperandSize), Add,
                    Ldloc, _programBase, Add, Stloc, _ip,
                    PopStack(arity)),
                (i, s) => 2 * OperandSize,
                Targets);

            List<Instruction> Negation() => Seq(Ldc_I4, -1, Add, Ldc_I4, -1, Mul);
            List<Instruction> Zero(VmSlotKind kind)
            {
                switch (kind)
                {
                    case VmSlotKind.Int32: return Seq(Ldc_I4, 0);
                    case VmSlotKind.Int64: return Seq(Ldc_I8, 0L);
                    case VmSlotKind.NativeInt: return Seq(Ldc_I4, 0, Conv_I);
                    case VmSlotKind.Float: return Seq(Ldc_R8, 0.0);
                    case VmSlotKind.Object:
                    case VmSlotKind.ByRef:
                        return Seq(Ldnull);
                    default:
                        throw new VmException("Unexpected stack entry type " + kind);
                }
            }

            Set(Branch(1, e => Seq(Zero(e[0].Kind), Ceq)), Code.Brfalse);
            Set(Branch(1, e => Seq(Zero(e[0].Kind), Ceq, Negation())), Code.Brtrue);

            (Code code, OpCode compare, bool negate)[] branchSpecs =
            {
                (Code.Beq, Ceq, false), (Code.Bge, Clt, true), (Code.Bgt, Cgt, false), (Code.Ble, Cgt, true), (Code.Blt, Clt, false),
                (Code.Bne_Un, Ceq, true), (Code.Bge_Un, Clt_Un, true), (Code.Bgt_Un, Cgt_Un, false), (Code.Ble_Un, Cgt_Un, true), (Code.Blt_Un, Clt_Un, false)
            };
            foreach (var spec in branchSpecs)
            {
                OpCode cmp = spec.compare;
                bool neg = spec.negate;
                Set(Branch(2, e => Seq(cmp, neg ? Negation() : null)), spec.code);
            }

            Set(new VmOpHandler(Plain, Jump, (i, s) => OperandSize, (i, s) => Encode(ProgramIndex((Instruction)i.Operand, Execute(s, i)), 4)), Code.Br);
            h[JumpToTarget] = new VmOpHandler(Plain, Jump, (i, s) => OperandSize,
                (target, s) => Encode(_programIndexAt.Keys.Any(k => k.Item1 == target) ? ProgramIndex(target, s) : -1, 4));

            Set(new VmOpHandler(
                (i, s) => new VmOpIdentity(i.OpCode.Code, (int)Top(s, 1)[0].Kind),
                (i, s) =>
                {
                    VmSlotKind kind = Top(s, 1)[0].Kind;
                    return Seq(
                        Ldloc, _programBase, Ldloc, _ip,
                        LoadPrimitive(1, kind), LoadPrimitive(1, kind), ReadOperand(0), Sub,
                        LoadPrimitive(1, kind), ReadOperand(0), Ldc_I4, 1, Sub,
                        Cgt_Un, Mul, Sub, Ldc_I4, 1, Add, Ldc_I4, OperandSize, Mul, Add,
                        Ldloc, _operandOffset, Add, Ldind_I4, Add, Stloc, _ip, PopStack(1));
                },
                (i, s) => OperandSize + OperandSize * (((IList<Instruction>)i.Operand).Count + 1),
                (i, s) => Encode(((IList<Instruction>)i.Operand).Count, 4)
                    .Concat(((IList<Instruction>)i.Operand).Append(NextOf(i)).SelectMany(t => Encode(ProgramIndex(t, Execute(s, i)), 4)))
                    .ToList()),
                Code.Switch);

            Set(new VmOpHandler(Plain, (i, s) => Seq(ObjectAt(1), Castclass, _session.Import(TypeSystem.Import(typeof(Exception))), Throw)), Code.Throw);

            VmOpHandler ToExceptionRuntime(Code code, Func<Instruction, VmAbstractStack, int> length = null, Func<Instruction, VmAbstractStack, IEnumerable<byte>> write = null) =>
                new VmOpHandler(
                    Plain,
                    (i, s) =>
                    {
                        if (!_ehLabels.TryGetValue(code, out Instruction label))
                        {
                            label = Label();
                            _ehLabels[code] = label;
                        }
                        return Seq(Br, label);
                    },
                    length,
                    write);

            Set(ToExceptionRuntime(Code.Endfilter), Code.Endfilter);
            Set(ToExceptionRuntime(Code.Endfinally), Code.Endfinally);
            Set(ToExceptionRuntime(Code.Rethrow), Code.Rethrow);
            Set(ToExceptionRuntime(Code.Leave, (i, s) => OperandSize, (i, s) => Encode(ProgramIndex((Instruction)i.Operand, Execute(s, i)), 4)), Code.Leave);

            Code[] volatileTargets =
            {
                Code.Ldfld, Code.Stfld, Code.Ldsfld, Code.Stsfld, Code.Ldobj, Code.Stobj,
                Code.Ldind_I1, Code.Ldind_U1, Code.Ldind_I2, Code.Ldind_U2, Code.Ldind_I4, Code.Ldind_U4, Code.Ldind_I8, Code.Ldind_I, Code.Ldind_R4, Code.Ldind_R8, Code.Ldind_Ref,
                Code.Stind_Ref, Code.Stind_I1, Code.Stind_I2, Code.Stind_I4, Code.Stind_I8, Code.Stind_R4, Code.Stind_R8, Code.Stind_I
            };
            foreach (Code code in volatileTargets)
            {
                VmOpHandler inner = h[(int)code];
                h[(int)code] = new VmOpHandler(
                    (i, s) => inner.Build(i, s).With(IsVolatile(i) ? new[] { -1 } : new int[0]),
                    inner.Emit,
                    inner.Length,
                    inner.Write);
            }

            return h;
        }

        private (TypeDef type, MethodDef constructor, FieldDef[] fields) Closure() => Cached("closure", () =>
        {
            TypeDefUser type = new TypeDefUser(string.Empty, _session.NextUniqueTypeName(), TypeSystem.Object.ToTypeDefOrRef())
            {
                Attributes = TypeAttributes.NotPublic | TypeAttributes.AutoClass
            };
            _session.Module.Types.Add(type);
            _session.RuntimeTypes.Add(type);

            FieldDef[] fields = new[] { TypeSystem.Object, TypeSystem.IntPtr, new SZArraySig(TypeSystem.Object), TypeSystem.Int32 }
                .Select(t => (FieldDef)new FieldDefUser(_session.NextUniqueMemberName(type), new FieldSig(t), FieldAttributes.Public))
                .ToArray();

            MethodDef constructor = _session.CreateMethod(
                type,
                MethodAttributes.Public | MethodAttributes.HideBySig | MethodAttributes.SpecialName | MethodAttributes.RTSpecialName,
                TypeSystem.Void,
                ".ctor");

            IList<Instruction> instructions = constructor.Body.Instructions;
            foreach (FieldDef field in fields)
            {
                type.Fields.Add(field);
                foreach (Instruction instr in Seq(Ldarg_0, Ldarg, constructor.AddParameter(field.FieldType), Stfld, field))
                {
                    instructions.Add(instr);
                }
            }
            instructions.Add(Instruction.Create(Ret));

            return ((TypeDef)type, constructor, fields);
        });
    }
}
