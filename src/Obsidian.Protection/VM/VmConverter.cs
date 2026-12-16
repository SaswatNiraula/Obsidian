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
    internal sealed class VmHandlerTable : Dictionary<int, VmOpHandler>
    {
        public new VmOpHandler this[int code]
        {
            get => TryGetValue(code, out VmOpHandler handler) ? handler : null;
            set => base[code] = value;
        }
    }

    internal enum VmStorageKind
    {
        SByteLane,
        Int16Lane,
        Int32Lane,
        Int64Lane,
        NativeIntLane,
        SingleLane,
        DoubleLane,
        BoxedValueType,
        Object,
        ArgumentRef = 18
    }

    internal enum VmValueKind : byte
    {
        Int32,
        Int64,
        NativeInt,
        Float,
        ValueType,
        Object
    }

    internal sealed class VmStorageSlot
    {
        public VmStorageSlot(int index, VmStorageKind kind, int lane, TypeSig type)
        {
            Index = index;
            Kind = kind;
            Lane = lane;
            Type = type;
        }

        public int Index { get; }
        public VmStorageKind Kind { get; }
        public int Lane { get; }
        public TypeSig Type { get; }
    }

    internal sealed class VmOpIdentity
    {
        private readonly List<int> _items;

        public VmOpIdentity(Code code, IEnumerable<int> values)
        {
            _items = new[] { (int)code }.Concat(values).ToList();
        }

        public VmOpIdentity(Code code, params int[] values)
            : this(code, (IEnumerable<int>)values)
        {
        }

        public VmOpIdentity With(IEnumerable<int> values)
        {
            _items.AddRange(values);
            return this;
        }

        public override bool Equals(object obj)
        {
            return obj is VmOpIdentity other && other._items.SequenceEqual(_items);
        }

        public override int GetHashCode()
        {
            return _items.Aggregate(23, (hash, item) => hash * 31 + item);
        }
    }

    internal sealed class VmOpHandler
    {
        public VmOpHandler(
            Func<Instruction, VmAbstractStack, VmOpIdentity> build,
            Func<Instruction, VmAbstractStack, IEnumerable<Instruction>> emit,
            Func<Instruction, VmAbstractStack, int> length = null,
            Func<Instruction, VmAbstractStack, IEnumerable<byte>> write = null)
        {
            Build = build;
            Emit = emit;
            Length = length ?? ((i, s) => 0);
            Write = write ?? ((i, s) => Enumerable.Empty<byte>());
        }

        public Func<Instruction, VmAbstractStack, VmOpIdentity> Build { get; }
        public Func<Instruction, VmAbstractStack, IEnumerable<Instruction>> Emit { get; }
        public Func<Instruction, VmAbstractStack, int> Length { get; }
        public Func<Instruction, VmAbstractStack, IEnumerable<byte>> Write { get; }
    }

    internal sealed class VmBlock
    {
        public VmBlock(List<Instruction> instructions, VmAbstractStack entryState)
        {
            Instructions = instructions;
            EntryState = entryState;
        }

        public List<Instruction> Instructions { get; }
        public VmAbstractStack EntryState { get; }
        public VmAbstractStack ExitState { get; set; }
        public Instruction TargetInstruction { get; set; }
    }

    internal sealed partial class VmMethodConverter
    {
        internal const int SByteLane = 0;
        internal const int Int16Lane = 1;
        internal const int Int32Lane = 2;
        internal const int Int64Lane = 3;
        internal const int NativeIntLane = 4;
        internal const int SingleLane = 5;
        internal const int DoubleLane = 6;
        internal const int LaneCount = 7;

        private const int JumpToTarget = 0xFFFF;

        private readonly VmConversionSession _session;
        private readonly MethodDef _method;
        private readonly Random _random;

        private CilBody _body;
        private Dictionary<Instruction, Instruction> _prevMap;
        private Dictionary<Instruction, Instruction> _nextMap;
        private VmStackDataflow _flow;
        private VmExceptionRegions _regions;
        private readonly List<MethodDef> _thunks = new List<MethodDef>();
        private FieldDef _thunkField;
        private Local _thunkLocal;
        private VmTempLocals _temps;
        private VmStorageSlot[] _argumentSlots = new VmStorageSlot[0];
        private VmStorageSlot[] _localSlots = new VmStorageSlot[0];
        private int _objectStorageSize;
        private int _largestString;
        private readonly Dictionary<(Instruction, VmAbstractStack), int> _programIndexAt =
            new Dictionary<(Instruction, VmAbstractStack), int>();
        private readonly Dictionary<Code, Instruction> _ehLabels = new Dictionary<Code, Instruction>();

        private Local _stackObjects;
        private Local _stackPointer;
        private Local _stackTop;
        private Local _stackBase;
        private Local _objectsStorage;
        private Local _storage;
        private Local _stringBuffer;

        private readonly int _entrySize;
        private readonly int _valueField;
        private readonly int _functionField;
        private readonly int _stackBias;
        private readonly bool _stackGrowsDown;

        private Local _ip;
        private Local _programBase;
        private Local _current;
        private Local _operandOffset;
        private Local _operandOffset8;
        private Local _key;

        public VmMethodConverter(VmConversionSession session, MethodDef method)
        {
            _session = session ?? throw new ArgumentNullException(nameof(session));
            _method = method ?? throw new ArgumentNullException(nameof(method));
            _random = new Random(session.NextRandomSeed());
            _entrySize = 8 * _random.Next(2, 5);
            _valueField = 8 * _random.Next(_entrySize / 8);
            _functionField = Enumerable.Range(0, _entrySize / 4)
                .Select(n => 4 * n)
                .Where(n => n + 4 <= _valueField || n >= _valueField + 8)
                .OrderBy(_ => _random.Next())
                .First();
            _stackGrowsDown = _random.Next(2) == 0;
            _stackBias = _random.Next(1, 64);
        }

        private VmTypeSystemView TypeSystem => _session.TypeSystem;

        private bool GenericContext => _method.HasGenericParameters || _method.DeclaringType.HasGenericParameters;

        private Instruction NextOf(Instruction instruction)
        {
            return instruction != null && _nextMap.TryGetValue(instruction, out Instruction next) ? next : null;
        }

        private Instruction PreviousOf(Instruction instruction)
        {
            return instruction != null && _prevMap.TryGetValue(instruction, out Instruction prev) ? prev : null;
        }

        public void Convert()
        {
            if (!_method.HasBody || _method.Body == null || _method.Body.Instructions.Count == 0)
            {
                throw new VmException("Cannot virtualize method " + _method.FullName + " because it has no body.");
            }

            _body = _method.Body;
            if (GenericContext)
            {
                _thunkLocal = _body.AddLocal(new SZArraySig(TypeSystem.IntPtr));
            }

            _body.SimplifyMacros(_method.Parameters);
            IList<Instruction> instructions = _body.Instructions;
            _prevMap = new Dictionary<Instruction, Instruction>(instructions.Count);
            _nextMap = new Dictionary<Instruction, Instruction>(instructions.Count);
            for (int n = 0; n < instructions.Count; n++)
            {
                Instruction instr = instructions[n];
                _prevMap[instr] = n > 0 ? instructions[n - 1] : null;
                _nextMap[instr] = n + 1 < instructions.Count ? instructions[n + 1] : null;
            }

            _body.UpdateInstructionOffsets();
            _flow = new VmStackDataflow(TypeSystem, _method, _body, _nextMap);
            _regions = new VmExceptionRegions(_body);
            List<Local> originalVariables = _body.Variables.ToList();

            HashSet<Instruction> tryStarts = new HashSet<Instruction>(_body.ExceptionHandlers.Select(h => h.TryStart));
            Dictionary<Instruction, List<Instruction>> runs = new Dictionary<Instruction, List<Instruction>>();
            HashSet<Instruction> walked = new HashSet<Instruction>();
            Stack<Instruction> starts = new Stack<Instruction>(
                _body.ExceptionHandlers
                    .SelectMany(h => new[] { h.TryStart, h.HandlerStart, h.FilterStart })
                    .Prepend(_body.Instructions[0])
                    .Where(i => i != null));

            while (starts.Count > 0)
            {
                List<Instruction> run = new List<Instruction>();
                for (Instruction instruction = starts.Pop(); instruction != null && (run.Count > 0 || walked.Add(instruction));)
                {
                    VmFlowRecord record = _flow.Get(instruction);
                    if (run.Count > 0 && tryStarts.Contains(instruction))
                    {
                        run = new List<Instruction>();
                    }
                    if (run.Count == 0 && !runs.ContainsKey(instruction))
                    {
                        runs[instruction] = run;
                    }
                    run.Add(instruction);

                    Code opCode = instruction.OpCode.Code;
                    if ((opCode >= Code.Br && opCode <= Code.Switch) ||
                        opCode == Code.Endfinally ||
                        opCode == Code.Leave ||
                        opCode == Code.Endfilter)
                    {
                        run = new List<Instruction>();
                    }

                    IEnumerable<Instruction> pushedStarts = record.Trait == VmFlowTrait.Branch
                        ? record.Successors.Take(1)
                        : record.Successors.Skip(1);
                    foreach (Instruction nextStart in pushedStarts)
                    {
                        starts.Push(nextStart);
                    }

                    instruction = (record.Trait == VmFlowTrait.FallThrough || record.Trait == VmFlowTrait.ConditionalBranch)
                        ? record.Successors[0]
                        : null;
                }
            }

            List<VmBlock> blocks = new[] { _body.Instructions[0] }
                .Concat(_body.ExceptionHandlers.Select(h => h.TryStart))
                .Concat(_body.ExceptionHandlers.Select(h => h.HandlerStart))
                .Concat(_body.ExceptionHandlers.Select(h => h.FilterStart).Where(x => x != null))
                .Distinct()
                .Select(entryInstr => new VmBlock(runs[entryInstr], _flow.Get(entryInstr).State))
                .ToList();

            HashSet<(Instruction, VmAbstractStack)> known =
                new HashSet<(Instruction, VmAbstractStack)>(blocks.Select(b => (b.Instructions[0], b.EntryState)));

            for (List<VmBlock> work = blocks.ToList(); work.Count > 0;)
            {
                List<VmBlock> found = new List<VmBlock>();
                foreach (VmBlock block in work)
                {
                    VmAbstractStack exit = block.ExitState = block.Instructions.Aggregate(block.EntryState, Execute);
                    List<Instruction> succ = _flow.Get(block.Instructions[block.Instructions.Count - 1]).Successors;
                    foreach (Instruction successor in succ)
                    {
                        if (known.Add((successor, exit)))
                        {
                            found.Add(new VmBlock(runs[successor], exit));
                        }
                    }
                }
                blocks.AddRange(found);
                work = found;
            }

            blocks = blocks.OrderBy(b => b.Instructions[0].Offset).ToList();

            IEnumerable<(Instruction instruction, VmAbstractStack state)> Walk(VmBlock block)
            {
                VmAbstractStack state = block.EntryState;
                foreach (Instruction instruction in block.Instructions)
                {
                    yield return (instruction, state);
                    state = Execute(state, instruction);
                }
            }

            int maxDepth = _body.Instructions
                .Select(i => _flow.Get(i))
                .Where(r => r != null)
                .Max(r => r.State.Stack.Count);

            _body.InitLocals = true;
            _stackObjects = _body.AddLocal(new SZArraySig(TypeSystem.Object));
            _stackPointer = _body.AddLocal(TypeSystem.Int32);
            _stackTop = _body.AddLocal(new PtrSig(TypeSystem.Byte));
            _stackBase = _body.AddLocal(new PtrSig(TypeSystem.Byte));
            _stringBuffer = _body.AddLocal(new PinnedSig(new SZArraySig(TypeSystem.Byte)));
            _temps = new VmTempLocals(_session, _body);
            _storage = _body.AddLocal(new PtrSig(TypeSystem.Byte));
            _objectsStorage = _body.AddLocal(new SZArraySig(TypeSystem.Object));

            List<Instruction> copies = new List<Instruction>();
            List<(int lane, Action<int> place)> storageSlots = new List<(int lane, Action<int> place)>();
            int NewObjectSlot() => _objectStorageSize++;

            HashSet<int> usedArguments = new HashSet<int>(
                _body.Instructions.Select(i => i.Operand).OfType<Parameter>().Select(p => p.Index));
            List<Parameter> parameters = _method.Parameters.Where(p => usedArguments.Contains(p.Index)).ToList();
            _argumentSlots = new VmStorageSlot[_method.Parameters.Count];

            foreach (Parameter parameter in parameters.Where(p => !p.IsHiddenThisParameter && VmTypeSystemView.ParameterType(p, _method).IsScalarOrEnum()))
            {
                TypeSig type = VmTypeSystemView.ParameterType(parameter, _method);
                int lane = LaneOf(type.GetUnderlyingElementType());
                if (lane < 0)
                {
                    throw new VmException(string.Format("Unexpected element type {0} for argument {1} (type {2})",
                        type.GetUnderlyingElementType(), parameter.Name, type));
                }

                Parameter capturedParam = parameter;
                TypeSig capturedType = type;
                storageSlots.Add((lane, offset =>
                {
                    OpCode[] storeInds = { Stind_I1, Stind_I2, Stind_I4, Stind_I8, Stind_I, Stind_R4, Stind_R8 };
                    copies.AddRange(Seq(Ldloc, _storage, Plus(offset), Ldarg, capturedParam, storeInds[lane]));
                    _argumentSlots[capturedParam.Index] = new VmStorageSlot(offset, (VmStorageKind)lane, lane, capturedType);
                }));
            }

            foreach (Parameter parameter in parameters
                .Where(p => !p.IsHiddenThisParameter && !VmTypeSystemView.ParameterType(p, _method).IsScalarOrEnum())
                .Concat(parameters.Where(p => p.IsHiddenThisParameter)))
            {
                TypeSig type = VmTypeSystemView.ParameterType(parameter, _method);
                ElementType elementType = type.StripModifiers().GetUnderlyingElementType();
                if (elementType == ElementType.Void ||
                    elementType == ElementType.TypedByRef ||
                    elementType == ElementType.CModReqd ||
                    elementType == ElementType.CModOpt ||
                    elementType == ElementType.Sentinel ||
                    elementType == ElementType.Pinned)
                {
                    throw new VmException(string.Format(
                        "Cannot virtualize {0}: unsupported argument {1} element type {2}",
                        _method.FullName, parameter.Name, type.ElementType));
                }

                if (elementType == ElementType.ByRef)
                {
                    Local pinned = _body.AddLocal(new PinnedSig(type.StripModifiers()));
                    int index = NewObjectSlot();
                    copies.AddRange(Seq(
                        Ldarg, parameter, Stloc, pinned,
                        Ldloc, _objectsStorage, Ldc_I4, index, Ldloc, pinned, Conv_U, Box, TypeSystem.IntPtr, Stelem_Ref));
                    _argumentSlots[parameter.Index] = new VmStorageSlot(index, VmStorageKind.ArgumentRef, -1, type.StripModifiers());
                }
                else if (elementType == ElementType.ValueType ||
                         elementType == ElementType.Var ||
                         elementType == ElementType.MVar ||
                         (elementType == ElementType.GenericInst && type.IsValueTypeLike()))
                {
                    int index = NewObjectSlot();
                    copies.AddRange(StoreBoxed(Seq(Ldloc, _objectsStorage), Seq(Ldc_I4, index), type, Seq(Ldarg, parameter)));
                    _argumentSlots[parameter.Index] = new VmStorageSlot(index, VmStorageKind.BoxedValueType, -1, type);
                }
                else if (elementType == ElementType.String ||
                         elementType == ElementType.Class ||
                         elementType == ElementType.Array ||
                         elementType == ElementType.SZArray ||
                         elementType == ElementType.Object ||
                         elementType == ElementType.GenericInst)
                {
                    int index = NewObjectSlot();
                    copies.AddRange(Seq(Ldloc, _objectsStorage, Ldc_I4, index, Ldarg, parameter, Stelem_Ref));
                    _argumentSlots[parameter.Index] = new VmStorageSlot(index, VmStorageKind.Object, -1, type);
                }
            }

            _localSlots = new VmStorageSlot[originalVariables.Count];
            HashSet<Local> usedLocals = new HashSet<Local>(_body.Instructions.Select(i => i.Operand).OfType<Local>());
            foreach (Local variable in originalVariables.Where(usedLocals.Contains))
            {
                ElementType elementType = variable.Type.StripModifiersAndPinned().GetUnderlyingElementType();
                int lane = LaneOf(elementType);
                Local capturedVar = variable;

                if (lane >= 0)
                {
                    storageSlots.Add((lane, offset =>
                        _localSlots[capturedVar.Index] = new VmStorageSlot(offset, (VmStorageKind)lane, lane, capturedVar.Type)));
                }
                else if (elementType == ElementType.String ||
                         elementType == ElementType.Class ||
                         elementType == ElementType.Array ||
                         elementType == ElementType.SZArray ||
                         elementType == ElementType.Object ||
                         (elementType == ElementType.GenericInst && !variable.Type.IsValueTypeLike()))
                {
                    _localSlots[variable.Index] = new VmStorageSlot(NewObjectSlot(), VmStorageKind.Object, -1, variable.Type);
                }
                else if (elementType == ElementType.ValueType ||
                         elementType == ElementType.Var ||
                         elementType == ElementType.MVar ||
                         elementType == ElementType.GenericInst)
                {
                    if (variable.Type.IsByRefLike())
                    {
                        throw new VmException("Cannot virtualize " + _method.FullName + ": contains ref struct local " + variable.Type);
                    }

                    TypeSig type = variable.Type.StripModifiersAndPinned();
                    List<Instruction> loadDefault = GenericContext
                        ? Seq(Ldloc, _body.AddLocal(type))
                        : Seq(Ldsfld, Cached(("default", type.FullName), () =>
                            _session.CreateField(_method.DeclaringType, FieldAttributes.Private | FieldAttributes.Static, _session.Import(type))));
                    int index = NewObjectSlot();
                    copies.AddRange(StoreBoxed(Seq(Ldloc, _objectsStorage), Seq(Ldc_I4, index), variable.Type, loadDefault));
                    _localSlots[variable.Index] = new VmStorageSlot(index, VmStorageKind.BoxedValueType, -1, variable.Type);
                }
                else if (elementType == ElementType.ByRef)
                {
                    throw new VmException("By-ref locals are not supported.");
                }
                else
                {
                    throw new VmException(string.Format(
                        "Cannot virtualize {0}: unsupported local V_{1} element type {2}",
                        _method.FullName, variable.Index, variable.Type.ElementType));
                }
            }

            int storageSize = 0;
            int storageBias = _random.Next(1, 64);
            int[] laneSizes = { 1, 2, 4, 8, 8, 4, 8 };
            foreach ((int lane, Action<int> place) slotItem in storageSlots.OrderBy(_ => _random.Next()).ToList())
            {
                int size = laneSizes[slotItem.lane];
                storageSize = (storageSize + size - 1) / size * size + size * _random.Next(2);
                slotItem.place(storageSize - storageBias);
                storageSize += size;
            }

            int stackArea = maxDepth * _entrySize;
            int storageArea = (storageSize + 7) / 8 * 8;
            bool storageFirst = _random.Next(2) == 0;
            List<Instruction> allocations = Seq(
                Ldc_I4, maxDepth, Newarr, TypeSystem.Object, Stloc, _stackObjects,
                stackArea + storageArea > 0
                    ? Seq(
                        Ldc_I4, stackArea + storageArea, Conv_U, Localloc,
                        storageArea > 0 ? Seq(Dup, Plus((storageFirst ? 0 : stackArea) + storageBias), Stloc, _storage) : null,
                        Plus((storageFirst ? storageArea : 0) + (_stackGrowsDown ? stackArea - _entrySize : 0) + _stackBias),
                        Stloc, _stackTop)
                    : null,
                _objectStorageSize > 0
                    ? Seq(Ldc_I4, _objectStorageSize, Newarr, TypeSystem.Object, Stloc, _objectsStorage)
                    : null);

            VmHandlerTable table = BuildHandlerTable();
            Instruction unsupported = _body.Instructions.FirstOrDefault(i => _flow.Get(i) != null && table[(int)i.OpCode.Code] == null);
            if (unsupported != null)
            {
                throw new VmException("Unsupported opcode handler: " + unsupported.OpCode);
            }

            Dictionary<VmOpIdentity, int> identities = new Dictionary<VmOpIdentity, int>();
            Dictionary<(Instruction, VmAbstractStack), int> identityAt = new Dictionary<(Instruction, VmAbstractStack), int>();
            foreach ((Instruction instruction, VmAbstractStack state) at in blocks.SelectMany(Walk).OrderBy(x => x.instruction.Offset))
            {
                VmOpIdentity identity = table[(int)at.instruction.OpCode.Code].Build(at.instruction, at.state);
                if (!identities.TryGetValue(identity, out int idIndex))
                {
                    idIndex = identities.Count;
                    identities.Add(identity, idIndex);
                }
                identityAt[at] = idIndex;
            }

            if (_regions.HasRegions && !identities.ContainsKey(new VmOpIdentity(Code.Endfilter)))
            {
                identities.Add(new VmOpIdentity(Code.Endfilter), identities.Count);
            }

            for (int n = 0; n < blocks.Count; n++)
            {
                VmFlowRecord record = _flow.Get(blocks[n].Instructions[blocks[n].Instructions.Count - 1]);
                if ((record.Trait == VmFlowTrait.FallThrough || record.Trait == VmFlowTrait.ConditionalBranch) &&
                    (n + 1 == blocks.Count || record.Successors[0].Offset != blocks[n + 1].Instructions[0].Offset))
                {
                    blocks[n].TargetInstruction = record.Successors[0];
                }
            }

            if (blocks.Any(b => b.TargetInstruction != null))
            {
                identities.Add(new VmOpIdentity((Code)JumpToTarget), identities.Count);
            }

            int retIdentity = identities.TryGetValue(new VmOpIdentity(Code.Ret), out int retIdx) ? retIdx : -1;
            Dictionary<int, List<byte>> keys = identities.Values
                .Where(index => index != retIdentity)
                .Select((index, n) => new { index, n })
                .ToDictionary(
                    x => x.index,
                    x => Enumerable.Repeat((byte)0, x.n / 254).Concat(new[] { (byte)(x.n % 254 + 1) }).ToList());

            var groups = keys.GroupBy(k => k.Value.Count).OrderBy(g => g.Key).ToList();
            if (retIdentity >= 0)
            {
                keys[retIdentity] = new List<byte> { (byte)_random.Next(Math.Min(keys.Count, 254) + 1, 256) };
            }

            int targetIdentity = identities.TryGetValue(new VmOpIdentity((Code)JumpToTarget), out int targetIdx) ? targetIdx : -1;

            List<(Instruction instruction, VmAbstractStack state)> programOrder =
                new List<(Instruction instruction, VmAbstractStack state)>();
            List<Tuple<VmProgramRange, VmExceptionRegion>> blockRanges =
                new List<Tuple<VmProgramRange, VmExceptionRegion>>();
            List<Tuple<VmProgramRange, ExceptionHandler>> handlerRanges =
                new List<Tuple<VmProgramRange, ExceptionHandler>>();

            int position = 0;
            foreach (VmBlock block in blocks)
            {
                Instruction start = block.Instructions[0];
                VmExceptionRegion region = _regions.Find(start);
                if (blockRanges.Count == 0 || blockRanges[blockRanges.Count - 1].Item2 != region)
                {
                    blockRanges.Add(Tuple.Create(new VmProgramRange { Start = position }, region));
                }

                ExceptionHandler handler = _body.ExceptionHandlers
                    .Where(h => h.HandlerStart.Offset <= start.Offset && (h.HandlerEnd == null || start.Offset < h.HandlerEnd.Offset))
                    .OrderByDescending(h => h.HandlerStart.Offset)
                    .FirstOrDefault();
                if (handlerRanges.Count == 0 || handlerRanges[handlerRanges.Count - 1].Item2 != handler)
                {
                    handlerRanges.Add(Tuple.Create(new VmProgramRange { Start = position }, handler));
                }

                foreach ((Instruction instruction, VmAbstractStack state) at in Walk(block))
                {
                    programOrder.Add(at);
                    if (!_programIndexAt.ContainsKey(at))
                    {
                        _programIndexAt[at] = position;
                    }
                    position += keys[identityAt[at]].Count + table[(int)at.instruction.OpCode.Code].Length(at.instruction, at.state);
                }

                if (block.TargetInstruction != null)
                {
                    position += keys[targetIdentity].Count + table[JumpToTarget].Length(block.TargetInstruction, block.ExitState);
                }
            }

            void FixLengths<T>(List<Tuple<VmProgramRange, T>> ranges)
            {
                for (int n = 0; n < ranges.Count; n++)
                {
                    int nextStart = n + 1 < ranges.Count ? ranges[n + 1].Item1.Start : position;
                    ranges[n].Item1.Length = nextStart - ranges[n].Item1.Start;
                }
            }

            FixLengths(blockRanges);
            FixLengths(handlerRanges);

            byte[] program = blocks.SelectMany(block =>
                Walk(block).SelectMany(at => keys[identityAt[at]].Concat(table[(int)at.instruction.OpCode.Code].Write(at.instruction, at.state)))
                .Concat(block.TargetInstruction == null
                    ? Enumerable.Empty<byte>()
                    : keys[targetIdentity].Concat(table[JumpToTarget].Write(block.TargetInstruction, block.ExitState)))).ToArray();

            Local probe = _body.AddLocal(TypeSystem.Int32);
            _operandOffset = _body.AddLocal(TypeSystem.Int32);
            _operandOffset8 = _body.AddLocal(TypeSystem.Int32);
            _ip = _body.AddLocal(new PtrSig(TypeSystem.Byte));
            _programBase = _body.AddLocal(new PtrSig(TypeSystem.Byte));
            _current = _body.AddLocal(new PtrSig(TypeSystem.Byte));
            _key = _body.AddLocal(TypeSystem.Byte);

            Dictionary<int, List<Instruction>> opBlocks = new Dictionary<int, List<Instruction>>();
            if (_regions.HasRegions)
            {
                opBlocks[identities[new VmOpIdentity(Code.Endfilter)]] = table[(int)Code.Endfilter].Emit(null, null).ToList();
            }
            if (targetIdentity >= 0)
            {
                opBlocks[targetIdentity] = table[JumpToTarget].Emit(null, null).ToList();
            }

            foreach ((Instruction instruction, VmAbstractStack state) at in programOrder)
            {
                int idIndex = identityAt[at];
                if (idIndex != retIdentity && !opBlocks.ContainsKey(idIndex))
                {
                    opBlocks[idIndex] = table[(int)at.instruction.OpCode.Code].Emit(at.instruction, at.state).ToList();
                }
            }

            int entry = _programIndexAt[(_body.Instructions[0], new VmAbstractStack())];
            Local probeStore = _body.AddLocal(TypeSystem.Int32);
            List<Instruction> prologue = Seq(
                _largestString > 0 ? Seq(Ldc_I4, _largestString, Newarr, TypeSystem.Byte, Stloc, _stringBuffer) : null,
                Ldloca, probeStore, Dup, Ldc_I4, 1, Stind_I4, Ldind_I1, Stloc, probe,
                Ldloc, probe, Ldc_I4, 4, Mul, Stloc, _operandOffset,
                Ldloc, probe, Ldc_I4, 8, Mul, Stloc, _operandOffset8,
                allocations,
                (_regions.HasRegions || _ehLabels.Count > 0) ? Seq(Ldloc, _stackTop, Stloc, _stackBase) : null,
                copies,
                Ldsflda, DataField(program), Stloc, _programBase,
                Ldloc, _programBase,
                entry != 0 ? Seq(Ldc_I4, entry, Add) : null,
                Stloc, _ip,
                Ldloc, _ip, Stloc, _current);

            Instruction readyToReturn = Label();
            Instruction loopHead = Label();
            Instruction badKey = Label();
            Instruction done = _regions.HasRegions ? Label() : readyToReturn;
            List<Instruction> ReadKey() => Seq(Ldloc, _ip, Ldind_I1, Stloc, _key, Ldloc, _ip, Ldc_I4, 1, Add, Stloc, _ip);

            List<Instruction> loop = Seq(
                loopHead, Ldloc, _ip, Stloc, _current, ReadKey(),
                groups.Count > 0 ? null : Seq(Br, done));

            Dictionary<int, Instruction> opStarts = opBlocks.ToDictionary(x => x.Key, x => x.Value[0]);
            for (int g = 0; g < groups.Count; g++)
            {
                List<Instruction> nextByte = g + 1 < groups.Count ? ReadKey() : null;
                Instruction outOfRange = nextByte != null ? nextByte[0] : badKey;
                var sorted = groups[g].OrderBy(k => k.Value[k.Value.Count - 1]).ToList();

                loop.AddRange(Seq(
                    Ldloc, _key, Ldc_I4, (int)sorted[0].Value[sorted[0].Value.Count - 1], Blt, outOfRange,
                    Ldloc, _key, Ldc_I4, (int)sorted[sorted.Count - 1].Value[sorted[sorted.Count - 1].Value.Count - 1],
                    Bgt, (g == 0 && retIdentity >= 0) ? done : outOfRange));

                Stack<(int lo, int hi, Instruction patch)> pending = new Stack<(int lo, int hi, Instruction patch)>();
                pending.Push((0, sorted.Count - 1, null));
                while (pending.Count > 0)
                {
                    (int lo, int hi, Instruction patch) item = pending.Pop();
                    Instruction first;
                    if (item.lo > item.hi)
                    {
                        loop.Add(first = Instruction.Create(Br, outOfRange));
                    }
                    else
                    {
                        int mid = item.lo + (item.hi - item.lo) / 2;
                        int val = sorted[mid].Value[sorted[mid].Value.Count - 1];
                        Instruction less = new Instruction(Blt, null);
                        Instruction greater = new Instruction(Bgt, null);
                        loop.AddRange(Seq(
                            first = Instruction.Create(Ldc_I4, val),
                            Ldloc, _key, less,
                            Ldc_I4, val, Ldloc, _key, greater,
                            Br, opStarts[sorted[mid].Key]));
                        pending.Push((mid + 1, item.hi, less));
                        pending.Push((item.lo, mid - 1, greater));
                    }

                    if (item.patch != null)
                    {
                        item.patch.Operand = first;
                    }
                }

                if (nextByte != null)
                {
                    loop.AddRange(nextByte);
                }
            }

            loop.Add(badKey);
            loop.AddRange(Seq(
                opBlocks.Values.SelectMany(block => Seq(block, Br, loopHead)),
                _regions.HasRegions ? Seq(done, Leave, readyToReturn) : null));

            (List<Instruction> ehPrologue, List<Instruction> ehCode) eh = ExceptionRuntime(loopHead, readyToReturn, blockRanges, handlerRanges);
            List<Instruction> code = Seq(prologue, eh.ehPrologue, loop, eh.ehCode);

            TypeSig returnType = _method.MethodSig.RetType.StripModifiers();
            List<Instruction> returnLoad = BuildReturnLoad(returnType);
            code.AddRange(Seq(readyToReturn, returnLoad, Ret));

            OpCode loadTableOp = GenericContext ? Ldloc : Ldsfld;
            OpCode storeTableOp = GenericContext ? Stloc : Stsfld;
            object thunkTableOperand = GenericContext ? (object)_thunkLocal : _thunkField;
            TypeDef declaring = _method.DeclaringType;

            List<Instruction> fillTable = Seq(
                Ldc_I4, _thunks.Count, Newarr, TypeSystem.IntPtr, storeTableOp, thunkTableOperand,
                _thunks.SelectMany((thunk, n) =>
                {
                    IMethod targetEntry = thunk;
                    if (GenericContext)
                    {
                        IMethodDefOrRef reference = !declaring.HasGenericParameters
                            ? (IMethodDefOrRef)thunk
                            : new MemberRefUser(
                                _session.Module,
                                thunk.Name,
                                thunk.MethodSig.Clone(),
                                new TypeSpecUser(new GenericInstSig(
                                    (ClassOrValueTypeSig)declaring.ToTypeSig(),
                                    declaring.GenericParameters.Select(gp => (TypeSig)new GenericVar(gp.Number)).ToList())));

                        targetEntry = !thunk.HasGenericParameters
                            ? (IMethod)reference
                            : new MethodSpecUser(
                                reference,
                                new GenericInstMethodSig(
                                    _method.GenericParameters.Select(gp => (TypeSig)new GenericMVar(gp.Number)).ToList()));
                    }

                    return Seq(loadTableOp, thunkTableOperand, Ldc_I4, n, Ldftn, targetEntry, Stelem_I);
                }));

            if (GenericContext)
            {
                code.InsertRange(0, fillTable);
            }

            _body.Instructions.Clear();
            foreach (Instruction instr in code)
            {
                _body.Instructions.Add(instr);
            }

            _method.CustomDebugInfos.Clear();
            List<Local> used = _body.Instructions.Select(i => i.Operand).OfType<Local>().Distinct().ToList();
            _body.Variables.Clear();
            foreach (Local v in used)
            {
                _body.Variables.Add(v);
            }

            if (_thunkField != null)
            {
                MethodDef initialiser = _session.CreateMethod(
                    declaring,
                    MethodAttributes.Private | MethodAttributes.Static,
                    TypeSystem.Void);
                foreach (Instruction instr in Seq(fillTable, Ret))
                {
                    initialiser.Body.Instructions.Add(instr);
                }

                MethodDef cctor = declaring.FindOrCreateStaticConstructor();
                if (cctor.Body == null)
                {
                    cctor.Body = new CilBody();
                }
                if (cctor.Body.Instructions.Count == 0)
                {
                    cctor.Body.Instructions.Add(Instruction.Create(Ret));
                }
                cctor.Body.Instructions.Insert(0, Instruction.Create(OpCodes.Call, initialiser));
            }

            _body.SimplifyMacros(_method.Parameters);
            _body.KeepOldMaxStack = true;
            _body.MaxStack = 65535;

            List<Local> shuffled = _body.Variables.OrderBy(_ => _random.Next()).ToList();
            _body.Variables.Clear();
            foreach (Local v in shuffled)
            {
                _body.Variables.Add(v);
            }
        }

        private List<Instruction> BuildReturnLoad(TypeSig returnType)
        {
            if (returnType.IsVoid())
            {
                return null;
            }

            switch (returnType.GetUnderlyingElementType())
            {
                case ElementType.Boolean:
                case ElementType.Char:
                case ElementType.I1:
                case ElementType.U1:
                case ElementType.I2:
                case ElementType.U2:
                case ElementType.I4:
                case ElementType.U4:
                    return LoadPrimitive(1, VmSlotKind.Int32);
                case ElementType.I8:
                case ElementType.U8:
                    return LoadPrimitive(1, VmSlotKind.Int64);
                case ElementType.R4:
                case ElementType.R8:
                    return LoadPrimitive(1, VmSlotKind.Float);
                case ElementType.Ptr:
                case ElementType.I:
                case ElementType.U:
                case ElementType.FnPtr:
                    return LoadPrimitive(1, VmSlotKind.NativeInt);
                case ElementType.String:
                case ElementType.Class:
                case ElementType.Array:
                case ElementType.SZArray:
                case ElementType.Object:
                    return Seq(ObjectAt(1), Castclass, _session.Import(returnType));
                case ElementType.GenericInst:
                    return !returnType.IsValueTypeLike()
                        ? Seq(ObjectAt(1), Castclass, _session.Import(returnType))
                        : LoadBoxed(Seq(Ldloc, _stackObjects), At(1), returnType);
                case ElementType.ValueType:
                case ElementType.Var:
                case ElementType.MVar:
                    return LoadBoxed(Seq(Ldloc, _stackObjects), At(1), returnType);
                default:
                    throw new VmException("Unsupported return element type: " + returnType.ElementType);
            }
        }

        private FieldDef DataField(byte[] data)
        {
            TypeDefUser type = new TypeDefUser(
                string.Empty,
                _session.NextUniqueTypeName(),
                TypeSystem.Import(typeof(ValueType)).ToTypeDefOrRef())
            {
                Attributes = TypeAttributes.NotPublic | TypeAttributes.ExplicitLayout | TypeAttributes.Sealed,
                ClassLayout = new ClassLayoutUser(1, (uint)data.Length)
            };
            _session.Module.Types.Add(type);
            _session.RuntimeTypes.Add(type);

            FieldDefUser field = new FieldDefUser(
                _session.NextUniqueMemberName(type),
                new FieldSig(new ValueTypeSig(type)),
                FieldAttributes.Assembly | FieldAttributes.Static | FieldAttributes.InitOnly | FieldAttributes.HasFieldRVA)
            {
                InitialValue = data
            };
            type.Fields.Add(field);
            return field;
        }
    }
}
