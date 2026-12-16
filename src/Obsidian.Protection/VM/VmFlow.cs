// Ported and adapted from FreeDot (https://github.com/TheHellTower/FreeDot) by TheHellTower.
using System;
using System.Collections.Generic;
using System.Linq;
using dnlib.DotNet;
using dnlib.DotNet.Emit;

namespace Obsidian.Protection.VM
{
    using Code = dnlib.DotNet.Emit.Code;
    internal enum VmFlowTrait
    {
        FallThrough,
        Terminates,
        Branch,
        ConditionalBranch
    }

    internal sealed class VmFlowRecord
    {
        public VmFlowTrait Trait;
        public readonly List<Instruction> Successors = new List<Instruction>();
        public VmAbstractStack State;
    }

    internal sealed class VmStackDataflow
    {
        private readonly Dictionary<Instruction, VmFlowRecord> _records = new Dictionary<Instruction, VmFlowRecord>();

        public VmStackDataflow(
            VmTypeSystemView ts,
            MethodDef method,
            CilBody body,
            IDictionary<Instruction, Instruction> nextMap)
        {
            Dictionary<Instruction, VmAbstractStack> pending = new Dictionary<Instruction, VmAbstractStack>();
            HashSet<Instruction> processed = new HashSet<Instruction>();
            VmExceptionRegions regions = new VmExceptionRegions(body);

            void Enqueue(Instruction target, VmAbstractStack state)
            {
                if (target != null && !processed.Contains(target) && !pending.ContainsKey(target))
                {
                    pending.Add(target, state);
                }
            }

            TypeSig exceptionType = ts.Import(typeof(Exception)).ResolveOrThrow().ToTypeSig();
            VmAbstractStack Caught()
            {
                return new VmAbstractStack(new Stack<VmStackSlot>(new[] { new VmStackSlot(ts, exceptionType) }));
            }

            Enqueue(body.Instructions[0], new VmAbstractStack());
            while (pending.Count > 0)
            {
                Instruction instruction = pending.First().Key;
                VmAbstractStack state = pending[instruction];
                pending.Remove(instruction);
                processed.Add(instruction);

                for (bool afterTail = false; instruction != null && !_records.ContainsKey(instruction);)
                {
                    for (VmExceptionRegion region = regions.Find(instruction); region != null; region = region.Parent)
                    {
                        foreach (ExceptionHandler handler in region.Handlers)
                        {
                            if (handler.HandlerType == ExceptionHandlerType.Filter)
                            {
                                Enqueue(handler.FilterStart, Caught());
                            }

                            Enqueue(
                                handler.HandlerStart,
                                handler.HandlerType == ExceptionHandlerType.Catch || handler.HandlerType == ExceptionHandlerType.Filter
                                    ? Caught()
                                    : new VmAbstractStack());
                        }
                    }

                    VmFlowRecord record = new VmFlowRecord { State = state };
                    _records[instruction] = record;
                    state = state.Execute(ts, method, instruction);
                    Code code = instruction.OpCode.Code;
                    record.Trait = ResolveTrait(instruction, code, afterTail);

                    nextMap.TryGetValue(instruction, out Instruction nextInstr);
                    if (record.Trait == VmFlowTrait.FallThrough || record.Trait == VmFlowTrait.ConditionalBranch)
                    {
                        record.Successors.Add(nextInstr);
                    }

                    if (record.Trait == VmFlowTrait.Branch || record.Trait == VmFlowTrait.ConditionalBranch)
                    {
                        IList<Instruction> targets = instruction.Operand as IList<Instruction>;
                        if (targets == null)
                        {
                            Instruction single = instruction.Operand as Instruction;
                            if (single == null)
                            {
                                throw new VmException("Unexpected FlowControl " + instruction.OpCode.FlowControl + " of instruction " + instruction);
                            }
                            targets = new[] { single };
                        }

                        record.Successors.AddRange(targets);
                        foreach (Instruction target in targets)
                        {
                            Enqueue(target, state);
                        }
                    }

                    afterTail = code == Code.Tailcall;
                    instruction = record.Trait == VmFlowTrait.FallThrough || record.Trait == VmFlowTrait.ConditionalBranch
                        ? nextInstr
                        : null;
                }
            }
        }

        public VmFlowRecord Get(Instruction instruction)
        {
            return _records.TryGetValue(instruction, out VmFlowRecord record) ? record : null;
        }

        private static VmFlowTrait ResolveTrait(Instruction instruction, Code code, bool afterTail)
        {
            switch (instruction.OpCode.FlowControl)
            {
                case FlowControl.Branch:
                    return VmFlowTrait.Branch;
                case FlowControl.Cond_Branch:
                    return VmFlowTrait.ConditionalBranch;
                case FlowControl.Return:
                case FlowControl.Throw:
                    return VmFlowTrait.Terminates;
                case FlowControl.Break:
                case FlowControl.Call:
                case FlowControl.Meta:
                case FlowControl.Next:
                    return code == Code.Jmp || (afterTail && code == Code.Call)
                        ? VmFlowTrait.Terminates
                        : VmFlowTrait.FallThrough;
                default:
                    throw new VmException("Unexpected operand " + instruction.Operand + " of instruction " + instruction);
            }
        }
    }

    internal sealed class VmExceptionRegion
    {
        public Instruction Start;
        public Instruction End;
        public VmExceptionRegion Parent;
        public List<ExceptionHandler> Handlers;
        public int Index;
        public readonly List<VmExceptionRegion> Children = new List<VmExceptionRegion>();

        public bool Contains(uint offset)
        {
            return Start.Offset <= offset && offset < End.Offset;
        }
    }

    internal sealed class VmExceptionRegions
    {
        private readonly List<VmExceptionRegion> _all = new List<VmExceptionRegion>();

        public VmExceptionRegions(CilBody body)
        {
            VmExceptionRegion current = null;
            var groups = body.ExceptionHandlers
                .GroupBy(h => (h.TryStart, h.TryEnd))
                .OrderBy(g => g.Key.TryStart.Offset)
                .ThenByDescending(g => g.Key.TryEnd.Offset);

            foreach (var group in groups)
            {
                while (current != null && !current.Contains(group.Key.TryEnd.Offset))
                {
                    current = current.Parent;
                }

                VmExceptionRegion region = new VmExceptionRegion
                {
                    Start = group.Key.TryStart,
                    End = group.Key.TryEnd,
                    Handlers = group.ToList(),
                    Index = _all.Count,
                    Parent = current
                };
                if (current != null)
                {
                    current.Children.Add(region);
                }
                _all.Add(current = region);
            }
        }

        public IEnumerable<VmExceptionRegion> Items => _all;
        public bool HasRegions => _all.Count > 0;

        public VmExceptionRegion Find(Instruction instruction)
        {
            VmExceptionRegion found = null;
            for (VmExceptionRegion next = _all.FirstOrDefault(r => r.Parent == null && r.Contains(instruction.Offset));
                 next != null;
                 next = next.Children.FirstOrDefault(r => r.Contains(instruction.Offset)))
            {
                found = next;
            }
            return found;
        }
    }
}
