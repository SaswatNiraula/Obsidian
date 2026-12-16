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
    internal sealed class VmProgramRange
    {
        public int Start;
        public int Length;
    }

    internal sealed partial class VmMethodConverter
    {
        private const int SlotSize = 8;
        private const int CtxType = 0;
        private const int CtxParent = 1;
        private const int CtxHandler = 2;
        private const int CtxHandlerKind = 3;
        private const int CtxException = 4;
        private const int CtxSourceBlock = 5;
        private const int CtxTargetCatch = 6;
        private const int CtxTargetOffset = 7;
        private const int ContextLength = 8;
        private const int ContextLeave = 0;
        private const int ContextHandler = 1;
        private const int KindFinally = 0;
        private const int KindFilter = 1;
        private const int KindCatch = 2;
        private const int HandlerBlock = 0;
        private const int HandlerType = 1;
        private const int HandlerCatchType = 2;
        private const int HandlerStart = 3;
        private const int HandlerFilter = 4;
        private const int HandlerNext = 5;
        private const int HandlerFields = 6;
        private const int BlockParent = 0;
        private const int BlockFirstHandler = 1;
        private const int BlockFinally = 2;
        private const int BlockStart = 3;
        private const int BlockFields = 4;
        private const int RangeStart = 0;
        private const int RangeSize = 1;
        private const int RangeTarget = 2;
        private const int RangeFields = 3;

        private (List<Instruction> prologue, List<Instruction> code) ExceptionRuntime(
            Instruction loopHead,
            Instruction readyToReturn,
            List<Tuple<VmProgramRange, VmExceptionRegion>> blockRanges,
            List<Tuple<VmProgramRange, ExceptionHandler>> handlerRanges)
        {
            TypeSig exceptionType = TypeSystem.Import(typeof(Exception));
            SZArraySig contextType = new SZArraySig(TypeSystem.Object);
            TypeSig handleType = TypeSystem.Import(typeof(RuntimeTypeHandle));
            TypeSig typeType = TypeSystem.Import(typeof(Type));

            Local context = _body.AddLocal(contextType);
            Local rethrowing = _body.AddLocal(TypeSystem.Int32);
            Local exception = _body.AddLocal(exceptionType);
            Local sourceBlock = _body.AddLocal(TypeSystem.Int32);
            Local targetOffset = _body.AddLocal(TypeSystem.Int32);
            Local catchTypeHandles = _body.AddLocal(new SZArraySig(handleType));
            Local catchTypeObjects = _body.AddLocal(new SZArraySig(typeType));
            Local tablePointer = _body.AddLocal(new PtrSig(TypeSystem.Byte));

            Instruction searchLabel = Label();
            Instruction filterDoneLabel = Label();
            Instruction leaveLabel = Label();

            List<ExceptionHandler> handlers = _body.ExceptionHandlers.ToList();
            Dictionary<ExceptionHandler, VmExceptionRegion> regionOf = _regions.Items
                .SelectMany(r => r.Handlers.Select(h => new { h, r }))
                .ToDictionary(x => x.h, x => x.r);

            List<TypeSig> catchTypes = new List<TypeSig>();
            Dictionary<ExceptionHandler, int> catchIndex = new Dictionary<ExceptionHandler, int>();
            foreach (ExceptionHandler handler in handlers)
            {
                if (handler.CatchType != null && !VmTypeComparer.NameOnly.Equals(handler.CatchType.ToTypeSig(), exceptionType))
                {
                    catchIndex[handler] = catchTypes.Count;
                    catchTypes.Add(handler.CatchType.ToTypeSig());
                }
            }

            int HandlerOffset(ExceptionHandler h) => h == null ? -1 : SlotSize * HandlerFields * handlers.IndexOf(h);
            int BlockOffset(VmExceptionRegion r) => r == null ? -1 : SlotSize * (HandlerFields * handlers.Count + BlockFields * r.Index);
            int PositionOf(Instruction instruction) => _programIndexAt.First(p => p.Key.Item1 == instruction).Value;

            int blockRangesOffset = SlotSize * (HandlerFields * handlers.Count + BlockFields * _regions.Items.Count());
            int handlerRangesOffset = blockRangesOffset + SlotSize * RangeFields * blockRanges.Count;

            List<Instruction> prologue = !_regions.HasRegions
                ? Seq()
                : Seq(
                    catchTypes.Count > 0
                        ? Seq(
                            Ldc_I4, catchTypes.Count, Newarr, handleType, Stloc, catchTypeHandles,
                            Ldc_I4, catchTypes.Count, Newarr, typeType, Stloc, catchTypeObjects)
                        : null,
                    catchTypes.SelectMany((type, n) => Seq(Ldloc, catchTypeHandles, Ldc_I4, n, Ldtoken, _session.Import(type), Stelem, handleType)),
                    Ldsflda, DataField(
                        handlers.SelectMany(h =>
                        {
                            VmExceptionRegion reg = regionOf[h];
                            ExceptionHandler nextInRegion = reg.Handlers.SkipWhile(x => x != h).Skip(1).FirstOrDefault();
                            if (nextInRegion == null && reg.Parent != null)
                            {
                                nextInRegion = reg.Parent.Handlers[0];
                            }

                            return new[]
                            {
                                BlockOffset(reg),
                                (int)h.HandlerType,
                                catchIndex.TryGetValue(h, out int c) ? c : -1,
                                PositionOf(h.HandlerStart),
                                h.FilterStart != null ? PositionOf(h.FilterStart) : -1,
                                HandlerOffset(nextInRegion)
                            };
                        })
                        .Concat(_regions.Items.SelectMany(r => new[]
                        {
                            BlockOffset(r.Parent),
                            HandlerOffset(r.Handlers[0]),
                            HandlerOffset(r.Handlers.FirstOrDefault(h => h.HandlerType == ExceptionHandlerType.Finally)),
                            PositionOf(r.Start)
                        }))
                        .Concat(blockRanges.SelectMany(r => new[] { r.Item1.Start, r.Item1.Length, BlockOffset(r.Item2) }))
                        .Concat(handlerRanges.SelectMany(r => new[]
                        {
                            r.Item1.Start,
                            r.Item1.Length,
                            r.Item2 != null && r.Item2.FilterStart != null ? -1 : HandlerOffset(r.Item2)
                        }))
                        .SelectMany(value => Encode(value, 4))
                        .ToArray()),
                    Stloc, tablePointer);

            Func<List<Instruction>> Var(Local variable) => () => Seq(Ldloc, variable);

            List<Instruction> RecordField(Func<List<Instruction>> offset, int field) => Seq(
                Ldloc, tablePointer, offset, Add,
                field != 0 ? Seq(Ldc_I4, SlotSize * field, Add) : null,
                Ldloc, _operandOffset, Add, Ldind_I4);

            List<Instruction> RangeField(int rangesOffset, Func<List<Instruction>> index, int field) => Seq(
                Ldloc, tablePointer,
                rangesOffset != 0 ? Seq(Ldc_I4, rangesOffset, Add) : null,
                index, Ldc_I4, SlotSize * RangeFields, Mul, Add,
                field != 0 ? Seq(Ldc_I4, SlotSize * field, Add) : null,
                Ldloc, _operandOffset, Add, Ldind_I4);

            List<Instruction> TargetAt(Func<List<Instruction>> loadPosition, int count, int rangesOffset)
            {
                using (VmTempLocals.Scope scope = _temps.Open())
                {
                    Local index = scope.Allocate(TypeSystem.Int32);
                    Local result = scope.Allocate(TypeSystem.Int32);
                    Local position = scope.Allocate(TypeSystem.Int32);
                    Local lo = scope.Allocate(TypeSystem.Int32);
                    Local hi = scope.Allocate(TypeSystem.Int32);
                    Local mid = scope.Allocate(TypeSystem.Int32);
                    Local start = scope.Allocate(TypeSystem.Int32);
                    Local size = scope.Allocate(TypeSystem.Int32);

                    Instruction loop = Label();
                    Instruction right = Label();
                    Instruction left = Label();
                    Instruction done = Label();

                    return Seq(
                        loadPosition, Stloc, position, Ldc_I4, 0, Stloc, lo, Ldc_I4, count - 1, Stloc, hi,
                        loop, Ldloc, lo, Ldloc, hi, Add, Ldc_I4, 2, Div, Stloc, mid,
                        RangeField(rangesOffset, Var(mid), RangeStart), Stloc, start,
                        RangeField(rangesOffset, Var(mid), RangeSize), Stloc, size,
                        Ldloc, position, Ldloc, start, Ldloc, size, Add, Bge, right,
                        Ldloc, start, Ldloc, position, Bgt, left,
                        Ldloc, mid, Br, done,
                        right, Ldloc, mid, Ldc_I4, 1, Add, Stloc, lo, Br, loop,
                        left, Ldloc, mid, Ldc_I4, 1, Sub, Stloc, hi, Br, loop,
                        done, Stloc, index, RangeField(rangesOffset, Var(index), RangeTarget), Stloc, result, Ldloc, result);
                }
            }

            List<Instruction> BlockAt(Func<List<Instruction>> position) => TargetAt(position, blockRanges.Count, blockRangesOffset);
            List<Instruction> HandlerAt(Func<List<Instruction>> position) => TargetAt(position, handlerRanges.Count, handlerRangesOffset);
            List<Instruction> ContextInt(Func<List<Instruction>> ofContext, int slot) => Seq(ofContext, Ldc_I4, slot, Ldelem_Ref, Unbox_Any, TypeSystem.Int32);
            List<Instruction> CurrentInt(int slot) => ContextInt(Var(context), slot);
            List<Instruction> ContextException(Func<List<Instruction>> ofContext, bool cast) =>
                Seq(ofContext, Ldc_I4, CtxException, Ldelem_Ref, cast ? Seq(Castclass, _session.Import(exceptionType)) : null);
            List<Instruction> PopContext() =>
                Seq(Ldloc, context, Ldc_I4, CtxParent, Ldelem_Ref, Castclass, _session.Import(contextType), Stloc, context);
            List<Instruction> SetSlot(int slot, params object[] value) =>
                Seq(Ldloc, context, Ldc_I4, slot, Seq(value), Box, TypeSystem.Int32, Stelem_Ref);

            List<Instruction> PushContext(int type, params (int slot, Func<List<Instruction>> value)[] slots)
            {
                using (VmTempLocals.Scope scope = _temps.Open())
                {
                    Local created = scope.Allocate(_session.Import(contextType));
                    IEnumerable<(int slot, Func<List<Instruction>> value)> allSlots =
                        new (int slot, Func<List<Instruction>> value)[]
                        {
                            (CtxType, () => Seq(Ldc_I4, type)),
                            (CtxParent, Var(context))
                        }.Concat(slots);

                    return Seq(
                        Ldc_I4, ContextLength, Newarr, TypeSystem.Object, Stloc, created,
                        allSlots.Where(x => x.value != null).SelectMany(x =>
                        {
                            bool isRef = x.slot == CtxParent || x.slot == CtxException;
                            return Seq(Ldloc, created, Ldc_I4, x.slot, x.value(), isRef ? null : Seq(Box, TypeSystem.Int32), Stelem_Ref);
                        }),
                        Ldloc, created, Stloc, context);
                }
            }

            List<Instruction> HandlerContext(
                Func<List<Instruction>> exceptionValue,
                Func<List<Instruction>> source,
                Func<List<Instruction>> handler,
                int kind,
                Func<List<Instruction>> targetCatch)
            {
                return PushContext(
                    ContextHandler,
                    (CtxException, exceptionValue),
                    (CtxSourceBlock, source),
                    (CtxHandler, handler),
                    (CtxTargetCatch, targetCatch),
                    (CtxHandlerKind, () => Seq(Ldc_I4, kind)));
            }

            List<Instruction> GoToSearch(Func<List<Instruction>> exceptionValue, Func<List<Instruction>> source, bool fromCatch) =>
                Seq(exceptionValue, Stloc, exception, source, Stloc, sourceBlock, fromCatch ? Leave : Br, searchLabel);

            List<Instruction> GoToLeave(Func<List<Instruction>> target) =>
                Seq(target, Stloc, targetOffset, Br, leaveLabel);

            List<Instruction> ResumeAtTarget() =>
                Seq(Ldloc, _programBase, Ldloc, targetOffset, Add, Stloc, _ip, Br, loopHead);

            List<Instruction> Rethrow(Func<List<Instruction>> exceptionValue) =>
                Seq(Ldc_I4, 1, Stloc, rethrowing, exceptionValue, Throw);

            List<Instruction> EnterHandler(
                int startField,
                Func<List<Instruction>> exceptionValue,
                Func<List<Instruction>> handler,
                Func<List<Instruction>> pushContext,
                bool fromCatch)
            {
                return Seq(
                    exceptionValue != null ? Seq(SetStackDepth(1), StoreObject(1, exceptionValue())) : null,
                    pushContext,
                    Ldloc, _programBase, RecordField(handler, startField), Add, Stloc, _ip,
                    fromCatch ? Leave : Br, loopHead);
            }

            List<Instruction> SearchFrom(
                Func<List<Instruction>> exceptionValue,
                Func<List<Instruction>> source,
                Func<List<Instruction>> startHandler,
                Func<List<Instruction>> onNotFound,
                Func<int, Func<List<Instruction>>, Func<List<Instruction>>, List<Instruction>> pushContext,
                bool fromCatch)
            {
                using (VmTempLocals.Scope scope = _temps.Open())
                {
                    Local catchHandler = scope.Allocate(TypeSystem.Int32);
                    Local catchBlock = scope.Allocate(TypeSystem.Int32);
                    Local currentBlock = scope.Allocate(TypeSystem.Int32);
                    Local finallyHandler = scope.Allocate(TypeSystem.Int32);
                    Local handlerType = scope.Allocate(TypeSystem.Int32);
                    Local catchTypeIndex = scope.Allocate(TypeSystem.Int32);
                    Local handler = scope.Allocate(TypeSystem.Int32);

                    Instruction checkHandler = Label();
                    Instruction hasHandler = Label();
                    Instruction isCatch = Label();
                    Instruction walkBlocks = Label();
                    Instruction noFinally = Label();
                    Instruction notCatchBlock = Label();
                    Instruction isFilter = Label();
                    Instruction matched = Label();
                    Instruction resolved = Label();

                    MemberRefUser getTypeFromHandle = new MemberRefUser(
                        _session.Module, "GetTypeFromHandle", MethodSig.CreateStatic(typeType, handleType), typeType.ToTypeDefOrRef());
                    MemberRefUser isInstanceOfType = new MemberRefUser(
                        _session.Module, "IsInstanceOfType", MethodSig.CreateInstance(TypeSystem.Boolean, TypeSystem.Object), typeType.ToTypeDefOrRef());

                    return Seq(
                        startHandler, Stloc, handler,
                        checkHandler, Ldloc, handler, Ldc_I4_M1, Bne_Un, hasHandler, onNotFound,
                        hasHandler, RecordField(Var(handler), HandlerType), Stloc, handlerType,
                        Ldc_I4, (int)ExceptionHandlerType.Catch, Ldloc, handlerType, Beq, isCatch,
                        Ldc_I4, (int)ExceptionHandlerType.Filter, Ldloc, handlerType, Beq, isFilter, onNotFound,
                        isCatch, RecordField(Var(handler), HandlerCatchType), Stloc, catchTypeIndex,
                        Ldloc, catchTypeIndex, Ldc_I4_M1, Beq, matched,
                        Ldloc, catchTypeObjects, Ldloc, catchTypeIndex, Ldelem_Ref, Dup, Ldnull, Bne_Un, resolved, Pop,
                        Ldloc, catchTypeObjects, Ldloc, catchTypeIndex,
                        Ldloc, catchTypeHandles, Ldloc, catchTypeIndex, Ldelem, handleType, Call, getTypeFromHandle, Stelem_Ref,
                        Ldloc, catchTypeObjects, Ldloc, catchTypeIndex, Ldelem_Ref,
                        resolved, exceptionValue, Call, isInstanceOfType, Brtrue, matched,
                        RecordField(Var(handler), HandlerNext), Stloc, handler, Br, checkHandler,
                        matched, Ldloc, handler, Stloc, catchHandler,
                        RecordField(() => RecordField(Var(catchHandler), HandlerBlock), BlockParent), Stloc, catchBlock,
                        source, Stloc, currentBlock,
                        walkBlocks, Ldloc, currentBlock, Ldloc, catchBlock, Bne_Un, notCatchBlock,
                        EnterHandler(HandlerStart, exceptionValue, Var(catchHandler), () => pushContext(KindCatch, Var(catchHandler), null), fromCatch),
                        notCatchBlock, RecordField(Var(currentBlock), BlockFinally), Stloc, finallyHandler,
                        Ldloc, finallyHandler, Ldc_I4_M1, Beq, noFinally,
                        EnterHandler(HandlerStart, null, Var(finallyHandler), () => pushContext(KindFinally, Var(finallyHandler), Var(catchHandler)), fromCatch),
                        noFinally, RecordField(Var(currentBlock), BlockParent), Stloc, currentBlock, Br, walkBlocks,
                        isFilter, EnterHandler(HandlerFilter, exceptionValue, Var(handler), () => pushContext(KindFilter, Var(handler), null), fromCatch));
                }
            }

            List<Instruction> IfInsideContextHandler(
                Func<List<Instruction>> block,
                Func<List<Instruction>> inside,
                Func<List<Instruction>> outside)
            {
                Instruction hasBlock = Label();
                Instruction compare = Label();
                Instruction notInside = Label();
                return Seq(
                    CurrentInt(CtxHandler), block, Ldc_I4_M1, Bne_Un, hasBlock,
                    Ldc_I4_M1, Br, compare,
                    hasBlock, HandlerAt(() => RecordField(block, BlockStart)),
                    compare, Bne_Un, notInside, inside,
                    notInside, outside);
            }

            List<Instruction> code = new List<Instruction>();
            if (_regions.HasRegions)
            {
                using (VmTempLocals.Scope scope = _temps.Open())
                {
                    Local saved = scope.Allocate(_session.Import(contextType));
                    Instruction notFound = Label();
                    Func<List<Instruction>> exceptionValue = () => ContextException(Var(saved), false);
                    Func<List<Instruction>> source = () => ContextInt(Var(saved), CtxSourceBlock);
                    code.AddRange(Seq(
                        filterDoneLabel, Ldloc, context, Stloc, saved,
                        SearchFrom(
                            exceptionValue,
                            source,
                            () => RecordField(() => ContextInt(Var(saved), CtxHandler), HandlerNext),
                            () => Seq(Br, notFound),
                            (kind, handler, targetCatch) => Seq(PopContext(), HandlerContext(exceptionValue, source, handler, kind, targetCatch)),
                            false),
                        notFound, PopContext(), GoToSearch(exceptionValue, source, false)));
                }

                using (VmTempLocals.Scope scope = _temps.Open())
                {
                    Local position = scope.Allocate(TypeSystem.Int32);
                    Local block = scope.Allocate(TypeSystem.Int32);
                    Local firstHandler = scope.Allocate(TypeSystem.Int32);
                    Local kind = scope.Allocate(TypeSystem.Int32);
                    Local faultBlock = scope.Allocate(TypeSystem.Int32);

                    Instruction hasBlock = Label();
                    Instruction unwind = Label();
                    Instruction notNull = Label();
                    Instruction unwound = Label();
                    Instruction notLeave = Label();
                    Instruction catchOrFinally = Label();
                    Instruction notFilter = Label();

                    List<Instruction> UnwindOrStop() => IfInsideContextHandler(Var(block), () => Seq(Br, unwound), () => Seq(PopContext(), Br, unwind));
                    code.AddRange(Seq(
                        searchLabel, Ldloc, _current, Ldloc, _programBase, Sub, Stloc, position,
                        BlockAt(Var(position)), Stloc, block, Ldloc, block, Stloc, faultBlock,
                        unwind, Ldloc, context, Ldnull, Bne_Un, notNull, Br, unwound,
                        notNull, CurrentInt(CtxType), Ldc_I4, ContextLeave, Bne_Un, notLeave, UnwindOrStop(),
                        notLeave, CurrentInt(CtxHandlerKind), Stloc, kind,
                        Ldloc, kind, Ldc_I4, KindCatch, Beq, catchOrFinally,
                        Ldloc, kind, Ldc_I4, KindFinally, Beq, catchOrFinally,
                        Ldloc, kind, Ldc_I4, KindFilter, Bne_Un, notFilter, Br, filterDoneLabel,
                        notFilter, catchOrFinally, UnwindOrStop(),
                        unwound, Ldc_I4, -1, Ldloc, block, Bne_Un, hasBlock));

                    Local walk = scope.Allocate(TypeSystem.Int32);
                    Local finallyHandler = scope.Allocate(TypeSystem.Int32);
                    Instruction loop = Label();
                    Instruction notTop = Label();
                    Instruction noFinally = Label();

                    code.AddRange(Seq(
                        Ldloc, faultBlock, Stloc, walk,
                        loop, Ldloc, walk, Ldc_I4_M1, Bne_Un, notTop, Rethrow(Var(exception)),
                        notTop, RecordField(Var(walk), BlockFinally), Stloc, finallyHandler,
                        Ldloc, finallyHandler, Ldc_I4_M1, Beq, noFinally,
                        EnterHandler(HandlerStart, null, Var(finallyHandler),
                            () => HandlerContext(Var(exception), Var(faultBlock), () => Seq(Ldc_I4_M1), KindCatch, () => Seq(Ldc_I4_M1)), true),
                        noFinally, RecordField(Var(walk), BlockParent), Stloc, walk, Br, loop,
                        hasBlock, RecordField(Var(block), BlockFirstHandler), Stloc, firstHandler,
                        SearchFrom(
                            Var(exception),
                            () => Seq(Ldloc, faultBlock, Ldloc, sourceBlock, Sub, Ldloc, sourceBlock, Ldc_I4, -1, Ceq, Mul, Ldloc, sourceBlock, Add),
                            Var(firstHandler),
                            () => Seq(RecordField(Var(block), BlockParent), Stloc, block, Br, unwind),
                            (handlerKind, handler, targetCatch) => HandlerContext(Var(exception), Var(faultBlock), handler, handlerKind, targetCatch),
                            false)));
                }
            }

            if (_regions.HasRegions || _ehLabels.ContainsKey(Code.Leave))
            {
                using (VmTempLocals.Scope scope = _temps.Open())
                {
                    Local position = scope.Allocate(TypeSystem.Int32);
                    code.AddRange(Seq(leaveLabel, Ldloc, _current, Ldloc, _programBase, Sub, Stloc, position));
                    if (!_regions.HasRegions)
                    {
                        code.AddRange(ResumeAtTarget());
                    }
                    else
                    {
                        Local block = scope.Allocate(TypeSystem.Int32);
                        Local targetBlock = scope.Allocate(TypeSystem.Int32);
                        Local targetHandler = scope.Allocate(TypeSystem.Int32);
                        Instruction loop = Label();
                        Instruction noContext = Label();

                        List<Instruction> Step()
                        {
                            Local walk = scope.Allocate(TypeSystem.Int32);
                            Local finallyHandler = scope.Allocate(TypeSystem.Int32);
                            Instruction walkLoop = Label();
                            Instruction reached = Label();
                            Instruction notReached = Label();
                            Instruction noFinally = Label();

                            return Seq(
                                Ldloc, targetBlock, Stloc, walk,
                                walkLoop, Ldloc, walk, Ldloc, block, Beq, reached,
                                Ldloc, walk, Ldc_I4_M1, Beq, notReached,
                                RecordField(Var(walk), BlockParent), Stloc, walk, Br, walkLoop,
                                reached, ResumeAtTarget(),
                                notReached, RecordField(Var(block), BlockFinally), Stloc, finallyHandler,
                                Ldloc, finallyHandler, Ldc_I4_M1, Beq, noFinally,
                                EnterHandler(HandlerStart, null, Var(finallyHandler), () => PushContext(
                                    ContextLeave,
                                    (CtxTargetOffset, Var(targetOffset)),
                                    (CtxHandler, Var(finallyHandler)),
                                    (CtxHandlerKind, () => Seq(Ldc_I4, KindFinally))), false),
                                noFinally, RecordField(Var(block), BlockParent), Stloc, block, Br, loop);
                        }

                        Instruction notSame = Label();
                        code.AddRange(Seq(
                            BlockAt(Var(position)), Stloc, block,
                            BlockAt(Var(targetOffset)), Stloc, targetBlock,
                            HandlerAt(Var(targetOffset)), Stloc, targetHandler,
                            loop, Ldloc, context, Ldnull, Beq, noContext,
                            CurrentInt(CtxType), Ldc_I4, ContextLeave, Beq, noContext,
                            IfInsideContextHandler(
                                Var(block),
                                Step,
                                () => Seq(CurrentInt(CtxHandler), Ldloc, targetHandler, Bne_Un, notSame, ResumeAtTarget(), notSame, PopContext(), Br, loop)),
                            noContext, Step()));
                    }
                }
            }

            if (_ehLabels.TryGetValue(Code.Endfilter, out Instruction endFilter))
            {
                using (VmTempLocals.Scope scope = _temps.Open())
                {
                    Local handler = scope.Allocate(TypeSystem.Int32);
                    Local caught = scope.Allocate(exceptionType);
                    Instruction rejected = Label();
                    code.AddRange(Seq(
                        endFilter, CurrentInt(CtxHandler), Stloc, handler,
                        ContextException(Var(context), true), Stloc, caught,
                        LoadPrimitive(1, VmSlotKind.Int32), SetStackDepth(0), Brfalse, rejected,
                        EnterHandler(HandlerStart, Var(caught), Var(handler), () => SetSlot(CtxHandlerKind, Ldc_I4, KindCatch), false),
                        rejected, Br, filterDoneLabel));
                }
            }

            if (_ehLabels.TryGetValue(Code.Endfinally, out Instruction endFinally))
            {
                using (VmTempLocals.Scope scope = _temps.Open())
                {
                    Local target = scope.Allocate(TypeSystem.Int32);
                    Local catchBlock = scope.Allocate(TypeSystem.Int32);
                    Local catchHandler = scope.Allocate(TypeSystem.Int32);
                    Local walk = scope.Allocate(TypeSystem.Int32);
                    Local finallyHandler = scope.Allocate(TypeSystem.Int32);
                    Local caught = scope.Allocate(exceptionType);

                    Instruction walkLoop = Label();
                    Instruction notCatchBlock = Label();
                    Instruction noFinally = Label();
                    Instruction leaving = Label();
                    Instruction hasCatch = Label();
                    Instruction catchKnown = Label();

                    code.AddRange(Seq(
                        endFinally, SetStackDepth(0),
                        CurrentInt(CtxType), Ldc_I4, ContextLeave, Beq, leaving,
                        CurrentInt(CtxTargetCatch), Stloc, catchHandler,
                        Ldloc, catchHandler, Ldc_I4_M1, Bne_Un, hasCatch,
                        Ldc_I4_M1, Stloc, catchBlock, Ldc_I4_M1, Stloc, walk, Br, walkLoop,
                        hasCatch, RecordField(Var(catchHandler), HandlerBlock), Stloc, catchBlock,
                        RecordField(() => RecordField(() => CurrentInt(CtxHandler), HandlerBlock), BlockParent), Stloc, walk,
                        walkLoop, Ldloc, walk, Ldloc, catchBlock, Bne_Un, notCatchBlock,
                        Ldloc, catchHandler, Ldc_I4_M1, Bne_Un, catchKnown, Rethrow(Var(exception)),
                        catchKnown, ContextException(Var(context), true), Stloc, caught,
                        EnterHandler(HandlerStart, Var(caught), Var(catchHandler),
                            () => Seq(PopContext(), HandlerContext(Var(caught), null, Var(catchHandler), KindCatch, null)), false),
                        notCatchBlock, RecordField(Var(walk), BlockFinally), Stloc, finallyHandler,
                        Ldloc, finallyHandler, Ldc_I4_M1, Beq, noFinally,
                        EnterHandler(HandlerStart, null, Var(finallyHandler),
                            () => Seq(SetSlot(CtxHandler, Ldloc, finallyHandler), SetSlot(CtxHandlerKind, Ldc_I4, KindFinally)), false),
                        noFinally, RecordField(Var(walk), BlockParent), Stloc, walk, Br, walkLoop,
                        leaving, CurrentInt(CtxTargetOffset), Stloc, target, PopContext(), GoToLeave(Var(target))));
                }
            }

            if (_ehLabels.TryGetValue(Code.Leave, out Instruction leave))
            {
                using (VmTempLocals.Scope scope = _temps.Open())
                {
                    Local target = scope.Allocate(TypeSystem.Int32);
                    code.AddRange(Seq(leave, SetStackDepth(0), ReadOperand(0), Stloc, target, GoToLeave(Var(target))));
                }
            }

            if (_ehLabels.TryGetValue(Code.Rethrow, out Instruction rethrow))
            {
                using (VmTempLocals.Scope scope = _temps.Open())
                {
                    Local caught = scope.Allocate(exceptionType);
                    code.AddRange(Seq(
                        rethrow, SetStackDepth(0),
                        ContextException(Var(context), true), Stloc, caught,
                        PopContext(), GoToSearch(Var(caught), () => Seq(Ldc_I4_M1), false)));
                }
            }

            if (_regions.HasRegions)
            {
                Local caught = _body.AddLocal(exceptionType);
                Instruction throwOut = Label();
                List<Instruction> catchBlock = Seq(
                    SetStackDepth(0), Stloc, caught,
                    Ldloc, rethrowing, Ldc_I4, 1, Beq, throwOut,
                    GoToSearch(Var(caught), () => Seq(Ldc_I4_M1), true),
                    throwOut, Ldloc, caught, Throw);
                code.AddRange(catchBlock);
                _body.ExceptionHandlers.Clear();
                _body.ExceptionHandlers.Add(new ExceptionHandler(ExceptionHandlerType.Catch)
                {
                    CatchType = _session.Import(exceptionType).ToTypeDefOrRef(),
                    TryStart = loopHead,
                    TryEnd = catchBlock[0],
                    HandlerStart = catchBlock[0],
                    HandlerEnd = readyToReturn
                });
            }

            return (prologue, code);
        }
    }
}
