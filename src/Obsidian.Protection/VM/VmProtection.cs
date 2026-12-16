// Based on the Virtual Machine engine from FreeDot (https://github.com/TheHellTower/FreeDot) by TheHellTower.
using System;
using System.Collections.Generic;
using dnlib.DotNet;
using dnlib.DotNet.Emit;
using Obsidian.Core.Abstractions;
using Obsidian.Core.Configuration;
using Obsidian.Core.Context;
using Obsidian.Protection.Common;

namespace Obsidian.Protection.VM
{
    public sealed class VmProtection : IProtection
    {
        public const string ProtectionId = "vm";

        private readonly VmMethodSelector _selector = new VmMethodSelector();

        public string Id => ProtectionId;
        public string Name => "Virtual Machine";
        public string Description => "Virtualizes IL method bodies into randomized inline bytecode interpreters (based on FreeDot by TheHellTower).";
        public ProtectionStage Stage => ProtectionStage.Finalize;
        public int Order => 25;
        public IReadOnlyCollection<string> Dependencies => Array.Empty<string>();

        public void Initialize(ProtectionContext context)
        {
            if (context == null)
            {
                throw new ArgumentNullException(nameof(context));
            }
        }

        public void Execute(ProtectionContext context)
        {
            if (context == null)
            {
                throw new ArgumentNullException(nameof(context));
            }

            VirtualMachineOptions options = context.Configuration.VirtualMachine;
            HashSet<TypeDef> decoderTypes = BuildIdentity.GetOrCreateDecoderTypes(context);
            HashSet<TypeDef> runtimeTypes = BuildIdentity.GetOrCreateRuntimeTypes(context);

            VmSelectionResult selection = _selector.SelectMethods(
                context.Module,
                options,
                decoderTypes,
                runtimeTypes);

            if (selection.SelectedMethods.Count == 0)
            {
                LogSkipReasons(context, selection.SkipReasons);
                context.Diagnostics.Info(Name, "No eligible methods found; skipping VM virtualization.");
                context.Result.SetMetric("Methods Virtualized", "0");
                return;
            }

            int converted = 0;
            using (VmConversionSession session = new VmConversionSession(context.Module, runtimeTypes))
            {
                for (int i = 0; i < selection.SelectedMethods.Count; i++)
                {
                    MethodDef method = selection.SelectedMethods[i];
                    if (TryConvertMethod(session, method, out string failureReason))
                    {
                        converted++;
                    }
                    else
                    {
                        IncrementReason(selection.SkipReasons, failureReason);
                    }
                }
            }

            LogSkipReasons(context, selection.SkipReasons);

            string metric = string.Format("{0}/{1}", converted, selection.SelectedMethods.Count);
            context.Result.SetMetric("Methods Virtualized", metric);
            context.Diagnostics.Info(
                Name,
                string.Format("Virtualized {0} of {1} eligible method(s).", converted, selection.SelectedMethods.Count));
        }

        public void Finalize(ProtectionContext context)
        {
        }

        private static bool TryConvertMethod(VmConversionSession session, MethodDef method, out string skipReason)
        {
            CilBody body = method.Body;
            List<InstructionSnapshot> savedInstructions = SnapshotInstructions(body.Instructions);
            List<Local> savedVariables = new List<Local>(body.Variables);
            List<ExceptionHandler> savedHandlers = new List<ExceptionHandler>(body.ExceptionHandlers);
            bool savedInitLocals = body.InitLocals;
            bool savedKeepOldMaxStack = body.KeepOldMaxStack;
            ushort savedMaxStack = body.MaxStack;

            try
            {
                new VmMethodConverter(session, method).Convert();
                skipReason = null;
                return true;
            }
            catch (VmException ex)
            {
                RestoreBody(body, savedInstructions, savedVariables, savedHandlers, savedInitLocals, savedKeepOldMaxStack, savedMaxStack);
                skipReason = ex.Message;
                return false;
            }
            catch (Exception ex)
            {
                RestoreBody(body, savedInstructions, savedVariables, savedHandlers, savedInitLocals, savedKeepOldMaxStack, savedMaxStack);
                skipReason = "Unsupported pattern (" + ex.Message + ")";
                return false;
            }
        }

        private static List<InstructionSnapshot> SnapshotInstructions(IList<Instruction> instructions)
        {
            List<InstructionSnapshot> snapshot = new List<InstructionSnapshot>(instructions.Count);
            for (int i = 0; i < instructions.Count; i++)
            {
                Instruction instr = instructions[i];
                snapshot.Add(new InstructionSnapshot(instr, instr.OpCode, instr.Operand));
            }
            return snapshot;
        }

        private static void RestoreBody(
            CilBody body,
            List<InstructionSnapshot> savedInstructions,
            List<Local> savedVariables,
            List<ExceptionHandler> savedHandlers,
            bool savedInitLocals,
            bool savedKeepOldMaxStack,
            ushort savedMaxStack)
        {
            body.Instructions.Clear();
            for (int i = 0; i < savedInstructions.Count; i++)
            {
                InstructionSnapshot item = savedInstructions[i];
                item.Instruction.OpCode = item.OpCode;
                item.Instruction.Operand = item.Operand;
                body.Instructions.Add(item.Instruction);
            }

            body.Variables.Clear();
            for (int i = 0; i < savedVariables.Count; i++)
            {
                body.Variables.Add(savedVariables[i]);
            }

            body.ExceptionHandlers.Clear();
            for (int i = 0; i < savedHandlers.Count; i++)
            {
                body.ExceptionHandlers.Add(savedHandlers[i]);
            }

            body.InitLocals = savedInitLocals;
            body.KeepOldMaxStack = savedKeepOldMaxStack;
            body.MaxStack = savedMaxStack;
            body.UpdateInstructionOffsets();
        }

        private void LogSkipReasons(ProtectionContext context, Dictionary<string, int> reasons)
        {
            if (!context.Configuration.Verbose || reasons.Count == 0)
            {
                return;
            }

            foreach (KeyValuePair<string, int> kv in reasons)
            {
                context.Diagnostics.Info(Name, string.Format("Skipped {0} method(s): {1}", kv.Value, kv.Key));
            }
        }

        private static void IncrementReason(Dictionary<string, int> map, string reason)
        {
            map.TryGetValue(reason, out int count);
            map[reason] = count + 1;
        }

        private readonly struct InstructionSnapshot
        {
            public InstructionSnapshot(Instruction instruction, OpCode opCode, object operand)
            {
                Instruction = instruction;
                OpCode = opCode;
                Operand = operand;
            }

            public Instruction Instruction { get; }
            public OpCode OpCode { get; }
            public object Operand { get; }
        }
    }
}
