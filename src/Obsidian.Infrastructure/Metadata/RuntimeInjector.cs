using System;
using System.Collections.Generic;
using dnlib.DotNet;
using dnlib.DotNet.Emit;

namespace Obsidian.Infrastructure.Metadata
{
    public sealed class RuntimeInjector
    {
        private sealed class InjectContext : ImportMapper
        {
            public InjectContext(ModuleDef targetModule)
            {
                TargetModule = targetModule;
                DefMap = new Dictionary<IDnlibDef, IDnlibDef>();
                Importer = new Importer(targetModule, ImporterOptions.TryToUseTypeDefs, new GenericParamContext(), this);
            }

            public ModuleDef TargetModule { get; }
            public Dictionary<IDnlibDef, IDnlibDef> DefMap { get; }
            public Importer Importer { get; }

            public override ITypeDefOrRef Map(ITypeDefOrRef typeDefOrRef)
            {
                if (typeDefOrRef is TypeDef typeDef && DefMap.TryGetValue(typeDef, out IDnlibDef mapped))
                {
                    return (ITypeDefOrRef)mapped;
                }

                return null;
            }

            public override IMethod Map(MethodDef methodDef)
            {
                if (methodDef != null && DefMap.TryGetValue(methodDef, out IDnlibDef mapped))
                {
                    return (IMethod)mapped;
                }

                return null;
            }

            public override IField Map(FieldDef fieldDef)
            {
                if (fieldDef != null && DefMap.TryGetValue(fieldDef, out IDnlibDef mapped))
                {
                    return (IField)mapped;
                }

                return null;
            }
        }

        public TypeDef InjectType(TypeDef sourceType, ModuleDef targetModule, string targetNamespace, string targetName)
        {
            if (sourceType == null)
            {
                throw new ArgumentNullException(nameof(sourceType));
            }

            if (targetModule == null)
            {
                throw new ArgumentNullException(nameof(targetModule));
            }

            if (string.IsNullOrWhiteSpace(targetName))
            {
                throw new ArgumentException("Target type name cannot be empty.", nameof(targetName));
            }

            InjectContext ctx = new InjectContext(targetModule);
            TypeDefUser rootType = CloneTypeShell(sourceType, targetNamespace ?? string.Empty, targetName, ctx);
            PopulateNestedShells(sourceType, rootType, ctx);
            CopyTypeContents(sourceType, ctx);

            targetModule.Types.Add(rootType);
            return rootType;
        }

        private static TypeDefUser CloneTypeShell(TypeDef source, string ns, string name, InjectContext ctx)
        {
            TypeDefUser cloned = new TypeDefUser(ns, name)
            {
                Attributes = source.Attributes
            };

            if (source.ClassLayout != null)
            {
                cloned.ClassLayout = new ClassLayoutUser(source.ClassLayout.PackingSize, source.ClassLayout.ClassSize);
            }

            foreach (GenericParam gp in source.GenericParameters)
            {
                GenericParamUser clonedGp = new GenericParamUser(gp.Number, gp.Flags, gp.Name);
                cloned.GenericParameters.Add(clonedGp);
                ctx.DefMap[gp] = clonedGp;
            }

            ctx.DefMap[source] = cloned;

            foreach (FieldDef field in source.Fields)
            {
                FieldDefUser clonedField = new FieldDefUser(field.Name, null, field.Attributes);
                if (field.HasFieldRVA)
                {
                    clonedField.InitialValue = field.InitialValue;
                }
                if (field.HasLayoutInfo)
                {
                    clonedField.FieldOffset = field.FieldOffset;
                }

                cloned.Fields.Add(clonedField);
                ctx.DefMap[field] = clonedField;
            }

            foreach (MethodDef method in source.Methods)
            {
                MethodDefUser clonedMethod = new MethodDefUser(method.Name, null, method.ImplAttributes, method.Attributes);
                foreach (GenericParam gp in method.GenericParameters)
                {
                    GenericParamUser clonedGp = new GenericParamUser(gp.Number, gp.Flags, gp.Name);
                    clonedMethod.GenericParameters.Add(clonedGp);
                    ctx.DefMap[gp] = clonedGp;
                }

                cloned.Methods.Add(clonedMethod);
                ctx.DefMap[method] = clonedMethod;
            }

            return cloned;
        }

        private static void PopulateNestedShells(TypeDef source, TypeDefUser target, InjectContext ctx)
        {
            foreach (TypeDef nested in source.NestedTypes)
            {
                TypeDefUser clonedNested = CloneTypeShell(nested, string.Empty, nested.Name, ctx);
                target.NestedTypes.Add(clonedNested);
                PopulateNestedShells(nested, clonedNested, ctx);
            }
        }

        private static void CopyTypeContents(TypeDef source, InjectContext ctx)
        {
            TypeDefUser target = (TypeDefUser)ctx.DefMap[source];
            target.BaseType = source.BaseType != null ? ctx.Importer.Import(source.BaseType) : null;

            foreach (InterfaceImpl iface in source.Interfaces)
            {
                target.Interfaces.Add(new InterfaceImplUser(ctx.Importer.Import(iface.Interface)));
            }

            foreach (FieldDef field in source.Fields)
            {
                FieldDefUser targetField = (FieldDefUser)ctx.DefMap[field];
                targetField.Signature = ctx.Importer.Import(field.Signature);
                if (field.HasConstant && field.Constant != null)
                {
                    targetField.Constant = new ConstantUser(field.Constant.Value, field.Constant.Type);
                }
            }

            foreach (MethodDef method in source.Methods)
            {
                MethodDefUser targetMethod = (MethodDefUser)ctx.DefMap[method];
                targetMethod.Signature = ctx.Importer.Import(method.Signature);

                foreach (ParamDef paramDef in method.ParamDefs)
                {
                    targetMethod.ParamDefs.Add(new ParamDefUser(paramDef.Name, paramDef.Sequence, paramDef.Attributes));
                }

                targetMethod.Parameters.UpdateParameterTypes();

                if (method.ImplMap != null)
                {
                    targetMethod.ImplMap = new ImplMapUser(
                        new ModuleRefUser(ctx.TargetModule, method.ImplMap.Module.Name),
                        method.ImplMap.Name,
                        method.ImplMap.Attributes);
                }

                if (method.HasBody && method.Body != null)
                {
                    CopyMethodBody(method, targetMethod, ctx);
                }
            }

            foreach (TypeDef nested in source.NestedTypes)
            {
                CopyTypeContents(nested, ctx);
            }
        }

        private static void CopyMethodBody(MethodDef source, MethodDefUser target, InjectContext ctx)
        {
            CilBody srcBody = source.Body;
            CilBody dstBody = new CilBody(
                srcBody.InitLocals,
                new List<Instruction>(srcBody.Instructions.Count),
                new List<ExceptionHandler>(srcBody.ExceptionHandlers.Count),
                new List<Local>(srcBody.Variables.Count))
            {
                MaxStack = srcBody.MaxStack,
                KeepOldMaxStack = srcBody.KeepOldMaxStack
            };

            target.Body = dstBody;

            Importer bodyImporter = (target.HasGenericParameters || target.DeclaringType.HasGenericParameters)
                ? new Importer(ctx.TargetModule, ImporterOptions.TryToUseTypeDefs, GenericParamContext.Create(target), ctx)
                : ctx.Importer;

            Dictionary<Local, Local> localMap = new Dictionary<Local, Local>(srcBody.Variables.Count);
            foreach (Local local in srcBody.Variables)
            {
                Local newLocal = new Local(bodyImporter.Import(local.Type), local.Name);
                dstBody.Variables.Add(newLocal);
                localMap[local] = newLocal;
            }

            Dictionary<Instruction, Instruction> instrMap = new Dictionary<Instruction, Instruction>(srcBody.Instructions.Count);
            foreach (Instruction instr in srcBody.Instructions)
            {
                Instruction newInstr = new Instruction(instr.OpCode, MapOperand(instr.Operand, source, target, localMap, bodyImporter));
                dstBody.Instructions.Add(newInstr);
                instrMap[instr] = newInstr;
            }

            foreach (Instruction instr in dstBody.Instructions)
            {
                if (instr.Operand is Instruction targetInstr)
                {
                    instr.Operand = instrMap[targetInstr];
                }
                else if (instr.Operand is Instruction[] switchTargets)
                {
                    Instruction[] mappedTargets = new Instruction[switchTargets.Length];
                    for (int i = 0; i < switchTargets.Length; i++)
                    {
                        mappedTargets[i] = instrMap[switchTargets[i]];
                    }
                    instr.Operand = mappedTargets;
                }
            }

            foreach (ExceptionHandler eh in srcBody.ExceptionHandlers)
            {
                dstBody.ExceptionHandlers.Add(new ExceptionHandler(eh.HandlerType)
                {
                    CatchType = eh.CatchType != null ? bodyImporter.Import(eh.CatchType) : null,
                    TryStart = eh.TryStart != null ? instrMap[eh.TryStart] : null,
                    TryEnd = eh.TryEnd != null ? instrMap[eh.TryEnd] : null,
                    HandlerStart = eh.HandlerStart != null ? instrMap[eh.HandlerStart] : null,
                    HandlerEnd = eh.HandlerEnd != null ? instrMap[eh.HandlerEnd] : null,
                    FilterStart = eh.FilterStart != null ? instrMap[eh.FilterStart] : null
                });
            }

            dstBody.UpdateInstructionOffsets();
        }

        private static object MapOperand(
            object operand,
            MethodDef sourceMethod,
            MethodDef targetMethod,
            Dictionary<Local, Local> localMap,
            Importer importer)
        {
            if (operand == null)
            {
                return null;
            }

            if (operand is IType type)
            {
                return importer.Import(type);
            }

            if (operand is IMethod method)
            {
                return importer.Import(method);
            }

            if (operand is IField field)
            {
                return importer.Import(field);
            }

            if (operand is Local local)
            {
                return localMap[local];
            }

            if (operand is Parameter param)
            {
                int index = sourceMethod.Parameters.IndexOf(param);
                if (index >= 0 && index < targetMethod.Parameters.Count)
                {
                    return targetMethod.Parameters[index];
                }
            }

            return operand;
        }
    }
}
