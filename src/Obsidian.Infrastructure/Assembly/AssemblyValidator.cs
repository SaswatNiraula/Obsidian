using System;
using System.Collections.Generic;
using dnlib.DotNet;
using dnlib.DotNet.Emit;

namespace Obsidian.Infrastructure.Assembly
{
    public sealed class RuntimeMemberExpectation
    {
        public RuntimeMemberExpectation(string typeFullName, string methodName)
        {
            TypeFullName = typeFullName;
            MethodName = methodName;
        }

        public string TypeFullName { get; }
        public string MethodName { get; }
    }

    public sealed class AssemblyValidationResult
    {
        public AssemblyValidationResult(bool isValid, IReadOnlyList<string> errors)
        {
            IsValid = isValid;
            Errors = errors;
        }

        public bool IsValid { get; }
        public IReadOnlyList<string> Errors { get; }
    }

    public sealed class AssemblyValidator
    {
        public AssemblyValidationResult ValidateOutput(
            string outputPath,
            bool expectEntryPoint,
            IReadOnlyList<RuntimeMemberExpectation> expectedRuntimeMembers,
            ISet<string> forbiddenUserStrings,
            ISet<uint> encryptedMethodTokens = null)
        {
            List<string> errors = new List<string>();
            HashSet<string> runtimeTypeNames = new HashSet<string>(StringComparer.Ordinal);

            if (expectedRuntimeMembers != null)
            {
                for (int i = 0; i < expectedRuntimeMembers.Count; i++)
                {
                    if (!string.IsNullOrEmpty(expectedRuntimeMembers[i].TypeFullName))
                    {
                        runtimeTypeNames.Add(expectedRuntimeMembers[i].TypeFullName);
                    }
                }
            }

            try
            {
                AssemblyResolver resolver = new AssemblyResolver();
                ModuleContext moduleContext = new ModuleContext(resolver);
                resolver.DefaultModuleContext = moduleContext;
                string outputDir = System.IO.Path.GetDirectoryName(outputPath);
                if (!string.IsNullOrEmpty(outputDir))
                {
                    resolver.PreSearchPaths.Add(outputDir);
                }

                ModuleCreationOptions options = new ModuleCreationOptions(moduleContext)
                {
                    TryToLoadPdbFromDisk = false
                };

                using (ModuleDefMD reopened = ModuleDefMD.Load(outputPath, options))
                {
                    if (reopened.Metadata == null || reopened.Metadata.PEImage == null)
                    {
                        errors.Add("Reopened output lacks valid PE/CLI metadata.");
                        return new AssemblyValidationResult(false, errors);
                    }

                    if (expectEntryPoint && reopened.EntryPoint == null)
                    {
                        errors.Add("Expected managed entry point is missing in output assembly.");
                    }

                    if (expectedRuntimeMembers != null)
                    {
                        for (int i = 0; i < expectedRuntimeMembers.Count; i++)
                        {
                            RuntimeMemberExpectation expectation = expectedRuntimeMembers[i];
                            if (string.IsNullOrEmpty(expectation.TypeFullName))
                            {
                                continue;
                            }

                            TypeDef runtimeType = reopened.Find(expectation.TypeFullName, true);
                            if (runtimeType == null)
                            {
                                errors.Add("Injected runtime type was not found: " + expectation.TypeFullName);
                            }
                            else if (!string.IsNullOrEmpty(expectation.MethodName) &&
                                     runtimeType.FindMethod(expectation.MethodName) == null)
                            {
                                errors.Add("Injected runtime method was not found: " + expectation.MethodName);
                            }
                        }
                    }

                    ValidateAllMethodBodies(reopened, runtimeTypeNames, forbiddenUserStrings, encryptedMethodTokens, errors);
                    ValidateInModuleMemberRefs(reopened, errors);
                }
            }
            catch (Exception ex)
            {
                errors.Add("Failed to reopen generated assembly: " + ex.Message);
            }

            return new AssemblyValidationResult(errors.Count == 0, errors);
        }

        private static void ValidateAllMethodBodies(
            ModuleDefMD module,
            HashSet<string> runtimeTypeNames,
            ISet<string> forbiddenUserStrings,
            ISet<uint> encryptedMethodTokens,
            List<string> errors)
        {
            foreach (TypeDef type in module.GetTypes())
            {
                bool isRuntimeType = runtimeTypeNames.Contains(type.FullName);

                foreach (MethodDef method in type.Methods)
                {
                    if (encryptedMethodTokens != null && encryptedMethodTokens.Contains(method.MDToken.Raw))
                    {
                        if (method.RVA == 0)
                        {
                            errors.Add("Encrypted method has zero RVA: " + method.FullName);
                        }
                        continue;
                    }

                    if (!method.HasBody || method.Body == null)
                    {
                        continue;
                    }

                    CilBody body = method.Body;
                    Dictionary<Instruction, int> indexMap = new Dictionary<Instruction, int>(body.Instructions.Count);
                    for (int i = 0; i < body.Instructions.Count; i++)
                    {
                        indexMap[body.Instructions[i]] = i;
                    }

                    for (int i = 0; i < body.Instructions.Count; i++)
                    {
                        Instruction instr = body.Instructions[i];
                        if (instr.Operand is Instruction target)
                        {
                            if (!indexMap.ContainsKey(target))
                            {
                                errors.Add(string.Format(
                                    "Invalid branch target in method {0} at IL_{1:X4}.",
                                    method.FullName,
                                    instr.Offset));
                            }
                        }
                        else if (instr.Operand is Instruction[] targets)
                        {
                            for (int t = 0; t < targets.Length; t++)
                            {
                                if (targets[t] == null || !indexMap.ContainsKey(targets[t]))
                                {
                                    errors.Add(string.Format(
                                        "Invalid switch target in method {0} at IL_{1:X4}.",
                                        method.FullName,
                                        instr.Offset));
                                }
                            }
                        }
                        else if (!isRuntimeType &&
                                 forbiddenUserStrings != null &&
                                 instr.OpCode == OpCodes.Ldstr &&
                                 instr.Operand is string literal &&
                                 forbiddenUserStrings.Contains(literal))
                        {
                            errors.Add("Encrypted string literal remained in IL of method " + method.FullName + ".");
                        }
                    }

                    foreach (ExceptionHandler eh in body.ExceptionHandlers)
                    {
                        if (!TryGetIndex(indexMap, eh.TryStart, out int tryStart) ||
                            !TryGetEndIndex(indexMap, eh.TryEnd, body.Instructions.Count, out int tryEnd) ||
                            tryStart >= tryEnd)
                        {
                            errors.Add("Invalid try block bounds in method " + method.FullName + ".");
                        }

                        if (!TryGetIndex(indexMap, eh.HandlerStart, out int handlerStart) ||
                            !TryGetEndIndex(indexMap, eh.HandlerEnd, body.Instructions.Count, out int handlerEnd) ||
                            handlerStart >= handlerEnd)
                        {
                            errors.Add("Invalid handler block bounds in method " + method.FullName + ".");
                        }

                        if (eh.HandlerType == ExceptionHandlerType.Filter &&
                            !TryGetIndex(indexMap, eh.FilterStart, out _))
                        {
                            errors.Add("Invalid filter start target in method " + method.FullName + ".");
                        }
                    }
                }
            }
        }

        private static bool TryGetIndex(Dictionary<Instruction, int> map, Instruction instr, out int index)
        {
            if (instr == null)
            {
                index = -1;
                return false;
            }

            return map.TryGetValue(instr, out index);
        }

        private static bool TryGetEndIndex(
            Dictionary<Instruction, int> map,
            Instruction instr,
            int instructionCount,
            out int index)
        {
            if (instr == null)
            {
                index = instructionCount;
                return true;
            }

            return map.TryGetValue(instr, out index);
        }

        private static void ValidateInModuleMemberRefs(ModuleDefMD module, List<string> errors)
        {
            foreach (MemberRef mr in module.GetMemberRefs())
            {
                if (mr.Class is ITypeDefOrRef classRef)
                {
                    TypeDef resolvedType = classRef.ResolveTypeDef();
                    if (resolvedType == null || resolvedType.Module != module)
                    {
                        continue;
                    }

                    if (mr.IsMethodRef && mr.ResolveMethod() == null)
                    {
                        errors.Add("Unresolved in-module method reference: " + mr.FullName);
                    }
                    else if (mr.IsFieldRef && mr.ResolveField() == null)
                    {
                        errors.Add("Unresolved in-module field reference: " + mr.FullName);
                    }
                }
            }
        }
    }
}
