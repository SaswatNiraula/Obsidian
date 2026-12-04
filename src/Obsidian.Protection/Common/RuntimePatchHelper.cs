using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using dnlib.DotNet;
using dnlib.DotNet.Emit;

namespace Obsidian.Protection.Common
{
    internal static class RuntimePatchHelper
    {
        public static void InjectByteArrayLoader(
            TypeDef ownerType,
            string methodName,
            byte[] data,
            ITypeDefOrRef valueTypeRef,
            ITypeDefOrRef byteTypeRef,
            IMethod initializeArrayRef)
        {
            MethodDef loaderMethod = ownerType.FindMethod(methodName);
            if (loaderMethod == null || !loaderMethod.HasBody)
            {
                throw new InvalidOperationException("Injected runtime method not found: " + methodName);
            }

            TypeDefUser dataStruct = new TypeDefUser(
                string.Empty,
                "__Data",
                valueTypeRef)
            {
                Attributes = TypeAttributes.NestedPrivate | TypeAttributes.Sealed | TypeAttributes.ExplicitLayout,
                ClassLayout = new ClassLayoutUser(1, (uint)data.Length)
            };
            ownerType.NestedTypes.Add(dataStruct);

            FieldDefUser rvaField = new FieldDefUser(
                "__Blob",
                new FieldSig(dataStruct.ToTypeSig()),
                FieldAttributes.Private | FieldAttributes.Static | FieldAttributes.HasFieldRVA)
            {
                InitialValue = data
            };
            ownerType.Fields.Add(rvaField);

            CilBody body = new CilBody(false, new List<Instruction>(6), new List<ExceptionHandler>(), new List<Local>())
            {
                MaxStack = 3,
                KeepOldMaxStack = false
            };

            body.Instructions.Add(Instruction.CreateLdcI4(data.Length));
            body.Instructions.Add(Instruction.Create(OpCodes.Newarr, byteTypeRef));
            body.Instructions.Add(Instruction.Create(OpCodes.Dup));
            body.Instructions.Add(Instruction.Create(OpCodes.Ldtoken, rvaField));
            body.Instructions.Add(Instruction.Create(OpCodes.Call, initializeArrayRef));
            body.Instructions.Add(Instruction.Create(OpCodes.Ret));
            body.UpdateInstructionOffsets();

            loaderMethod.Body = body;
        }

        public static void SetInt32ReturnMethod(TypeDef ownerType, string methodName, int value)
        {
            MethodDef method = ownerType.FindMethod(methodName);
            if (method == null || !method.HasBody)
            {
                throw new InvalidOperationException("Injected runtime method not found: " + methodName);
            }

            CilBody body = new CilBody(false, new List<Instruction>(2), new List<ExceptionHandler>(), new List<Local>())
            {
                MaxStack = 1,
                KeepOldMaxStack = false
            };

            body.Instructions.Add(Instruction.CreateLdcI4(value));
            body.Instructions.Add(Instruction.Create(OpCodes.Ret));
            body.OptimizeMacros();
            body.UpdateInstructionOffsets();
            method.Body = body;
        }

        public static void SetInt64ReturnMethod(TypeDef ownerType, string methodName, long value)
        {
            MethodDef method = ownerType.FindMethod(methodName);
            if (method == null || !method.HasBody)
            {
                throw new InvalidOperationException("Injected runtime method not found: " + methodName);
            }

            CilBody body = new CilBody(false, new List<Instruction>(2), new List<ExceptionHandler>(), new List<Local>())
            {
                MaxStack = 1,
                KeepOldMaxStack = false
            };

            body.Instructions.Add(Instruction.Create(OpCodes.Ldc_I8, value));
            body.Instructions.Add(Instruction.Create(OpCodes.Ret));
            body.UpdateInstructionOffsets();
            method.Body = body;
        }

        public static void RenameRuntimeMembersToHex(TypeDef type)
        {
            using (RandomNumberGenerator rng = RandomNumberGenerator.Create())
            {
                RenameRecursive(type, rng);
            }
        }

        private static void RenameRecursive(TypeDef type, RandomNumberGenerator rng)
        {
            HashSet<string> usedFieldNames = new HashSet<string>(StringComparer.Ordinal);
            foreach (FieldDef field in type.Fields)
            {
                field.Name = NameGenerator.CreateUniqueHexName(rng, usedFieldNames);
            }

            HashSet<string> usedMethodNames = new HashSet<string>(StringComparer.Ordinal);
            foreach (MethodDef method in type.Methods)
            {
                if (!method.IsConstructor && !method.IsStaticConstructor)
                {
                    method.Name = NameGenerator.CreateUniqueHexName(rng, usedMethodNames);
                }

                foreach (ParamDef paramDef in method.ParamDefs)
                {
                    paramDef.Name = UTF8String.Empty;
                }
            }

            HashSet<string> usedNestedNames = new HashSet<string>(StringComparer.Ordinal);
            foreach (TypeDef nested in type.NestedTypes)
            {
                nested.Name = NameGenerator.CreateUniqueHexName(rng, usedNestedNames);
                RenameRecursive(nested, rng);
            }
        }
    }
}
