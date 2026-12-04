using System;
using dnlib.PE;

namespace Obsidian.Infrastructure.Assembly
{
    public sealed class AssemblyInspectionReport
    {
        public AssemblyInspectionReport(
            string filePath,
            string assemblyName,
            Version assemblyVersion,
            string moduleName,
            string runtimeVersion,
            Machine machine,
            bool isILOnly,
            bool is32BitRequired,
            bool is32BitPreferred,
            bool isStrongNameSigned,
            bool hasEntryPoint,
            string entryPointName,
            int typeCount,
            int methodCount,
            int methodWithBodyCount,
            int userStringInstructionCount,
            int resourceCount,
            int assemblyReferenceCount)
        {
            FilePath = filePath;
            AssemblyName = assemblyName;
            AssemblyVersion = assemblyVersion;
            ModuleName = moduleName;
            RuntimeVersion = runtimeVersion;
            Machine = machine;
            IsILOnly = isILOnly;
            Is32BitRequired = is32BitRequired;
            Is32BitPreferred = is32BitPreferred;
            IsStrongNameSigned = isStrongNameSigned;
            HasEntryPoint = hasEntryPoint;
            EntryPointName = entryPointName;
            TypeCount = typeCount;
            MethodCount = methodCount;
            MethodWithBodyCount = methodWithBodyCount;
            UserStringInstructionCount = userStringInstructionCount;
            ResourceCount = resourceCount;
            AssemblyReferenceCount = assemblyReferenceCount;
        }

        public string FilePath { get; }
        public string AssemblyName { get; }
        public Version AssemblyVersion { get; }
        public string ModuleName { get; }
        public string RuntimeVersion { get; }
        public Machine Machine { get; }
        public bool IsILOnly { get; }
        public bool Is32BitRequired { get; }
        public bool Is32BitPreferred { get; }
        public bool IsStrongNameSigned { get; }
        public bool HasEntryPoint { get; }
        public string EntryPointName { get; }
        public int TypeCount { get; }
        public int MethodCount { get; }
        public int MethodWithBodyCount { get; }
        public int UserStringInstructionCount { get; }
        public int ResourceCount { get; }
        public int AssemblyReferenceCount { get; }
    }
}
