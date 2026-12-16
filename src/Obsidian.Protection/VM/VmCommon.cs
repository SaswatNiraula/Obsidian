// Ported and adapted from FreeDot (https://github.com/TheHellTower/FreeDot) by TheHellTower.
using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using dnlib.DotNet;
using dnlib.DotNet.Emit;
using Obsidian.Protection.Common;
using static dnlib.DotNet.Emit.OpCodes;

namespace Obsidian.Protection.VM
{
    internal sealed class VmException : Exception
    {
        public VmException(string message) : base(message)
        {
        }
    }

    internal static class VmIl
    {
        public static List<Instruction> Seq(params object[] items)
        {
            List<Instruction> list = new List<Instruction>();
            for (int i = 0; i < items.Length; i++)
            {
                object item = items[i];
                if (item == null)
                {
                    continue;
                }

                if (item is OpCode op)
                {
                    if (op.OperandType == OperandType.InlineNone)
                    {
                        list.Add(Instruction.Create(op));
                    }
                    else
                    {
                        object operand = items[++i];
                        if (operand is TypeSig sig)
                        {
                            operand = sig.ToTypeDefOrRef();
                        }
                        list.Add(new Instruction(op, operand));
                    }
                }
                else if (item is Instruction instruction)
                {
                    list.Add(instruction);
                }
                else if (item is IEnumerable<Instruction> sequence)
                {
                    list.AddRange(sequence);
                }
                else if (item is Func<IEnumerable<Instruction>> make)
                {
                    list.AddRange(make());
                }
                else
                {
                    throw new ArgumentException("Unexpected IL item: " + item);
                }
            }

            return list;
        }

        public static Instruction Label()
        {
            return Instruction.Create(Nop);
        }

        public static Local AddLocal(this CilBody body, TypeSig type)
        {
            Local variable = new Local(type);
            body.Variables.Add(variable);
            return variable;
        }

        public static Parameter AddParameter(this MethodDef method, TypeSig type)
        {
            method.MethodSig.Params.Add(type);
            method.Parameters.UpdateParameterTypes();
            return method.Parameters[method.Parameters.Count - 1];
        }
    }

    internal sealed class VmConversionSession : IDisposable
    {
        private readonly Importer _importer;
        private readonly RandomNumberGenerator _rng = RandomNumberGenerator.Create();
        private readonly Dictionary<TypeDef, HashSet<string>> _usedNamesByType = new Dictionary<TypeDef, HashSet<string>>();
        private readonly HashSet<string> _usedGlobalTypeNames = new HashSet<string>(StringComparer.Ordinal);

        public VmConversionSession(ModuleDef module, ISet<TypeDef> runtimeTypes)
        {
            Module = module ?? throw new ArgumentNullException(nameof(module));
            RuntimeTypes = runtimeTypes ?? new HashSet<TypeDef>();
            TypeSystem = new VmTypeSystemView(module);
            _importer = new Importer(module, ImporterOptions.TryToUseDefs);

            foreach (TypeDef t in module.Types)
            {
                _usedGlobalTypeNames.Add(t.Name.String);
            }
        }

        public ModuleDef Module { get; }
        public VmTypeSystemView TypeSystem { get; }
        public ISet<TypeDef> RuntimeTypes { get; }

        public int NextRandomSeed()
        {
            byte[] buf = new byte[4];
            _rng.GetBytes(buf);
            return BitConverter.ToInt32(buf, 0);
        }

        public string NextUniqueTypeName()
        {
            while (true)
            {
                string candidate = NameGenerator.CreateUniqueHexTypeName(Module);
                if (_usedGlobalTypeNames.Add(candidate))
                {
                    return candidate;
                }
            }
        }

        public string NextUniqueMemberName(TypeDef owner)
        {
            if (!_usedNamesByType.TryGetValue(owner, out HashSet<string> used))
            {
                used = new HashSet<string>(StringComparer.Ordinal);
                for (int i = 0; i < owner.Methods.Count; i++)
                {
                    used.Add(owner.Methods[i].Name.String);
                }
                for (int i = 0; i < owner.Fields.Count; i++)
                {
                    used.Add(owner.Fields[i].Name.String);
                }
                _usedNamesByType.Add(owner, used);
            }

            return NameGenerator.CreateUniqueHexName(_rng, used);
        }

        public TypeSig Import(TypeSig type)
        {
            return _importer.Import(type);
        }

        public IMethod Import(IMethod method)
        {
            return method is MethodDef def && def.Module == Module ? (IMethod)def : _importer.Import(method);
        }

        public IField Import(IField field)
        {
            return field is FieldDef def && def.Module == Module ? (IField)def : _importer.Import(field);
        }

        public MethodDef CreateMethod(TypeDef type, MethodAttributes attributes, TypeSig returnType, string explicitName = null)
        {
            MethodSig signature = (attributes & MethodAttributes.Static) != 0
                ? MethodSig.CreateStatic(returnType)
                : MethodSig.CreateInstance(returnType);

            string methodName = explicitName ?? NextUniqueMemberName(type);
            MethodDefUser method = new MethodDefUser(methodName, signature, attributes)
            {
                Body = new CilBody()
            };
            type.Methods.Add(method);
            return method;
        }

        public FieldDef CreateField(TypeDef type, FieldAttributes attributes, TypeSig fieldType)
        {
            FieldDefUser field = new FieldDefUser(NextUniqueMemberName(type), new FieldSig(fieldType), attributes);
            type.Fields.Add(field);
            return field;
        }

        public MethodSig CallSite(TypeSig returnType, IEnumerable<TypeSig> parameterTypes)
        {
            return MethodSig.CreateStatic(Import(returnType), parameterTypes.Select(Import).ToArray());
        }

        public void Dispose()
        {
            _rng.Dispose();
        }
    }

    internal sealed class VmTypeSystemView
    {
        private readonly Dictionary<Type, TypeSig> _imported = new Dictionary<Type, TypeSig>();
        private readonly ModuleDef _module;

        public VmTypeSystemView(ModuleDef module)
        {
            _module = module;
        }

        private ICorLibTypes CorLib => _module.CorLibTypes;
        public TypeSig Void => CorLib.Void;
        public TypeSig Boolean => CorLib.Boolean;
        public TypeSig Char => CorLib.Char;
        public TypeSig SByte => CorLib.SByte;
        public TypeSig Byte => CorLib.Byte;
        public TypeSig Int16 => CorLib.Int16;
        public TypeSig Int32 => CorLib.Int32;
        public TypeSig Int64 => CorLib.Int64;
        public TypeSig Single => CorLib.Single;
        public TypeSig Double => CorLib.Double;
        public TypeSig IntPtr => CorLib.IntPtr;
        public TypeSig String => CorLib.String;
        public TypeSig Object => CorLib.Object;
        public TypeSig TypedReference => CorLib.TypedReference;

        public TypeSig Import(Type type)
        {
            if (!_imported.TryGetValue(type, out TypeSig sig))
            {
                sig = CorLib.GetCorLibTypeSig(type.Namespace, type.Name, CorLib.AssemblyRef);
                if (sig == null)
                {
                    TypeRefUser typeRef = new TypeRefUser(_module, type.Namespace, type.Name, CorLib.AssemblyRef);
                    sig = type.IsValueType ? (TypeSig)new ValueTypeSig(typeRef) : new ClassSig(typeRef);
                }
                _imported[type] = sig;
            }
            return sig;
        }

        public static TypeSig ParameterType(Parameter parameter, MethodDef method)
        {
            if (!parameter.IsHiddenThisParameter)
            {
                return parameter.Type;
            }

            TypeDef declaring = method.DeclaringType;
            TypeSig type = !declaring.HasGenericParameters
                ? declaring.ToTypeSig()
                : new GenericInstSig(
                    (ClassOrValueTypeSig)declaring.ToTypeSig(),
                    declaring.GenericParameters.Select(gp => (TypeSig)new GenericVar(gp.Number, declaring)).ToList());

            return declaring.IsValueType || declaring.IsPrimitive ? (TypeSig)new ByRefSig(type) : type;
        }
    }

    internal sealed class VmTempLocals
    {
        private readonly VmConversionSession _session;
        private readonly CilBody _body;
        private readonly Dictionary<TypeSig, Stack<Local>> _available =
            new Dictionary<TypeSig, Stack<Local>>(VmTypeComparer.Strict);

        public VmTempLocals(VmConversionSession session, CilBody body)
        {
            _session = session;
            _body = body;
        }

        public Scope Open()
        {
            return new Scope(this);
        }

        internal sealed class Scope : IDisposable
        {
            private readonly VmTempLocals _owner;
            private readonly List<Local> _handedOut = new List<Local>();

            internal Scope(VmTempLocals owner)
            {
                _owner = owner;
            }

            public Local Allocate(TypeSig type)
            {
                Local variable = _owner._available.TryGetValue(type, out Stack<Local> pool) && pool.Count > 0
                    ? pool.Pop()
                    : _owner._body.AddLocal(_owner._session.Import(type));
                _handedOut.Add(variable);
                return variable;
            }

            public void Dispose()
            {
                foreach (Local variable in _handedOut)
                {
                    if (!_owner._available.TryGetValue(variable.Type, out Stack<Local> pool))
                    {
                        pool = new Stack<Local>();
                        _owner._available.Add(variable.Type, pool);
                    }
                    pool.Push(variable);
                }
            }
        }
    }
}
