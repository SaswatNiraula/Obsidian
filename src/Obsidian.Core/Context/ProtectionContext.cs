using System;
using System.Collections.Generic;
using dnlib.DotNet;
using dnlib.DotNet.Writer;
using Obsidian.Core.Configuration;
using Obsidian.Core.Diagnostics;
using Obsidian.Infrastructure.Assembly;

namespace Obsidian.Core.Context
{
    public sealed class ProtectionContext
    {
        private readonly Dictionary<string, object> _state = new Dictionary<string, object>(StringComparer.Ordinal);
        private readonly List<Action<ModuleWriterOptions>> _writerOptionCallbacks = new List<Action<ModuleWriterOptions>>();
        private readonly List<RuntimeMemberExpectation> _runtimeExpectations = new List<RuntimeMemberExpectation>();
        private readonly HashSet<string> _forbiddenPlaintextStrings = new HashSet<string>(StringComparer.Ordinal);
        private readonly HashSet<uint> _encryptedMethodTokens = new HashSet<uint>();

        public ProtectionContext(
            ModuleDefMD module,
            AssemblyInspectionReport inputInfo,
            ObsidianConfiguration configuration,
            DiagnosticBag diagnostics,
            ProtectionResult result)
        {
            Module = module ?? throw new ArgumentNullException(nameof(module));
            InputInfo = inputInfo ?? throw new ArgumentNullException(nameof(inputInfo));
            Configuration = configuration ?? throw new ArgumentNullException(nameof(configuration));
            Diagnostics = diagnostics ?? throw new ArgumentNullException(nameof(diagnostics));
            Result = result ?? throw new ArgumentNullException(nameof(result));
        }

        public ModuleDefMD Module { get; }
        public AssemblyInspectionReport InputInfo { get; }
        public ObsidianConfiguration Configuration { get; }
        public DiagnosticBag Diagnostics { get; }
        public ProtectionResult Result { get; }
        public IReadOnlyList<Action<ModuleWriterOptions>> WriterOptionCallbacks => _writerOptionCallbacks;
        public IReadOnlyList<RuntimeMemberExpectation> RuntimeExpectations => _runtimeExpectations;
        public ISet<string> ForbiddenPlaintextStrings => _forbiddenPlaintextStrings;
        public ISet<uint> EncryptedMethodTokens => _encryptedMethodTokens;

        public void RegisterWriterCallback(Action<ModuleWriterOptions> callback)
        {
            if (callback != null)
            {
                _writerOptionCallbacks.Add(callback);
            }
        }

        public void RegisterRuntimeExpectation(string typeFullName, string methodName)
        {
            if (!string.IsNullOrWhiteSpace(typeFullName))
            {
                _runtimeExpectations.Add(new RuntimeMemberExpectation(typeFullName, methodName));
            }
        }

        public void SetState<T>(string key, T value)
        {
            if (string.IsNullOrWhiteSpace(key))
            {
                throw new ArgumentException("State key cannot be empty.", nameof(key));
            }

            _state[key] = value;
        }

        public bool TryGetState<T>(string key, out T value)
        {
            if (!string.IsNullOrWhiteSpace(key) &&
                _state.TryGetValue(key, out object raw) &&
                raw is T typed)
            {
                value = typed;
                return true;
            }

            value = default(T);
            return false;
        }
    }
}
