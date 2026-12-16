using System;
using System.Collections.Generic;

namespace Obsidian.Core.Configuration
{
    public sealed class ObsidianConfiguration
    {
        private readonly HashSet<string> _enabledProtections = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        public string InputPath { get; set; }
        public string OutputPath { get; set; }
        public bool AllowOverwriteInput { get; set; }
        public bool Verbose { get; set; }
        public StringEncryptionOptions StringEncryption { get; } = new StringEncryptionOptions();
        public ProxyProtectionOptions Proxy { get; } = new ProxyProtectionOptions();
        public ConstantEncryptionOptions Constants { get; } = new ConstantEncryptionOptions();
        public CodeEncryptionOptions Code { get; } = new CodeEncryptionOptions();
        public RenamingOptions Renaming { get; } = new RenamingOptions();
        public VirtualMachineOptions VirtualMachine { get; } = new VirtualMachineOptions();

        public ICollection<string> EnabledProtections => _enabledProtections;

        public void EnableProtection(string id)
        {
            if (!string.IsNullOrWhiteSpace(id))
            {
                _enabledProtections.Add(id.Trim());
            }
        }

        public bool IsProtectionEnabled(string id)
        {
            return !string.IsNullOrWhiteSpace(id) && _enabledProtections.Contains(id.Trim());
        }
    }
}
