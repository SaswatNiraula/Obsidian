using System;
using System.Collections.Generic;

namespace Obsidian.Core.Configuration
{
    public sealed class CodeEncryptionOptions
    {
        public bool Enabled { get; set; }
        public bool EncryptProxyMethods { get; set; } = true;
        public ISet<string> ExcludedTypes { get; } = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        public ISet<string> ExcludedMethods { get; } = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
    }
}
