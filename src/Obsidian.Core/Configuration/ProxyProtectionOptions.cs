using System;
using System.Collections.Generic;

namespace Obsidian.Core.Configuration
{
    public sealed class ProxyProtectionOptions
    {
        public bool Enabled { get; set; }
        public bool UseDelegateDispatch { get; set; } = true;
        public int CoveragePercent { get; set; } = 100;
        public bool IncludeVirtualCalls { get; set; } = true;
        public bool IncludeConstructors { get; set; } = true;
        public bool IncludeGenericCalls { get; set; } = true;
        public ISet<string> ExcludedTypes { get; } = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        public ISet<string> ExcludedMethods { get; } = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
    }
}
