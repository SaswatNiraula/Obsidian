using System;
using System.Collections.Generic;

namespace Obsidian.Core.Configuration
{
    public sealed class VirtualMachineOptions
    {
        public bool Enabled { get; set; }
        public bool VirtualizeConstructors { get; set; }
        public ISet<string> ExcludedTypes { get; } = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        public ISet<string> ExcludedMethods { get; } = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
    }
}
