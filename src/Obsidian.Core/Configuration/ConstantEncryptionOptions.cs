using System;
using System.Collections.Generic;

namespace Obsidian.Core.Configuration
{
    public sealed class ConstantEncryptionOptions
    {
        public bool Enabled { get; set; }
        public bool EncryptInt32 { get; set; } = true;
        public bool EncryptInt64 { get; set; } = true;
        public bool EncryptSingle { get; set; } = true;
        public bool EncryptDouble { get; set; } = true;
        public bool IncludeSmallIntegers { get; set; }
        public int MinimumIntegerMagnitude { get; set; } = 2;
        public ISet<string> ExcludedTypes { get; } = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        public ISet<string> ExcludedMethods { get; } = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
    }
}
