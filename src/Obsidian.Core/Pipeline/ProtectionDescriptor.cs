using System;
using Obsidian.Core.Abstractions;

namespace Obsidian.Core.Pipeline
{
    public sealed class ProtectionDescriptor
    {
        public ProtectionDescriptor(IProtection protection)
        {
            Protection = protection ?? throw new ArgumentNullException(nameof(protection));
        }

        public IProtection Protection { get; }
        public string Id => Protection.Id;
        public string Name => Protection.Name;
        public string Description => Protection.Description;
        public ProtectionStage Stage => Protection.Stage;
        public int Order => Protection.Order;
    }
}
