using System.Collections.Generic;
using Obsidian.Core.Context;

namespace Obsidian.Core.Abstractions
{
    public interface IProtection
    {
        string Id { get; }
        string Name { get; }
        string Description { get; }
        ProtectionStage Stage { get; }
        int Order { get; }
        IReadOnlyCollection<string> Dependencies { get; }

        void Initialize(ProtectionContext context);
        void Execute(ProtectionContext context);
        void Finalize(ProtectionContext context);
    }
}
