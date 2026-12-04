using System;
using System.Collections.Generic;
using Obsidian.Core.Abstractions;

namespace Obsidian.Core.Pipeline
{
    public sealed class ProtectionRegistry
    {
        private readonly Dictionary<string, IProtection> _protections =
            new Dictionary<string, IProtection>(StringComparer.OrdinalIgnoreCase);

        public void Register(IProtection protection)
        {
            if (protection == null)
            {
                throw new ArgumentNullException(nameof(protection));
            }

            if (string.IsNullOrWhiteSpace(protection.Id))
            {
                throw new ArgumentException("Protection Id cannot be empty.", nameof(protection));
            }

            if (_protections.ContainsKey(protection.Id))
            {
                throw new InvalidOperationException("Duplicate protection registration: " + protection.Id);
            }

            _protections.Add(protection.Id, protection);
        }

        public bool TryGet(string id, out IProtection protection)
        {
            if (string.IsNullOrWhiteSpace(id))
            {
                protection = null;
                return false;
            }

            return _protections.TryGetValue(id.Trim(), out protection);
        }

        public IReadOnlyList<ProtectionDescriptor> GetRegistered()
        {
            List<ProtectionDescriptor> result = new List<ProtectionDescriptor>(_protections.Count);
            foreach (IProtection protection in _protections.Values)
            {
                result.Add(new ProtectionDescriptor(protection));
            }

            result.Sort((a, b) =>
            {
                int stageCmp = a.Stage.CompareTo(b.Stage);
                if (stageCmp != 0) return stageCmp;
                int orderCmp = a.Order.CompareTo(b.Order);
                if (orderCmp != 0) return orderCmp;
                return string.Compare(a.Id, b.Id, StringComparison.OrdinalIgnoreCase);
            });

            return result;
        }
    }
}
