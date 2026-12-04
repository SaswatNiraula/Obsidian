using System;
using System.Collections.Generic;
using System.Diagnostics;
using Obsidian.Core.Abstractions;
using Obsidian.Core.Context;

namespace Obsidian.Core.Pipeline
{
    public sealed class ProtectionPipeline
    {
        public IReadOnlyList<IProtection> ResolveExecutionOrder(
            ProtectionRegistry registry,
            IEnumerable<string> enabledIds)
        {
            if (registry == null)
            {
                throw new ArgumentNullException(nameof(registry));
            }

            if (enabledIds == null)
            {
                return Array.Empty<IProtection>();
            }

            Dictionary<string, IProtection> selected = new Dictionary<string, IProtection>(StringComparer.OrdinalIgnoreCase);
            foreach (string rawId in enabledIds)
            {
                if (string.IsNullOrWhiteSpace(rawId))
                {
                    continue;
                }

                string id = rawId.Trim();
                if (!registry.TryGet(id, out IProtection protection))
                {
                    throw new InvalidOperationException("Unknown protection module: " + id);
                }

                selected[protection.Id] = protection;
            }

            foreach (IProtection protection in selected.Values)
            {
                if (protection.Dependencies == null)
                {
                    continue;
                }

                foreach (string depId in protection.Dependencies)
                {
                    if (!selected.ContainsKey(depId))
                    {
                        throw new InvalidOperationException(string.Format(
                            "Protection '{0}' requires '{1}', which is not enabled.",
                            protection.Id,
                            depId));
                    }
                }
            }

            return TopologicalSort(selected);
        }

        public bool Execute(ProtectionContext context, IReadOnlyList<IProtection> protections)
        {
            if (context == null)
            {
                throw new ArgumentNullException(nameof(context));
            }

            if (protections == null || protections.Count == 0)
            {
                return true;
            }

            List<IProtection> initialized = new List<IProtection>(protections.Count);

            for (int i = 0; i < protections.Count; i++)
            {
                IProtection protection = protections[i];
                try
                {
                    context.Diagnostics.Info(protection.Name, "Initializing protection.");
                    protection.Initialize(context);
                    if (context.Diagnostics.HasErrors)
                    {
                        return false;
                    }
                    initialized.Add(protection);
                }
                catch (Exception ex)
                {
                    context.Diagnostics.Error(protection.Name, "Initialization failed: " + ex.Message);
                    return false;
                }
            }

            for (int i = 0; i < initialized.Count; i++)
            {
                IProtection protection = initialized[i];
                Stopwatch sw = Stopwatch.StartNew();
                bool succeeded = false;

                try
                {
                    context.Diagnostics.Info(protection.Name, "Executing protection.");
                    protection.Execute(context);
                    succeeded = !context.Diagnostics.HasErrors;
                }
                catch (Exception ex)
                {
                    context.Diagnostics.Error(protection.Name, "Execution failed: " + ex.Message);
                    succeeded = false;
                }
                finally
                {
                    sw.Stop();
                    context.Result.AddRecord(new ProtectionExecutionRecord(
                        protection.Id,
                        protection.Name,
                        sw.Elapsed,
                        succeeded));
                }

                if (!succeeded)
                {
                    return false;
                }
            }

            for (int i = 0; i < initialized.Count; i++)
            {
                IProtection protection = initialized[i];
                try
                {
                    protection.Finalize(context);
                    if (context.Diagnostics.HasErrors)
                    {
                        return false;
                    }
                }
                catch (Exception ex)
                {
                    context.Diagnostics.Error(protection.Name, "Finalization failed: " + ex.Message);
                    return false;
                }
            }

            return true;
        }

        private static IReadOnlyList<IProtection> TopologicalSort(Dictionary<string, IProtection> selected)
        {
            Dictionary<string, int> inDegree = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            Dictionary<string, List<string>> dependents = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);

            foreach (string id in selected.Keys)
            {
                inDegree[id] = 0;
                dependents[id] = new List<string>();
            }

            foreach (IProtection protection in selected.Values)
            {
                if (protection.Dependencies == null)
                {
                    continue;
                }

                foreach (string dep in protection.Dependencies)
                {
                    dependents[dep].Add(protection.Id);
                    inDegree[protection.Id]++;
                }
            }

            List<IProtection> ready = new List<IProtection>();
            foreach (KeyValuePair<string, int> kv in inDegree)
            {
                if (kv.Value == 0)
                {
                    ready.Add(selected[kv.Key]);
                }
            }

            List<IProtection> ordered = new List<IProtection>(selected.Count);
            while (ready.Count > 0)
            {
                ready.Sort(CompareProtections);
                IProtection current = ready[0];
                ready.RemoveAt(0);
                ordered.Add(current);

                List<string> nextIds = dependents[current.Id];
                for (int i = 0; i < nextIds.Count; i++)
                {
                    string nextId = nextIds[i];
                    inDegree[nextId]--;
                    if (inDegree[nextId] == 0)
                    {
                        ready.Add(selected[nextId]);
                    }
                }
            }

            if (ordered.Count != selected.Count)
            {
                throw new InvalidOperationException("Cyclic protection dependency detected in pipeline.");
            }

            return ordered;
        }

        private static int CompareProtections(IProtection a, IProtection b)
        {
            int stageCmp = a.Stage.CompareTo(b.Stage);
            if (stageCmp != 0) return stageCmp;
            int orderCmp = a.Order.CompareTo(b.Order);
            if (orderCmp != 0) return orderCmp;
            return string.Compare(a.Id, b.Id, StringComparison.OrdinalIgnoreCase);
        }
    }
}
