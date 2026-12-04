using System;
using System.Collections.Generic;
using dnlib.DotNet;
using Obsidian.Core.Context;

namespace Obsidian.Protection.Common
{
    internal static class BuildIdentity
    {
        private const string BuildMvidStateKey = "Obsidian.BuildMvid";
        private const string RuntimeTypesStateKey = "Obsidian.RuntimeTypes";
        private const string DecoderTypesStateKey = "Obsidian.DecoderTypes";

        public static byte[] GetOrCreateBuildMvidBytes(ProtectionContext context)
        {
            if (context == null)
            {
                throw new ArgumentNullException(nameof(context));
            }

            if (!context.TryGetState(BuildMvidStateKey, out Guid buildMvid) || buildMvid == Guid.Empty)
            {
                buildMvid = Guid.NewGuid();
                context.Module.Mvid = buildMvid;
                context.SetState(BuildMvidStateKey, buildMvid);
            }
            else if (!context.Module.Mvid.HasValue || context.Module.Mvid.Value != buildMvid)
            {
                context.Module.Mvid = buildMvid;
            }

            return buildMvid.ToByteArray();
        }

        public static HashSet<TypeDef> GetOrCreateRuntimeTypes(ProtectionContext context)
        {
            if (context == null)
            {
                throw new ArgumentNullException(nameof(context));
            }

            if (!context.TryGetState(RuntimeTypesStateKey, out HashSet<TypeDef> set))
            {
                set = new HashSet<TypeDef>();
                context.SetState(RuntimeTypesStateKey, set);
            }

            return set;
        }

        public static HashSet<TypeDef> GetOrCreateDecoderTypes(ProtectionContext context)
        {
            if (context == null)
            {
                throw new ArgumentNullException(nameof(context));
            }

            if (!context.TryGetState(DecoderTypesStateKey, out HashSet<TypeDef> set))
            {
                set = new HashSet<TypeDef>();
                context.SetState(DecoderTypesStateKey, set);
            }

            return set;
        }
    }
}
