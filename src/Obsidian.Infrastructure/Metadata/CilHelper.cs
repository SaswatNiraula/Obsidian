using dnlib.DotNet;
using dnlib.DotNet.Emit;

namespace Obsidian.Infrastructure.Metadata
{
    public static class CilHelper
    {
        public static void PrepareForRewrite(MethodDef method)
        {
            if (method == null || !method.HasBody || method.Body == null)
            {
                return;
            }

            method.Body.SimplifyMacros(method.Parameters);
        }

        public static void FinalizeRewrite(MethodDef method)
        {
            if (method == null || !method.HasBody || method.Body == null)
            {
                return;
            }

            CilBody body = method.Body;
            body.OptimizeMacros();
            body.UpdateInstructionOffsets();
        }
    }
}
