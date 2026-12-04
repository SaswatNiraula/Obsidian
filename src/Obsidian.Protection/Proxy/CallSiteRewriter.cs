using System;
using System.Collections.Generic;
using dnlib.DotNet;
using dnlib.DotNet.Emit;
using Obsidian.Infrastructure.Metadata;

namespace Obsidian.Protection.Proxy
{
    internal sealed class CallSiteRewriter
    {
        public void Rewrite(
            IReadOnlyList<ProxyCallPlan> plans,
            Dictionary<ProxyCallPlan, MethodDef> planToProxy)
        {
            if (plans == null) throw new ArgumentNullException(nameof(plans));
            if (planToProxy == null) throw new ArgumentNullException(nameof(planToProxy));

            HashSet<MethodDef> touchedMethods = new HashSet<MethodDef>();

            for (int i = 0; i < plans.Count; i++)
            {
                ProxyCallPlan plan = plans[i];
                if (!planToProxy.TryGetValue(plan, out MethodDef proxyMethod))
                {
                    continue;
                }

                if (touchedMethods.Add(plan.CallerMethod))
                {
                    CilHelper.PrepareForRewrite(plan.CallerMethod);
                    plan.CallerMethod.Body.KeepOldMaxStack = false;
                }

                IMethod callTarget = plan.IsGeneric
                    ? (IMethod)new MethodSpecUser(proxyMethod, new GenericInstMethodSig(plan.CallerGenericArguments))
                    : proxyMethod;

                plan.CallInstruction.OpCode = OpCodes.Call;
                plan.CallInstruction.Operand = callTarget;
            }

            foreach (MethodDef method in touchedMethods)
            {
                CilHelper.FinalizeRewrite(method);
            }
        }
    }
}
