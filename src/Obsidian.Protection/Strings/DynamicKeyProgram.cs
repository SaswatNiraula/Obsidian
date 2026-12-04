using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using dnlib.DotNet;
using dnlib.DotNet.Emit;

namespace Obsidian.Protection.Strings
{
    internal sealed class DynamicKeyProgram
    {
        private enum MixOp
        {
            Xor = 0,
            Add = 1,
            Sub = 2,
            Mul = 3
        }

        private struct MixRound
        {
            public int Dst;
            public int Src;
            public MixOp Op;
            public uint Imm;
            public int Rotate;
        }

        private const int StateWords = 8;
        private const int RoundCount = 16;

        private readonly uint[] _initXor;
        private readonly MixRound[] _rounds;

        private DynamicKeyProgram(uint[] initXor, MixRound[] rounds)
        {
            _initXor = initXor;
            _rounds = rounds;
        }

        public static DynamicKeyProgram Generate()
        {
            uint[] initXor = new uint[StateWords];
            MixRound[] rounds = new MixRound[RoundCount];

            using (RandomNumberGenerator rng = RandomNumberGenerator.Create())
            {
                for (int i = 0; i < StateWords; i++)
                {
                    initXor[i] = NextUInt32(rng);
                }

                for (int r = 0; r < RoundCount; r++)
                {
                    int dst = r % StateWords;
                    int src = (int)(NextUInt32(rng) % StateWords);
                    if (src == dst)
                    {
                        src = (dst + 1 + (int)(NextUInt32(rng) % (StateWords - 1))) % StateWords;
                    }

                    MixOp op = (MixOp)(NextUInt32(rng) % 4);
                    uint imm = NextUInt32(rng);
                    if (op == MixOp.Mul)
                    {
                        imm |= 1u;
                    }

                    int rotate = 1 + (int)(NextUInt32(rng) % 31);
                    rounds[r] = new MixRound
                    {
                        Dst = dst,
                        Src = src,
                        Op = op,
                        Imm = imm,
                        Rotate = rotate
                    };
                }
            }

            return new DynamicKeyProgram(initXor, rounds);
        }

        public byte[] ComputeRootKey(byte[] mvidBytes)
        {
            if (mvidBytes == null || mvidBytes.Length != 16)
            {
                throw new ArgumentException("MVID must be 16 bytes.", nameof(mvidBytes));
            }

            uint[] state = new uint[StateWords];
            for (int i = 0; i < StateWords; i++)
            {
                int offset = (i & 3) << 2;
                state[i] = (uint)(
                    mvidBytes[offset] |
                    (mvidBytes[offset + 1] << 8) |
                    (mvidBytes[offset + 2] << 16) |
                    (mvidBytes[offset + 3] << 24));
            }

            for (int i = 0; i < StateWords; i++)
            {
                state[i] ^= _initXor[i];
            }

            for (int r = 0; r < _rounds.Length; r++)
            {
                MixRound round = _rounds[r];
                uint rhs = state[round.Src] ^ round.Imm;
                uint tmp;

                switch (round.Op)
                {
                    case MixOp.Xor:
                        tmp = state[round.Dst] ^ rhs;
                        break;
                    case MixOp.Add:
                        tmp = unchecked(state[round.Dst] + rhs);
                        break;
                    case MixOp.Sub:
                        tmp = unchecked(state[round.Dst] - rhs);
                        break;
                    case MixOp.Mul:
                        tmp = unchecked(state[round.Dst] * rhs);
                        break;
                    default:
                        throw new InvalidOperationException("Unsupported mix operation.");
                }

                state[round.Dst] = (tmp << round.Rotate) | (tmp >> (32 - round.Rotate));
            }

            byte[] seedBytes = new byte[32];
            try
            {
                for (int i = 0; i < StateWords; i++)
                {
                    uint word = state[i];
                    int offset = i << 2;
                    seedBytes[offset] = (byte)word;
                    seedBytes[offset + 1] = (byte)(word >> 8);
                    seedBytes[offset + 2] = (byte)(word >> 16);
                    seedBytes[offset + 3] = (byte)(word >> 24);
                }

                using (SHA256 sha = SHA256.Create())
                {
                    return sha.ComputeHash(seedBytes);
                }
            }
            finally
            {
                Array.Clear(state, 0, state.Length);
                Array.Clear(seedBytes, 0, seedBytes.Length);
            }
        }

        public void EmitInto(MethodDef transformMethod, ModuleDef targetModule)
        {
            if (transformMethod == null) throw new ArgumentNullException(nameof(transformMethod));
            if (targetModule == null) throw new ArgumentNullException(nameof(targetModule));

            CilBody body = new CilBody(false, new List<Instruction>(), new List<ExceptionHandler>(), new List<Local>())
            {
                InitLocals = true,
                MaxStack = 6,
                KeepOldMaxStack = false
            };

            Local tmpLocal = new Local(targetModule.CorLibTypes.UInt32);
            body.Variables.Add(tmpLocal);

            for (int i = 0; i < StateWords; i++)
            {
                body.Instructions.Add(Instruction.Create(OpCodes.Ldarg_0));
                body.Instructions.Add(Instruction.CreateLdcI4(i));
                body.Instructions.Add(Instruction.Create(OpCodes.Ldarg_0));
                body.Instructions.Add(Instruction.CreateLdcI4(i));
                body.Instructions.Add(Instruction.Create(OpCodes.Ldelem_U4));
                body.Instructions.Add(Instruction.CreateLdcI4(unchecked((int)_initXor[i])));
                body.Instructions.Add(Instruction.Create(OpCodes.Xor));
                body.Instructions.Add(Instruction.Create(OpCodes.Stelem_I4));
            }

            for (int r = 0; r < _rounds.Length; r++)
            {
                MixRound round = _rounds[r];

                body.Instructions.Add(Instruction.Create(OpCodes.Ldarg_0));
                body.Instructions.Add(Instruction.CreateLdcI4(round.Dst));
                body.Instructions.Add(Instruction.Create(OpCodes.Ldelem_U4));

                body.Instructions.Add(Instruction.Create(OpCodes.Ldarg_0));
                body.Instructions.Add(Instruction.CreateLdcI4(round.Src));
                body.Instructions.Add(Instruction.Create(OpCodes.Ldelem_U4));
                body.Instructions.Add(Instruction.CreateLdcI4(unchecked((int)round.Imm)));
                body.Instructions.Add(Instruction.Create(OpCodes.Xor));

                switch (round.Op)
                {
                    case MixOp.Xor:
                        body.Instructions.Add(Instruction.Create(OpCodes.Xor));
                        break;
                    case MixOp.Add:
                        body.Instructions.Add(Instruction.Create(OpCodes.Add));
                        break;
                    case MixOp.Sub:
                        body.Instructions.Add(Instruction.Create(OpCodes.Sub));
                        break;
                    case MixOp.Mul:
                        body.Instructions.Add(Instruction.Create(OpCodes.Mul));
                        break;
                }

                body.Instructions.Add(Instruction.Create(OpCodes.Stloc, tmpLocal));

                body.Instructions.Add(Instruction.Create(OpCodes.Ldarg_0));
                body.Instructions.Add(Instruction.CreateLdcI4(round.Dst));
                body.Instructions.Add(Instruction.Create(OpCodes.Ldloc, tmpLocal));
                body.Instructions.Add(Instruction.CreateLdcI4(round.Rotate));
                body.Instructions.Add(Instruction.Create(OpCodes.Shl));
                body.Instructions.Add(Instruction.Create(OpCodes.Ldloc, tmpLocal));
                body.Instructions.Add(Instruction.CreateLdcI4(32 - round.Rotate));
                body.Instructions.Add(Instruction.Create(OpCodes.Shr_Un));
                body.Instructions.Add(Instruction.Create(OpCodes.Or));
                body.Instructions.Add(Instruction.Create(OpCodes.Stelem_I4));
            }

            body.Instructions.Add(Instruction.Create(OpCodes.Ret));
            body.OptimizeMacros();
            body.UpdateInstructionOffsets();

            transformMethod.Body = body;
        }

        private static uint NextUInt32(RandomNumberGenerator rng)
        {
            byte[] bytes = new byte[4];
            rng.GetBytes(bytes);
            return BitConverter.ToUInt32(bytes, 0);
        }
    }
}
